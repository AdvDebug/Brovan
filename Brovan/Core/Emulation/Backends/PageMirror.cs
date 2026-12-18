using System;
using System.Buffers;
using System.Collections.Generic;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.Intrinsics;
using System.Text;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation
{
    internal interface IMirrorStores
    {
        bool Publish(ulong start, ulong size, IntPtr host);
        int Withdraw(ulong start, ulong size);
    }

    internal sealed class MirrorRange
    {
        public readonly ulong Start;
        public readonly ulong End;
        public readonly IntPtr Host;
        public readonly ulong Token;
        public readonly List<ulong> Written = new List<ulong>();
        public ulong Epoch = 1;
        public ulong Submission;
        public int Retained;
        public bool HasCurrentPages;
        public IMirrorStores? Stores;
        public ulong[]? PendingStores;
        public int PendingCount;

        public MirrorRange(ulong start, ulong end, IntPtr host, ulong token)
        {
            Start = start;
            End = end;
            Host = host;
            Token = token;
        }

        public ulong FirstPage => Start & ~0xFFFUL;

        public ulong PageEnd => (End + 0xFFF) & ~0xFFFUL;
    }

    // A page is behind the host while its epoch is older than its range's, and written while it holds a twin.
    internal struct MirrorPage
    {
        public MirrorRange? Range;
        public ulong Epoch;
        public byte[]? Twin;
        public ulong LastUpload;
        public ulong StoresRestored;
        public uint RestoreDelay;
    }

    // Every call holds the binding's mapping lock.
    internal interface IPageMirrorBackend
    {
        bool IsRangeMapped(ulong address, ulong size);

        // A null ref when the page has no mirror state.
        ref MirrorPage FindMirror(ulong pageBase);

        // A page with no record yet takes the permission given.
        ref MirrorPage BeginMirror(ulong pageBase, GuestPagePermission permission, out bool allowStores);

        // reveal queues the protection the page has without its mirror state.
        void EndMirror(ulong pageBase, bool reveal);

        void Reveal(ulong pageBase);

        void Hide(ulong address, ulong size);

        // Host backing stays writable regardless of guest protection. Zero means no backing.
        IntPtr HostPage(ulong pageBase);

        // Applies queued protection.
        bool Finish();
    }

    // Host accesses leave protection alone because they can come from any host thread.
    // The token keeps a late call from reaching a replacement at the same address.
    internal sealed unsafe class PageMirror
    {
        private const ulong PageSize = 0x1000;
        private const ulong PageMask = PageSize - 1;

        private static readonly bool Disabled =
            string.Equals(Environment.GetEnvironmentVariable("BROVAN_NO_PAGE_MIRROR"), "1", StringComparison.Ordinal);
        private static readonly bool RetainUploads =
            !string.Equals(Environment.GetEnvironmentVariable("BROVAN_NO_RETAIN_UPLOADS"), "1", StringComparison.Ordinal);
        // On FEX, sixteen idle compares cost less than one write fault.
        private const ulong RetainedIdleSubmissions = 16;
        // Restoring a page the guest keeps touching outside direct stores costs two faults and gains nothing.
        private const uint FirstRestoreDelay = 64;
        private const uint MaxRestoreDelay = 4096;

        private static long _nextToken;

        private readonly IPageMirrorBackend _backend;
        private readonly Stack<byte[]> _freeTwins = new Stack<byte[]>();
        private readonly List<byte[]> _sending = new List<byte[]>();
        private int _twins;
        private int _retained;
        private int _bitmapWords;

        // Publish a sorted snapshot with one range per page for readers outside the mapping lock.
        private MirrorRange[] _ranges = Array.Empty<MirrorRange>();

        public PageMirror(IPageMirrorBackend backend) => _backend = backend;

        public bool HasRanges => Volatile.Read(ref _ranges).Length != 0;

        // Read without the lock. A stale answer only races a Mirror or Unmirror call, which the caller orders.
        public bool Covers(ulong address, ulong size)
        {
            MirrorRange[] ranges = Volatile.Read(ref _ranges);
            if (ranges.Length == 0 || size == 0)
                return false;

            int index = FirstEndingAfter(ranges, address, false);
            return index < ranges.Length && (ranges[index].Start <= address || ranges[index].Start - address < size);
        }

        public static GuestPagePermission Allowed(in MirrorPage page, GuestPagePermission permission)
        {
            MirrorRange? range = page.Range;
            if (range == null)
                return permission;
            return page.Epoch != range.Epoch ? GuestPagePermission.None
                : page.Twin != null ? permission : permission & ~GuestPagePermission.Write;
        }

        public bool Mirror(ulong address, ulong size, IntPtr host, GuestPagePermission permission, out ulong token, IMirrorStores? stores = null)
        {
            token = 0;
            ulong end = address + size;
            if (Disabled || size == 0 || end < address || end > ulong.MaxValue - PageMask || host == IntPtr.Zero
                || (permission & GuestPagePermission.Execute) != 0 || (permission & GuestPagePermission.Read) == 0
                || _ranges.Length >= MemoryBudget.PageMirrorRanges)
            {
                Stats.Count(ref Stats.Refused, 1);
                return false;
            }

            MirrorRange range = new MirrorRange(address, end, host, (ulong)Interlocked.Increment(ref _nextToken));
            ulong first = range.FirstPage;
            ulong pageEnd = range.PageEnd;
            if (!_backend.IsRangeMapped(first, pageEnd - first))
                return false;

            int index = FirstEndingAfter(_ranges, first, true);
            if (index < _ranges.Length && _ranges[index].FirstPage < pageEnd)
                return false;

            for (ulong page = first; page < pageEnd; page += PageSize)
            {
                if (_backend.HostPage(page) == IntPtr.Zero)
                    return false;
            }

            bool eligible = permission == GuestPagePermission.ReadWrite && ((address | size | (ulong)host) & PageMask) == 0;
            for (ulong page = first; page < pageEnd; page += PageSize)
            {
                ref MirrorPage state = ref _backend.BeginMirror(page, permission, out bool allowStores);
                eligible &= allowStores;
                state = new MirrorPage { Range = range };
            }
            _backend.Hide(first, pageEnd - first);
            Insert(index, range);

            if (_backend.Finish())
            {
                if (stores != null && eligible && stores.Publish(address, size, host))
                {
                    range.Stores = stores;
                    range.PendingStores = AllocatePendingStores(size);
                    Stats.Count(ref Stats.DirectPages, (long)(size / PageSize));
                    if (range.PendingStores == null)
                        Stats.Count(ref Stats.DirectWithoutRestore, 1);
                }
                else if (stores != null)
                    Stats.Count(ref Stats.DirectRefused, 1);
                token = range.Token;
                Stats.Count(ref Stats.Ranges, 1);
                return true;
            }

            Drop(range, 0, 0, false, true);
            _backend.Finish();
            return false;
        }

        // A protection failure drops the mirror, so the caller falls back to copying.
        public bool Flush(ulong start, ulong token, bool keepWritable = false)
        {
            MirrorRange? range = Find(start, token);
            if (range == null)
                return false;
            if ((keepWritable && RetainUploads ? FlushUploads(range) : FlushRange(range)) && RestoreAfterFlush(range))
                return true;

            Lose(range);
            return false;
        }

        // Upload-only memory gets a flush and never an invalidation, so withdrawn pages come back here too.
        private bool RestoreAfterFlush(MirrorRange range)
        {
            ulong[]? pending = range.PendingStores;
            IMirrorStores? stores = range.Stores;
            if (pending == null || stores == null || range.PendingCount == 0)
                return true;

            ulong[] chosen = ArrayPool<ulong>.Shared.Rent(pending.Length);
            try
            {
                bool any = false, freedTwin = false;
                for (int word = 0; word < pending.Length; word++)
                {
                    ulong bits = pending[word], take = 0;
                    while (bits != 0)
                    {
                        int bit = BitOperations.TrailingZeroCount(bits);
                        bits &= bits - 1;
                        ulong page = range.Start + (ulong)(word * 64 + bit) * PageSize;
                        ref MirrorPage state = ref _backend.FindMirror(page);
                        if (Unsafe.IsNullRef(ref state) || state.StoresRestored != 0 && range.Submission - state.StoresRestored <= state.RestoreDelay)
                            continue;

                        if (state.Twin != null)
                        {
                            _freeTwins.Push(state.Twin);
                            state.Twin = null;
                            freedTwin = true;
                        }
                        state.Epoch = 0;
                        state.StoresRestored = range.Submission;
                        _backend.Hide(page, PageSize);
                        take |= 1UL << bit;
                    }
                    chosen[word] = take;
                    any |= take != 0;
                }
                if (!any)
                    return true;

                if (freedTwin)
                {
                    List<ulong> written = range.Written;
                    int kept = 0;
                    for (int index = 0; index < written.Count; index++)
                    {
                        if (_backend.FindMirror(written[index]).Twin != null)
                            written[kept++] = written[index];
                    }
                    written.RemoveRange(kept, written.Count - kept);
                    _retained -= range.Retained - kept;
                    range.Retained = kept;
                }
                if (!_backend.Finish())
                    return false;

                Stats.Count(ref Stats.RestoredPages, PublishRuns(range, stores, chosen, pending.Length));
                return true;
            }
            finally
            {
                ArrayPool<ulong>.Shared.Return(chosen);
            }
        }

        // Publishes each run of set bits in chosen and clears those pages from the range's pending bitmap.
        private static int PublishRuns(MirrorRange range, IMirrorStores stores, ulong[] chosen, int words)
        {
            ulong[] pending = range.PendingStores!;
            int restored = 0;
            for (int word = 0; word < words; word++)
            {
                ulong bits = chosen[word];
                if (bits == 0)
                    continue;
                pending[word] &= ~bits;
                range.PendingCount -= BitOperations.PopCount(bits);
                while (bits != 0)
                {
                    int first = BitOperations.TrailingZeroCount(bits);
                    int count = BitOperations.TrailingZeroCount(~(bits >> first));
                    ulong offset = (ulong)(word * 64 + first) * PageSize;
                    if (stores.Publish(range.Start + offset, (ulong)count * PageSize, range.Host + (nint)offset))
                        restored += count;
                    bits &= ~(ulong.MaxValue >> (64 - count) << first);
                }
            }
            return restored;
        }

        // The host side may have changed. Every page waits for its next touch, and the bytes the guest wrote go to the host.
        public bool Invalidate(ulong start, ulong token)
        {
            MirrorRange? range = Find(start, token);
            if (range == null)
                return false;
            if (!range.HasCurrentPages && range.Written.Count == 0)
            {
                Stats.Count(ref Stats.SkippedInvalidations, 1);
                return true;
            }

            // The hide also revokes write, so a racing guest store waits for the mapping lock while the diff is sent.
            range.Epoch++;
            range.HasCurrentPages = false;
            _backend.Hide(range.FirstPage, range.PageEnd - range.FirstPage);
            Stats.Count(ref Stats.Invalidations, 1);
            bool hidden = _backend.Finish();
            TakeTwins(range, false);
            SendTaken(range);
            if (hidden)
            {
                RestoreStores(range);
                return true;
            }

            Lose(range);
            return false;
        }

        // The caller may release the host pointer after this returns.
        public bool Unmirror(ulong start, ulong token)
        {
            MirrorRange? range = Find(start, token);
            if (range == null)
                return false;

            FlushRange(range);
            Drop(range, 0, 0, false, true);
            _backend.Finish();
            return true;
        }

        // Drop the entire mirror on overlap and refresh surviving pages for whole-range copies.
        public bool DropOverlapping(ulong address, ulong size, bool removed)
        {
            MirrorRange[] ranges = _ranges;
            ulong end = address + size < address ? ulong.MaxValue : address + size;
            int first = FirstEndingAfter(ranges, address, true);
            int index = first;
            for (; index < ranges.Length && ranges[index].FirstPage < end; index++)
                Drop(ranges[index], address, end, true, removed, false);
            if (index == first)
                return false;
            RemoveRun(first, index - first);
            return true;
        }

        public void WithdrawStores(ulong address, ulong size)
        {
            ulong end = size > ulong.MaxValue - address ? ulong.MaxValue : address + size;
            for (int i = FirstEndingAfter(_ranges, address, true); i < _ranges.Length && _ranges[i].FirstPage < end; i++)
                Withdraw(_ranges[i]);
        }

        private ulong[]? AllocatePendingStores(ulong size)
        {
            ulong words = (size / PageSize + 63) / 64;
            if (words > (ulong)(MemoryBudget.MirrorStoreBitmapWords - _bitmapWords))
                return null;
            ulong[] pending = new ulong[words];
            _bitmapWords += pending.Length;
            return pending;
        }

        private static void RestoreStores(MirrorRange range)
        {
            ulong[]? pending = range.PendingStores;
            IMirrorStores? stores = range.Stores;
            if (pending == null || stores == null || range.PendingCount == 0)
                return;

            Stats.Count(ref Stats.RestoredPages, PublishRuns(range, stores, pending, pending.Length));
        }

        internal void Withdraw(MirrorRange? range)
        {
            if (range?.Stores == null)
                return;
            Stats.Count(ref Stats.WithdrawnPages, range.Stores.Withdraw(range.Start, range.End - range.Start));
            range.Stores = null;
            if (range.PendingStores != null)
            {
                _bitmapWords -= range.PendingStores.Length;
                range.PendingStores = null;
                range.PendingCount = 0;
            }
        }

        public bool CompleteGuestAccess(ulong pageBase, ref MirrorPage page, GuestPagePermission permission, GuestPagePermission needed)
        {
            MirrorRange? range = page.Range;
            if (range == null || permission == GuestPagePermission.None || (permission & needed) != needed)
                return false;

            if (page.Epoch != range.Epoch)
            {
                CopyIn(range, pageBase);
                page.Epoch = range.Epoch;
                range.HasCurrentPages = true;
                Stats.Count(ref Stats.GuestCopies, 1);
            }

            if ((needed & GuestPagePermission.Write) != 0 && page.Twin == null)
            {
                byte[]? twin = TakeTwin();
                if (twin == null)
                {
                    Stats.Count(ref Stats.EarlyFlushes, 1);
                    foreach (MirrorRange flushed in _ranges)
                        FlushRange(flushed);
                    twin = TakeTwin();
                    if (twin == null)
                        return false;
                }

                fixed (byte* copy = twin)
                    Buffer.MemoryCopy((void*)_backend.HostPage(pageBase), copy, PageSize, PageSize);
                page.Twin = twin;
                range.Written.Add(pageBase);
                Stats.Count(ref Stats.Twins, 1);
            }

            _backend.Reveal(pageBase);
            return true;
        }

        // A host copy refreshes bytes but leaves protection for the guest's next fault.
        public void BeforeHostAccess(ulong address, ulong length)
        {
            ulong end = address + length < address ? ulong.MaxValue : address + length;
            MirrorRange[] ranges = _ranges;
            for (int index = FirstEndingAfter(ranges, address, false); index < ranges.Length && ranges[index].Start < end; index++)
            {
                MirrorRange range = ranges[index];
                ulong first = Math.Max(address, range.Start) & ~PageMask;
                ulong last = Math.Min(end, range.End);
                for (ulong page = first; page < last; page += PageSize)
                {
                    ref MirrorPage state = ref _backend.FindMirror(page);
                    if (Unsafe.IsNullRef(ref state) || state.Epoch == range.Epoch)
                        continue;

                    CopyIn(range, page);
                    state.Epoch = range.Epoch;
                    range.HasCurrentPages = true;
                    Stats.Count(ref Stats.HostCopies, 1);
                }
            }
        }

        public void AfterHostWrite(ulong address, ulong length)
        {
            ulong end = address + length < address ? ulong.MaxValue : address + length;
            MirrorRange[] ranges = _ranges;
            for (int index = FirstEndingAfter(ranges, address, false); index < ranges.Length && ranges[index].Start < end; index++)
            {
                MirrorRange range = ranges[index];
                ulong from = Math.Max(address, range.Start);
                ulong to = Math.Min(end, range.End);
                while (from < to)
                {
                    ulong page = from & ~PageMask;
                    ulong chunk = Math.Min(to, page + PageSize) - from;
                    byte* guest = (byte*)_backend.HostPage(page);
                    if (guest != null)
                    {
                        ReadOnlySpan<byte> source = new ReadOnlySpan<byte>(guest + (from - page), (int)chunk);
                        ref MirrorPage state = ref _backend.FindMirror(page);
                        if (!Unsafe.IsNullRef(ref state) && state.Twin != null)
                        {
                            Span<byte> updated = state.Twin.AsSpan((int)(from - page), (int)chunk);
                            source.CopyTo(updated);
                            source = updated;
                        }
                        source.CopyTo(new Span<byte>((byte*)range.Host + (long)(from - range.Start), (int)chunk));
                    }
                    from += chunk;
                }
            }
        }

        // Only a single guest processor can leave write enabled during the comparison.
        private bool FlushUploads(MirrorRange range)
        {
            ulong previous = range.Submission++;
            List<ulong> written = range.Written;
            if (written.Count == 0)
                return true;

            int retainedBefore = range.Retained;
            _retained -= retainedBefore;
            int kept = 0;
            long bytes = 0;
            long limit = MemoryBudget.PageMirrorTwinBytes / (4 * (long)PageSize);
            for (int index = 0; index < written.Count; index++)
            {
                ulong page = written[index];
                ref MirrorPage state = ref _backend.FindMirror(page);
                byte[] twin = state.Twin!;
                long changed = SendChanges(range, page, twin);
                bytes += changed;

                // A page kept writable shows a write only as a change, a page that faulted since the last flush was written.
                bool retained = index < retainedBefore;
                bool rewritten = !retained || changed != 0;
                ulong lastWrite = state.LastUpload;
                if (rewritten)
                    state.LastUpload = range.Submission;
                bool keep = rewritten
                    ? retained || (previous != 0 && lastWrite == previous)
                    : range.Submission - lastWrite <= RetainedIdleSubmissions;
                if (keep && _retained + kept < limit)
                {
                    if (changed != 0)
                        new ReadOnlySpan<byte>((void*)_backend.HostPage(page), (int)PageSize).CopyTo(twin);
                    written[kept++] = page;
                }
                else
                {
                    // An idle page may still be rewritten with the same bytes.
                    if (retained)
                        state.LastUpload = range.Submission;
                    state.Twin = null;
                    _freeTwins.Push(twin);
                    _backend.Reveal(page);
                }
            }

            Stats.Count(ref Stats.FlushedPages, written.Count);
            Stats.Count(ref Stats.FlushedBytes, bytes);
            Stats.Count(ref Stats.RetainedPages, kept);
            range.Retained = kept;
            _retained += kept;
            written.RemoveRange(kept, written.Count - kept);
            return _backend.Finish();
        }

        private bool FlushRange(MirrorRange range)
        {
            if (range.Written.Count == 0)
            {
                range.Submission++;
                return true;
            }

            // Revoke write before diffing so a racing guest store waits for the mapping lock.
            TakeTwins(range, true);
            bool applied = _backend.Finish();
            SendTaken(range);
            return applied;
        }

        private void TakeTwins(MirrorRange range, bool reveal)
        {
            _retained -= range.Retained;
            range.Retained = 0;
            range.Submission++;
            _sending.Clear();
            foreach (ulong page in range.Written)
            {
                ref MirrorPage state = ref _backend.FindMirror(page);
                _sending.Add(state.Twin!);
                state.Twin = null;
                if (reveal)
                    _backend.Reveal(page);
            }
        }

        private void SendTaken(MirrorRange range)
        {
            List<ulong> written = range.Written;
            long bytes = 0;
            for (int index = 0; index < written.Count; index++)
            {
                bytes += SendChanges(range, written[index], _sending[index]);
                _freeTwins.Push(_sending[index]);
            }
            Stats.Count(ref Stats.FlushedPages, written.Count);
            Stats.Count(ref Stats.FlushedBytes, bytes);
            written.Clear();
            _sending.Clear();
        }

        // Copy only changed bytes to preserve host writes elsewhere on the page.
        private long SendChanges(MirrorRange range, ulong page, byte[] twin)
        {
            byte* guest = (byte*)_backend.HostPage(page);
            if (guest == null)
                return 0;

            int start = (int)(Math.Max(page, range.Start) - page);
            int end = (int)(Math.Min(page + PageSize, range.End) - page);
            byte* host = (byte*)range.Host + ((long)page - (long)range.Start);
            long bytes = 0;
            fixed (byte* old = twin)
            {
                int offset = start;
                if (Vector128.IsHardwareAccelerated)
                {
                    for (; offset <= end - Vector128<byte>.Count; offset += Vector128<byte>.Count)
                    {
                        Vector128<byte> current = Vector128.Load(guest + offset);
                        Vector128<byte> previous = Vector128.Load(old + offset);
                        if (current == previous)
                            continue;

                        uint changed = (~Vector128.Equals(current, previous)).ExtractMostSignificantBits();
                        if (changed == ushort.MaxValue)
                        {
                            current.Store(host + offset);
                            bytes += Vector128<byte>.Count;
                            continue;
                        }

                        while (changed != 0)
                        {
                            int index = offset + BitOperations.TrailingZeroCount(changed);
                            host[index] = guest[index];
                            changed &= changed - 1;
                            bytes++;
                        }
                    }
                }

                while (offset < end)
                {
                    if (end - offset >= sizeof(ulong) && Unsafe.ReadUnaligned<ulong>(guest + offset) == Unsafe.ReadUnaligned<ulong>(old + offset))
                    {
                        offset += sizeof(ulong);
                        continue;
                    }

                    int stop = Math.Min(end, offset + sizeof(ulong));
                    for (; offset < stop; offset++)
                    {
                        if (guest[offset] != old[offset])
                        {
                            host[offset] = guest[offset];
                            bytes++;
                        }
                    }
                }
            }
            return bytes;
        }

        private void CopyIn(MirrorRange range, ulong page)
        {
            // A direct store must finish before this copy becomes the guest's current page.
            if (range.Stores != null)
            {
                int removed = range.Stores.Withdraw(page, PageSize);
                if (removed != 0 && range.PendingStores != null)
                {
                    int index = (int)((page - range.Start) / PageSize);
                    ulong bit = 1UL << (index % 64);
                    if ((range.PendingStores[index / 64] & bit) == 0)
                        range.PendingCount++;
                    range.PendingStores[index / 64] |= bit;
                    ref MirrorPage state = ref _backend.FindMirror(page);
                    if (!Unsafe.IsNullRef(ref state))
                    {
                        bool again = state.StoresRestored != 0 && range.Submission - state.StoresRestored <= FirstRestoreDelay;
                        state.RestoreDelay = !again ? 0 : state.RestoreDelay == 0 ? FirstRestoreDelay : Math.Min(state.RestoreDelay * 4, MaxRestoreDelay);
                    }
                }
                Stats.Count(ref Stats.WithdrawnPages, removed);
            }
            byte* guest = (byte*)_backend.HostPage(page);
            if (guest == null)
                return;

            ulong from = Math.Max(page, range.Start);
            ulong length = Math.Min(page + PageSize, range.End) - from;
            Buffer.MemoryCopy((byte*)range.Host + (long)(from - range.Start), guest + (from - page), length, length);
        }

        // Refresh the range before its owner falls back to whole-range copies.
        private void Lose(MirrorRange range)
        {
            Drop(range, 0, 0, true, true);
            _backend.Finish();
        }

        // The caller handles protection inside [keepFrom, keepTo). Skip refresh for pages it removes.
        private void Drop(MirrorRange range, ulong keepFrom, ulong keepTo, bool refresh, bool keptRemoved, bool unlist = true)
        {
            Withdraw(range);
            for (ulong page = range.FirstPage; page < range.PageEnd; page += PageSize)
            {
                ref MirrorPage state = ref _backend.FindMirror(page);
                if (Unsafe.IsNullRef(ref state) || state.Range != range)
                    continue;

                bool kept = page >= keepFrom && page < keepTo;
                if (refresh && !(kept && keptRemoved))
                {
                    if (state.Twin != null)
                        SendChanges(range, page, state.Twin);
                    else if (state.Epoch != range.Epoch)
                        CopyIn(range, page);
                }
                if (state.Twin != null)
                    _freeTwins.Push(state.Twin);
                _backend.EndMirror(page, !kept);
            }
            range.Written.Clear();
            _retained -= range.Retained;
            if (unlist)
                Remove(range);
        }

        private byte[]? TakeTwin()
        {
            if (_freeTwins.Count != 0)
                return _freeTwins.Pop();
            if ((long)_twins * (long)PageSize >= MemoryBudget.PageMirrorTwinBytes)
                return null;

            _twins++;
            return new byte[PageSize];
        }

        private MirrorRange? Find(ulong start, ulong token)
        {
            MirrorRange[] ranges = _ranges;
            int index = FirstEndingAfter(ranges, start, false);
            return index < ranges.Length && ranges[index].Start == start && ranges[index].Token == token ? ranges[index] : null;
        }

        private void Insert(int index, MirrorRange range)
        {
            MirrorRange[] ranges = new MirrorRange[_ranges.Length + 1];
            Array.Copy(_ranges, 0, ranges, 0, index);
            ranges[index] = range;
            Array.Copy(_ranges, index, ranges, index + 1, _ranges.Length - index);
            Volatile.Write(ref _ranges, ranges);
        }

        private void Remove(MirrorRange range)
        {
            int index = Array.IndexOf(_ranges, range);
            if (index >= 0)
                RemoveRun(index, 1);
        }

        private void RemoveRun(int index, int count)
        {
            MirrorRange[] ranges = _ranges.Length == count ? Array.Empty<MirrorRange>() : new MirrorRange[_ranges.Length - count];
            Array.Copy(_ranges, 0, ranges, 0, index);
            Array.Copy(_ranges, index + count, ranges, index, _ranges.Length - index - count);
            Volatile.Write(ref _ranges, ranges);

            if (ranges.Length == 0)
            {
                _freeTwins.Clear();
                _twins = 0;
            }
        }

        private static int FirstEndingAfter(MirrorRange[] ranges, ulong address, bool pages)
        {
            int low = 0;
            int high = ranges.Length;
            while (low < high)
            {
                int middle = (low + high) >>> 1;
                if ((pages ? ranges[middle].PageEnd : ranges[middle].End) > address)
                    high = middle;
                else
                    low = middle + 1;
            }
            return low;
        }

        public static void ReportStats() => Stats.Report();

        private static class Stats
        {
            public static long Ranges;
            public static long Refused;
            public static long GuestCopies;
            public static long HostCopies;
            public static long Twins;
            public static long FlushedPages;
            public static long FlushedBytes;
            public static long Invalidations;
            public static long EarlyFlushes;
            public static long SkippedInvalidations;
            public static long RetainedPages;
            public static long DirectPages;
            public static long WithdrawnPages;
            public static long RestoredPages;
            public static long DirectRefused;
            public static long DirectWithoutRestore;

            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_PAGE_MIRROR_STATS", "Page mirror:", Describe);

            public static void Report()
            {
                if (Log.Enabled)
                    Log.Report();
            }

            public static void Count(ref long counter, long amount)
            {
                if (!Log.Enabled)
                    return;
                Interlocked.Add(ref counter, amount);
                Log.ReportAfter(2000);
            }

            private static void Describe(StringBuilder sb)
                => sb.Append(" ranges=").Append(Interlocked.Read(ref Ranges))
                    .Append(" refused=").Append(Interlocked.Read(ref Refused))
                    .Append(" guestCopies=").Append(Interlocked.Read(ref GuestCopies))
                    .Append(" hostCopies=").Append(Interlocked.Read(ref HostCopies))
                    .Append(" twins=").Append(Interlocked.Read(ref Twins))
                    .Append(" flushedPages=").Append(Interlocked.Read(ref FlushedPages))
                    .Append(" flushedBytes=").Append(Interlocked.Read(ref FlushedBytes))
                    .Append(" invalidations=").Append(Interlocked.Read(ref Invalidations))
                    .Append(" earlyFlushes=").Append(Interlocked.Read(ref EarlyFlushes))
                    .Append(" retainedPages=").Append(Interlocked.Read(ref RetainedPages))
                    .Append(" directPages=").Append(Interlocked.Read(ref DirectPages))
                    .Append(" withdrawnPages=").Append(Interlocked.Read(ref WithdrawnPages))
                    .Append(" restoredPages=").Append(Interlocked.Read(ref RestoredPages))
                    .Append(" directRefused=").Append(Interlocked.Read(ref DirectRefused))
                    .Append(" directWithoutRestore=").Append(Interlocked.Read(ref DirectWithoutRestore))
                    .Append(" skippedInvalidations=").Append(Interlocked.Read(ref SkippedInvalidations));
        }
    }
}
