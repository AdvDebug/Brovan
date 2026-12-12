using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation
{
    internal sealed class MirrorRange
    {
        public readonly ulong Start;
        public readonly ulong End;
        public readonly IntPtr Host;
        public readonly ulong Token;
        public readonly List<ulong> Written = new List<ulong>();
        public ulong Epoch = 1;
        public bool HasCurrentPages;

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
    }

    // Every call holds the binding's mapping lock.
    internal interface IPageMirrorBackend
    {
        bool IsRangeMapped(ulong address, ulong size);

        // A null ref when the page has no mirror state.
        ref MirrorPage FindMirror(ulong pageBase);

        // A page with no record yet takes the permission given.
        ref MirrorPage BeginMirror(ulong pageBase, GuestPagePermission permission);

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

        private static long _nextToken;

        private readonly IPageMirrorBackend _backend;
        private readonly Stack<byte[]> _freeTwins = new Stack<byte[]>();
        private readonly List<byte[]> _sending = new List<byte[]>();
        private int _twins;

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

        public bool Mirror(ulong address, ulong size, IntPtr host, GuestPagePermission permission, out ulong token)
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

            for (ulong page = first; page < pageEnd; page += PageSize)
            {
                ref MirrorPage state = ref _backend.BeginMirror(page, permission);
                state = new MirrorPage { Range = range };
            }
            _backend.Hide(first, pageEnd - first);
            Insert(index, range);

            if (_backend.Finish())
            {
                token = range.Token;
                Stats.Count(ref Stats.Ranges, 1);
                return true;
            }

            Drop(range, 0, 0, false, true);
            _backend.Finish();
            return false;
        }

        // A protection failure drops the mirror, so the caller falls back to copying.
        public bool Flush(ulong start, ulong token)
        {
            MirrorRange? range = Find(start, token);
            if (range == null)
                return false;
            if (FlushRange(range))
                return true;

            Lose(range);
            return false;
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
                return true;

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
            bool dropped = false;
            MirrorRange[] ranges = _ranges;
            ulong end = address + size < address ? ulong.MaxValue : address + size;
            for (int index = FirstEndingAfter(ranges, address, true); index < ranges.Length && ranges[index].FirstPage < end; index++)
            {
                Drop(ranges[index], address, end, true, removed);
                dropped = true;
            }
            return dropped;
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
                        Buffer.MemoryCopy(guest + (from - page), (byte*)range.Host + (long)(from - range.Start), chunk, chunk);
                    from += chunk;
                }
            }
        }

        private bool FlushRange(MirrorRange range)
        {
            if (range.Written.Count == 0)
                return true;

            // Revoke write before diffing so a racing guest store waits for the mapping lock.
            TakeTwins(range, true);
            bool applied = _backend.Finish();
            SendTaken(range);
            return applied;
        }

        private void TakeTwins(MirrorRange range, bool reveal)
        {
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
        private void Drop(MirrorRange range, ulong keepFrom, ulong keepTo, bool refresh, bool keptRemoved)
        {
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
            if (index < 0)
                return;

            MirrorRange[] ranges = new MirrorRange[_ranges.Length - 1];
            Array.Copy(_ranges, 0, ranges, 0, index);
            Array.Copy(_ranges, index + 1, ranges, index, _ranges.Length - index - 1);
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
                    .Append(" skippedInvalidations=").Append(Interlocked.Read(ref SkippedInvalidations));
        }
    }
}
