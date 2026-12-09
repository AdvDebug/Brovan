using System;
using System.Collections.Generic;
using System.Numerics;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Threading;

namespace Brovan.Core.Emulation
{
    internal enum WriteWatchStatus
    {
        Ok,
        InvalidArgument,
        Unmapped,
        Failed,
    }

    internal struct WatchState
    {
        public bool Watched;
        public bool Written;
        public bool Untouched;
    }

    // Where a binding keeps the watch state of its pages, and how it sees the guest's accesses to them. Every call
    // holds the binding's mapping lock.
    internal interface IWriteWatchBackend
    {
        bool IsRangeMapped(ulong address, ulong size);

        // A null ref when the binding keeps no record of the page.
        ref WatchState FindWatch(ulong pageBase, out GuestPagePermission permission);

        // The state a watch begins on, for a mapped page. A binding with no page record keeps the permission given.
        ref WatchState BeginWatch(ulong pageBase, GuestPagePermission permission, out GuestPagePermission pagePermission);

        // Takes the page from the guest. True when the guest accessed it before.
        bool Arm(ulong pageBase, GuestPagePermission permission);

        // Gives a touched page back to the guest. A host touch can come from any host thread, so the binding applies it
        // at once or not at all, and no Finish follows it.
        void Reveal(ulong pageBase, GuestPagePermission permission, in WatchState state, bool byHost);

        // A write that the binding saw and the state does not hold yet.
        bool HasWriteMark(ulong pageBase);

        // Makes a reset page clean in the binding. True when Finish must make every processor see it clean.
        bool ClearWriteMark(ulong pageBase, GuestPagePermission permission, in WatchState state, bool wasWritten);

        // Ends one call. False when the binding could not apply its changes.
        bool Finish(bool clearedMarks);
    }

    // NT write watch, one per binding. The host paths read the counters without the mapping lock.
    internal sealed class WriteWatch
    {
        private const ulong PageSize = 0x1000;
        private const ulong PageMask = PageSize - 1;

        private readonly IWriteWatchBackend _backend;
        private int _watchedPages;
        private int _untouchedPages;

        public WriteWatch(IWriteWatchBackend backend) => _backend = backend;

        public bool HasWatchedPages => Volatile.Read(ref _watchedPages) != 0;

        public bool HasUntouchedPages => Volatile.Read(ref _untouchedPages) != 0;

        // NT: a host write records on every watched page, and a host read only on an untouched one.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool RecordsHostAccess(bool write) => write ? HasWatchedPages : HasUntouchedPages;

        public WriteWatchStatus Watch(ulong address, ulong size, GuestPagePermission permission)
        {
            if ((address & PageMask) != 0 || (size & PageMask) != 0 || size == 0)
                return WriteWatchStatus.InvalidArgument;
            if (!_backend.IsRangeMapped(address, size))
                return WriteWatchStatus.Unmapped;

            bool applied;
            try
            {
                for (ulong off = 0; off < size; off += PageSize)
                {
                    ulong pageBase = address + off;
                    ref WatchState state = ref _backend.BeginWatch(pageBase, permission, out GuestPagePermission pagePermission);
                    if (Unsafe.IsNullRef(ref state) || state.Watched)
                        continue;

                    state = new WatchState { Watched = true, Untouched = true };
                    _watchedPages++;
                    _untouchedPages++;
                    if (_backend.Arm(pageBase, pagePermission))
                    {
                        Touch(ref state, pagePermission);
                        _backend.Reveal(pageBase, pagePermission, state, false);
                    }
                }
            }
            finally
            {
                applied = _backend.Finish(false);
            }

            return applied ? WriteWatchStatus.Ok : WriteWatchStatus.Failed;
        }

        // NT: the first access of a writable untouched page counts as a write.
        private void Touch(ref WatchState state, GuestPagePermission permission)
        {
            state.Untouched = false;
            _untouchedPages--;
            if ((permission & GuestPagePermission.Write) != 0)
                state.Written = true;
        }

        // needed is None when any access the page allows completes it.
        public bool CompleteGuestAccess(ulong pageBase, ref WatchState state, GuestPagePermission permission, GuestPagePermission needed)
        {
            if (!state.Watched || permission == GuestPagePermission.None || (permission & needed) != needed)
                return false;

            if (state.Untouched)
                Touch(ref state, permission);
            if (needed == GuestPagePermission.Write)
                state.Written = true;

            _backend.Reveal(pageBase, permission, state, false);
            return _backend.Finish(false);
        }

        public void RecordHostAccess(ulong address, ulong length, bool write)
        {
            if (length == 0)
                return;

            ulong end = address + length;
            for (ulong pageBase = address & ~PageMask; pageBase < end; pageBase += PageSize)
            {
                ref WatchState state = ref _backend.FindWatch(pageBase, out GuestPagePermission permission);
                if (Unsafe.IsNullRef(ref state) || !state.Watched)
                    continue;

                if (state.Untouched && permission != GuestPagePermission.None)
                {
                    Touch(ref state, permission);
                    _backend.Reveal(pageBase, permission, state, true);
                }
                if (write)
                    state.Written = true;
            }
        }

        public WriteWatchStatus Query(ulong address, ulong pageCount, Span<ulong> written)
        {
            if ((address & PageMask) != 0 || pageCount > (ulong)written.Length * 64)
                return WriteWatchStatus.InvalidArgument;

            written.Slice(0, (int)((pageCount + 63) / 64)).Clear();
            if (_watchedPages == 0)
                return WriteWatchStatus.Ok;

            bool applied;
            try
            {
                for (ulong index = 0; index < pageCount; index++)
                {
                    ulong pageBase = address + (index << 12);
                    ref WatchState state = ref _backend.FindWatch(pageBase, out _);
                    if (Unsafe.IsNullRef(ref state) || !state.Watched)
                        continue;

                    if (state.Written || _backend.HasWriteMark(pageBase))
                        written[(int)(index >> 6)] |= 1UL << (int)(index & 63);
                }
            }
            finally
            {
                applied = _backend.Finish(false);
            }

            return applied ? WriteWatchStatus.Ok : WriteWatchStatus.Failed;
        }

        public WriteWatchStatus Reset(ulong address, ulong pageCount, ReadOnlySpan<ulong> pages)
        {
            if ((address & PageMask) != 0 || pageCount > (ulong)pages.Length * 64)
                return WriteWatchStatus.InvalidArgument;

            bool cleared = false;
            bool applied;
            try
            {
                cleared = ResetPages(address, pageCount, pages, false);
            }
            finally
            {
                applied = _backend.Finish(cleared);
            }

            if (applied)
                return WriteWatchStatus.Ok;

            // A failed reset leaves its pages written, so that no write is lost.
            ResetPages(address, pageCount, pages, true);
            return WriteWatchStatus.Failed;
        }

        private bool ResetPages(ulong address, ulong pageCount, ReadOnlySpan<ulong> pages, bool undo)
        {
            bool cleared = false;
            int words = (int)((pageCount + 63) / 64);
            for (int word = 0; word < words; word++)
            {
                for (ulong bits = pages[word]; bits != 0; bits &= bits - 1)
                {
                    ulong index = (ulong)word * 64 + (ulong)BitOperations.TrailingZeroCount(bits);
                    if (index >= pageCount)
                        break;

                    ulong pageBase = address + (index << 12);
                    ref WatchState state = ref _backend.FindWatch(pageBase, out GuestPagePermission permission);
                    if (Unsafe.IsNullRef(ref state) || !state.Watched)
                        continue;

                    if (undo)
                    {
                        state.Written = true;
                        continue;
                    }

                    bool wasWritten = state.Written;
                    state.Written = false;
                    cleared |= _backend.ClearWriteMark(pageBase, permission, state, wasWritten);
                }
            }
            return cleared;
        }

        public void Forget(in WatchState state)
        {
            if (state.Watched)
                _watchedPages--;
            if (state.Untouched)
                _untouchedPages--;
        }

        public void Clear()
        {
            _watchedPages = 0;
            _untouchedPages = 0;
        }
    }

    // A binding that sees the guest's accesses to a watched page only as protection faults.
    internal interface IProtectionWatchBinding
    {
        bool IsRangeMapped(ulong address, ulong size);

        // One run of protection. False leaves the binding's error set.
        bool ApplyProtection(ulong address, ulong size, MemoryProtection protection);

        // Every processor must see the protection that changed since the last call.
        void ProtectionChanged();

        bool HoldsMappingLock { get; }
    }

    // Write watch through page protection, one per binding. Protection changes are joined into runs until Finish, to
    // apply each call in as few protection changes as it can. Every call holds the binding's mapping lock, except
    // Overlaps.
    internal sealed class ProtectionWriteWatch : IWriteWatchBackend
    {
        private const ulong PageSize = 0x1000;

        private struct WatchedPage
        {
            public WatchState State;
            public GuestPagePermission Permission;
        }

        private readonly IProtectionWatchBinding _binding;
        private readonly Dictionary<ulong, WatchedPage> _pages = new Dictionary<ulong, WatchedPage>();
        private ulong _low = ulong.MaxValue;
        private ulong _high;

        private ulong _runStart;
        private ulong _runEnd;
        private MemoryProtection _runProtection;
        private bool _runFailed;
        private bool _changed;

        public ProtectionWriteWatch(IProtectionWatchBinding binding)
        {
            _binding = binding;
            Watch = new WriteWatch(this);
        }

        public WriteWatch Watch { get; }

        // A stale answer only misses a host access that races a Watch or Forget call, which NT does not order either.
        public bool Overlaps(ulong address, ulong size) => address < _high && address + size > _low;

        // The binding's protect call. Each watched page in the range gets the guest's new permission less what its
        // watch state takes away.
        public bool Protect(ulong address, ulong size, MemoryProtection protection)
        {
            if (!Watch.HasWatchedPages || !Overlaps(address, size))
            {
                Queue(address, size, protection);
                return FlushRuns();
            }

            ulong end = address + size;
            ulong low = Math.Max(address, _low);
            ulong high = Math.Min(end, _high);
            GuestPagePermission permission = GuestPagePermissions.FromProtection(protection);

            Queue(address, low - address, protection);
            for (ulong page = low; page < high; page += PageSize)
            {
                MemoryProtection effective = protection;
                ref WatchedPage watch = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, page);
                if (!Unsafe.IsNullRef(ref watch))
                {
                    watch.Permission = permission;
                    effective = WatchedProtection(watch.State, permission);
                }
                Queue(page, Math.Min(PageSize, high - page), effective);
            }
            Queue(high, end - high, protection);

            return FlushRuns();
        }

        // A protection fault on a watched page that the guest may access completes the watch and gives the page back.
        public bool TryCompleteAccess(ulong address, BackendMemoryAccessType type)
        {
            GuestPagePermission needed = type switch
            {
                BackendMemoryAccessType.WriteProtected => GuestPagePermission.Write,
                BackendMemoryAccessType.FetchProtected => GuestPagePermission.Execute,
                _ => GuestPagePermission.Read,
            };

            CheckHeld();
            ulong page = address & ~(PageSize - 1);
            ref WatchedPage watch = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, page);
            return !Unsafe.IsNullRef(ref watch) && Watch.CompleteGuestAccess(page, ref watch.State, watch.Permission, needed);
        }

        public void Forget(ulong address, ulong size)
        {
            CheckHeld();
            ulong end = Math.Min(address + size, _high);
            for (ulong page = Math.Max(address, _low); page < end; page += PageSize)
            {
                if (_pages.Remove(page, out WatchedPage removed))
                    Watch.Forget(removed.State);
            }

            if (!Watch.HasWatchedPages)
            {
                _low = ulong.MaxValue;
                _high = 0;
            }
        }

        // NT: an untouched page has no valid PTE, and a clean page has no write bit.
        private static MemoryProtection WatchedProtection(in WatchState state, GuestPagePermission permission)
            => GuestPagePermissions.ToProtection(state.Untouched ? GuestPagePermission.None
                : state.Written ? permission : permission & ~GuestPagePermission.Write);

        private void Queue(ulong address, ulong size, MemoryProtection protection)
        {
            CheckHeld();
            if (size == 0)
                return;

            if (address == _runEnd && protection == _runProtection && _runEnd != _runStart)
            {
                _runEnd += size;
                return;
            }

            FlushRun();
            _runStart = address;
            _runEnd = address + size;
            _runProtection = protection;
        }

        // After a failure the rest is skipped, so the error stays the binding's first.
        private void FlushRun()
        {
            if (_runEnd != _runStart && !_runFailed)
            {
                if (_binding.ApplyProtection(_runStart, _runEnd - _runStart, _runProtection))
                    _changed = true;
                else
                    _runFailed = true;
            }
            _runStart = 0;
            _runEnd = 0;
        }

        private bool FlushRuns()
        {
            CheckHeld();
            FlushRun();
            bool applied = !_runFailed;
            _runFailed = false;
            if (_changed)
            {
                _changed = false;
                _binding.ProtectionChanged();
            }
            return applied;
        }

        private void CheckHeld()
        {
            if (RankedLock.OrderChecked && !_binding.HoldsMappingLock)
                RankedLock.FailOrder("A protection write watch is used without its binding's mapping lock.");
        }

        bool IWriteWatchBackend.IsRangeMapped(ulong address, ulong size) => _binding.IsRangeMapped(address, size);

        ref WatchState IWriteWatchBackend.FindWatch(ulong pageBase, out GuestPagePermission permission)
        {
            ref WatchedPage watch = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, pageBase);
            if (Unsafe.IsNullRef(ref watch))
            {
                permission = GuestPagePermission.None;
                return ref Unsafe.NullRef<WatchState>();
            }

            permission = watch.Permission;
            return ref watch.State;
        }

        ref WatchState IWriteWatchBackend.BeginWatch(ulong pageBase, GuestPagePermission permission, out GuestPagePermission pagePermission)
        {
            ref WatchedPage watch = ref CollectionsMarshal.GetValueRefOrAddDefault(_pages, pageBase, out bool exists);
            if (!exists)
            {
                watch.Permission = permission;
                _low = Math.Min(_low, pageBase);
                _high = Math.Max(_high, pageBase + PageSize);
            }

            pagePermission = watch.Permission;
            return ref watch.State;
        }

        bool IWriteWatchBackend.Arm(ulong pageBase, GuestPagePermission permission)
        {
            if (permission != GuestPagePermission.None)
                Queue(pageBase, PageSize, MemoryProtection.None);
            return false;
        }

        // A host touch only records. The page keeps faulting until the guest accesses it once.
        void IWriteWatchBackend.Reveal(ulong pageBase, GuestPagePermission permission, in WatchState state, bool byHost)
        {
            if (!byHost)
                Queue(pageBase, PageSize, WatchedProtection(state, permission));
        }

        bool IWriteWatchBackend.HasWriteMark(ulong pageBase) => false;

        bool IWriteWatchBackend.ClearWriteMark(ulong pageBase, GuestPagePermission permission, in WatchState state, bool wasWritten)
        {
            if (!wasWritten)
                return false;

            MemoryProtection clean = WatchedProtection(state, permission);
            if (clean != GuestPagePermissions.ToProtection(permission))
                Queue(pageBase, PageSize, clean);
            return false;
        }

        bool IWriteWatchBackend.Finish(bool clearedMarks) => FlushRuns();
    }
}
