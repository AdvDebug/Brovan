using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation
{
    // A binding that sees the guest's accesses to its pages only as protection faults.
    internal interface IPageProtectionBinding
    {
        bool IsRangeMapped(ulong address, ulong size);

        // On failure, the binding retains its error.
        bool ApplyProtection(ulong address, ulong size, MemoryProtection protection);

        // Every processor must see the protection that changed since the last call.
        void ProtectionChanged();

        // Host backing stays writable regardless of guest protection. Zero means no backing.
        IntPtr HostPage(ulong pageBase);

        bool HoldsMappingLock { get; }
    }

    // The caller holds the binding's mapping lock except for HasPages, Overlaps and PageMirror.Covers.
    internal sealed class PageProtection : IWriteWatchBackend, IPageMirrorBackend
    {
        private const ulong PageSize = 0x1000;

        private struct PageRecord
        {
            public WatchState State;
            public GuestPagePermission Permission;
            public MirrorPage Mirror;
        }

        private readonly IPageProtectionBinding _binding;
        private readonly Dictionary<ulong, PageRecord> _pages = new Dictionary<ulong, PageRecord>();
        private readonly int _spareRecords;
        private bool _removedRecords;
        private bool _recordHeld;
        private ulong _low = ulong.MaxValue;
        private ulong _high;

        private ulong _runStart;
        private ulong _runEnd;
        private MemoryProtection _runProtection;
        private bool _runFailed;
        private bool _changed;

        public PageProtection(IPageProtectionBinding binding)
            : this(binding, MemoryBudget.WatchedPageSpareRecords)
        {
        }

        internal PageProtection(IPageProtectionBinding binding, int spareRecords)
        {
            _binding = binding;
            _spareRecords = spareRecords;
            Watch = new WriteWatch(this);
            Mirrors = new PageMirror(this);
        }

        public WriteWatch Watch { get; }

        public PageMirror Mirrors { get; }

        public bool HasPages => Watch.HasWatchedPages || Mirrors.HasRanges;

        // A stale answer only misses a host access that races a Watch or Forget call, which NT does not order either.
        public bool Overlaps(ulong address, ulong size) => address < _high && address + size > _low;

        public bool Protect(ulong address, ulong size, MemoryProtection protection)
        {
            if (!HasPages || !Overlaps(address, size))
            {
                Queue(address, size, protection);
                return FlushRuns();
            }

            GuestPagePermission permission = GuestPagePermissions.FromProtection(protection);
            if ((permission & GuestPagePermission.Execute) != 0 && Mirrors.HasRanges)
                Mirrors.DropOverlapping(address, size, false);

            ulong end = address + size;
            ulong low = Math.Max(address, _low);
            ulong high = Math.Min(end, _high);
            if (low >= high)
            {
                Queue(address, size, protection);
                return FlushRuns();
            }

            Queue(address, low - address, protection);
            for (ulong page = low; page < high; page += PageSize)
            {
                MemoryProtection effective = protection;
                ref PageRecord record = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, page);
                if (!Unsafe.IsNullRef(ref record))
                {
                    Mirrors.Withdraw(record.Mirror.Range);
                    record.Permission = permission;
                    effective = Effective(record);
                }
                Queue(page, Math.Min(PageSize, high - page), effective);
            }
            Queue(high, end - high, protection);

            bool applied = FlushRuns();
            TrimRecords();
            return applied;
        }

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
            ref PageRecord record = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, page);
            if (Unsafe.IsNullRef(ref record))
                return false;

            _recordHeld = true;
            bool mirrored = record.Mirror.Range != null
                && Mirrors.CompleteGuestAccess(page, ref record.Mirror, record.Permission, needed);
            bool watched = record.State.Watched && Watch.CompleteGuestAccess(page, ref record.State, record.Permission, needed);
            _recordHeld = false;

            if (watched)
                return true;
            return mirrored && FlushRuns();
        }

        public void Forget(ulong address, ulong size)
        {
            CheckHeld();
            bool dropped = Mirrors.HasRanges && Mirrors.DropOverlapping(address, size, true);

            ulong end = Math.Min(address + size, _high);
            for (ulong page = Math.Max(address, _low); page < end; page += PageSize)
            {
                if (_pages.Remove(page, out PageRecord removed))
                {
                    Watch.Forget(removed.State);
                    _removedRecords = true;
                }
            }

            if (!HasPages)
            {
                _low = ulong.MaxValue;
                _high = 0;
            }
            if (dropped)
                FlushRuns();

            TrimRecords();
        }

        // Keeps twice the live count, so a guest that maps and unmaps in turns does not rebuild the table each time.
        // No trim while TryCompleteAccess holds a record ref. A trim it defers runs at the next Forget, Protect or Finish.
        private void TrimRecords()
        {
            if (!_removedRecords || _recordHeld)
                return;

            _removedRecords = false;
            int capacity = _pages.Capacity;
            if (capacity - _pages.Count > _spareRecords && _pages.Count < capacity / 4)
                _pages.TrimExcess(_pages.Count * 2);
        }

        // NT: an untouched page has no valid PTE, and a clean page has no write bit.
        private static MemoryProtection Effective(in PageRecord record)
        {
            GuestPagePermission permission = record.Permission;
            if (record.State.Watched)
                permission = record.State.Untouched ? GuestPagePermission.None
                    : record.State.Written ? permission : permission & ~GuestPagePermission.Write;

            return GuestPagePermissions.ToProtection(PageMirror.Allowed(record.Mirror, permission));
        }

        private void Include(ulong pageBase)
        {
            _low = Math.Min(_low, pageBase);
            _high = Math.Max(_high, pageBase + PageSize);
        }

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

        // Preserve the binding's first protection error.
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
                RankedLock.FailOrder("Page protection is used without its binding's mapping lock.");
        }

        bool IWriteWatchBackend.IsRangeMapped(ulong address, ulong size) => _binding.IsRangeMapped(address, size);

        ref WatchState IWriteWatchBackend.FindWatch(ulong pageBase, out GuestPagePermission permission)
        {
            ref PageRecord record = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, pageBase);
            if (Unsafe.IsNullRef(ref record))
            {
                permission = GuestPagePermission.None;
                return ref Unsafe.NullRef<WatchState>();
            }

            permission = record.Permission;
            return ref record.State;
        }

        ref WatchState IWriteWatchBackend.BeginWatch(ulong pageBase, GuestPagePermission permission, out GuestPagePermission pagePermission)
        {
            ref PageRecord record = ref CollectionsMarshal.GetValueRefOrAddDefault(_pages, pageBase, out bool exists);
            if (!exists)
            {
                record.Permission = permission;
                Include(pageBase);
            }

            Mirrors.Withdraw(record.Mirror.Range);
            pagePermission = record.Permission;
            return ref record.State;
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
                QueueRecord(pageBase);
        }

        bool IWriteWatchBackend.HasWriteMark(ulong pageBase) => false;

        bool IWriteWatchBackend.ClearWriteMark(ulong pageBase, GuestPagePermission permission, in WatchState state, bool wasWritten)
        {
            if (!wasWritten)
                return false;

            ref PageRecord record = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, pageBase);
            MemoryProtection guestProtection = GuestPagePermissions.ToProtection(permission);
            MemoryProtection clean = Unsafe.IsNullRef(ref record) ? guestProtection : Effective(record);
            if (clean != guestProtection)
                Queue(pageBase, PageSize, clean);
            return false;
        }

        bool IWriteWatchBackend.Finish(bool clearedMarks) => FlushRuns();

        bool IPageMirrorBackend.IsRangeMapped(ulong address, ulong size) => _binding.IsRangeMapped(address, size);

        ref MirrorPage IPageMirrorBackend.FindMirror(ulong pageBase)
        {
            ref PageRecord record = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, pageBase);
            if (Unsafe.IsNullRef(ref record))
                return ref Unsafe.NullRef<MirrorPage>();
            return ref record.Mirror;
        }

        ref MirrorPage IPageMirrorBackend.BeginMirror(ulong pageBase, GuestPagePermission permission, out bool allowStores)
        {
            ref PageRecord record = ref CollectionsMarshal.GetValueRefOrAddDefault(_pages, pageBase, out bool exists);
            if (!exists)
            {
                record.Permission = permission;
                Include(pageBase);
            }
            allowStores = !record.State.Watched && record.Permission == GuestPagePermission.ReadWrite;
            return ref record.Mirror;
        }

        void IPageMirrorBackend.EndMirror(ulong pageBase, bool reveal)
        {
            ref PageRecord record = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, pageBase);
            if (Unsafe.IsNullRef(ref record))
                return;

            record.Mirror = default;
            MemoryProtection protection = Effective(record);
            if (!record.State.Watched)
            {
                _pages.Remove(pageBase);
                _removedRecords = true;
            }
            if (reveal)
                Queue(pageBase, PageSize, protection);
        }

        void IPageMirrorBackend.Reveal(ulong pageBase) => QueueRecord(pageBase);

        void IPageMirrorBackend.Hide(ulong address, ulong size) => Queue(address, size, MemoryProtection.None);

        IntPtr IPageMirrorBackend.HostPage(ulong pageBase) => _binding.HostPage(pageBase);

        bool IPageMirrorBackend.Finish()
        {
            bool applied = FlushRuns();
            TrimRecords();
            return applied;
        }

        private void QueueRecord(ulong pageBase)
        {
            ref PageRecord record = ref CollectionsMarshal.GetValueRefOrNullRef(_pages, pageBase);
            if (!Unsafe.IsNullRef(ref record))
                Queue(pageBase, PageSize, Effective(record));
        }
    }
}
