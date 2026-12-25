using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Text;
using System.Threading;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation
{
    internal interface IGuestPagingBackend
    {
        // The physical address of zeroed internal pages in a row, with their records set, which the GPA map takes at the next rebuild.
        ulong AllocateTablePages(int count);

        // Whether a map, or a processor in the middle of an access, still uses the window. The page records are asked first.
        bool UsesWindow(ulong window);

        // Takes out every map of the window, also one that no record names. False when the hypervisor refuses.
        bool UnmapWindow(ulong window);

        // Frees the places once no processor can name them.
        void DeferPlaces(List<int> places);
    }

    // One failure can be a moment without host memory, a row of them is a host without the request.
    internal sealed class PopulateState
    {
        private const int FailuresBeforeOff = 8;

        private int _failures;
        private bool _reported;

        public PopulateState(bool supported) => IsOff = !supported;

        public bool IsOff { get; private set; }

        public void Succeeded() => _failures = 0;

        public void Failed(string backend, ulong address, ulong size, string error)
        {
            bool turnsOff = ++_failures == FailuresBeforeOff;
            IsOff |= turnsOff;
            if (_reported && !turnsOff)
                return;

            _reported = true;
            Utils.LogError($"[{backend}] Populating 0x{size:X} bytes at 0x{address:X} failed with {error}. "
                + (turnsOff ? $"It failed {_failures} times in a row, so every page now faults at its first touch." : "Its pages fault at their first touch."));
        }
    }

    // Write watch uses the x86 PTE dirty bit.
    internal sealed unsafe class GuestPaging : GuestPageRecords, IWriteWatchBackend
    {
        private readonly IGuestPagingBackend _backend;
        private readonly GuestEntryGate _gate;
        private readonly GuestPageMap _parked;
        private readonly GuestAddressPlaces _places = new();
        private readonly List<int> _retired = new();
        private readonly Func<ulong, bool> _isWindowInUse;
        private bool _fullPoolReported;
        private ulong* _watchTable;
        private ulong _watchTableRange = ulong.MaxValue;

        public GuestPaging(IGuestPagingBackend backend, GuestEntryGate gate, GuestPageMap pages)
            : base(pages, pages.AddressLimit)
        {
            _backend = backend;
            _gate = gate;
            _parked = new GuestPageMap(pages.AddressLimit);
            _isWindowInUse = IsWindowInUse;
        }

        // The physical address of the top table.
        public ulong Root { get; private set; }

        public ulong ToPhysical(ulong address) => address < GuestAddressPlaces.DirectEnd ? address : ToPhysicalAbove(address);

        private ulong ToPhysicalAbove(ulong address)
        {
            if (address >= InternalPages.AddressBase)
                return InternalPages.ToPhysical(address);
            if (_places.TryToPhysical(address, out ulong physical))
                return physical;

            throw new InvalidOperationException($"The window of 0x{address:X} has no place in the physical space.");
        }

        // The guest address that an exit names by its physical one.
        public bool TryToAddress(ulong physical, out ulong address)
        {
            address = physical >= InternalPages.PhysicalBase ? InternalPages.ToAddress(physical) : physical;
            if (physical < GuestAddressPlaces.DirectEnd || physical >= InternalPages.PhysicalBase)
                return true;

            using RankedLock.Scope mappingHold = LockMappings();
            return _places.TryToAddress(physical, out address);
        }

        public bool HasPlace(ulong address) => _places.TryToPhysical(address, out _);

        // A window needs its place before a page in it is recorded. False when no place is left.
        public bool TryPlace(ulong address, ulong size) => GuestAddressPlaces.IsDirect(address, size) || TryPlaceAbove(address, size);

        private bool TryPlaceAbove(ulong address, ulong size)
        {
            AssertMappingsHeld(nameof(TryPlace));

            // On WholePass no snapshot passes, and several workers could still name a place.
            if (_places.WantsRetire && (_host == null || _host.DefersHostFrees || !_host.RunsSeveralWorkers))
                RetireEmptyWindows();
            if (_places.TryPlace(address, size))
                return true;

            if (!_fullPoolReported)
            {
                _fullPoolReported = true;
                Utils.LogError($"[Paging] No physical address is left for 0x{size:X} bytes at 0x{address:X}, so commits above 256 GB fail.");
            }
            return false;
        }

        private void RetireEmptyWindows()
        {
            _retired.Clear();
            if (ChecksPlaces)
                CheckPlaces();
            _places.Retire(_isWindowInUse, _retired);
            if (ChecksPlaces)
                Utils.LogError($"[Paging] {_retired.Count} places retired.");
            if (_retired.Count != 0)
                _backend.DeferPlaces(_retired);
        }

        private static readonly bool ChecksPlaces = Environment.GetEnvironmentVariable("BROVAN_CHECK_PLACES") == "1";

        // Every present leaf of a far window has a page record and points into the place of that window.
        private void CheckPlaces()
        {
            int leaves = 0;
            foreach (ulong window in _places.PlacedWindows())
            {
                ulong* table = null;
                ulong tableRange = ulong.MaxValue;
                for (ulong address = window; address < window + GuestAddressPlaces.WindowSize; address += PageSize)
                {
                    ulong* entry = FindLeafEntry(address, ref table, ref tableRange);
                    if (entry == null || (*entry & GuestPageEntries.Present) == 0)
                        continue;

                    leaves++;
                    if ((*entry & GuestPageEntries.AddressMask) != ToPhysical(address) || !_pages.ContainsKey(address))
                        throw new InvalidOperationException($"The leaf of 0x{address:X} holds 0x{*entry:X}, its place is 0x{ToPhysical(address):X}.");
                }
            }
            Utils.LogError($"[Paging] Checked {leaves} far pages, {_places.FreeCount} places are free.");
        }

        private bool IsWindowInUse(ulong window)
        {
            ulong end = window + GuestAddressPlaces.WindowSize;
            return _pages.TryGetNext(window, end, out _, out _) || TryGetNextParked(window, end, out _, out _)
                || _backend.UsesWindow(window) || !_backend.UnmapWindow(window);
        }

        public void FreePlace(int place) => _places.Free(place);

        public void WindowMayBeEmpty(ulong address) => _places.WindowMayBeEmpty(address);

        // The places that TryPlace gave to the range stay with their windows until places run low.
        public void MapFailed(ulong address, ulong size) => WindowMayBeEmpty(address + size - 1);

        // The hypervisor refused to unmap the range, so its places stay with their windows.
        public void PinPlaces(ulong address, ulong size)
        {
            if (address >= InternalPages.AddressBase)
                return;
            for (ulong window = address & ~(GuestAddressPlaces.WindowSize - 1); window < address + size; window += GuestAddressPlaces.WindowSize)
                _places.Pin(window);
        }

        // Whether the page at the address does not follow the one before it in the physical space.
        public bool EndsRun(ulong address)
            => address >= GuestAddressPlaces.DirectEnd && (address & (GuestAddressPlaces.WindowSize - 1)) == 0
               && address < InternalPages.AddressBase && !_places.Continues(address);

        // Where the physical run of an address inside a guest range ends.
        public ulong RunEnd(ulong address, ulong end)
        {
            if (end <= GuestAddressPlaces.DirectEnd || address >= InternalPages.AddressBase)
                return end;

            ulong next = address < GuestAddressPlaces.DirectEnd ? GuestAddressPlaces.DirectEnd : (address | (GuestAddressPlaces.WindowSize - 1)) + 1;
            while (next < end && !EndsRun(next))
                next += GuestAddressPlaces.WindowSize;
            return Math.Min(next, end);
        }

        public void CreateRoot() => Root = AllocateTable();

        // Tables come in groups, because each group is one map of the partition and KVM has few of them.
        private const int TableGroupPages = 64;

        private ulong _nextTable;
        private ulong _tableGroupEnd;

        private ulong AllocateTable()
        {
            if (_nextTable == _tableGroupEnd)
            {
                _nextTable = _backend.AllocateTablePages(TableGroupPages);
                _tableGroupEnd = _nextTable + TableGroupPages * PageSize;
            }

            ulong table = _nextTable;
            _nextTable += PageSize;
            return table;
        }

        public override void Clear()
        {
            base.Clear();
            _parked.Clear();
            _places.Clear();
            ParkedCount = 0;
        }

        protected override bool IsParked(ulong address) => ParkedCount != 0 && _parked.ContainsKey(address);

        // A parked page is a freed private page whose partition mapping stays installed for the next commit at its
        // address. Its PTE is not present, its host page is discarded, and its record holds one reference on its block.
        public static readonly bool ParkingDisabled = Environment.GetEnvironmentVariable("BROVAN_NO_PARKED_PAGES") == "1";

        public int ParkedCount { get; private set; }

        public void Park(ulong address, GuestPage page)
        {
            AssertMappingsHeld(nameof(Park));
            if (_checkedLock != null && _pages.ContainsKey(address))
                RankedLock.FailOrder($"A page parked at 0x{address:X} is still live.");
            _parked.Set(address, page);
            ParkedCount++;
            ParkedPageStats.Count(ParkedPageStats.Parked);
        }

        public bool IsParkedAt(ulong address, IntPtr hostPage)
            => ParkedCount != 0 && _parked.TryGetValue(address, out GuestPage page) && page.HostPage == hostPage;

        public bool TryGetNextParked(ulong from, ulong end, out ulong address, out GuestPage page)
        {
            AssertMappingsHeld(nameof(TryGetNextParked));
            if (ParkedCount != 0)
                return _parked.TryGetNext(from, end, out address, out page);

            address = 0;
            page = null!;
            return false;
        }

        // Takes the first parked page in [from, end). The caller gives back its block reference.
        public bool TryTakeParked(ulong from, ulong end, ulong mapStart, IntPtr hostBase, out ulong address, out GuestPage page, out bool revived)
        {
            AssertMappingsHeld(nameof(TryTakeParked));
            revived = false;
            if (ParkedCount == 0 || !_parked.TryGetNext(from, end, out address, out page))
            {
                address = 0;
                page = null!;
                return false;
            }

            _parked.Remove(address, out _);
            ParkedCount--;
            WindowMayBeEmpty(address);
            revived = hostBase != IntPtr.Zero && page.HostPage.ToInt64() == hostBase.ToInt64() + (long)(address - mapStart);
            ParkedPageStats.Count(revived ? ParkedPageStats.Revived : ParkedPageStats.Dropped);
            return true;
        }

        // Every caller holds the mapping lock of its emulator.
        private static class ParkedPageStats
        {
            internal const int Parked = 0;
            internal const int Revived = 1;
            internal const int Dropped = 2;

            private static readonly string[] Names = { "parked", "revived", "dropped" };
            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_PARKED_PAGE_STATS", "Parked pages:", Describe);
            private static readonly long[] Counts = new long[Names.Length];

            internal static void Count(int index)
            {
                if (!Log.Enabled)
                    return;

                Counts[index]++;
                Log.Tick();
            }

            private static void Describe(StringBuilder sb)
            {
                for (int i = 0; i < Counts.Length; i++)
                    sb.Append(' ').Append(Names[i]).Append('=').Append(Counts[i]);
            }
        }

        private static int Index(ulong address, int shift) => (int)((address >> shift) & 0x1FF);

        // Returns true when access was removed and every processor needs a flush.
        public bool SetLeaf(ulong guestAddress, GuestPagePermission permissions)
        {
            AssertMappingsHeld(nameof(SetLeaf));
            ulong pageBase = guestAddress & ~PageMask;
            ulong* pt = (ulong*)PageTableView(EnsureChildTable(EnsureDirectoryTable(pageBase), Index(pageBase, 21)));
            if (pt == null)
                return false;

            ref ulong slot = ref pt[Index(pageBase, 12)];
            bool present = permissions != GuestPagePermission.None;
            ulong entry = GuestPageEntries.Leaf(pageBase, present ? ToPhysical(pageBase) : 0, present,
                (permissions & GuestPagePermission.Write) != 0, (permissions & GuestPagePermission.Execute) != 0);

            GuestPage? watched = null;
            if (_watch.HasWatchedPages && _pages.TryGetValue(pageBase, out GuestPage page) && page.Watch.Watched)
                watched = page;

            // NT: an untouched page has no valid PTE until its first access.
            if (watched != null && watched.Watch.Untouched)
                entry = 0;

            ulong old = Volatile.Read(ref slot);
            bool flush = false;
            while ((old & GuestPageEntries.Present) != 0)
            {
                flush = GuestPageEntries.RemovesAccess(old, entry);

                // A write watch asks the accessed bit whether a processor used the page, so it goes only together with a flush.
                ulong next = flush ? entry : entry | (old & GuestPageEntries.Accessed);

                // Another processor can set the accessed and dirty bits of a present entry until the swap.
                ulong seen = Interlocked.CompareExchange(ref slot, next, old);
                if (seen == old)
                    break;
                old = seen;
            }
            if ((old & GuestPageEntries.Present) == 0)
                Volatile.Write(ref slot, entry);

            if (watched != null && (old & GuestPageEntries.Dirty) != 0)
                watched.Watch.Written = true;

            return flush;
        }

        public void EnsureLeafTables(ulong start, ulong end)
        {
            const ulong tableSpan = 1UL << 21;
            for (ulong address = start & ~(tableSpan - 1); address < end; address += tableSpan)
                EnsureChildTable(EnsureDirectoryTable(address), Index(address, 21));
        }

        public ulong EnsureDirectoryTable(ulong address)
            => EnsureChildTable(EnsureChildTable(Root, Index(address, 39)), Index(address, 30));

        public ulong EnsureChildTable(ulong tableGpa, int index, ulong newEntryFlags = GuestPageEntries.TableFlags)
        {
            ulong* entries = (ulong*)PageTableView(tableGpa);
            if (entries == null)
                return 0;

            ulong entry = entries[index];
            if (NamesTable(entry))
                return entry & GuestPageEntries.AddressMask;
            if ((entry & GuestPageEntries.Present) != 0)
                return 0;

            AssertMappingsHeld(nameof(EnsureChildTable));
            ulong childGpa = AllocateTable();
            entries[index] = childGpa | newEntryFlags;
            return childGpa;
        }

        public bool SetKernelLargePage(ulong address)
        {
            AssertMappingsHeld(nameof(SetKernelLargePage));
            ulong* directoryEntry = FindDirectoryEntry(address);
            if (directoryEntry == null)
                return false;

            Volatile.Write(ref *directoryEntry, ToPhysical(address) | GuestPageEntries.Present | GuestPageEntries.LargePage | GuestPageEntries.NoExecute);
            return true;
        }

        // Table pages are internal pages, so a guest page never reads as a table.
        public IntPtr PageTableView(ulong tableGpa)
            => tableGpa >= InternalPages.PhysicalBase && _pages.TryGetValue(InternalPages.ToAddress(tableGpa), out GuestPage page) ? page.HostPage : IntPtr.Zero;

        public ulong* FindLeafEntry(ulong pageBase, ref ulong* table, ref ulong tableRange)
        {
            if (pageBase >> 21 != tableRange)
            {
                table = FindLeafTable(pageBase);
                tableRange = pageBase >> 21;
            }

            return table == null ? null : table + Index(pageBase, 12);
        }

        private ulong* FindLeafTable(ulong pageBase)
        {
            ulong* directoryEntry = FindDirectoryEntry(pageBase);
            if (directoryEntry == null || !NamesTable(*directoryEntry))
                return null;

            return (ulong*)PageTableView(*directoryEntry & GuestPageEntries.AddressMask);
        }

        public ulong* FindDirectoryEntry(ulong pageBase)
        {
            ulong table = Root;
            for (int shift = 39; shift >= 30; shift -= 9)
            {
                ulong* view = (ulong*)PageTableView(table);
                if (view == null)
                    return null;

                ulong entry = view[Index(pageBase, shift)];
                if (!NamesTable(entry))
                    return null;
                table = entry & GuestPageEntries.AddressMask;
            }

            ulong* directory = (ulong*)PageTableView(table);
            return directory == null ? null : directory + Index(pageBase, 21);
        }

        private static bool NamesTable(ulong entry) =>
            (entry & GuestPageEntries.Present) != 0
                ? (entry & GuestPageEntries.LargePage) == 0
                : (entry & GuestPageEntries.Withheld) != 0;

        // NT: write watch uses the PTE dirty bit, which the processor sets with no exit.
        public WriteWatchStatus WatchWrites(ulong address, ulong size)
        {
            AssertMappingsHeld(nameof(WatchWrites));
            return _watch.Watch(address, size, GuestPagePermission.None);
        }

        public bool TryTouchWatchedPage(ulong errorCode, ulong faultAddress)
        {
            if (!_watch.HasUntouchedPages || (errorCode & GuestPageEntries.FaultPresent) != 0)
                return false;

            using RankedLock.Scope mappingHold = LockMappings();
            ulong pageBase = faultAddress & ~PageMask;
            if (!_pages.TryGetValue(pageBase, out GuestPage page) || !page.Watch.Untouched)
                return false;

            GuestPagePermission needed = (errorCode & GuestPageEntries.FaultWrite) != 0 ? GuestPagePermission.Write : GuestPagePermission.None;
            return _watch.CompleteGuestAccess(pageBase, ref page.Watch, page.Permissions, needed);
        }

        public WriteWatchStatus QueryWrites(ulong address, ulong pageCount, Span<ulong> written)
        {
            AssertMappingsHeld(nameof(QueryWrites));
            return _watch.Query(address, pageCount, written);
        }

        public WriteWatchStatus ResetWrites(ulong address, ulong pageCount, ReadOnlySpan<ulong> pages)
        {
            AssertMappingsHeld(nameof(ResetWrites));
            return _watch.Reset(address, pageCount, pages);
        }

        ref WatchState IWriteWatchBackend.FindWatch(ulong pageBase, out GuestPagePermission permission)
        {
            if (!_pages.TryGetValue(pageBase, out GuestPage page))
            {
                permission = GuestPagePermission.None;
                return ref Unsafe.NullRef<WatchState>();
            }

            permission = page.Permissions;
            return ref page.Watch;
        }

        ref WatchState IWriteWatchBackend.BeginWatch(ulong pageBase, GuestPagePermission permission, out GuestPagePermission pagePermission)
            => ref ((IWriteWatchBackend)this).FindWatch(pageBase, out pagePermission);

        bool IWriteWatchBackend.Arm(ulong pageBase, GuestPagePermission permission)
        {
            ulong* entry = FindLeafEntry(pageBase, ref _watchTable, ref _watchTableRange);
            if (entry == null)
                return false;

            // A processor can hold the translation of an accessed page, so that entry stays for Reveal to change.
            ulong old = Volatile.Read(ref *entry);
            while ((old & GuestPageEntries.Accessed) == 0)
            {
                ulong seen = Interlocked.CompareExchange(ref *entry, 0, old);
                if (seen == old)
                    return false;
                old = seen;
            }
            return true;
        }

        void IWriteWatchBackend.Reveal(ulong pageBase, GuestPagePermission permission, in WatchState state, bool byHost)
            => SetLeaf(pageBase, permission);

        bool IWriteWatchBackend.HasWriteMark(ulong pageBase)
        {
            ulong* entry = FindLeafEntry(pageBase, ref _watchTable, ref _watchTableRange);
            return entry != null && (Volatile.Read(ref *entry) & GuestPageEntries.Dirty) != 0;
        }

        bool IWriteWatchBackend.ClearWriteMark(ulong pageBase, GuestPagePermission permission, in WatchState state, bool wasWritten)
        {
            ulong* entry = FindLeafEntry(pageBase, ref _watchTable, ref _watchTableRange);
            bool dirty = entry != null && (Interlocked.And(ref *entry, ~GuestPageEntries.Dirty) & GuestPageEntries.Dirty) != 0;
            return wasWritten || dirty;
        }

        bool IWriteWatchBackend.Finish(bool clearedMarks)
        {
            _watchTable = null;
            _watchTableRange = ulong.MaxValue;

            // x86: a cached dirty translation writes without setting the bit again.
            if (clearedMarks)
                _gate.ShootDownGuestTlbs();
            return true;
        }
    }
}
