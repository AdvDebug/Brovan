using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;

namespace Brovan.Core.Emulation
{
    internal unsafe class GuestPageRecords
    {
        protected const ulong PageSize = 0x1000;
        protected const ulong PageMask = PageSize - 1;

        protected readonly GuestPageMap _pages;
        protected readonly ulong _guestLimit;
        protected readonly WriteWatch _watch;
        private RankedLock? _mappingLock;
        protected RankedLock? _checkedLock;
        protected IBackendHost? _host;
        private PageMirror? _mirror;
        private CopyOnWritePages? _copies;

        public GuestPageRecords(GuestPageMap pages, ulong guestLimit, WriteWatch watch)
        {
            _pages = pages;
            _guestLimit = guestLimit;
            _watch = watch;
        }

        // Derived bindings using this constructor must implement IWriteWatchBackend.
        protected GuestPageRecords(GuestPageMap pages, ulong guestLimit)
        {
            _pages = pages;
            _guestLimit = guestLimit;
            _watch = new WriteWatch((IWriteWatchBackend)this);
        }

        public bool HoldsMappings => _checkedLock == null || _checkedLock.IsHeldOrSkipped;

        // Host copies of mirrored pages hold the mapping lock.
        public void UseMirror(PageMirror mirror) => _mirror = mirror;

        public void UseCopies(CopyOnWritePages copies) => _copies = copies;

        public void UseHost(IBackendHost host) => UseHost(host, host.MappingLock);

        // A binding supplies its own lock when host threads can change mappings without the host's mapping lock.
        public void UseHost(IBackendHost host, RankedLock mappingLock)
        {
            _host = host;
            _mappingLock = mappingLock;
            if (!RankedLock.OrderChecked)
                return;

            _checkedLock = mappingLock;
            _pages.CheckReaders(host, mappingLock);
        }

        public bool TryReadPages(ulong address, Span<byte> buffer)
        {
            RecordHostAccess(address, (ulong)buffer.Length, false);

            RankedLock.Scope copyHold = default;
            bool locked = false;
            try
            {
                if (_mirror != null && _mirror.Covers(address, (ulong)buffer.Length))
                {
                    copyHold = LockMappings();
                    locked = true;
                    _mirror.BeforeHostAccess(address, (ulong)buffer.Length);
                }

                ulong current = address;
                int offset = 0;
                int remaining = buffer.Length;

                while (remaining > 0)
                {
                    ulong pageBase = current & ~PageMask;
                    if (!TryLookupForCopy(pageBase, false, ref copyHold, ref locked, out GuestPage page))
                        return false;

                    ulong pageOffset = current - pageBase;
                    int chunk = (int)Math.Min((ulong)remaining, PageSize - pageOffset);
                    Unsafe.CopyBlockUnaligned(
                        ref buffer[offset],
                        ref Unsafe.AsRef<byte>((void*)(page.HostPage + (int)pageOffset)),
                        (uint)chunk);

                    current += (ulong)chunk;
                    offset += chunk;
                    remaining -= chunk;
                }
                return true;
            }
            finally
            {
                copyHold.Dispose();
            }
        }

        public bool TryWritePages(ulong address, ReadOnlySpan<byte> buffer)
        {
            if (!InternalPages.IsGuestRange(address, (ulong)buffer.Length, _guestLimit)) return false;

            RankedLock.Scope copyHold = default;
            bool locked = false;
            bool mirrored = false;
            try
            {
                if (_mirror != null && _mirror.Covers(address, (ulong)buffer.Length))
                {
                    copyHold = LockMappings();
                    locked = true;
                    mirrored = true;
                    _mirror.BeforeHostAccess(address, (ulong)buffer.Length);
                }

                ulong current = address;
                int offset = 0;
                int remaining = buffer.Length;

                while (remaining > 0)
                {
                    ulong pageBase = current & ~PageMask;
                    if (!TryLookupForCopy(pageBase, true, ref copyHold, ref locked, out GuestPage page))
                        return false;

                    if (page.CopyOnWrite)
                    {
                        if (!locked)
                        {
                            copyHold = LockMappings();
                            locked = true;
                        }
                        if (!_copies!.TakePrivate(current, (ulong)remaining) || !TryLookupPage(pageBase, out page))
                            return false;
                    }

                    ulong pageOffset = current - pageBase;
                    int chunk = (int)Math.Min((ulong)remaining, PageSize - pageOffset);
                    Unsafe.CopyBlockUnaligned(
                        ref Unsafe.AsRef<byte>((void*)(page.HostPage + (int)pageOffset)),
                        ref Unsafe.AsRef<byte>(in buffer[offset]),
                        (uint)chunk);

                    current += (ulong)chunk;
                    offset += chunk;
                    remaining -= chunk;
                }

                if (mirrored)
                    _mirror!.AfterHostWrite(address, (ulong)buffer.Length);
            }
            finally
            {
                copyHold.Dispose();
            }

            RecordHostAccess(address, (ulong)buffer.Length, true);
            return true;
        }

        public bool TryGetHostPointer(ulong address, int accessSize, bool write, out byte* ptr, out long offset)
        {
            ptr = null;
            offset = 0;
            if (accessSize <= 0 || !InternalPages.IsGuestRange(address, (ulong)accessSize, _guestLimit)) return false;

            ulong pageBase = address & ~PageMask;
            if (NeedsLockToRead || !TryLookupPage(pageBase, out GuestPage page) || page.CopyOnWrite || !MayCopyPage(page, write)
                || (_mirror != null && _mirror.Covers(address, (ulong)accessSize)))
                return false;

            ulong end = address + (ulong)accessSize;
            if (end > pageBase + PageSize && !_pages.ContinuesHostRun(pageBase, page, end))
                return false;

            ptr = (byte*)page.HostPage;
            offset = (long)(address - pageBase);
            RecordHostAccess(address, (ulong)accessSize, write);
            return true;
        }

        public RankedLock? MappingLock => _mappingLock;

        public RankedLock.Scope LockMappings() => _mappingLock != null ? _mappingLock.EnterScope() : default;

        // Deferred frees hold the mapping lock and wait for non-quiescent workers.
        private bool NeedsLockToRead
            => _host != null && _host.DefersHostFrees && !_host.MayReadPagesWithoutLock && !_mappingLock!.IsHeld;

        // The owner can free foreign backing as soon as unmap returns, and a shared mapping can move to other host memory,
        // where a write to the old address is lost. Both hold the mapping lock.
        private bool MayCopyPage(GuestPage page, bool write)
            => (page.OwnedBacking != IntPtr.Zero && !(write && page.IsAlias)) || _host == null || !_host.DefersHostFrees || _mappingLock!.IsHeld;

        // A shared mapping has no page for a moment while it moves, under the mapping lock.
        private bool TryLookupSettledPage(ulong pageBase, out GuestPage page)
        {
            if (TryLookupPage(pageBase, out page))
                return true;
            if (_host == null || !_host.DefersHostFrees || _mappingLock!.IsHeld)
                return false;

            using RankedLock.Scope mappingHold = LockMappings();
            return TryLookupPage(pageBase, out page);
        }

        private bool TryLookupForCopy(ulong pageBase, bool write, ref RankedLock.Scope hold, ref bool locked, out GuestPage page)
        {
            if (!locked && NeedsLockToRead)
            {
                hold = LockMappings();
                locked = true;
            }

            if (!TryLookupSettledPage(pageBase, out page))
                return false;
            if (locked || MayCopyPage(page, write))
                return true;

            hold = LockMappings();
            locked = true;
            return TryLookupPage(pageBase, out page);
        }

        public void AssertMappingsHeld(string where) => _checkedLock?.AssertHeld(where);

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public bool TryLookupPage(ulong pageBase, out GuestPage page)
        {
            if (_pages.TryGetValue(pageBase, out page) && page.HostPage != IntPtr.Zero)
                return true;

            page = null!;
            return false;
        }

        public bool IsRangeMapped(ulong address, ulong size)
        {
            if (size == 0)
                return true;
            if (!InternalPages.IsGuestRange(address, size, _guestLimit))
                return false;

            ulong end = address + size;
            for (ulong pageBase = address & ~PageMask; pageBase < end; pageBase += PageSize)
            {
                if (!TryLookupSettledPage(pageBase, out _))
                    return false;
            }
            return true;
        }

        // A caller that supplies trapped pages holds the mapping lock.
        public bool IsRangeAccessible(ulong address, ulong size, bool write, Dictionary<ulong, bool>? trapped = null)
        {
            if (size == 0)
                return true;
            if (!InternalPages.IsGuestRange(address, size, _guestLimit))
                return false;

            GuestAccess access = write ? GuestAccess.Write : GuestAccess.Read;
            ulong end = address + size;
            for (ulong pageBase = address & ~PageMask; pageBase < end; pageBase += PageSize)
            {
                if (!TryLookupSettledPage(pageBase, out GuestPage page) || (trapped != null && trapped.ContainsKey(pageBase)))
                    return false;

                GuestPagePermission perm = page.Permissions;
                if (!GuestPageEntries.Allows((perm & GuestPagePermission.Read) != 0, (perm & GuestPagePermission.Write) != 0,
                        (perm & GuestPagePermission.Execute) != 0, access))
                    return false;
            }
            return true;
        }

        public void SetPage(ulong address, GuestPage page)
        {
            AssertMappingsHeld(nameof(SetPage));
            if (_checkedLock != null && IsParked(address))
                RankedLock.FailOrder($"A page set at 0x{address:X} is still parked.");
            if (_watch.HasWatchedPages && _pages.TryGetValue(address, out GuestPage replaced))
                _watch.Forget(replaced.Watch);
            _pages.Set(address, page);
        }

        // Replacement preserves the watch state and its counts.
        public void ReplacePage(ulong address, GuestPage page)
        {
            AssertMappingsHeld(nameof(ReplacePage));
            _pages.Set(address, page);
        }

        public bool RemovePage(ulong address)
        {
            AssertMappingsHeld(nameof(RemovePage));
            if (!_pages.Remove(address, out GuestPage removed))
                return false;

            _watch.Forget(removed.Watch);
            return true;
        }

        protected virtual bool IsParked(ulong address) => false;

        public virtual void Clear()
        {
            _pages.Clear();
            _watch.Clear();
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        public void RecordHostAccess(ulong address, ulong length, bool write)
        {
            if (_watch.RecordsHostAccess(write))
                RecordWatchedAccess(address, length, write);
        }

        private void RecordWatchedAccess(ulong address, ulong length, bool write)
        {
            if (length == 0)
                return;

            using RankedLock.Scope mappingHold = LockMappings();
            _watch.RecordHostAccess(address, length, write);
        }
    }
}
