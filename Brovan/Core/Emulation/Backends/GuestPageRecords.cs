using System;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation
{
    // One record per guest page, and the rules for reading the host pages they name without the mapping lock. The
    // binding gives the write watch that host accesses go to.
    internal unsafe class GuestPageRecords
    {
        protected const ulong PageSize = 0x1000;
        protected const ulong PageMask = PageSize - 1;

        protected readonly GuestPageMap _pages;
        protected readonly ulong _guestLimit;
        protected readonly WriteWatch _watch;
        private RankedLock? _mappingLock;
        protected RankedLock? _checkedLock;
        private IBackendHost? _host;

        public GuestPageRecords(GuestPageMap pages, ulong guestLimit, WriteWatch watch)
        {
            _pages = pages;
            _guestLimit = guestLimit;
            _watch = watch;
        }

        // A binding that is its own watch backend keeps the watch state in the records.
        protected GuestPageRecords(GuestPageMap pages, ulong guestLimit)
        {
            _pages = pages;
            _guestLimit = guestLimit;
            _watch = new WriteWatch((IWriteWatchBackend)this);
        }

        public bool HoldsMappings => _checkedLock == null || _checkedLock.IsHeldOrSkipped;

        public void UseHost(IBackendHost host) => UseHost(host, host.MappingLock);

        // mappingLock guards the records. It is the host's mapping lock, or the binding's own lock where host threads
        // other than the workers change mappings while the host's lock is skipped.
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
                ulong current = address;
                int offset = 0;
                int remaining = buffer.Length;

                while (remaining > 0)
                {
                    ulong pageBase = current & ~PageMask;
                    if (!TryLookupForCopy(pageBase, ref copyHold, ref locked, out GuestPage page))
                        return false;

                    ulong pageOffset = current - pageBase;
                    int chunk = (int)Math.Min((ulong)remaining, PageSize - pageOffset);
                    Unsafe.CopyBlockUnaligned(
                        ref Unsafe.AsRef<byte>(ref buffer[offset]),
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
            try
            {
                ulong current = address;
                int offset = 0;
                int remaining = buffer.Length;

                while (remaining > 0)
                {
                    ulong pageBase = current & ~PageMask;
                    if (!TryLookupForCopy(pageBase, ref copyHold, ref locked, out GuestPage page))
                        return false;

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
            if (NeedsLockToRead || !TryLookupPage(pageBase, out GuestPage page) || !MayCopyPage(page))
                return false;

            if (!_pages.ContinuesHostRun(pageBase, page, address + (ulong)accessSize))
                return false;

            ptr = (byte*)page.HostPage;
            offset = (long)(address - pageBase);
            RecordHostAccess(address, (ulong)accessSize, write);
            return true;
        }

        public RankedLock.Scope LockMappings() => _mappingLock != null ? _mappingLock.EnterScope() : default;

        // Where host frees are deferred, only a worker outside its quiescent spans reads the page records without the
        // mapping lock, and the frees wait for it. Every free holds that lock.
        private bool NeedsLockToRead
            => _host != null && _host.DefersHostFrees && !_host.MayReadPagesWithoutLock && !_mappingLock!.IsHeld;

        // Another owner frees foreign memory as soon as the unmap returns, and the unmap swaps the record under the
        // mapping lock, so such a page is copied under it.
        private bool MayCopyPage(GuestPage page)
            => page.OwnedBacking != IntPtr.Zero || _host == null || !_host.DefersHostFrees || _mappingLock!.IsHeld;

        private bool TryLookupForCopy(ulong pageBase, ref RankedLock.Scope hold, ref bool locked, out GuestPage page)
        {
            if (!locked && NeedsLockToRead)
            {
                hold = LockMappings();
                locked = true;
            }

            if (!TryLookupPage(pageBase, out page))
                return false;
            if (locked || MayCopyPage(page))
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
                if (!TryLookupPage(pageBase, out _))
                    return false;
            }
            return true;
        }

        // Present with the access, page by page. A caller that passes its trapped set holds the mapping lock.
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
                if (!TryLookupPage(pageBase, out GuestPage page) || (trapped != null && trapped.ContainsKey(pageBase)))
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

        // The watch state moves with the changed copy, so the watch counts stay.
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
