using System;
using System.Text;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation
{
    internal enum ViewSwap
    {
        Done,
        OverBudget,
        // The shared view is still there.
        Refused,
        Lost,
    }

    internal interface ICopyOnWriteBackend
    {
        ViewSwap ShowPrivate(ulong address, ulong size, IntPtr host, GuestPagePermission permission);

        bool GiveWrite(ulong address, ulong size, GuestPagePermission permission);
    }

    // Every call holds the binding's mapping lock.
    internal sealed unsafe class CopyOnWritePages
    {
        private const ulong PageSize = 0x1000;
        private const ulong PageMask = PageSize - 1;

        private readonly GuestPageMap _pages;
        private readonly BackingTable<BackingBlock> _backings;
        private readonly PageBackings<BackingBlock> _pageBackings;
        private readonly BackingFrees<BackingBlock> _frees;
        private readonly ICopyOnWriteBackend _backend;

        public CopyOnWritePages(GuestPageMap pages, BackingTable<BackingBlock> backings, PageBackings<BackingBlock> pageBackings,
            BackingFrees<BackingBlock> frees, ICopyOnWriteBackend backend)
        {
            _pages = pages;
            _backings = backings;
            _pageBackings = pageBackings;
            _frees = frees;
            _backend = backend;
        }

        // The copies have the offsets of the file, so a second guest address would share them with the first.
        public static bool TryPlace(BackingBlock block, ulong address, ulong offset)
        {
            if (address < offset || (block.GuestBase != 0 && block.GuestBase != address - offset))
                return false;
            block.GuestBase = address - offset;
            return true;
        }

        public ulong RunEnd(ulong address, ulong end, out bool shared)
        {
            shared = IsShared(address);
            ulong cursor = address + PageSize;
            while (cursor < end && IsShared(cursor) == shared)
                cursor += PageSize;
            return cursor;
        }

        private bool IsShared(ulong page) => _pages.TryGetValue(page, out GuestPage held) && held.CopyOnWrite;

        public bool TryCompleteWrite(ulong address)
        {
            ulong page = address & ~PageMask;
            return _pages.TryGetValue(page, out GuestPage held) && held.CopyOnWrite && (held.Permissions & GuestPagePermission.Write) != 0
                && TakePrivate(page, PageSize);
        }

        // On failure some pages of the range can be private already.
        public bool TakePrivate(ulong address, ulong size)
        {
            ulong end = address + size;
            bool taken = true;
            for (ulong page = address & ~PageMask; page < end && taken;)
            {
                if (!_pages.TryGetValue(page, out GuestPage first) || !first.CopyOnWrite)
                {
                    page += PageSize;
                    continue;
                }

                ulong runEnd = SameRunEnd(page, first, end);
                ViewSwap swap = Move(page, runEnd - page, first);
                Stats.Taken(swap, (runEnd - page) / PageSize);
                // Neighbors in one block share a host mapping, so an image that is all private needs the fewest.
                if (swap == ViewSwap.OverBudget)
                    TakeNeighbors(page, runEnd, first);
                taken = swap is ViewSwap.Done or ViewSwap.OverBudget;
                page = runEnd;
            }

            _frees.Flush();
            return taken;
        }

        private ulong SameRunEnd(ulong start, GuestPage first, ulong end)
        {
            ulong cursor = start + PageSize;
            while (cursor < end && _pages.TryGetValue(cursor, out GuestPage next) && next.CopyOnWrite && next.OwnedBacking == first.OwnedBacking
                && next.Permissions == first.Permissions && next.HostPage == first.HostPage + (nint)(cursor - start))
                cursor += PageSize;
            return cursor;
        }

        private void TakeNeighbors(ulong start, ulong end, GuestPage first)
        {
            if (!_backings.TryGet(first.OwnedBacking, out BackingBlock block))
                return;

            ulong offset = (ulong)(first.HostPage - first.OwnedBacking);
            ulong low = start - Math.Min(offset, start);
            ulong high = start - offset + block.Size;
            for (ulong page = low; page < high;)
            {
                if ((page >= start && page < end) || !_pages.TryGetValue(page, out GuestPage held) || !held.CopyOnWrite || held.OwnedBacking != first.OwnedBacking)
                {
                    page += PageSize;
                    continue;
                }

                ulong runEnd = SameRunEnd(page, held, high);
                if (Move(page, runEnd - page, held) is ViewSwap.Refused or ViewSwap.Lost)
                    return;
                page = runEnd;
            }
        }

        private ViewSwap Move(ulong address, ulong size, GuestPage first)
        {
            IntPtr shared = first.OwnedBacking;
            if (!_backings.TryGet(shared, out BackingBlock block) || !_backings.TryGet(block.PrivateBase, out BackingBlock copies))
                return ViewSwap.Refused;

            IntPtr target = block.PrivateBase + (first.HostPage - shared);
            Buffer.MemoryCopy((void*)first.HostPage, (void*)target, size, size);
            ViewSwap swap = _backend.ShowPrivate(address, size, target, first.Permissions);
            if (swap is ViewSwap.Refused or ViewSwap.Lost)
                return swap;

            int count = (int)(size / PageSize);
            _pageBackings.AddLive(copies, count);
            for (ulong offset = 0; offset < size; offset += PageSize)
            {
                if (!_pages.TryGetValue(address + offset, out GuestPage page))
                    continue;
                _pages.Set(address + offset, new GuestPage
                {
                    HostPage = target + (nint)offset,
                    OwnedBacking = block.PrivateBase,
                    Permissions = page.Permissions,
                    Watch = page.Watch,
                });
            }

            block.AliasPages -= count;
            if (!block.IsReferenced)
                _frees.Released(shared);

            if ((first.Permissions & GuestPagePermission.Write) != 0 && !_backend.GiveWrite(address, size, first.Permissions))
                return ViewSwap.Lost;
            return swap;
        }

        private static class Stats
        {
            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_COPY_ON_WRITE_STATS", "Copy-on-write files:", Describe);
            private static long _writes;
            private static long _pages;
            private static long _overBudget;
            private static long _refused;

            public static void Taken(ViewSwap swap, ulong pages)
            {
                if (!Log.Enabled)
                    return;
                _writes++;
                if (swap is ViewSwap.Done or ViewSwap.OverBudget)
                    _pages += (long)pages;
                else
                    _refused++;
                if (swap == ViewSwap.OverBudget)
                    _overBudget++;
                Log.Tick();
            }

            private static void Describe(StringBuilder sb)
                => sb.Append(" first writes=").Append(_writes).Append(" pages copied=").Append(_pages)
                    .Append(" over budget=").Append(_overBudget).Append(" refused=").Append(_refused);
        }
    }
}
