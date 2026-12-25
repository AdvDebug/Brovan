using System;
using System.Collections.Generic;

namespace Brovan.Core.Emulation
{
    // The physical space of a partition is smaller than the user range of its guest. Addresses below DirectEnd are their own
    // physical addresses, and each window above gets a place in the pool when it is first mapped.
    internal sealed class GuestAddressPlaces
    {
        public const int WindowShift = 24;
        public const ulong WindowSize = 1UL << WindowShift;
        public const ulong DirectEnd = 0x40_0000_0000UL;
        public const int PoolWindows = (int)((InternalPages.PhysicalBase - DirectEnd) >> WindowShift);

        // Below this many free places the empty windows give theirs back.
        private const int LowFree = PoolWindows / 8;

        private const ulong OffsetMask = WindowSize - 1;

        private enum PlaceState : byte
        {
            Free,
            Taken,

            // Its window has left. An exit in flight can still name it.
            Retired,

            // The hypervisor still maps host memory here.
            Stuck,
        }

        private readonly Dictionary<ulong, int> _slots = new();
        private readonly ulong[] _windows = new ulong[PoolWindows];
        private readonly PlaceState[] _states = new PlaceState[PoolWindows];
        private int _firstFree;
        private bool _windowsLeft;

        public int FreeCount { get; private set; } = PoolWindows;

        public static bool IsDirect(ulong address, ulong size) => address <= DirectEnd && size <= DirectEnd - address;

        // Gives every window of the range a place, or changes nothing.
        public bool TryPlace(ulong address, ulong size)
        {
            if (IsDirect(address, size))
                return true;

            ulong first = Math.Max(address, DirectEnd) >> WindowShift;
            ulong last = (address + size - 1) >> WindowShift;
            int missing = CountMissing(first, last);
            if (missing > FreeCount)
                return false;

            for (ulong window = first; missing != 0; window++)
            {
                if (_slots.ContainsKey(window))
                    continue;

                int wanted = 1;
                while (wanted < missing && !_slots.ContainsKey(window + (ulong)wanted))
                    wanted++;

                int slot = FindRun(window, wanted, out int found);
                for (int i = 0; i < found; i++)
                    Take(slot + i, window + (ulong)i);
                missing -= found;
                window += (ulong)found - 1;
            }

            return true;
        }

        private int CountMissing(ulong first, ulong last)
        {
            if (last - first >= PoolWindows)
                return int.MaxValue;

            int missing = 0;
            for (ulong window = first; window <= last; window++)
            {
                if (!_slots.ContainsKey(window))
                    missing++;
            }
            return missing;
        }

        // The place after the one of the window before, or the first run that is long enough, or the longest one.
        private int FindRun(ulong window, int wanted, out int found)
        {
            if (_slots.TryGetValue(window - 1, out int before))
            {
                found = CountFree(before + 1, wanted);
                if (found != 0)
                    return before + 1;
            }

            while (_states[_firstFree] != PlaceState.Free)
                _firstFree++;

            int best = _firstFree;
            found = 0;
            for (int slot = _firstFree; slot < PoolWindows && found < wanted; slot++)
            {
                int run = CountFree(slot, wanted);
                if (run > found)
                {
                    best = slot;
                    found = run;
                }
                slot += run;
            }
            return best;
        }

        private int CountFree(int slot, int wanted)
        {
            int count = 0;
            while (count < wanted && slot + count < PoolWindows && _states[slot + count] == PlaceState.Free)
                count++;
            return count;
        }

        private void Take(int slot, ulong window)
        {
            _states[slot] = PlaceState.Taken;
            _windows[slot] = window;
            _slots[window] = slot;
            FreeCount--;
        }

        public bool TryToPhysical(ulong address, out ulong physical)
        {
            physical = address;
            if (address < DirectEnd)
                return true;
            if (!_slots.TryGetValue(address >> WindowShift, out int slot))
                return false;

            physical = PhysicalOf(slot) | (address & OffsetMask);
            return true;
        }

        // The window an exit names, also when it has left the place since.
        public bool TryToAddress(ulong physical, out ulong address)
        {
            address = physical;
            if (physical < DirectEnd)
                return true;

            ulong slot = (physical - DirectEnd) >> WindowShift;
            if (slot >= PoolWindows || _states[slot] == PlaceState.Free)
                return false;

            address = _windows[slot] << WindowShift | (physical & OffsetMask);
            return true;
        }

        // Asked for the first address of a window: whether it also follows the address before it in the physical space.
        public bool Continues(ulong address)
            => address < DirectEnd
               || (TryToPhysical(address, out ulong physical) && TryToPhysical(address - 1, out ulong before) && physical == before + 1);

        // The hypervisor refused an unmap in this window, so its place is lost for the partition.
        public void Pin(ulong address)
        {
            if (address >= DirectEnd && _slots.TryGetValue(address >> WindowShift, out int slot))
                _states[slot] = PlaceState.Stuck;
        }

        // A page or a map left a window, so a search for empty windows can find one again.
        public void WindowMayBeEmpty(ulong address)
        {
            if (address >= DirectEnd)
                _windowsLeft = true;
        }

        public bool WantsRetire => _windowsLeft && FreeCount < LowFree;

        // Takes the place of every window that is not in use. Free gives a place back once no processor can name it.
        public void Retire(Func<ulong, bool> isInUse, List<int> retired)
        {
            _windowsLeft = false;
            for (int slot = 0; slot < PoolWindows; slot++)
            {
                if (_states[slot] != PlaceState.Taken || isInUse(_windows[slot] << WindowShift))
                    continue;

                _slots.Remove(_windows[slot]);
                _states[slot] = PlaceState.Retired;
                retired.Add(slot);
            }
        }

        public IEnumerable<ulong> PlacedWindows()
        {
            foreach (ulong window in _slots.Keys)
                yield return window << WindowShift;
        }

        public void Free(int slot)
        {
            if (_states[slot] != PlaceState.Retired)
                return;

            _states[slot] = PlaceState.Free;
            _windows[slot] = 0;
            _firstFree = Math.Min(_firstFree, slot);
            FreeCount++;
        }

        public static ulong PhysicalOf(int slot) => DirectEnd + ((ulong)slot << WindowShift);

        public void Clear()
        {
            _slots.Clear();
            Array.Clear(_windows);
            Array.Clear(_states);
            _firstFree = 0;
            _windowsLeft = false;
            FreeCount = PoolWindows;
        }
    }
}
