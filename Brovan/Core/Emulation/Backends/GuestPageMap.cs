using System;
using System.Numerics;
using System.Threading;

namespace Brovan.Core.Emulation
{
    [Flags]
    public enum GuestPagePermission
    {
        None = 0,
        Read = 1,
        Write = 2,
        Execute = 4,
        ReadWrite = Read | Write,
        WriteExecute = Write | Execute,
        ReadExecute = Read | Execute,
        All = Read | Write | Execute,
    }

    internal sealed class GuestPage
    {
        public IntPtr HostPage { get; init; }
        public IntPtr OwnedBacking { get; init; }
        public bool IsAlias { get; init; }
        public bool CopyOnWrite { get; init; }
        private readonly byte _permissions;

        public GuestPagePermission Permissions
        {
            get => (GuestPagePermission)_permissions;
            init => _permissions = (byte)value;
        }

        public bool WriteRetained { get; init; }

        // The guest PTE holds the write bit, so a partition mapping that was writable once stays writable.
        public bool MapsWritable => (Permissions & GuestPagePermission.Write) != 0 || WriteRetained;

        public bool LeavesPartitionMap => GuestPagePermissions.NoAccessMapsDisabled && Permissions == GuestPagePermission.None;

        // Only the watch state changes in place, so a reader without a lock sees one whole mapping.
        public WatchState Watch;

        public GuestPage WithPermissions(GuestPagePermission Permissions, bool WriteRetained) => new GuestPage
        {
            HostPage = HostPage,
            OwnedBacking = OwnedBacking,
            IsAlias = IsAlias,
            CopyOnWrite = CopyOnWrite,
            Permissions = Permissions,
            WriteRetained = WriteRetained,
            Watch = Watch,
        };
    }

    internal static class GuestPagePermissions
    {
        public static readonly bool NoAccessMapsDisabled = Environment.GetEnvironmentVariable("BROVAN_NO_NOACCESS_MAPS") == "1";

        // An alias may sit on read-only host memory, so only a private page is mapped writable before a grant.
        public static bool RetainsWrite(GuestPagePermission permission, bool isAlias)
            => permission == GuestPagePermission.None && !NoAccessMapsDisabled && !isAlias;

        public static GuestPagePermission FromProtection(MemoryProtection protection)
        {
            GuestPagePermission perm = GuestPagePermission.None;
            if ((protection & MemoryProtection.Read) != 0) perm |= GuestPagePermission.Read;
            if ((protection & MemoryProtection.Write) != 0) perm |= GuestPagePermission.Write;
            if ((protection & MemoryProtection.Execute) != 0) perm |= GuestPagePermission.Execute;
            return perm;
        }

        public static MemoryProtection ToProtection(GuestPagePermission permission)
        {
            MemoryProtection protection = MemoryProtection.None;
            if ((permission & GuestPagePermission.Read) != 0) protection |= MemoryProtection.Read;
            if ((permission & GuestPagePermission.Write) != 0) protection |= MemoryProtection.Write;
            if ((permission & GuestPagePermission.Execute) != 0) protection |= MemoryProtection.Execute;
            return protection;
        }

        public static bool RemovesAccess(GuestPagePermission old, GuestPagePermission next)
            => old != GuestPagePermission.None
               && (next == GuestPagePermission.None || (old & ~next & GuestPagePermission.WriteExecute) != 0);

        public static bool GrantsAccess(GuestPagePermission old, GuestPagePermission next)
            => next != GuestPagePermission.None
               && (old == GuestPagePermission.None || (next & ~old & GuestPagePermission.WriteExecute) != 0);

        public static GuestPagePermission WithoutGrants(GuestPagePermission old, GuestPagePermission next)
            => next & (old | GuestPagePermission.Read);
    }

    internal sealed class GuestPageMap
    {
        private const int PageShift = 12;
        private const ulong PageSize = 1UL << PageShift;
        private const int LevelBits = 9;
        private const int Fanout = 1 << LevelBits;
        private const int SlotMask = Fanout - 1;

        // Lower pages have a root of their own, so the cost of a lookup there does not grow with the address limit.
        private const int LowPageBits = 3 * LevelBits;
        private const ulong LowPages = 1UL << LowPageBits;
        private const int FullTopShift = LowPageBits - LevelBits;

        private sealed class Node
        {
            public readonly Node?[]? Children;
            public readonly GuestPage?[]? Pages;
            public int Live;

            public Node(bool leaf)
            {
                if (leaf)
                    Pages = new GuestPage[Fanout];
                else
                    Children = new Node[Fanout];
            }
        }

        private readonly ulong _pageLimit;
        private readonly ulong _lowLimit;
        private readonly int _topShift;
        private Node _root;
        private readonly Node?[] _above;
        private readonly ulong _internalFirst;
        private readonly ulong _internalPages;
        private Node? _internal;
        private IBackendHost? _checkHost;
        private RankedLock? _checkLock;

        // The internal pages lie outside the addresses of the guest, at internalBase and up.
        public GuestPageMap(ulong addressLimit, ulong internalBase = 0, ulong internalSize = 0)
        {
            _pageLimit = addressLimit >> PageShift;
            _internalFirst = internalBase >> PageShift;
            _internalPages = internalSize >> PageShift;
            if (_pageLimit < 2 || _internalPages > LowPages || (_internalPages != 0 && _internalFirst < _pageLimit))
                throw new ArgumentOutOfRangeException(nameof(addressLimit));

            _lowLimit = Math.Min(_pageLimit, LowPages);
            int bits = BitOperations.Log2(_lowLimit - 1) + 1;
            _topShift = (bits - 1) / LevelBits * LevelBits;
            _root = new Node(_topShift == 0);
            _above = new Node[(int)((_pageLimit - 1) >> LowPageBits) + 1];
        }

        public ulong AddressLimit => _pageLimit << PageShift;

        public void CheckReaders(IBackendHost host, RankedLock mappingLock)
        {
            _checkHost = host;
            _checkLock = mappingLock;
        }

        // Get takes no lock. The writers run under the mapping lock and publish each slot last.
        public GuestPage? Get(ulong address)
        {
            if (_checkHost != null)
            {
                if (!_checkHost.DefersHostFrees)
                    RankedLock.AssertOneHeld(_checkHost.RunLock, _checkLock!, "A guest page lookup");
                else if (!_checkHost.MayReadPagesWithoutLock)
                    _checkLock!.AssertHeld("A guest page lookup");
            }

            ulong number = address >> PageShift;
            return number < _lowLimit ? Find(Volatile.Read(ref _root), _topShift, number) : GetAbove(number);
        }

        private GuestPage? GetAbove(ulong number)
        {
            Node? root = AboveRoot(number, out ulong inside);
            return root == null ? null : Find(root, FullTopShift, inside);
        }

        private Node? AboveRoot(ulong number, out ulong inside)
        {
            if (number < _pageLimit)
            {
                inside = number & (LowPages - 1);
                return Volatile.Read(ref _above[(int)(number >> LowPageBits)]);
            }

            inside = number - _internalFirst;
            return inside < _internalPages ? Volatile.Read(ref _internal) : null;
        }

        private static GuestPage? Find(Node? node, int topShift, ulong number)
        {
            for (int shift = topShift; shift != 0; shift -= LevelBits)
            {
                node = Volatile.Read(ref node!.Children![(int)(number >> shift) & SlotMask]);
                if (node == null)
                    return null;
            }
            return Volatile.Read(ref node!.Pages![(int)number & SlotMask]);
        }

        public bool TryGetValue(ulong address, out GuestPage page)
        {
            GuestPage? found = Get(address);
            page = found!;
            return found != null;
        }

        public bool ContainsKey(ulong address) => Get(address) != null;

        public bool ContinuesHostRun(ulong pageAddress, GuestPage first, ulong end)
        {
            for (ulong cursor = pageAddress + PageSize; cursor < end; cursor += PageSize)
            {
                GuestPage? next = Get(cursor);
                if (next == null || next.HostPage == IntPtr.Zero || next.OwnedBacking != first.OwnedBacking || next.IsAlias != first.IsAlias
                    || next.HostPage.ToInt64() != first.HostPage.ToInt64() + (long)(cursor - pageAddress))
                    return false;
            }
            return true;
        }

        public void Set(ulong address, GuestPage page)
        {
            ArgumentNullException.ThrowIfNull(page);
            ulong number = address >> PageShift;
            Node node = _root;
            int topShift = _topShift;
            if (number >= _lowLimit)
            {
                node = RootToFill(number, out number);
                topShift = FullTopShift;
            }

            for (int shift = topShift; shift != 0; shift -= LevelBits)
            {
                ref Node? child = ref node.Children![(int)(number >> shift) & SlotMask];
                if (child == null)
                {
                    Volatile.Write(ref child, new Node(shift == LevelBits));
                    node.Live++;
                }
                node = child!;
            }

            ref GuestPage? slot = ref node.Pages![(int)number & SlotMask];
            if (slot == null)
                node.Live++;
            Volatile.Write(ref slot, page);
        }

        private Node RootToFill(ulong number, out ulong inside)
        {
            Node? root = AboveRoot(number, out inside);
            if (root != null)
                return root;

            root = new Node(false);
            if (number < _pageLimit)
                Volatile.Write(ref _above[(int)(number >> LowPageBits)], root);
            else if (inside < _internalPages)
                Volatile.Write(ref _internal, root);
            else
                throw new ArgumentOutOfRangeException(nameof(number));
            return root;
        }

        public bool Remove(ulong address, out GuestPage removed)
        {
            ulong number = address >> PageShift;
            GuestPage? found;
            if (number < _lowLimit)
            {
                found = Remove(_root, _topShift, number);
            }
            else
            {
                Node? root = AboveRoot(number, out ulong inside);
                found = root == null ? null : Remove(root, FullTopShift, inside);
            }

            removed = found!;
            return found != null;
        }

        // A reader that still holds a node removed from its parent reads only empty slots.
        private static GuestPage? Remove(Node node, int shift, ulong number)
        {
            int index = (int)(number >> shift) & SlotMask;
            if (shift == 0)
            {
                GuestPage? page = node.Pages![index];
                if (page == null)
                    return null;

                Volatile.Write(ref node.Pages[index], null);
                node.Live--;
                return page;
            }

            Node? child = node.Children![index];
            GuestPage? removed = child == null ? null : Remove(child, shift - LevelBits, number);
            if (removed != null && child!.Live == 0)
            {
                Volatile.Write(ref node.Children[index], null);
                node.Live--;
            }
            return removed;
        }

        public bool TryGetNext(ulong pageAddress, out ulong foundAddress, out GuestPage page)
            => TryGetNext(pageAddress, ulong.MaxValue, out foundAddress, out page);

        public bool TryGetNext(ulong pageAddress, ulong endAddress, out ulong foundAddress, out GuestPage page)
        {
            ulong end = (endAddress >> PageShift) + ((endAddress & (PageSize - 1)) != 0 ? 1UL : 0);
            GuestPage? found = FindFrom(pageAddress >> PageShift, end, out ulong foundNumber);
            foundAddress = foundNumber << PageShift;
            page = found!;
            return found != null;
        }

        private GuestPage? FindFrom(ulong number, ulong end, out ulong foundNumber)
        {
            GuestPage? found = FindIn(_root, _topShift, 0, _lowLimit, number, end, out foundNumber);
            for (ulong first = LowPages; found == null && first < _pageLimit && first < end; first += LowPages)
                found = FindIn(_above[(int)(first >> LowPageBits)], FullTopShift, first, Math.Min(LowPages, _pageLimit - first), number, end, out foundNumber);

            return found ?? FindIn(_internal, FullTopShift, _internalFirst, _internalPages, number, end, out foundNumber);
        }

        private static GuestPage? FindIn(Node? root, int topShift, ulong first, ulong count, ulong number, ulong end, out ulong foundNumber)
        {
            foundNumber = 0;
            if (root == null || end <= first)
                return null;

            ulong from = number > first ? number - first : 0;
            ulong limit = Math.Min(count, end - first);
            GuestPage? found = from < limit ? FindNext(root, topShift, from, limit, out foundNumber) : null;
            foundNumber += first;
            return found;
        }

        private static GuestPage? FindNext(Node node, int shift, ulong number, ulong limit, out ulong found)
        {
            ulong nodeBase = number & ~((1UL << (shift + LevelBits)) - 1);
            int first = (int)(number >> shift) & SlotMask;
            for (int index = first; index < Fanout; index++)
            {
                ulong slotBase = nodeBase + ((ulong)index << shift);
                if (slotBase >= limit)
                    break;

                if (shift == 0)
                {
                    GuestPage? page = node.Pages![index];
                    if (page == null)
                        continue;

                    found = slotBase;
                    return page;
                }

                Node? child = node.Children![index];
                if (child == null)
                    continue;

                GuestPage? next = FindNext(child, shift - LevelBits, Math.Max(number, slotBase), limit, out found);
                if (next != null)
                    return next;
            }

            found = 0;
            return null;
        }

        public void Clear()
        {
            Volatile.Write(ref _root, new Node(_topShift == 0));
            Array.Clear(_above);
            Volatile.Write(ref _internal, null);
        }
    }
}
