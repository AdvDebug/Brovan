using System.Runtime.InteropServices;
using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed unsafe class GuestPagingTests
    {
        private const ulong PageBytes = 0x1000;
        private const ulong Page = 0x140001000;

        private sealed class Tables : IGuestPagingBackend, IDisposable
        {
            internal readonly GuestPageMap Pages = InternalPages.CreateMap(InternalPages.PhysicalBase);
            private readonly List<IntPtr> Memory = new List<IntPtr>();
            internal readonly List<int> Deferred = new List<int>();

            public ulong AllocateTablePages(int Count)
            {
                ulong First = InternalPages.AddressBase + (ulong)Memory.Count * PageBytes;
                for (int i = 0; i < Count; i++)
                {
                    IntPtr Host = (IntPtr)NativeMemory.AlignedAlloc((nuint)PageBytes, (nuint)PageBytes);
                    new Span<byte>((void*)Host, (int)PageBytes).Clear();
                    Pages.Set(InternalPages.AddressBase + (ulong)Memory.Count * PageBytes, new GuestPage { HostPage = Host });
                    Memory.Add(Host);
                }
                return InternalPages.ToPhysical(First);
            }

            public bool UsesWindow(ulong Window) => false;

            public bool UnmapWindow(ulong Window) => true;

            public void DeferPlaces(List<int> Places) => Deferred.AddRange(Places);

            public void Dispose()
            {
                foreach (IntPtr Host in Memory)
                    NativeMemory.AlignedFree((void*)Host);
            }
        }

        private static ref ulong Leaf(GuestPaging Paging)
        {
            ulong* Table = null;
            ulong Range = ulong.MaxValue;
            return ref *Paging.FindLeafEntry(Page, ref Table, ref Range);
        }

        // What a processor does before it caches a translation.
        private static void Touch(GuestPaging Paging) => Leaf(Paging) |= GuestPageEntries.Accessed;

        [Fact]
        public void EveryLossOfAccessNeedsAFlush()
        {
            using Tables Backend = new Tables();
            GuestPaging Paging = new GuestPaging(Backend, null!, Backend.Pages);
            Paging.CreateRoot();

            Assert.False(Paging.SetLeaf(Page, GuestPagePermission.ReadWrite));
            Assert.True(Paging.SetLeaf(Page, GuestPagePermission.Read));
            Assert.False(Paging.SetLeaf(Page, GuestPagePermission.ReadWrite));
            Assert.False(Paging.SetLeaf(Page, GuestPagePermission.All));
            Assert.True(Paging.SetLeaf(Page, GuestPagePermission.ReadWrite));
            Assert.True(Paging.SetLeaf(Page, GuestPagePermission.None));
            Assert.False(Paging.SetLeaf(Page, GuestPagePermission.None));
        }

        [Fact]
        public void TheAccessedBitGoesOnlyWithAFlush()
        {
            using Tables Backend = new Tables();
            GuestPaging Paging = new GuestPaging(Backend, null!, Backend.Pages);
            Paging.CreateRoot();

            Paging.SetLeaf(Page, GuestPagePermission.Read);
            Touch(Paging);
            Assert.False(Paging.SetLeaf(Page, GuestPagePermission.ReadWrite));
            Assert.NotEqual(0UL, Leaf(Paging) & GuestPageEntries.Accessed);
            Assert.True(Paging.SetLeaf(Page, GuestPagePermission.Read));
            Assert.Equal(0UL, Leaf(Paging) & GuestPageEntries.Accessed);
        }

        // The processor touches the page once and then writes through its cached translation, which marks nothing again.
        [Fact]
        public void AWatchCountsAPageThatWasUsedBeforeAChange()
        {
            using Tables Backend = new Tables();
            GuestPaging Paging = new GuestPaging(Backend, null!, Backend.Pages);
            Paging.CreateRoot();
            Backend.Pages.Set(Page, new GuestPage { HostPage = Paging.PageTableView(Paging.Root), Permissions = GuestPagePermission.ReadWrite });

            Paging.SetLeaf(Page, GuestPagePermission.Read);
            Touch(Paging);
            Paging.SetLeaf(Page, GuestPagePermission.ReadWrite);
            Assert.Equal(WriteWatchStatus.Ok, Paging.WatchWrites(Page, PageBytes));

            ulong[] Written = new ulong[1];
            Assert.Equal(WriteWatchStatus.Ok, Paging.QueryWrites(Page, 1, Written));
            Assert.Equal(1UL, Written[0]);
        }

        [Fact]
        public void AFailedMapDoesNotKeepItsPlaces()
        {
            const ulong Window = GuestAddressPlaces.WindowSize;
            const ulong Far = 0x7F0000000000;
            using Tables Backend = new Tables();
            GuestPaging Paging = new GuestPaging(Backend, null!, Backend.Pages);

            Assert.True(Paging.TryPlace(Far, GuestAddressPlaces.PoolWindows * Window));
            Assert.False(Paging.TryPlace(Far - Window, Window));

            // The range starts below the first window that needs a place.
            Paging.MapFailed(GuestAddressPlaces.DirectEnd - Window, 2 * Window);
            Paging.TryPlace(Far - Window, Window);
            foreach (int Place in Backend.Deferred)
                Paging.FreePlace(Place);

            Assert.Equal(GuestAddressPlaces.PoolWindows, Backend.Deferred.Count);
            Assert.True(Paging.TryPlace(Far - Window, Window));
        }
    }
}
