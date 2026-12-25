using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed class GuestAddressPlacesTests
    {
        private const ulong Window = GuestAddressPlaces.WindowSize;
        private const ulong DirectEnd = GuestAddressPlaces.DirectEnd;
        private const ulong Far = 0x157F00000000;

        private static ulong PhysicalOf(GuestAddressPlaces Places, ulong Address)
        {
            Assert.True(Places.TryToPhysical(Address, out ulong Physical));
            Assert.True(Places.TryToAddress(Physical, out ulong Back));
            Assert.Equal(Address, Back);
            return Physical;
        }

        [Fact]
        public void TheDirectPartNeedsNoPlace()
        {
            GuestAddressPlaces Places = new GuestAddressPlaces();
            Assert.True(Places.TryPlace(0, DirectEnd));
            Assert.Equal(GuestAddressPlaces.PoolWindows, Places.FreeCount);
            Assert.Equal(DirectEnd - 1, PhysicalOf(Places, DirectEnd - 1));
            Assert.False(Places.TryToPhysical(DirectEnd, out _));
            Assert.False(Places.TryToAddress(DirectEnd, out _));
        }

        [Fact]
        public void OneMappingLiesInOneRun()
        {
            GuestAddressPlaces Places = new GuestAddressPlaces();
            Assert.True(Places.TryPlace(Far + 0x5000, 3 * Window));
            Assert.Equal(GuestAddressPlaces.PoolWindows - 4, Places.FreeCount);

            ulong First = PhysicalOf(Places, Far);
            Assert.InRange(First, DirectEnd, InternalPages.PhysicalBase - 1);
            for (ulong Offset = 0; Offset < 4 * Window; Offset += Window / 2)
                Assert.Equal(First + Offset + 7, PhysicalOf(Places, Far + Offset + 7));
            Assert.True(Places.Continues(Far + Window));
            Assert.False(Places.Continues(Far));

            // The windows that follow take the places that follow, and a second mapping of them takes nothing.
            Assert.True(Places.TryPlace(Far + 4 * Window, Window));
            Assert.True(Places.Continues(Far + 4 * Window));
            Assert.True(Places.TryPlace(Far, 5 * Window));
            Assert.Equal(GuestAddressPlaces.PoolWindows - 5, Places.FreeCount);
        }

        [Fact]
        public void ARangeAcrossTheBorderIsPlacedAboveIt()
        {
            GuestAddressPlaces Places = new GuestAddressPlaces();
            Assert.True(Places.TryPlace(DirectEnd - 0x1000, 0x2000));
            Assert.Equal(GuestAddressPlaces.PoolWindows - 1, Places.FreeCount);
            Assert.Equal(PhysicalOf(Places, DirectEnd) == DirectEnd, Places.Continues(DirectEnd));
        }

        [Fact]
        public void AFullPoolChangesNothing()
        {
            GuestAddressPlaces Places = new GuestAddressPlaces();
            Assert.False(Places.TryPlace(Far, (GuestAddressPlaces.PoolWindows + 1) * Window));
            Assert.Equal(GuestAddressPlaces.PoolWindows, Places.FreeCount);

            Assert.True(Places.TryPlace(Far, (GuestAddressPlaces.PoolWindows - 1) * Window));
            Assert.False(Places.TryPlace(2 * Far, 2 * Window));
            Assert.False(Places.TryToPhysical(2 * Far, out _));
            Assert.True(Places.TryPlace(2 * Far, Window));
            Assert.Equal(0, Places.FreeCount);
            Assert.False(Places.TryPlace(3 * Far, 0x1000));
        }

        [Fact]
        public void APlaceNamesItsWindowUntilItIsFree()
        {
            GuestAddressPlaces Places = new GuestAddressPlaces();
            Assert.True(Places.TryPlace(Far, 2 * Window));
            ulong Old = PhysicalOf(Places, Far);

            List<int> Retired = new List<int>();
            Places.Retire(Address => Address != Far, Retired);
            Assert.Single(Retired);
            Assert.False(Places.TryToPhysical(Far, out _));
            Assert.True(Places.TryToAddress(Old + 5, out ulong Named));
            Assert.Equal(Far + 5, Named);

            // The window comes back before its old place is free.
            Assert.True(Places.TryPlace(Far, Window));
            Assert.NotEqual(Old, PhysicalOf(Places, Far));

            Places.Free(Retired[0]);
            Assert.False(Places.TryToAddress(Old, out _));
            Assert.Equal(GuestAddressPlaces.PoolWindows - 2, Places.FreeCount);
            Assert.True(Places.TryPlace(5 * Far, Window));
            Assert.Equal(Old, PhysicalOf(Places, 5 * Far));
        }

        [Fact]
        public void AStuckPlaceIsNeverGivenAgain()
        {
            GuestAddressPlaces Places = new GuestAddressPlaces();
            Assert.True(Places.TryPlace(Far, Window));
            Places.Pin(Far + 0x1000);

            List<int> Retired = new List<int>();
            Places.Retire(_ => false, Retired);
            Assert.Empty(Retired);
            PhysicalOf(Places, Far);
        }

        [Fact]
        public void EmptyWindowsAreLookedForOnlyWhenPlacesRunLow()
        {
            GuestAddressPlaces Places = new GuestAddressPlaces();
            Places.WindowMayBeEmpty(Far);
            Assert.False(Places.WantsRetire);

            Assert.True(Places.TryPlace(Far, GuestAddressPlaces.PoolWindows * Window));
            Assert.True(Places.WantsRetire);
            Places.Retire(_ => true, new List<int>());
            Assert.False(Places.WantsRetire);
            Places.WindowMayBeEmpty(0x1000);
            Assert.False(Places.WantsRetire);
            Places.WindowMayBeEmpty(Far);
            Assert.True(Places.WantsRetire);
        }

        // Every window keeps one place and every place one window, whatever order they come and go in.
        [Fact]
        public void PlacesNeverOverlap()
        {
            GuestAddressPlaces Places = new GuestAddressPlaces();
            Random Order = new Random(5);
            HashSet<ulong> Live = new HashSet<ulong>();
            List<int> Waiting = new List<int>();
            for (int Round = 0; Round < 4000; Round++)
            {
                ulong Start = Far + (ulong)Order.Next(40000) * Window;
                int Count = 1 + Order.Next(6);
                if (Places.TryPlace(Start, (ulong)Count * Window))
                {
                    for (int i = 0; i < Count; i++)
                        Live.Add(Start + (ulong)i * Window);
                }

                if (Round % 500 == 499)
                {
                    foreach (int Slot in Waiting)
                        Places.Free(Slot);
                    Waiting.Clear();
                    HashSet<ulong> Kept = new HashSet<ulong>(Live.Where(_ => Order.Next(3) == 0));
                    Places.Retire(Kept.Contains, Waiting);
                    Live = Kept;
                }
            }

            HashSet<ulong> Seen = new HashSet<ulong>();
            foreach (ulong Address in Live)
                Assert.True(Seen.Add(PhysicalOf(Places, Address)));
            Assert.Equal(GuestAddressPlaces.PoolWindows - Live.Count - Waiting.Count, Places.FreeCount);
        }
    }
}
