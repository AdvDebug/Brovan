using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed class GuestPageMapTests
    {
        private const ulong UserEnd = 0x7FFFFFFF0000;
        private const ulong InternalBase = 0xFFFF800000000000;
        private const ulong InternalSize = 0x400000000;
        private const ulong PageBytes = 0x1000;

        // The edges of the root below 512 GB, of the roots above it and of the internal pages.
        private static readonly ulong[] Places =
        {
            0, PageBytes, 0x1FFFFF000, 0x7000000000, 0x7FFFFFF000, 0x8000000000, 0xFFFFFFF000, 0x10000000000, 0x157FFFFFF000, UserEnd - PageBytes,
            InternalBase, InternalBase + PageBytes, InternalBase + InternalSize - PageBytes,
        };

        private static GuestPageMap Create() => new GuestPageMap(UserEnd, InternalBase, InternalSize);

        [Fact]
        public void EveryPartKeepsItsOwnPages()
        {
            GuestPageMap Map = Create();
            GuestPage[] Pages = new GuestPage[Places.Length];
            for (int i = 0; i < Places.Length; i++)
                Map.Set(Places[i], Pages[i] = new GuestPage { HostPage = i + 1 });

            for (int i = 0; i < Places.Length; i++)
                Assert.Same(Pages[i], Map.Get(Places[i] + 0xFFF));

            for (int i = 0; i < Places.Length; i++)
            {
                Assert.True(Map.Remove(Places[i], out GuestPage Removed));
                Assert.Same(Pages[i], Removed);
                Assert.Null(Map.Get(Places[i]));
                Assert.False(Map.Remove(Places[i], out _));
            }
        }

        // A lookup must not cut the address, or a pointer that is not canonical finds an internal page.
        [Theory]
        [InlineData(UserEnd)]
        [InlineData(0x800000000000)]
        [InlineData(0x1000000000000)]
        [InlineData(0x7FFF800000000000)]
        [InlineData(0xFFFF7FFFFFFFF000)]
        [InlineData(InternalBase + InternalSize)]
        [InlineData(0xFFFFFFFFFFFFF000)]
        public void AnAddressOutsideHoldsNothing(ulong Address)
        {
            GuestPageMap Map = Create();
            foreach (ulong Place in Places)
                Map.Set(Place, new GuestPage());

            Assert.Null(Map.Get(Address));
            Assert.False(Map.Remove(Address, out _));
            Assert.Throws<ArgumentOutOfRangeException>(() => Map.Set(Address, new GuestPage()));
        }

        [Fact]
        public void AWalkGoesThroughAllPartsInOrder()
        {
            GuestPageMap Map = Create();
            foreach (ulong Place in Places)
                Map.Set(Place, new GuestPage());

            List<ulong> Seen = new List<ulong>();
            for (ulong From = 0; Map.TryGetNext(From, out ulong Found, out _); From = Found + PageBytes)
                Seen.Add(Found);
            Assert.Equal(Places, Seen);

            Assert.True(Map.TryGetNext(0x8000001000, UserEnd, out ulong Next, out _));
            Assert.Equal(0xFFFFFFF000UL, Next);
            Assert.False(Map.TryGetNext(0x8000001000, 0xFFFFFFF000, out _, out _));
            Assert.True(Map.TryGetNext(0x8000001000, 0xFFFFFFF001, out _, out _));
            Assert.False(Map.TryGetNext(InternalBase + 2 * PageBytes, InternalBase + InternalSize - PageBytes, out _, out _));
        }

        [Fact]
        public void ClearEmptiesEveryPart()
        {
            GuestPageMap Map = Create();
            foreach (ulong Place in Places)
                Map.Set(Place, new GuestPage());

            Map.Clear();
            Assert.False(Map.TryGetNext(0, out _, out _));
        }
    }
}
