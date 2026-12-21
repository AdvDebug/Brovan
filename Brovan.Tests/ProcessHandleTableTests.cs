using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class ProcessHandleTableTests
    {
        private static readonly uint[] Table = { 0x48, 0x100, 0x40, 0x7C, 0x44, 0x200, 0x60, 0x4C, 0x180, 0x54 };

        private static uint[] Lowest(int Room)
        {
            uint[] Kept = new uint[Room];
            int Count = 0;
            foreach (uint Value in Table)
                HandleManager.KeepLowest(Kept, ref Count, Value);

            Array.Sort(Kept, 0, Count);
            return Kept.AsSpan(0, Count).ToArray();
        }

        [Theory]
        [InlineData(1)]
        [InlineData(3)]
        [InlineData(7)]
        public void ShortRoomKeepsTheLowestValues(int Room)
        {
            uint[] Expected = (uint[])Table.Clone();
            Array.Sort(Expected);

            Assert.Equal(Expected.AsSpan(0, Room).ToArray(), Lowest(Room));
        }

        [Fact]
        public void RoomForMoreKeepsEveryValue()
        {
            uint[] Expected = (uint[])Table.Clone();
            Array.Sort(Expected);

            Assert.Equal(Expected, Lowest(Table.Length + 4));
        }

        [Fact]
        public void NoRoomKeepsNothing()
        {
            Assert.Empty(Lowest(0));
        }
    }
}
