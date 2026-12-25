using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Settings;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SessionSlotsTests
    {
        private const long Second = SessionPump.BackstopMilliseconds;

        [Fact]
        public void EachSlotHasABitOfItsOwn()
        {
            ulong All = 0;
            for (int Slot = 0; Slot < GuestSession.SlotCount; Slot++)
            {
                ulong Bit = GuestSession.MaskOf(Slot);
                Assert.Equal(0UL, All & Bit);
                All |= Bit;
            }

            Assert.Equal(GuestSession.SlotCount, System.Numerics.BitOperations.PopCount(All));
            Assert.True(MemoryBudget.SessionProcesses <= GuestSession.SlotCount);
        }

        [Fact]
        public void OneOfTwoMembersThatAreDueChecksTheOthers()
        {
            Assert.True(GuestSession.IsCheckDue(50_000, 48_900, false, out long First));
            Assert.Equal(50_000 + Second, First);

            // The second member finds the time of the first one, and is due when the first check is a second old.
            Assert.False(GuestSession.IsCheckDue(50_010, 50_000, false, out long Next));
            Assert.Equal(50_000 + Second, Next);
            Assert.True(GuestSession.IsCheckDue(Next, 50_000, false, out _));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(50_001)]
        [InlineData(long.MaxValue)]
        [InlineData(-1)]
        public void ATimeThatNoCheckCanHaveWrittenCountsAsNone(long Last)
        {
            Assert.True(GuestSession.IsCheckDue(50_000, Last, false, out long Next));
            Assert.Equal(50_000 + Second, Next);
        }

        [Fact]
        public void ACheckThatSomebodyAskedForAlwaysRuns()
        {
            Assert.True(GuestSession.IsCheckDue(50_010, 50_000, true, out long Next));
            Assert.Equal(50_010 + Second, Next);
        }
    }
}
