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
        public void AMemberThatTookTheTimeOfAnotherWakesWhenItEnds()
        {
            // It looked 900 ms after the check of the other one, and its own round ends 900 ms after it is due.
            Assert.False(GuestSession.IsCheckDue(50_900, 50_000, false, out long Next));
            Assert.Equal(51_000, GuestSession.WakeForCheck(50_900 + Second, Next, 50_900));

            // A check that missed the lock is due already, and must not make the watcher spin.
            Assert.Equal(51_900, GuestSession.WakeForCheck(51_900, 50_900, 50_900));
            Assert.Equal(51_900, GuestSession.WakeForCheck(51_900, 0, 50_900));
        }

        [Theory]
        [InlineData(0)]
        [InlineData(1)]
        [InlineData(3)]
        [InlineData(GuestSession.SlotCount)]
        public void AWalkOfTheLanesTakesEachSenderOnce(int Slots)
        {
            HashSet<int> Every = new HashSet<int>(Enumerable.Range(0, Slots)) { GuestSessionMailbox.SharedLane };
            for (int First = 0; First <= Slots; First++)
            {
                List<int> Seen = new List<int>();
                for (int Step = 0; Step <= Slots; Step++)
                    Seen.Add(GuestSessionMailbox.SenderAt(First + Step, Slots));

                Assert.Equal(Every.Count, Seen.Count);
                Assert.True(Every.SetEquals(Seen));
            }
        }

        [Fact]
        public void TheLaneOfANewMemberComesWithTheNextView()
        {
            const int NewSlot = 5;
            Assert.DoesNotContain(NewSlot, Enumerable.Range(0, 3).Select(static Step => GuestSessionMailbox.SenderAt(Step, 2)));
            Assert.Contains(NewSlot, Enumerable.Range(0, NewSlot + 2).Select(static Step => GuestSessionMailbox.SenderAt(Step, NewSlot + 1)));
        }

        [Fact]
        public void ACheckThatSomebodyAskedForAlwaysRuns()
        {
            Assert.True(GuestSession.IsCheckDue(50_010, 50_000, true, out long Next));
            Assert.Equal(50_010 + Second, Next);
        }
    }
}
