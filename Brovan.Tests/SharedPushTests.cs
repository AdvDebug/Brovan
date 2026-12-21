using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SharedPushTests
    {
        [Fact]
        public void ARefusedHandleGoesWhenItsRedeemWasTheOnlyOne()
        {
            SharedPush.Arrival Arriving = new SharedPush.Arrival();
            Arriving.Sent();

            Assert.True(Arriving.Answered(0x40, false, out IReadOnlyList<ulong> Unheld));
            Assert.Equal(new ulong[] { 0x40 }, Unheld);
        }

        [Fact]
        public void ARefusedHandleStaysWhenALaterRedeemGivesTheHold()
        {
            SharedPush.Arrival Arriving = new SharedPush.Arrival();
            Arriving.Sent();
            Arriving.Sent();

            Assert.False(Arriving.Answered(0x40, false, out IReadOnlyList<ulong> Unheld));
            Assert.Empty(Unheld);
            Assert.True(Arriving.Answered(0x44, true, out Unheld));
            Assert.Empty(Unheld);
        }

        [Fact]
        public void ARefusedHandleStaysWhenAnEarlierRedeemGaveTheHold()
        {
            SharedPush.Arrival Arriving = new SharedPush.Arrival();
            Arriving.Sent();
            Arriving.Sent();

            Assert.False(Arriving.Answered(0x40, true, out _));
            Assert.True(Arriving.Answered(0x44, false, out IReadOnlyList<ulong> Unheld));
            Assert.Empty(Unheld);
        }

        [Fact]
        public void EveryRefusedHandleGoesOnceTheLastRedeemAnsweredAndNoneGaveAHold()
        {
            SharedPush.Arrival Arriving = new SharedPush.Arrival();
            Arriving.Sent();
            Arriving.Sent();
            Arriving.Sent();

            Assert.False(Arriving.Answered(0x40, false, out _));
            Assert.False(Arriving.Answered(0x44, false, out IReadOnlyList<ulong> Unheld));
            Assert.Empty(Unheld);
            Assert.True(Arriving.Answered(0x48, false, out Unheld));
            Assert.Equal(new ulong[] { 0x40, 0x44, 0x48 }, Unheld);
        }
    }
}
