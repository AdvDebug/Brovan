using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SessionWindowTests
    {
        private static SessionWindow HeldBy(ulong Holder) => new SessionWindow(Holder, 1, 0, 1000, 7, 0x10040);

        [Fact]
        public void AWindowIsGoneOnlyWhenItsProcessIsProvenGone()
        {
            Assert.False(default(SessionWindow).IsGone);
            Assert.False(HeldBy(GuestSession.OwnHolder).IsGone);

            // The process ID of this one with another start time.
            Assert.True(HeldBy(GuestSession.OwnHolder ^ 1UL << 40).IsGone);

            // A user cannot read the system process of a Windows host. Where it can be read or is not there, the holder is gone.
            const ulong System = 1UL << 32 | 4;
            Assert.Equal(GuestSession.IsHolderGone(System), HeldBy(System).IsGone);
        }
    }
}
