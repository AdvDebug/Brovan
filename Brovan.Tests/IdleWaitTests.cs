using System;
using System.Threading;
using Brovan.Core.Emulation;
using Xunit;

namespace Brovan.Tests
{
    public sealed class IdleWaitTests
    {
        [Theory]
        [InlineData(100L, 100L, HostWorkDelay.Due)]
        [InlineData(99L, 100L, HostWorkDelay.Due)]
        [InlineData(-1L, 0L, HostWorkDelay.Due)]
        [InlineData(long.MinValue, 100L, HostWorkDelay.Due)]
        [InlineData(101L, 100L, 1)]
        [InlineData(long.MaxValue, 100L, HostWorkDelay.Quiet)]
        [InlineData(long.MaxValue, 0L, HostWorkDelay.Quiet)]
        public void ADueTimeBecomesTheRestOfIt(long DueAt, long Now, int Expected) => Assert.Equal(Expected, HostWorkDelay.Until(DueAt, Now));

        [Fact]
        public void AnnouncedWorkIsDueOncePerBump()
        {
            WakeSignal Wake = new();
            AnnouncedWork Work = new("test");
            Assert.Equal(HostWorkDelay.Due, Work.DelayMs(Wake));

            Work.BeginTry(Wake);
            Assert.InRange(Work.DelayMs(Wake), 1, AnnouncedWork.RetryMilliseconds);

            Wake.Bump();
            Assert.Equal(HostWorkDelay.Due, Work.DelayMs(Wake));
        }

        [Fact]
        public void ABumpDuringATryMakesTheWorkDueAgain()
        {
            WakeSignal Wake = new();
            AnnouncedWork Work = new("test");
            Wake.Bump();
            Work.BeginTry(Wake);
            Wake.BumpForTick();
            Assert.Equal(HostWorkDelay.Due, Work.DelayMs(Wake));
        }

        [Fact]
        public void ALostBumpCostsOneRetryInterval()
        {
            WakeSignal Wake = new();
            AnnouncedWork Work = new("test");
            Work.BeginTry(Wake);
            Assert.True(SpinWait.SpinUntil(() => Work.DelayMs(Wake) == HostWorkDelay.Due, 10 * AnnouncedWork.RetryMilliseconds));
        }

        [Fact]
        public void WorkThatOneTryDidNotFinishIsDueAtOnce()
        {
            WakeSignal Wake = new();
            AnnouncedWork Work = new("test");
            Work.BeginTry(Wake);
            Work.TryAgain();
            Assert.Equal(HostWorkDelay.Due, Work.DelayMs(Wake));
        }
    }
}
