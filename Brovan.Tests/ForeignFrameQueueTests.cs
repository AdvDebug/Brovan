using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class ForeignFrameQueueTests
    {
        private static (int Block, long Serial) Start(ForeignFrameQueue Queue)
            => Queue.TryStart(out int Block, out long Serial) ? (Block, Serial) : (-1, 0);

        [Fact]
        public void OnlyOneFrameIsUnderWay()
        {
            ForeignFrameQueue Queue = new();
            Assert.Equal((-1, 0), Start(Queue));

            int First = Queue.Take(1);
            Assert.Equal((First, 1), Start(Queue));
            Assert.True(Queue.IsFlying);

            int Second = Queue.Take(2);
            Assert.NotEqual(First, Second);
            Assert.Equal((-1, 0), Start(Queue));

            Assert.Equal(First, Queue.End(1, OnScreen: true));
            Assert.False(Queue.IsFlying);
            Assert.Equal((Second, 2), Start(Queue));
        }

        [Fact]
        public void ANewerFrameTakesTheBlockOfTheWaitingOne()
        {
            ForeignFrameQueue Queue = new();
            Queue.Take(1);
            Start(Queue);
            int Waiting = Queue.Take(2);
            Assert.Equal(Waiting, Queue.Take(3));
            Queue.End(1, OnScreen: true);
            Assert.Equal((Waiting, 3), Start(Queue));
        }

        // The other process still reads the block on the screen while the next frame comes.
        [Fact]
        public void TheBlockOnTheScreenIsNotWritten()
        {
            ForeignFrameQueue Queue = new();
            int Shown = -1;
            for (long Serial = 1; Serial < 50; Serial += 2)
            {
                int Flying = Queue.Take(Serial);
                Assert.NotEqual(Shown, Flying);
                Assert.Equal((Flying, Serial), Start(Queue));

                int Waiting = Queue.Take(Serial + 1);
                Assert.NotEqual(Shown, Waiting);
                Assert.NotEqual(Flying, Waiting);
                Assert.Equal(Flying, Queue.End(Serial, OnScreen: true));
                Assert.Equal((Waiting, Serial + 1), Start(Queue));
                Assert.Equal(Waiting, Queue.End(Serial + 1, OnScreen: true));
                Shown = Waiting;
            }
        }

        [Fact]
        public void ARefusedFrameLeavesTheShownOne()
        {
            ForeignFrameQueue Queue = new();
            int Shown = Queue.Take(1);
            Start(Queue);
            Queue.End(1, OnScreen: true);

            Queue.Take(2);
            Start(Queue);
            Assert.NotEqual(Shown, Queue.End(2, OnScreen: false));
            Assert.NotEqual(Shown, Queue.Take(3));
        }

        [Fact]
        public void AnAnswerForAnotherFrameEndsNothing()
        {
            ForeignFrameQueue Queue = new();
            Assert.Equal(-1, Queue.End(1, OnScreen: true));
            int Block = Queue.Take(7);
            Start(Queue);
            Assert.Equal(-1, Queue.End(6, OnScreen: true));
            Assert.True(Queue.IsFlying);
            Assert.Equal(Block, Queue.End(7, OnScreen: true));
            Assert.Equal(-1, Queue.End(7, OnScreen: true));
        }
    }
}
