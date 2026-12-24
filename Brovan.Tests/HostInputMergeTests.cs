using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed partial class MessagePumpTests
    {
        private const uint MouseMove = 0x0200;
        private const uint ButtonDown = 0x0201;
        private const uint Move = 0x0003;
        private const ulong HostWindow = 0x10010;

        private static void ReportMouse(int X, ulong Window = HostWindow)
        {
            HostEventQueue.EnqueueRawMouseMotion(1, 2);
            HostEventQueue.EnqueuePointer(MouseMove, 0, HostEventQueue.MakeLParam(X, 7), Window, 0, 0);
        }

        private static List<HostEventQueue.HostEvent> TakeHostEvents()
        {
            List<HostEventQueue.HostEvent> Taken = new();
            while (HostEventQueue.TryDequeue(out HostEventQueue.HostEvent Event))
                Taken.Add(Event);
            return Taken;
        }

        private static void WithHostQueue(bool RawMouse, Action Body)
        {
            HostEventQueue.Reset();
            HostEventQueue.RawMouseWanted = RawMouse;
            try
            {
                Body();
            }
            finally
            {
                HostEventQueue.RawMouseWanted = false;
                HostEventQueue.Reset();
            }
        }

        private const uint KeyDown = 0x0100;
        private const uint ButtonUp = 0x0202;
        private const uint Wheel = 0x020A;
        private const uint WheelAcross = 0x020E;

        private static Win32kMessage Input(uint Message, Win32kInputMerge Merge = Win32kInputMerge.Hardware, short Delta = 0)
            => new Win32kMessage(HostWindow, Message, (ulong)(ushort)Delta << 16, 0, 0, 0, 0, IsInput: true, Merge: Merge);

        private static Win32kMessageQueue Queued(params Win32kMessage[] Messages)
        {
            Win32kMessageQueue Queue = new();
            foreach (Win32kMessage Message in Messages)
                Queue.Enqueue(Message);
            return Queue;
        }

        private static int Earlier(Win32kMessageQueue Queue, uint Message, out short Delta, Win32kInputMerge Merge = Win32kInputMerge.Hardware, short Turn = 0)
        {
            ulong WParam = (ulong)(ushort)Turn << 16;
            int Index = Win32kHelper.FindInputToMerge(null, Queue, HostWindow, Message, Merge, ref WParam);
            Delta = (short)(WParam >> 16);
            return Index;
        }

        [Fact]
        public void AMoveMergesBehindKeysWheelTurnsAndPosts()
        {
            Win32kMessage Post = new Win32kMessage(HostWindow, 0x0400, 0, 0, 0, 0, 0);
            Win32kMessage Raw = new Win32kMessage(HostWindow, 0x00FF, 0, 0, 0, 0, 0);
            Assert.Equal(1, Earlier(Queued(Post, Input(MouseMove), Input(KeyDown), Input(Wheel), Raw, Post), MouseMove, out _));
            Assert.Equal(-1, Earlier(Queued(Post, Input(KeyDown)), MouseMove, out _));
        }

        [Theory]
        [InlineData(ButtonDown)]
        [InlineData(ButtonUp)]
        public void AMoveNeverMergesAcrossAButton(uint Button)
        {
            Assert.Equal(-1, Earlier(Queued(Input(MouseMove), Input(Button)), MouseMove, out _));
            Assert.Equal(2, Earlier(Queued(Input(MouseMove), Input(Button), Input(MouseMove)), MouseMove, out _));
        }

        [Fact]
        public void InputOfTwoSourcesStaysApart()
        {
            Assert.Equal(-1, Earlier(Queued(Input(MouseMove)), MouseMove, out _, Win32kInputMerge.Injected));
            Assert.Equal(-1, Earlier(Queued(Input(MouseMove)), MouseMove, out _, Win32kInputMerge.Never));
        }

        // A read that asks a window for its hit leaves the move in the queue without a source.
        [Fact]
        public void AMoveUnderAHitTestStays()
        {
            Assert.Equal(-1, Earlier(Queued(Input(MouseMove, Win32kInputMerge.Never)), MouseMove, out _));
        }

        [Fact]
        public void WheelTurnsAddUpOnlySideBySide()
        {
            Assert.Equal(0, Earlier(Queued(Input(Wheel, Delta: 120)), Wheel, out short Sum, Turn: -360));
            Assert.Equal(-240, Sum);
            Assert.Equal(-1, Earlier(Queued(Input(Wheel, Delta: 120), Input(KeyDown)), Wheel, out _, Turn: 120));
            Assert.Equal(-1, Earlier(Queued(Input(Wheel, Delta: 120)), WheelAcross, out _, Turn: 120));
            Assert.Equal(-1, Earlier(Queued(Input(Wheel, Delta: -32760)), Wheel, out short Kept, Turn: -8));
            Assert.Equal(-8, Kept);
        }

        [Fact]
        public void TheMessageQueueKeepsItsOrder()
        {
            Win32kMessageQueue Queue = new();
            List<uint> Expected = new();
            Random Choice = new Random(7);
            for (uint Next = 1; Next < 4000; Next++)
            {
                int Index = Expected.Count == 0 ? 0 : Choice.Next(Expected.Count);
                switch (Expected.Count == 0 ? 0 : Choice.Next(Next < 2000 ? 6 : 3))
                {
                    case 1:
                        Assert.Equal(Expected[0], Queue.Dequeue().Time);
                        Expected.RemoveAt(0);
                        break;

                    case 2:
                        Queue.RemoveAt(Index);
                        Expected.RemoveAt(Index);
                        break;

                    case 3:
                        Queue.Replace(Index, new Win32kMessage(HostWindow, MouseMove, 0, 0, Next, 0, 0, IsInput: (Next & 1) != 0));
                        Expected[Index] = Next;
                        break;

                    default:
                        Queue.Enqueue(new Win32kMessage(HostWindow, MouseMove, 0, 0, Next, 0, 0, IsInput: (Next & 1) != 0));
                        Expected.Add(Next);
                        break;
                }

                Assert.Equal(Expected.Count, Queue.Count);
                Assert.Equal(Expected.Count(Time => (Time & 1) != 0), Queue.InputCount);
            }

            List<uint> Read = new();
            foreach (Win32kMessage Message in Queue)
                Read.Add(Message.Time);
            Assert.Equal(Expected, Read);
        }

        [Fact]
        public void HostMovesMergeAcrossRawMotion() => WithHostQueue(true, () =>
        {
            for (int X = 0; X < 100; X++)
                ReportMouse(X);

            List<HostEventQueue.HostEvent> Events = TakeHostEvents();
            Assert.Equal(new[] { HostEventQueue.RawMouseMotion, MouseMove }, Events.Select(Event => Event.Message));
            Assert.Equal((100ul, 200ul), (Events[0].WParam, Events[0].LParam));
            Assert.Equal(HostEventQueue.MakeLParam(99, 7), Events[1].LParam);
        });

        [Fact]
        public void AButtonEndsARunOfHostMoves() => WithHostQueue(true, () =>
        {
            ReportMouse(1);
            ReportMouse(2);
            HostEventQueue.EnqueuePointer(ButtonDown, 1, 0, HostWindow, 0, 0);
            ReportMouse(3);
            ReportMouse(4);

            Assert.Equal(new[] { HostEventQueue.RawMouseMotion, MouseMove, ButtonDown, HostEventQueue.RawMouseMotion, MouseMove },
                TakeHostEvents().Select(Event => Event.Message));
        });

        [Fact]
        public void HostMovesOfTwoWindowsStayApart() => WithHostQueue(true, () =>
        {
            ReportMouse(1);
            ReportMouse(2, HostWindow + 2);
            ReportMouse(3);

            Assert.Equal(new[] { HostWindow, HostWindow + 2, HostWindow }, TakeHostEvents().Where(Event => Event.Message == MouseMove).Select(Event => Event.Window));
        });

        [Fact]
        public void HostWindowMovesMergeAcrossRawMotion() => WithHostQueue(true, () =>
        {
            for (int X = 0; X < 10; X++)
            {
                HostEventQueue.EnqueueRawMouseMotion(1, 0);
                HostEventQueue.Enqueue(Move, 0, (ulong)X, HostWindow);
            }

            HostEventQueue.HostEvent Last = Assert.Single(TakeHostEvents(), Event => Event.Message == Move);
            Assert.Equal(9ul, Last.LParam);
            Assert.False(HostEventQueue.IsGeometryPending(HostWindow, 0, 0));
        });

        [Fact]
        public void RawMotionThatNobodyAskedForIsLeftOut() => WithHostQueue(false, () =>
        {
            ReportMouse(1);
            ReportMouse(2);

            Assert.Equal(HostEventQueue.MakeLParam(2, 7), Assert.Single(TakeHostEvents()).LParam);
        });
    }
}
