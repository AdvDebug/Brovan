using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;
using Win32kTimer = Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper.Win32kTimer;

namespace Brovan.Tests
{
    public sealed partial class MessagePumpTests
    {
        private static bool IsCandidate(WinWindow Window) => Window.Dirty && Window.Visible && !Window.Destroyed;

        private static int CountCandidates(List<WinWindow> Windows)
        {
            int Count = 0;
            foreach (WinWindow Window in Windows)
            {
                if (IsCandidate(Window))
                    Count++;
            }

            return Count;
        }

        private static WinWindow Counted(WinWindow.PaintCandidateCount Counter, WinWindow Window)
        {
            Window.CountPaintCandidateIn(Counter);
            return Window;
        }

        [Fact]
        public void NewWindowIsDirtyButNoPaintCandidate()
        {
            WinWindow.PaintCandidateCount Counter = new();
            WinWindow Window = Counted(Counter, new WinWindow());

            Assert.True(Window.Dirty);
            Assert.False(Window.Visible);
            Assert.False(Window.Destroyed);
            Assert.Equal(0, Counter.Count);
        }

        [Fact]
        public void RegistrationCountsAVisibleWindow()
        {
            WinWindow.PaintCandidateCount Counter = new();
            WinWindow Shown = new WinWindow { Hwnd = 0x10010, Visible = true };
            Assert.Equal(0, Counter.Count);
            Counted(Counter, Shown);
            Assert.Equal(1, Counter.Count);
            Assert.True(Counter.Any);

            Shown.CountPaintCandidateIn(Counter);
            Assert.Equal(1, Counter.Count);

            WinWindow Clean = Counted(Counter, new WinWindow { Hwnd = 0x10012, Visible = true, Dirty = false });
            WinWindow Gone = Counted(Counter, new WinWindow { Hwnd = 0x10014, Visible = true, Destroyed = true });
            Assert.Equal(1, Counter.Count);

            Shown.Destroyed = true;
            Assert.Equal(0, Counter.Count);
            Assert.False(IsCandidate(Clean) || IsCandidate(Gone));
        }

        [Fact]
        public void EachEmulatorCountsItsOwnWindows()
        {
            WinWindow.PaintCandidateCount First = new();
            WinWindow.PaintCandidateCount Second = new();
            WinWindow A = Counted(First, new WinWindow { Visible = true });
            Counted(Second, new WinWindow { Visible = true });
            Counted(Second, new WinWindow { Visible = true });

            Assert.Equal(1, First.Count);
            Assert.Equal(2, Second.Count);

            A.Dirty = false;
            Assert.False(First.Any);
            Assert.Equal(2, Second.Count);
        }

        [Fact]
        public void RepeatedWritesCountOnce()
        {
            WinWindow.PaintCandidateCount Counter = new();
            WinWindow Window = Counted(Counter, new WinWindow { Visible = true });

            Window.Dirty = true;
            Window.Visible = true;
            Window.Destroyed = false;
            Assert.Equal(1, Counter.Count);

            Window.Dirty = false;
            Window.Dirty = false;
            Assert.Equal(0, Counter.Count);

            Window.Visible = false;
            Window.Dirty = true;
            Assert.Equal(0, Counter.Count);

            Window.Visible = true;
            Assert.Equal(1, Counter.Count);

            Window.Destroyed = true;
            Window.Dirty = false;
            Window.Dirty = true;
            Window.Visible = false;
            Window.Visible = true;
            Assert.Equal(0, Counter.Count);
        }

        [Theory]
        [InlineData(1, 1)]
        [InlineData(2, 3)]
        [InlineData(3, 200)]
        [InlineData(4, 200)]
        public void CountFollowsEveryTransition(int Seed, int WindowCount)
        {
            Random Rng = new Random(Seed);
            WinWindow.PaintCandidateCount Counter = new();
            List<WinWindow> Windows = new List<WinWindow>();

            for (int i = 0; i < WindowCount; i++)
            {
                Windows.Add(Counted(Counter, new WinWindow { Hwnd = 0x10000ul + (ulong)i * 2, Visible = Rng.Next(2) == 0 }));
                Assert.Equal(CountCandidates(Windows), Counter.Count);
            }

            for (int Step = 0; Step < 20000; Step++)
            {
                WinWindow Window = Windows[Rng.Next(Windows.Count)];
                bool Value = Rng.Next(2) == 0;

                switch (Rng.Next(8))
                {
                    case 0:
                    case 1:
                    case 2:
                        Window.Dirty = Value;
                        Assert.Equal(Value, Window.Dirty);
                        break;
                    case 3:
                    case 4:
                        Window.Visible = Value;
                        Assert.Equal(Value, Window.Visible);
                        break;
                    case 5:
                        Window.Destroyed = Value;
                        Assert.Equal(Value, Window.Destroyed);
                        break;
                    case 6:
                        Window.Dirty = !Window.Dirty;
                        break;
                    default:
                        Window.Destroyed = true;
                        Windows[Windows.IndexOf(Window)] = Counted(Counter, new WinWindow { Hwnd = Window.Hwnd, Visible = Value });
                        break;
                }

                int Expected = CountCandidates(Windows);
                Assert.Equal(Expected, Counter.Count);
                Assert.Equal(Expected != 0, Counter.Any);
            }

            foreach (WinWindow Window in Windows)
                Window.Destroyed = true;

            Assert.Equal(0, Counter.Count);
        }

        private static void TwoPassDropTimersOfGoneWindows(List<Win32kTimer> Timers, Dictionary<ulong, WinWindow> Windows)
        {
            for (int i = Timers.Count - 1; i >= 0; i--)
            {
                ulong Hwnd = Timers[i].Hwnd;
                if (Hwnd != 0 && TwoPassGetWindow(Windows, Hwnd) == null)
                    Timers.RemoveAt(i);
            }
        }

        private static WinWindow TwoPassGetWindow(Dictionary<ulong, WinWindow> Windows, ulong Hwnd)
        {
            if (Hwnd == 0)
                return null;

            return Windows.TryGetValue(Hwnd, out WinWindow Window) ? Window : null;
        }

        private static bool TwoPassOwnedByThread(Dictionary<ulong, WinWindow> Windows, ulong Hwnd, uint ThreadId)
        {
            if (Hwnd == 0 || ThreadId == 0)
                return true;

            WinWindow Window = TwoPassGetWindow(Windows, Hwnd);
            return Window == null || Win32kHelper.OwnedByThread(Window, ThreadId);
        }

        private static bool TwoPassTimerOwnedByThread(Dictionary<ulong, WinWindow> Windows, Win32kTimer Timer, uint ThreadId)
        {
            return Timer.Hwnd != 0
                ? TwoPassOwnedByThread(Windows, Timer.Hwnd, ThreadId)
                : ThreadId == 0 || Timer.ThreadId == 0 || Timer.ThreadId == ThreadId;
        }

        private static Win32kTimer TwoPassFindDueTimer(List<Win32kTimer> Timers, Dictionary<ulong, WinWindow> Windows, ulong HwndFilter, uint ThreadId, long Now)
        {
            TwoPassDropTimersOfGoneWindows(Timers, Windows);
            Win32kTimer Earliest = null;

            foreach (Win32kTimer Timer in Timers)
            {
                if (HwndFilter != 0 && Timer.Hwnd != HwndFilter)
                    continue;

                if (!TwoPassTimerOwnedByThread(Windows, Timer, ThreadId))
                    continue;

                if (Timer.Due > Now)
                    continue;

                if (Earliest == null || Timer.Due < Earliest.Due)
                    Earliest = Timer;
            }

            return Earliest;
        }

        private static long TwoPassGetNextTimerDue(List<Win32kTimer> Timers, Dictionary<ulong, WinWindow> Windows, ulong HwndFilter, uint ThreadId)
        {
            TwoPassDropTimersOfGoneWindows(Timers, Windows);

            long Earliest = -1;
            foreach (Win32kTimer Timer in Timers)
            {
                if (HwndFilter != 0 && Timer.Hwnd != HwndFilter)
                    continue;

                if (!TwoPassTimerOwnedByThread(Windows, Timer, ThreadId))
                    continue;

                if (Earliest == -1 || Timer.Due < Earliest)
                    Earliest = Timer.Due;
            }

            return Earliest;
        }

        [Fact]
        public void TimerScansOnAnEmptyList()
        {
            List<Win32kTimer> Timers = new List<Win32kTimer>();
            Dictionary<ulong, WinWindow> Windows = new Dictionary<ulong, WinWindow>();

            Assert.Null(Win32kHelper.FindDueTimer(Timers, Windows, 0, 0, 100));
            Assert.Equal(-1, Win32kHelper.GetNextTimerDue(Timers, Windows, 0, 0));
        }

        [Fact]
        public void TimerOfAGoneWindowIsDroppedAndEarliestDueWins()
        {
            Dictionary<ulong, WinWindow> Windows = new Dictionary<ulong, WinWindow>
            {
                [0x20] = new WinWindow { Hwnd = 0x20, OwnerThreadId = 7 },
            };
            Win32kTimer Gone = new Win32kTimer { Hwnd = 0x30, Id = 1, Due = 1 };
            Win32kTimer Late = new Win32kTimer { Hwnd = 0x20, Id = 2, Due = 50 };
            Win32kTimer First = new Win32kTimer { Hwnd = 0, Id = 3, Due = 40, ThreadId = 7 };
            Win32kTimer Tie = new Win32kTimer { Hwnd = 0x20, Id = 4, Due = 40 };
            Win32kTimer Future = new Win32kTimer { Hwnd = 0x20, Id = 5, Due = 500 };
            List<Win32kTimer> Timers = new List<Win32kTimer> { Gone, Late, First, Tie, Future };

            Assert.Same(First, Win32kHelper.FindDueTimer(Timers, Windows, 0, 7, 100));
            Assert.Equal(new[] { Late, First, Tie, Future }, Timers);
            Assert.Same(Tie, Win32kHelper.FindDueTimer(Timers, Windows, 0x20, 7, 100));
            Assert.Null(Win32kHelper.FindDueTimer(Timers, Windows, 0, 8, 100));
            Assert.Null(Win32kHelper.FindDueTimer(Timers, Windows, 0, 7, 39));
            Assert.Equal(40, Win32kHelper.GetNextTimerDue(Timers, Windows, 0, 7));
            Assert.Equal(-1, Win32kHelper.GetNextTimerDue(Timers, Windows, 0, 8));
        }

        [Theory]
        [InlineData(11, 0)]
        [InlineData(12, 1)]
        [InlineData(13, 3)]
        [InlineData(14, 5)]
        [InlineData(15, 50)]
        [InlineData(16, 200)]
        public void TimerScansMatchTheTwoPassScans(int Seed, int TimerCount)
        {
            Random Rng = new Random(Seed);

            for (int Round = 0; Round < 400; Round++)
            {
                Dictionary<ulong, WinWindow> Windows = new Dictionary<ulong, WinWindow>();
                int WindowCount = Rng.Next(0, 12);
                for (int i = 0; i < WindowCount; i++)
                {
                    ulong Hwnd = 0x10000ul + (ulong)Rng.Next(16) * 2;
                    Windows[Hwnd] = Rng.Next(12) == 0 ? null : new WinWindow { Hwnd = Hwnd, OwnerThreadId = (uint)Rng.Next(0, 4) };
                }

                List<Win32kTimer> Shape = new List<Win32kTimer>();
                for (int i = 0; i < TimerCount; i++)
                {
                    Shape.Add(new Win32kTimer
                    {
                        Hwnd = Rng.Next(3) == 0 ? 0 : 0x10000ul + (ulong)Rng.Next(16) * 2,
                        Id = (ulong)i,
                        Due = Rng.Next(4) == 0 ? -1 : Rng.Next(0, 40),
                        ThreadId = (uint)Rng.Next(0, 4),
                    });
                }

                ulong HwndFilter = Rng.Next(3) == 0 ? 0x10000ul + (ulong)Rng.Next(16) * 2 : 0;
                uint ThreadId = (uint)Rng.Next(0, 4);
                long Now = Rng.Next(-2, 45);

                List<Win32kTimer> Reference = new List<Win32kTimer>(Shape);
                List<Win32kTimer> OnePass = new List<Win32kTimer>(Shape);
                Assert.Same(TwoPassFindDueTimer(Reference, Windows, HwndFilter, ThreadId, Now), Win32kHelper.FindDueTimer(OnePass, Windows, HwndFilter, ThreadId, Now));
                Assert.Equal(Reference, OnePass);

                Reference = new List<Win32kTimer>(Shape);
                OnePass = new List<Win32kTimer>(Shape);
                Assert.Equal(TwoPassGetNextTimerDue(Reference, Windows, HwndFilter, ThreadId), Win32kHelper.GetNextTimerDue(OnePass, Windows, HwndFilter, ThreadId));
                Assert.Equal(Reference, OnePass);
            }
        }

        // DrainHostEvents returns early when HasPending is false.
        [Fact]
        public void HasPendingCoversEverythingADrainTakes()
        {
            HostEventQueue.Reset();
            HostEventQueue.RawMouseWanted = true;
            try
            {
                Assert.False(HostEventQueue.HasPending);

                HostEventQueue.Enqueue(0x0100, 0x41, 0);
                HostEventQueue.Enqueue(0x0101, 0x41, 0, 0x10010);
                Assert.True(HostEventQueue.HasPending);
                Assert.True(HostEventQueue.TryDequeue(out _));
                Assert.True(HostEventQueue.HasPending);
                Assert.True(HostEventQueue.TryDequeue(out _));
                Assert.False(HostEventQueue.HasPending);
                Assert.False(HostEventQueue.TryDequeue(out _));

                HostEventQueue.EnqueuePointer(0x0200, 0, HostEventQueue.MakeLParam(3, 4), 0x10010, 10, 20);
                Assert.True(HostEventQueue.HasPending);
                Assert.True(HostEventQueue.TryDequeue(out _));
                Assert.False(HostEventQueue.HasPending);

                HostEventQueue.EnqueueScreenPointer(0x0200, 0, 30, 40);
                Assert.True(HostEventQueue.HasPending);
                Assert.True(HostEventQueue.TryDequeue(out _));
                Assert.False(HostEventQueue.HasPending);

                HostEventQueue.EnqueueRawMouseMotion(2, -3);
                Assert.True(HostEventQueue.HasPending);
                Assert.True(HostEventQueue.TryDequeue(out _));
                Assert.False(HostEventQueue.HasPending);

                HostEventQueue.MarkRepaint();
                Assert.True(HostEventQueue.HasPending);
                Assert.True(HostEventQueue.ConsumeRepaint());
                Assert.False(HostEventQueue.HasPending);
                Assert.False(HostEventQueue.ConsumeRepaint());

                HostEventQueue.MarkRepaint(0x10010);
                HostEventQueue.MarkRepaint(0x10012);
                Assert.True(HostEventQueue.HasPending);
                Assert.True(HostEventQueue.TryTakeRepaint(out _));
                Assert.True(HostEventQueue.HasPending);
                Assert.True(HostEventQueue.TryTakeRepaint(out _));
                Assert.False(HostEventQueue.HasPending);
                Assert.False(HostEventQueue.TryTakeRepaint(out _));

                HostEventQueue.MarkDpiChanged(144);
                Assert.True(HostEventQueue.HasPending);
                Assert.Equal(144u, HostEventQueue.ConsumeDpiChange());
                Assert.False(HostEventQueue.HasPending);
                Assert.Equal(0u, HostEventQueue.ConsumeDpiChange());
            }
            finally
            {
                HostEventQueue.RawMouseWanted = false;
                HostEventQueue.Reset();
            }
        }
    }
}
