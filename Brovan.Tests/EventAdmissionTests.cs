using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class EventAdmissionTests
    {
        [Fact]
        public void ANewEventHasNoLocalUser()
        {
            Assert.False(new WinEvent().EverUsedLocally);
        }

        [Fact]
        public void ASetOrAResetAloneDoesNotCount()
        {
            WinEvent Event = new WinEvent();
            Event.SetState(true);
            Event.SetState(false);
            Event.Signaled = true;

            Assert.False(Event.EverUsedLocally);
        }

        [Fact]
        public void TheMarkStaysThroughSetAndReset()
        {
            WinEvent Event = new WinEvent();
            Event.MarkUsedLocally();
            Event.SetState(true);
            Event.SetState(false);
            Event.MarkUsedLocally();

            Assert.True(Event.EverUsedLocally);
        }

        [Fact]
        public void AWaitSetMarksEveryEventInIt()
        {
            WinEvent First = new WinEvent();
            WinEvent Second = new WinEvent { EventType = 1 };
            WinEvent Outside = new WinEvent();
            WinSemaphore Other = new WinSemaphore();
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(First, First);
            State.AddWaitObject(Other, Other);
            State.AddWaitObject(null, null);
            State.AddWaitObject(Second, Second);

            State.MarkWaitEventsUsedLocally();

            Assert.True(First.EverUsedLocally);
            Assert.True(Second.EverUsedLocally);
            Assert.False(Outside.EverUsedLocally);
        }

        [Fact]
        public void AClearedWaitSetMarksNothing()
        {
            WinEvent Event = new WinEvent();
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(Event, Event);
            State.ClearWaitObjects();

            State.MarkWaitEventsUsedLocally();

            Assert.False(Event.EverUsedLocally);
        }
    }
}
