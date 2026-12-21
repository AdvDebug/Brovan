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
            Assert.True(Event.TryMarkUsedLocally());
            Event.SetState(true);
            Event.SetState(false);
            Assert.True(Event.TryMarkUsedLocally());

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

            Assert.True(State.TryMarkWaitObjectsUsedLocally());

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

            Assert.True(State.TryMarkWaitObjectsUsedLocally());

            Assert.False(Event.EverUsedLocally);
        }

        [Fact]
        public void ASharedEventRefusesTheMark()
        {
            WinEvent Event = new WinEvent();
            Assert.True(Event.TryShare(new SharedEventKey(3, 7, 1), out _));

            Assert.False(Event.TryMarkUsedLocally());
            Assert.False(Event.EverUsedLocally);
            Assert.True(Event.IsShared);
        }

        [Fact]
        public void AnEventUsedLocallyIsNotShared()
        {
            WinEvent Event = new WinEvent();
            Event.SetState(true);
            Assert.True(Event.TryMarkUsedLocally());

            Assert.False(Event.TryShare(new SharedEventKey(3, 7, 1), out bool WasSignaled));
            Assert.True(WasSignaled);
            Assert.False(Event.IsShared);
            Assert.True(Event.IsSignaledFor(null, null));
        }

        [Fact]
        public void AnEventIsSharedOnce()
        {
            WinEvent Event = new WinEvent();
            SharedEventKey First = new SharedEventKey(3, 7, 1);
            Assert.True(Event.TryShare(First, out _));

            Assert.False(Event.TryShare(new SharedEventKey(4, 9, 1), out _));
            Assert.Same(First, Event.Shared);
        }

        [Fact]
        public void SharingGivesTheStateToTheRecord()
        {
            WinEvent Event = new WinEvent { EventType = 1 };
            Event.SetState(true);

            Assert.True(Event.TryShare(new SharedEventKey(3, 7, 1), out bool WasSignaled));

            Assert.True(WasSignaled);
            Assert.False(Event.IsSignaledFor(null, null));
            Assert.False(Event.TryAcquireFor(null, null, out _));
        }

        [Fact]
        public void AWaitSetWithASharedEventIsNotDecidedHere()
        {
            WinEvent Local = new WinEvent();
            WinEvent Shared = new WinEvent();
            Assert.True(Shared.TryShare(new SharedEventKey(3, 7, 1), out _));
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(Shared, Shared);

            Assert.True(State.HasObjectCheckedUnderKernelLock());
            Assert.False(State.TryMarkWaitObjectsUsedLocally());

            State.ClearWaitObjects();
            State.AddWaitObject(Local, Local);
            Assert.False(State.HasObjectCheckedUnderKernelLock());
        }

        [Fact]
        public void ASharedEventCountsAsASharedWaitObject()
        {
            WinEvent Local = new WinEvent();
            WinEvent Shared = new WinEvent();
            Assert.True(Shared.TryShare(new SharedEventKey(3, 7, 1), out _));
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(Local, Local);
            State.AddWaitObject(Shared, Shared);

            Assert.Equal(1, SharedObjectClient.CountShared(State));
            Assert.False(SharedObjectClient.TryGetRecord(Local, out _));
            Assert.True(SharedObjectClient.TryGetRecord(Shared, out SharedElement Record));
            Assert.Equal(new SharedElement(SharedObjectKind.Event, 3, 7), Record);
        }
    }
}
