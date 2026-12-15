using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class IoEventTests
    {
        private const ulong StubRip = 0x7FFA_1000_0012;
        private const uint LockSyscall = 0x56;
        private const ulong CallStack = 0x0000_00AB_CDEF_F000;
        private const ulong ApcStack = CallStack - 0x600;
        private const ulong EventHandle = 0x1A4;
        private const ulong OtherHandle = 0x1A8;

        private static WindowsThreadState ParkedInRetry(ulong Rip, uint Syscall, ulong StackPointer)
        {
            WindowsThreadState State = new WindowsThreadState();
            State.WaitResumeRIP = Rip;
            State.RetrySyscallNumber = Syscall;
            State.RetrySyscallStack = StackPointer;
            State.StartWait(WindowsWaitKind.Retry);
            return State;
        }

        [Fact]
        public void RunOfTheParkedCallTakesTheKeptEvent()
        {
            WindowsThreadState State = new WindowsThreadState();
            WinEvent Kept = new WinEvent();
            State.KeepIoEvent(true, Kept, EventHandle, StubRip, LockSyscall, CallStack);

            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken, out ulong Handle));

            Assert.Same(Kept, Taken);
            Assert.Equal(EventHandle, Handle);
            Assert.False(State.KeepsIoEvent);
        }

        [Fact]
        public void CallThatTookNoEventKeepsNone()
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, null, 0, StubRip, LockSyscall, CallStack);

            Assert.True(State.KeepsIoEvent);
            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken, out ulong Handle));
            Assert.Null(Taken);
            Assert.Equal(0ul, Handle);
        }

        [Theory]
        [InlineData(StubRip, LockSyscall + 1, CallStack)]
        [InlineData(StubRip + 0x20, LockSyscall, CallStack)]
        [InlineData(StubRip, LockSyscall, CallStack + 8)]
        [InlineData(StubRip, LockSyscall, ApcStack)]
        [InlineData(StubRip + 0x20, LockSyscall + 1, CallStack - 8)]
        [InlineData(StubRip + 0x20, LockSyscall + 1, CallStack + 0x400)]
        public void EntryOfAnotherCallDropsTheKeptEvent(ulong Rip, uint Syscall, ulong StackPointer)
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, new WinEvent(), EventHandle, StubRip, LockSyscall, CallStack);

            Assert.False(State.TryTakeIoEvent(Rip, Syscall, StackPointer, out WinEvent Taken, out ulong Handle));

            Assert.Null(Taken);
            Assert.Equal(0ul, Handle);
            Assert.False(State.KeepsIoEvent);
            Assert.False(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out _, out _));
        }

        [Fact]
        public void SecondRunOfTheParkedCallTakesNothing()
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, new WinEvent(), EventHandle, StubRip, LockSyscall, CallStack);
            State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out _, out _);

            Assert.False(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken, out _));

            Assert.Null(Taken);
        }

        [Theory]
        [InlineData(CallStack - 0x2000)]
        [InlineData(CallStack + 0x2000)]
        public void ContextSetOnTheParkedCallMovesItsKeptStack(ulong NewStack)
        {
            WindowsThreadState State = ParkedInRetry(StubRip, LockSyscall, CallStack);
            WinEvent Kept = new WinEvent();
            State.KeepIoEvent(true, Kept, EventHandle, StubRip, LockSyscall, CallStack);

            Assert.True(State.TryMoveIoEvent(NewStack));

            Assert.Equal(NewStack, State.RetrySyscallStack);
            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, NewStack, out WinEvent Taken, out ulong Handle));
            Assert.Same(Kept, Taken);
            Assert.Equal(EventHandle, Handle);
        }

        [Fact]
        public void ContextSetThatLeavesTheStackPointerKeepsTheEvent()
        {
            WindowsThreadState State = ParkedInRetry(StubRip, LockSyscall, CallStack);
            WinEvent Kept = new WinEvent();
            State.KeepIoEvent(true, Kept, EventHandle, StubRip, LockSyscall, CallStack);

            Assert.True(State.TryMoveIoEvent(State.RetrySyscallStack));

            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken, out _));
            Assert.Same(Kept, Taken);
        }

        [Fact]
        public void RunAtTheOldStackAfterAMoveTakesNothing()
        {
            WindowsThreadState State = ParkedInRetry(StubRip, LockSyscall, CallStack);
            State.KeepIoEvent(true, new WinEvent(), EventHandle, StubRip, LockSyscall, CallStack);
            State.TryMoveIoEvent(CallStack - 0x2000);

            Assert.False(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken, out _));

            Assert.Null(Taken);
            Assert.False(State.KeepsIoEvent);
        }

        [Fact]
        public void ContextSetOnAParkOfAnotherCallMovesNothing()
        {
            WindowsThreadState State = ParkedInRetry(StubRip, LockSyscall, ApcStack);
            State.KeepIoEvent(true, new WinEvent(), EventHandle, StubRip, LockSyscall, CallStack);

            Assert.False(State.TryMoveIoEvent(CallStack - 0x2000));

            Assert.Equal(ApcStack, State.RetrySyscallStack);
            Assert.True(State.KeepsIoEventOf(StubRip, LockSyscall, CallStack));
        }

        [Fact]
        public void ContextSetOutsideARetryWaitMovesNothing()
        {
            WindowsThreadState State = new WindowsThreadState();
            State.WaitResumeRIP = StubRip;
            State.RetrySyscallNumber = LockSyscall;
            State.RetrySyscallStack = CallStack;
            State.StartWait(WindowsWaitKind.Objects);
            State.KeepIoEvent(true, new WinEvent(), EventHandle, StubRip, LockSyscall, CallStack);

            Assert.False(State.TryMoveIoEvent(CallStack - 0x2000));

            Assert.True(State.KeepsIoEventOf(StubRip, LockSyscall, CallStack));
        }

        [Theory]
        [InlineData(ApcStack)]
        [InlineData(CallStack)]
        [InlineData(CallStack + 0x400)]
        public void ParkReplacesTheSlot(ulong StackPointer)
        {
            WindowsThreadState State = new WindowsThreadState();
            WinEvent Later = new WinEvent();
            State.KeepIoEvent(true, new WinEvent(), EventHandle, StubRip, LockSyscall, CallStack);

            State.KeepIoEvent(true, Later, OtherHandle, StubRip + 0x20, LockSyscall + 1, StackPointer);

            Assert.False(State.KeepsIoEventOf(StubRip, LockSyscall, CallStack));
            Assert.True(State.TryTakeIoEvent(StubRip + 0x20, LockSyscall + 1, StackPointer, out WinEvent Taken, out ulong Handle));
            Assert.Same(Later, Taken);
            Assert.Equal(OtherHandle, Handle);
        }

        [Theory]
        [InlineData(ApcStack)]
        [InlineData(CallStack)]
        [InlineData(CallStack + 0x400)]
        public void ParkOfACallWithNoEventEmptiesTheSlot(ulong StackPointer)
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, new WinEvent(), EventHandle, StubRip, LockSyscall, CallStack);

            State.KeepIoEvent(false, null, 0, StubRip + 0x20, LockSyscall + 1, StackPointer);

            Assert.False(State.KeepsIoEvent);
        }

        [Fact]
        public void DropLeavesNothingForALaterRun()
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, new WinEvent(), EventHandle, StubRip, LockSyscall, CallStack);

            State.DropIoEvent();

            Assert.False(State.KeepsIoEvent);
            Assert.False(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken, out _));
            Assert.Null(Taken);
        }

        [Fact]
        public void CallRecordsTheHandleValueOfItsEvent()
        {
            WinSysHelper.CallState Call = new WinSysHelper.CallState();
            WinEvent Given = new WinEvent();

            Call.TakeIoEvent(Given, EventHandle);

            Assert.Equal(EventHandle, Call.IoEventHandle);
            Assert.True(Call.TryGetIoEvent(EventHandle, out WinEvent Event));
            Assert.Same(Given, Event);
            Assert.True(Call.IoEventTaken);
        }

        [Fact]
        public void CallThatTookNoEventRecordsZero()
        {
            WinSysHelper.CallState Call = new WinSysHelper.CallState();

            Call.TakeIoEvent(null, 0);

            Assert.Equal(0ul, Call.IoEventHandle);
            Assert.True(Call.TryGetIoEvent(0, out WinEvent Event));
            Assert.Null(Event);
        }

        [Theory]
        [InlineData(0ul)]
        [InlineData(EventHandle)]
        public void CallThatTookNothingHasNoEventYet(ulong Passed)
        {
            WinSysHelper.CallState Call = new WinSysHelper.CallState();

            Assert.False(Call.TryGetIoEvent(Passed, out WinEvent Event));

            Assert.Null(Event);
            Assert.False(Call.IoEventTaken);
        }

        [Theory]
        [InlineData(OtherHandle)]
        [InlineData(0ul)]
        [InlineData(EventHandle | 1)]
        public void AnotherHandleValueClearsTheEventOfTheCall(ulong Passed)
        {
            WinSysHelper.CallState Call = new WinSysHelper.CallState();
            Call.TakeIoEvent(new WinEvent(), EventHandle);

            Assert.False(Call.TryGetIoEvent(Passed, out WinEvent Event));

            Assert.Null(Event);
            Assert.Null(Call.IoEvent);
            Assert.False(Call.IoEventTaken);
            Assert.Equal(0ul, Call.IoEventHandle);
        }

        [Fact]
        public void HandleValueClearsTheRecordOfACallThatTookNoEvent()
        {
            WinSysHelper.CallState Call = new WinSysHelper.CallState();
            Call.TakeIoEvent(null, 0);

            Assert.False(Call.TryGetIoEvent(EventHandle, out WinEvent Event));

            Assert.Null(Event);
            Assert.False(Call.IoEventTaken);
        }

        [Fact]
        public void DropClearsTheEventOfTheCallAndItsHandleValue()
        {
            WinSysHelper.CallState Call = new WinSysHelper.CallState();
            Call.TakeIoEvent(new WinEvent(), EventHandle);

            Call.DropIoEvent();

            Assert.Null(Call.IoEvent);
            Assert.False(Call.IoEventTaken);
            Assert.Equal(0ul, Call.IoEventHandle);
            Assert.False(Call.TryGetIoEvent(EventHandle, out _));
        }

        private static WinSysHelper.CallState RunAfterParkOf(WinSysHelper.CallState Parked)
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(Parked.IoEventTaken, Parked.IoEvent, Parked.IoEventHandle, StubRip, LockSyscall, CallStack);

            WinSysHelper.CallState Run = new WinSysHelper.CallState();
            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken, out ulong Handle));
            Run.TakeIoEvent(Taken, Handle);
            return Run;
        }

        [Fact]
        public void RunWithTheSameHandleValueGetsTheKeptEvent()
        {
            WinSysHelper.CallState Parked = new WinSysHelper.CallState();
            WinEvent Kept = new WinEvent();
            Parked.TakeIoEvent(Kept, EventHandle);

            WinSysHelper.CallState Run = RunAfterParkOf(Parked);

            Assert.True(Run.TryGetIoEvent(EventHandle, out WinEvent Event));
            Assert.Same(Kept, Event);
        }

        [Theory]
        [InlineData(OtherHandle)]
        [InlineData(0ul)]
        public void RunWithAnotherHandleValueGetsNoKeptEvent(ulong Passed)
        {
            WinSysHelper.CallState Parked = new WinSysHelper.CallState();
            Parked.TakeIoEvent(new WinEvent(), EventHandle);

            WinSysHelper.CallState Run = RunAfterParkOf(Parked);

            Assert.False(Run.TryGetIoEvent(Passed, out WinEvent Event));
            Assert.Null(Event);
            Assert.False(Run.IoEventTaken);
        }

        [Fact]
        public void RunOfACallThatTookNoEventLooksUpAHandleItIsGivenLater()
        {
            WinSysHelper.CallState Parked = new WinSysHelper.CallState();
            Parked.TakeIoEvent(null, 0);

            WinSysHelper.CallState Run = RunAfterParkOf(Parked);

            Assert.True(Run.TryGetIoEvent(0, out WinEvent Event));
            Assert.Null(Event);
            Assert.False(Run.TryGetIoEvent(EventHandle, out _));
            Assert.False(Run.IoEventTaken);
        }

        [Fact]
        public void DeviceRequestCompletesTheEventItWasGiven()
        {
            WinEvent Given = new WinEvent();
            WinEvent Other = new WinEvent();
            DeviceData Data = new DeviceData { Event = Given };

            WinPendingIo Io = new WinPendingIo(in Data, 1);
            WinSysHelper.SignalIoEvent(Io.Event, NTSTATUS.STATUS_SUCCESS);

            Assert.Same(Given, Io.Event);
            Assert.True(Given.Signaled);
            Assert.False(Other.Signaled);
        }

        [Fact]
        public void DeviceRequestWithNoEventCompletesNone()
        {
            DeviceData Data = new DeviceData();

            WinPendingIo Io = new WinPendingIo(in Data, 1);
            WinSysHelper.SignalIoEvent(Io.Event, NTSTATUS.STATUS_SUCCESS);

            Assert.Null(Io.Event);
        }

        [Fact]
        public void PendingStatusLeavesTheEventUnsignaled()
        {
            WinEvent Given = new WinEvent();

            WinSysHelper.SignalIoEvent(Given, NTSTATUS.STATUS_PENDING);

            Assert.False(Given.Signaled);
        }
    }
}
