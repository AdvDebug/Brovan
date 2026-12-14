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
            State.KeepIoEvent(true, Kept, StubRip, LockSyscall, CallStack);

            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken));

            Assert.Same(Kept, Taken);
            Assert.False(State.KeepsIoEvent);
        }

        [Fact]
        public void CallThatTookNoEventKeepsNone()
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, null, StubRip, LockSyscall, CallStack);

            Assert.True(State.KeepsIoEvent);
            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken));
            Assert.Null(Taken);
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
            State.KeepIoEvent(true, new WinEvent(), StubRip, LockSyscall, CallStack);

            Assert.False(State.TryTakeIoEvent(Rip, Syscall, StackPointer, out WinEvent Taken));

            Assert.Null(Taken);
            Assert.False(State.KeepsIoEvent);
            Assert.False(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out _));
        }

        [Fact]
        public void SecondRunOfTheParkedCallTakesNothing()
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, new WinEvent(), StubRip, LockSyscall, CallStack);
            State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out _);

            Assert.False(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken));

            Assert.Null(Taken);
        }

        [Theory]
        [InlineData(CallStack - 0x2000)]
        [InlineData(CallStack + 0x2000)]
        public void ContextSetOnTheParkedCallMovesItsKeptStack(ulong NewStack)
        {
            WindowsThreadState State = ParkedInRetry(StubRip, LockSyscall, CallStack);
            WinEvent Kept = new WinEvent();
            State.KeepIoEvent(true, Kept, StubRip, LockSyscall, CallStack);

            Assert.True(State.TryMoveIoEvent(NewStack));

            Assert.Equal(NewStack, State.RetrySyscallStack);
            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, NewStack, out WinEvent Taken));
            Assert.Same(Kept, Taken);
        }

        [Fact]
        public void ContextSetThatLeavesTheStackPointerKeepsTheEvent()
        {
            WindowsThreadState State = ParkedInRetry(StubRip, LockSyscall, CallStack);
            WinEvent Kept = new WinEvent();
            State.KeepIoEvent(true, Kept, StubRip, LockSyscall, CallStack);

            Assert.True(State.TryMoveIoEvent(State.RetrySyscallStack));

            Assert.True(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken));
            Assert.Same(Kept, Taken);
        }

        [Fact]
        public void RunAtTheOldStackAfterAMoveTakesNothing()
        {
            WindowsThreadState State = ParkedInRetry(StubRip, LockSyscall, CallStack);
            State.KeepIoEvent(true, new WinEvent(), StubRip, LockSyscall, CallStack);
            State.TryMoveIoEvent(CallStack - 0x2000);

            Assert.False(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken));

            Assert.Null(Taken);
            Assert.False(State.KeepsIoEvent);
        }

        [Fact]
        public void ContextSetOnAParkOfAnotherCallMovesNothing()
        {
            WindowsThreadState State = ParkedInRetry(StubRip, LockSyscall, ApcStack);
            State.KeepIoEvent(true, new WinEvent(), StubRip, LockSyscall, CallStack);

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
            State.KeepIoEvent(true, new WinEvent(), StubRip, LockSyscall, CallStack);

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
            State.KeepIoEvent(true, new WinEvent(), StubRip, LockSyscall, CallStack);

            State.KeepIoEvent(true, Later, StubRip + 0x20, LockSyscall + 1, StackPointer);

            Assert.False(State.KeepsIoEventOf(StubRip, LockSyscall, CallStack));
            Assert.True(State.TryTakeIoEvent(StubRip + 0x20, LockSyscall + 1, StackPointer, out WinEvent Taken));
            Assert.Same(Later, Taken);
        }

        [Theory]
        [InlineData(ApcStack)]
        [InlineData(CallStack)]
        [InlineData(CallStack + 0x400)]
        public void ParkOfACallWithNoEventEmptiesTheSlot(ulong StackPointer)
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, new WinEvent(), StubRip, LockSyscall, CallStack);

            State.KeepIoEvent(false, null, StubRip + 0x20, LockSyscall + 1, StackPointer);

            Assert.False(State.KeepsIoEvent);
        }

        [Fact]
        public void DropLeavesNothingForALaterRun()
        {
            WindowsThreadState State = new WindowsThreadState();
            State.KeepIoEvent(true, new WinEvent(), StubRip, LockSyscall, CallStack);

            State.DropIoEvent();

            Assert.False(State.KeepsIoEvent);
            Assert.False(State.TryTakeIoEvent(StubRip, LockSyscall, CallStack, out WinEvent Taken));
            Assert.Null(Taken);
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
