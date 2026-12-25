using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class MutexAdmissionTests
    {
        private static WinMutex Owned(uint Thread, int Recursion)
        {
            WinMutex Mutex = new WinMutex { Signaled = false, OwnerThreadId = Thread, RecursionCount = Recursion };
            return Mutex;
        }

        [Fact]
        public void AWaitThatEndedLetsAMutexMove()
        {
            WinMutex Mutex = new WinMutex { Signaled = true };
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(Mutex, Mutex);
            Assert.True(State.TryMarkWaitObjectsUsedLocally());
            Assert.True(State.NamesWaitObject(Mutex));
            State.ClearWaitObjects();

            Assert.False(State.NamesWaitObject(Mutex));
            Assert.True(Mutex.TryMove(null, 0, 0, false));
        }

        [Fact]
        public void AMutexOfAWaitThatCannotStartAgainDoesNotMove()
        {
            WinMutex Mutex = Owned(7, 1);
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(Mutex, Mutex);
            Assert.True(State.TryMarkWaitObjectsUsedLocally(KeepsLocal: true));

            Assert.False(Mutex.TryMove(null, 7, 1, false));
            Assert.False(Mutex.IsMoved);
        }

        [Fact]
        public void AMutexMovesOnlyInTheStateItWasReadIn()
        {
            WinMutex Mutex = Owned(7, 2);
            Mutex.ReadState(out uint Owner, out int Recursion, out bool WasAbandoned);
            Assert.Equal((7u, 2, false), (Owner, Recursion, WasAbandoned));

            Mutex.RecursionCount = 1;
            Assert.False(Mutex.TryMove(null, Owner, Recursion, WasAbandoned));
            Assert.False(Mutex.TryMove(null, 8, 1, false));
            Assert.False(Mutex.TryMove(null, 7, 1, true));
            Assert.True(Mutex.TryMove(null, 7, 1, false));
            Assert.True(Mutex.IsMoved);
        }

        [Fact]
        public void AMutexMovesOnce()
        {
            WinMutex Mutex = new WinMutex { Signaled = true };
            Assert.True(Mutex.TryMove(null, 0, 0, false));
            Assert.False(Mutex.TryMove(null, 0, 0, false));
        }

        [Fact]
        public void AMovedMutexIsNeverTakenHere()
        {
            WinMutex Mutex = new WinMutex { Signaled = true };
            Assert.True(Mutex.IsSignaledFor(null, null));
            Assert.True(Mutex.TryMove(null, 0, 0, false));

            Assert.False(Mutex.IsSignaledFor(null, null));
            Assert.False(Mutex.TryAcquireFor(null, null, out _));
            Assert.False(Mutex.TryKeepLocal());
        }

        [Fact]
        public void AWaitSetWithAMovedMutexIsNotDecidedHere()
        {
            WinMutex Moved = new WinMutex { Signaled = true };
            WinMutex Local = new WinMutex { Signaled = true };
            Assert.True(Moved.TryMove(null, 0, 0, false));
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(Local, Local);
            State.AddWaitObject(Moved, Moved);

            Assert.False(State.TryMarkWaitObjectsUsedLocally());
        }

        [Fact]
        public void AWaitSetThatIsNotDecidedHereMarksNothing()
        {
            WinEvent Event = new WinEvent();
            WinMutex Local = new WinMutex { Signaled = true };
            WinMutex Moved = new WinMutex { Signaled = true };
            Assert.True(Moved.TryMove(null, 0, 0, false));
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(Event, Event);
            State.AddWaitObject(Local, Local);
            State.AddWaitObject(Moved, Moved);

            Assert.False(State.TryMarkWaitObjectsUsedLocally());

            Assert.False(Event.EverUsedLocally);
        }

        [Fact]
        public void AProxyInAWaitSetIsLeftToTheHome()
        {
            WinSharedMutex Proxy = new WinSharedMutex { Name = "Mutant_1", RecordId = 3, RecordGeneration = 7, TableEpoch = 1 };
            WindowsThreadState State = new WindowsThreadState();
            State.AddWaitObject(Proxy, Proxy);

            Assert.True(State.HasObjectCheckedUnderKernelLock());
            Assert.False(State.TryMarkWaitObjectsUsedLocally());
            Assert.True(State.TryMarkWaitObjectsUsedLocally(Shared: 1));
            Assert.True(SharedObjectClient.TryGetKey(Proxy, out SharedEventKey Key));
            Assert.True(Key.Names(new SharedEventKey(3, 7, 1)));

            Proxy.Stale = true;
            Assert.False(SharedObjectClient.TryGetKey(Proxy, out _));
        }
    }
}
