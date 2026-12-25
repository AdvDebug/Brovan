using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserMsgWaitForMultipleObjectsEx : IWinSyscall
    {
        private const uint INFINITE = 0xFFFFFFFF;
        private const uint WaitFailed = 0xFFFFFFFF;
        private const uint MWMO_WAITALL = 0x0001;
        private const uint MWMO_ALERTABLE = 0x0002;
        private const uint MaximumWaitObjects = 64;

        private static bool TryGetSatisfiedIndex(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State, bool WaitAll, uint WakeMask, bool MessageReady,
            out NTSTATUS WaitStatus)
        {
            WaitStatus = NTSTATUS.STATUS_SUCCESS;
            if (WaitAll)
            {
                using RankedLock.Scope SchedulerScope = Instance.SchedulerLock.EnterScope();
                if (!Instance.AreWaitObjectsSignaled(Thread, State) || !MessageReady)
                    return false;

                WaitStatus = Instance.TakeAllWaitObjects(Thread, State);
                return true;
            }

            if (Instance.TryTakeAnyWaitObject(Thread, State, out _, out WaitStatus))
                return true;

            if (MessageReady || Win32kQueuePort.TryEndMsgWait(Instance, Thread, State, WakeMask))
            {
                WaitStatus = (NTSTATUS)(uint)State.WaitObjectCount;
                return true;
            }

            return false;
        }

        private static NTSTATUS ContinueWait(BinaryEmulator Instance, EmulatedThread Thread, uint WakeMask)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            bool MessageReady = Win32kHelper.HasQueuedInputEvent(Instance, WakeMask, Thread.ThreadId);
            if (TryGetSatisfiedIndex(Instance, Thread, State, Thread.WaitAll, WakeMask, MessageReady, out NTSTATUS WaitStatus))
            {
                Instance.WinHelper.ClearWaitState(Thread);
                return WaitStatus;
            }

            if (Instance.IsEmulatedDeadlineExpired(State.MsgWaitTimeout))
            {
                Instance.WinHelper.ClearWaitState(Thread);
                return NTSTATUS.STATUS_TIMEOUT;
            }

            Thread.WaitDeadline = Win32kHelper.GetMsgWaitDeadline(Instance, Thread.ThreadId, WakeMask, State.MsgWaitTimeout);

            return Instance.WinHelper.ContinueParked(Thread);
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            uint Count = (uint)Instance.WinHelper.GetArg(0);
            ulong HandlesPtr = Instance.WinHelper.GetArg(1);
            uint MillisecondsTimeout = (uint)Instance.WinHelper.GetArg(2);
            uint Flags = (uint)Instance.WinHelper.GetArg(4);
            uint WakeMask = (ushort)Instance.WinHelper.GetArg(3) | (Flags << 16 & QueueLook.CountsSeen);

            EmulatedThread Thread = Instance.CurrentThread;
            if (Thread == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);

            if (State.WaitCompleted)
            {
                NTSTATUS Status = State.WaitStatus;
                State.WaitCompleted = false;
                State.WaitStatus = NTSTATUS.STATUS_SUCCESS;
                return Status;
            }

            if (Thread.WaitActive)
                return State.WaitKind == WindowsWaitKind.MessageObjects ? ContinueWait(Instance, Thread, State.MsgWaitMask) : Instance.WinHelper.ContinueParked(Thread);

            if (Win32kQueuePort.TryCollectFirst(Instance, Thread))
                return NTSTATUS.STATUS_PENDING;

            if (Count >= MaximumWaitObjects)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Count > 0 && HandlesPtr == 0)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong HandleSize = (ulong)Instance.WinHelper.PointerSize;

            if (Count > 0 && !Instance.IsRegionMapped(HandlesPtr, Count * HandleSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            bool WaitAll = (Flags & MWMO_WAITALL) != 0;
            bool Alertable = (Flags & MWMO_ALERTABLE) != 0;

            State.ClearWaitObjects();
            for (int i = 0; i < Count; i++)
            {
                IHandleObject Object = Instance.WinHelper.HandleManager.GetObjectByHandle(Instance.WinHelper.ReadPointer(HandlesPtr + (ulong)i * HandleSize));
                if (Object == null)
                {
                    State.ClearWaitObjects();

                    // NT: a ready message wins over a bad handle.
                    if (!WaitAll && Win32kHelper.HasQueuedInputEvent(Instance, WakeMask, Thread.ThreadId))
                        return (NTSTATUS)Count;

                    Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_HANDLE);
                    return (NTSTATUS)WaitFailed;
                }

                Instance.AddWaitObject(State, Object);
            }

            bool HasShared = SharedObjectClient.CountShared(State) != 0;
            if (HasShared ? WaitAll : !State.TryMarkWaitObjectsUsedLocally())
            {
                State.ClearWaitObjects();
                Instance.TriggerEventMessage("[-] NtUserMsgWaitForMultipleObjectsEx: a wait for a message and all of a set with a shared object is not supported.", LogFlags.Issues);
                Instance.SetLastWinError(Win32kHelper.ERROR_NOT_SUPPORTED);
                return (NTSTATUS)WaitFailed;
            }

            if (SharedObjectClient.TryCollectFirst(Instance, Thread, State))
                return NTSTATUS.STATUS_PENDING;

            // win32k returns a message that is ready at the call before it looks at an APC or at the objects, except WAITALL with handles.
            bool MessageReady = Win32kHelper.HasQueuedInputEvent(Instance, WakeMask, Thread.ThreadId);
            if (MessageReady && (!WaitAll || Count == 0))
            {
                State.ClearWaitObjects();
                return (NTSTATUS)Count;
            }

            if (HasShared)
            {
                if (Win32kQueuePort.TryEndMsgWait(Instance, Thread, State, WakeMask))
                {
                    State.ClearWaitObjects();
                    return (NTSTATUS)Count;
                }

                const long UnitsPerMillisecond = 10000;
                long? Timeout = MillisecondsTimeout == INFINITE ? null : -(MillisecondsTimeout * UnitsPerMillisecond);
                return Instance.WaitForObjects(Thread, State, WaitAll: false, Alertable, Timeout, WakeMask);
            }

            if (Instance.WinHelper.TryEndWaitWithUserApc(Thread, Alertable))
            {
                State.ClearWaitObjects();
                return NTSTATUS.STATUS_USER_APC;
            }

            if (TryGetSatisfiedIndex(Instance, Thread, State, WaitAll, WakeMask, MessageReady, out NTSTATUS ImmediateStatus))
            {
                State.ClearWaitObjects();
                return ImmediateStatus;
            }

            long Deadline = MillisecondsTimeout == INFINITE ? -1 : Instance.CreateEmulatedDeadlineMilliseconds(MillisecondsTimeout);
            if (Deadline == Instance.EmulatedTickCount64)
            {
                State.ClearWaitObjects();
                return NTSTATUS.STATUS_TIMEOUT;
            }

            long WaitDeadline = Win32kHelper.GetMsgWaitDeadline(Instance, Thread.ThreadId, WakeMask, Deadline);
            State.MsgWaitMask = WakeMask;
            State.MsgWaitTimeout = Deadline;
            return Instance.WinHelper.ParkUntil(Thread, WaitDeadline, Alertable, WindowsWaitKind.MessageObjects, WaitAll);
        }
    }
}
