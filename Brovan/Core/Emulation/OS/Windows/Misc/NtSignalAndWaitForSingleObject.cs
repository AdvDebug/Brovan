using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtSignalAndWaitForSingleObject : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            EmulatedThread Thread = Instance.CurrentThread;
            if (Thread == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.WaitCompleted)
            {
                NTSTATUS WaitStatus = State.WaitStatus;
                State.WaitCompleted = false;
                State.WaitStatus = NTSTATUS.STATUS_SUCCESS;
                return WaitStatus;
            }

            if (Thread.WaitActive)
                return Instance.ContinueObjectWait(Thread, State);

            ulong SignalHandle = Instance.WinHelper.GetArg(0);
            ulong WaitHandle = Instance.WinHelper.GetArg(1);
            bool Alertable = (byte)Instance.WinHelper.GetArg(2) != 0;
            if (!Instance.WinHelper.TryReadTimeout(Instance.WinHelper.GetArg(3), out long? Timeout))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(SignalHandle, AccessMask.None, out IHandleObject Target, out AccessMask Granted);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = Instance.WinHelper.ReferenceObjectByHandle(WaitHandle, AccessMask.Synchronize, out IHandleObject Awaited);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            State.ClearWaitObjects();
            Instance.AddWaitObject(State, Awaited);

            // Can start the call again, so nothing may be signalled before it.
            if (SharedObjectClient.TryCollectFirst(Instance, Thread, State))
                return NTSTATUS.STATUS_PENDING;

            Status = Signal(Instance, Target, Granted);
            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                State.ClearWaitObjects();
                if (Status == NTSTATUS.STATUS_RETRY)
                    return Instance.WinHelper.TryRetrySyscallAfterSlice(0) ? NTSTATUS.STATUS_PENDING : NTSTATUS.STATUS_UNSUCCESSFUL;
                return Status;
            }

            return Instance.WaitForObjects(Thread, State, WaitAll: true, Alertable, Timeout);
        }

        private static NTSTATUS Signal(BinaryEmulator Instance, IHandleObject Target, AccessMask Granted)
        {
            switch (Target)
            {
                case WinEvent Event:
                    if ((Granted & AccessMask.EventModifyState) == 0)
                        return NTSTATUS.STATUS_ACCESS_DENIED;

                    Event.SetState(true);
                    if (Instance.WakeWaitersForObject(Event))
                        Instance.LimitSliceAfterWake();
                    return NTSTATUS.STATUS_SUCCESS;

                case WinSharedMutex:
                case WinSemaphore { IsShared: true }:
                    if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                        Instance.TriggerEventMessage("[-] NtSignalAndWaitForSingleObject cannot signal a mutex or a semaphore that processes share.", LogFlags.Issues);
                    return NTSTATUS.STATUS_NOT_SUPPORTED;

                case WinMutex Mutex:
                    return NtReleaseMutant.Release(Mutex, (uint)Instance.CurrentThreadId, out _);

                case WinSemaphore Semaphore:
                    if ((Granted & AccessMask.SemaphoreModifyState) == 0)
                        return NTSTATUS.STATUS_ACCESS_DENIED;

                    NTSTATUS Status = NtReleaseSemaphore.Release(Semaphore, 1, out int PreviousCount);
                    if (Status == NTSTATUS.STATUS_SUCCESS)
                        NtReleaseSemaphore.WakeWaiters(Instance, Semaphore, PreviousCount);
                    return Status;

                default:
                    return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
            }
        }
    }
}
