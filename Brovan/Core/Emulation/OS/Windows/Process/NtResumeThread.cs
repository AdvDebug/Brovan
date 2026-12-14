using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtResumeThread : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong ThreadHandle = Instance.WinHelper.GetArg(0);
            ulong PreviousSuspendCountPtr = Instance.WinHelper.GetArg(1);

            EmulatedThread TargetThread = null;
            if (HandleManager.IsCurrentThreadPseudoHandle(ThreadHandle))
                TargetThread = Instance.CurrentThread;
            else
                TargetThread = Instance.WinHelper.HandleManager.GetObjectByHandle<EmulatedThread>(ThreadHandle);

            if (TargetThread == null)
            {
                // The initial thread of a spawned process lives in the other emulator, and a process created
                // suspended is still parked there waiting for exactly this call.
                WinRemoteThread Remote = Instance.WinHelper.HandleManager.GetObjectByHandle<WinRemoteThread>(ThreadHandle);
                if (Remote == null)
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                uint Previous = Remote.Initial && Remote.Process != null && !Remote.Process.HasExited ? (uint)Remote.SuspendCount : 0u;

                if (PreviousSuspendCountPtr != 0 && !Instance.IsRegionMapped(PreviousSuspendCountPtr, 4))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                // Only the create-suspended hold is known on this side.
                if (Previous == 1)
                {
                    NTSTATUS ResumeStatus = Remote.Process.ResumeInitialThread(Remote.ThreadId);
                    if (ResumeStatus != NTSTATUS.STATUS_SUCCESS)
                        return ResumeStatus;
                }

                if (Previous > 0)
                    Remote.SuspendCount--;

                if (PreviousSuspendCountPtr != 0)
                    Instance.WinHelper.WriteUInt32(PreviousSuspendCountPtr, Previous);

                return NTSTATUS.STATUS_SUCCESS;
            }

            if (PreviousSuspendCountPtr != 0)
            {
                if (!Instance.IsRegionMapped(PreviousSuspendCountPtr, 4))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Instance._emulator.WriteMemory(PreviousSuspendCountPtr, (uint)TargetThread.SuspendCount);
            }

            using (Instance.SchedulerLock.EnterScope())
            {
                if (TargetThread.SuspendCount > 0)
                    TargetThread.SuspendCount--;

                if (TargetThread.SuspendCount == 0 && TargetThread.State == EmulatedThreadState.Suspended)
                {
                    Instance.UnfileWait(TargetThread);
                    if (TargetThread.WaitActive)
                    {
                        TargetThread.State = EmulatedThreadState.Waiting;
                        Instance.WakeSignal.Bump();
                    }
                    else
                    {
                        // Ending the slice lets the thread run before its resumer can suspend it again.
                        TargetThread.State = EmulatedThreadState.Ready;
                        Instance.YieldSliceAfterWake(TargetThread, EndSlice: true);
                    }
                }
            }

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
