using System;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtWaitForAlertByThreadId : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Scheduler;

        private static NTSTATUS ContinueWait(BinaryEmulator Instance, EmulatedThread Thread)
        {
            if (Thread == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.WaitKind != WindowsWaitKind.Alert)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            if (BinaryEmulator.IsDeadlineExpired(Thread.WaitDeadline100ns, Instance.ElapsedPerformanceCounts))
            {
                Instance.WinHelper.ClearWaitState(Thread);
                return NTSTATUS.STATUS_TIMEOUT;
            }

            if (State.AlertByThreadIdPending)
            {
                State.AlertByThreadIdPending = false;
                Instance.WinHelper.ClearWaitState(Thread);
                return NTSTATUS.STATUS_ALERTED;
            }

            return Instance.WinHelper.ContinueParked(Thread);
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Address = Instance.WinHelper.GetArg(0);
            ulong TimeoutPtr = Instance.WinHelper.GetArg(1);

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
                return ContinueWait(Instance, Thread);

            if (!Instance.WinHelper.TryReadTimeout(TimeoutPtr, out long? CapturedTimeout))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (State.AlertByThreadIdPending)
            {
                State.AlertByThreadIdPending = false;
                return NTSTATUS.STATUS_ALERTED;
            }

            long Deadline = Instance.WinHelper.Deadline100ns(CapturedTimeout);
            if (BinaryEmulator.IsDeadlineExpired(Deadline, Instance.ElapsedPerformanceCounts))
            {
                Instance._emulator.StopEmulation();
                return NTSTATUS.STATUS_TIMEOUT;
            }

            State.AlertByThreadIdAddress = Address;
            return Instance.WinHelper.ParkUntil100ns(Thread, Deadline, false, WindowsWaitKind.Alert);
        }
    }
}
