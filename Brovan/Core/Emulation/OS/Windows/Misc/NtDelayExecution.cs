using System;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtDelayExecution : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Self;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            bool Alertable = (byte)Instance.WinHelper.GetArg(0) != 0;
            ulong DelayIntervalPtr = Instance.WinHelper.GetArg(1);
            EmulatedThread Thread = Instance.CurrentThread;

            if (Thread == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            if (WinEmulatedThread.GetState(Thread).WaitCompleted)
            {
                NTSTATUS Status = WinEmulatedThread.GetState(Thread).WaitStatus;
                WinEmulatedThread.GetState(Thread).WaitCompleted = false;
                WinEmulatedThread.GetState(Thread).WaitStatus = NTSTATUS.STATUS_SUCCESS;
                return Status;
            }

            if (Thread.WaitActive)
                return Instance.WinHelper.ContinueParked(Thread);

            // NT only requires 4-byte alignment for the interval.
            if ((DelayIntervalPtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            if (!Instance.IsAccessible(DelayIntervalPtr, sizeof(long), false) || !Instance.WinHelper.TryReadUInt64(DelayIntervalPtr, out ulong CapturedInterval))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            long Interval = unchecked((long)CapturedInterval);
            long Deadline = Instance.WinHelper.Deadline100ns(Interval);

            using RankedLock.Scope SchedulerScope = Instance.SchedulerLock.EnterScope();
            if (Instance.WinHelper.TryEndWaitWithUserApc(Thread, Alertable))
                return NTSTATUS.STATUS_USER_APC;

            if (Interval >= 0 && Deadline <= Instance.ElapsedPerformanceCounts)
            {
                // NT returns the yield's status for a zero interval (KeDelayExecutionThread).
                NTSTATUS Status = NtYieldExecution.Yield(Instance, Thread);
                return Interval == 0 ? Status : NTSTATUS.STATUS_SUCCESS;
            }

            if (Instance.WinHelper.HasPendingConnectReplies && Instance.KernelLockCovered)
                AlpcMessaging.DeliverConnectReplies(Instance, Thread.ThreadId);

            return Instance.WinHelper.ParkUntil100ns(Thread, Deadline, Alertable, WindowsWaitKind.Timeout);
        }
    }
}
