using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateTimer : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong TimerHandlePtr = Instance.WinHelper.GetArg(0);
            ulong DesiredAccess = (uint)Instance.WinHelper.GetArg(1);
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(2);
            ulong TimerType = (uint)Instance.WinHelper.GetArg(3);

            return HandleCreateTimer(Instance, TimerHandlePtr, DesiredAccess, ObjectAttributesPtr, TimerType);
        }

        private static NTSTATUS HandleCreateTimer(BinaryEmulator Instance, ulong TimerHandlePtr, ulong DesiredAccess, ulong ObjectAttributesPtr, ulong TimerType)
        {
            if (!Instance.IsRegionMapped(TimerHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (TimerType > (ulong)TIMER_TYPE.SynchronizationTimer)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.ReadCreateObjectName(ObjectAttributesPtr, out string Name, out uint Attributes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!Instance.WinHelper.TryLookupNameForCreate(Name, Attributes, out WinTimer? Existing, out Status))
                return Status;

            AccessMask Permissions = (AccessMask)(uint)DesiredAccess;
            ObjectHandleFlags Flags = WinSysHelper.NewHandleFlagsOf(Attributes);
            WinHandle Handle = Existing != null
                ? Instance.WinHelper.OpenObjectHandle(Existing, Permissions, Flags)
                : Instance.WinHelper.CreateTimerHandle(Name, (TIMER_TYPE)TimerType, Permissions, Flags);

            return Instance.WinHelper.PublishNewHandle(TimerHandlePtr, Handle.Handle, Status);
        }
    }

    internal static class NtTimerHelpers
    {
        public const long IntervalsPerMillisecond = 10000;

        public static NTSTATUS SetTimer2(BinaryEmulator Instance, WinIRTimer Timer, long? DueTime, long Period, ReadOnlySpan<byte> Parameters)
        {
            if (Period != 0 && (Timer.Attributes & WinIRTimer.IRTimerAttribute) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Parameters.IsEmpty && (BinaryPrimitives.ReadUInt32LittleEndian(Parameters) != 0 || BinaryPrimitives.ReadInt64LittleEndian(Parameters.Slice(8)) < -1))
                return NTSTATUS.STATUS_INVALID_PARAMETER_3;

            if (DueTime is not long Due)
            {
                CancelTimer(Instance, Timer);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Period != 0 && Period < NtQueryTimerResolution.FinestResolution)
                Period = NtQueryTimerResolution.FinestResolution;

            ArmTimer(Instance, Timer, Due, Period, out _);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A timer that came due before the cancel keeps its signal, as on NT.
        public static void CancelTimer(BinaryEmulator Instance, WinTimer Timer)
        {
            using RankedLock.Scope StateScope = Timer.EnterStateScope();
            Instance.RefreshTimer(Timer);
            Timer.Active = false;
            ClearTimerApc(Instance, Timer);
            Instance.InvalidateWindowsTimerDue();
        }

        public static void SetTimerApc(BinaryEmulator Instance, WinTimer Timer, ulong ApcRoutine, ulong ApcContext)
        {
            using RankedLock.Scope StateScope = Timer.EnterStateScope();
            ClearTimerApc(Instance, Timer);
            if (ApcRoutine == 0)
                return;

            Timer.ApcThread = Instance.CurrentThread;
            Timer.ApcRoutine = ApcRoutine;
            Timer.ApcContext = ApcContext;
            ListTimer(Instance, Timer);
        }

        private static void ListTimer(BinaryEmulator Instance, WinTimer Timer)
        {
            if (Timer.Listed)
                return;

            Timer.Listed = true;
            Instance.WinHelper.ArmedTimers.Add(Timer);
        }

        public static void CloseLastTimerHandle(BinaryEmulator Instance, WinTimer Timer)
        {
            Timer.HandlesClosed = true;
            Instance.InvalidateWindowsTimerDue();
        }

        public static void ClearTimerApc(BinaryEmulator Instance, WinTimer Timer)
        {
            if (Timer.ApcThread == null)
                return;

            using RankedLock.Scope SchedulerScope = Instance.SchedulerLock.EnterScope();
            if (Timer.QueuedApc != null)
                WinEmulatedThread.GetState(Timer.ApcThread).PendingUserApcs.Remove(Timer.QueuedApc);

            Timer.ApcThread = null;
            Timer.ApcRoutine = 0;
            Timer.ApcContext = 0;
            Timer.QueuedApc = null;
        }

        public static void RundownTimers(BinaryEmulator Instance, EmulatedThread Thread)
        {
            List<WinTimer> Timers = Instance.WinHelper.ArmedTimers;
            for (int i = Timers.Count - 1; i >= 0; i--)
            {
                if (Timers[i].ApcThread == Thread)
                    CancelTimer(Instance, Timers[i]);
            }
        }

        public static void ArmTimer(BinaryEmulator Instance, WinTimer Timer, long DueTime, long Period100ns, out bool WasSignaled)
        {
            using RankedLock.Scope StateScope = Timer.EnterStateScope();
            WasSignaled = Timer.Signaled;
            Timer.Signaled = false;
            Timer.Active = true;
            ListTimer(Instance, Timer);
            Timer.Due100ns = Timer is WinIRTimer { HasHighResolution: true }
                ? Instance.WinHelper.Deadline100ns(DueTime, NtQueryTimerResolution.FinestResolution) : Instance.WinHelper.Deadline100ns(DueTime);
            Timer.Period100ns = Period100ns;
            Instance.InvalidateWindowsTimerDue();

            if (Timer.Due100ns <= Instance.ElapsedPerformanceCounts)
            {
                Timer.Signaled = true;
                Instance.QueueTimerApc(Timer);
                if (Timer.Period100ns == 0)
                    Timer.Active = false;
                else
                    Timer.Due100ns = BinaryEmulator.AddInterval(Instance.ElapsedPerformanceCounts, Period100ns);

                if (Instance.WakeWaitersForObject(Timer) || Instance.HasWaiters(Timer))
                    Instance.LimitSliceAfterWake();
            }
        }

        public static NTSTATUS WritePreviousState(BinaryEmulator Instance, ulong PreviousStatePtr, bool WasSignaled)
        {
            if (PreviousStatePtr == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if (!Instance.IsRegionMapped(PreviousStatePtr, 1))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance._emulator.WriteMemoryByte(PreviousStatePtr, (byte)(WasSignaled ? 1 : 0), 1))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
