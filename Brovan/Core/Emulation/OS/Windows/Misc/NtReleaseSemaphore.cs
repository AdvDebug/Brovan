using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtReleaseSemaphore : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance)
        {
            ulong SemaphoreHandle = Instance.WinHelper.GetArg(0);
            WinSemaphore? Semaphore = Instance.WinHelper.GetSemaphoreByHandle(SemaphoreHandle, AccessMask.SemaphoreModifyState);
            if (Semaphore == null || Semaphore.IsShared)
                return WinSyscallDomain.KernelLock;

            Instance.WinHelper.SetResolvedObject(SemaphoreHandle, Semaphore);
            return WinSyscallDomain.Scheduler;
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                ulong SemaphoreHandle = Instance.WinHelper.GetArg(0);
                int ReleaseCount = (int)Instance.WinHelper.GetArg(1);
                ulong PreviousCountPtr = Instance.WinHelper.GetArg(2);

                return HandleReleaseSemaphore(Instance, SemaphoreHandle, ReleaseCount, PreviousCountPtr);
            }


            uint SemaphoreHandle32 = (uint)Instance.WinHelper.GetArg(0);
            int ReleaseCount32 = (int)Instance.WinHelper.GetArg(1);
            uint PreviousCountPtr32 = (uint)Instance.WinHelper.GetArg(2);

            return HandleReleaseSemaphore(Instance, SemaphoreHandle32, ReleaseCount32, PreviousCountPtr32);
        }

        private static NTSTATUS HandleReleaseSemaphore(BinaryEmulator Instance, ulong SemaphoreHandle, int ReleaseCount, ulong PreviousCountPtr)
        {
            if (PreviousCountPtr != 0 && !Instance._emulator.IsRangeMapped(PreviousCountPtr, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (ReleaseCount <= 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status;
            WinSemaphore? Semaphore = Instance.WinHelper.TakeResolvedObject<WinSemaphore>(SemaphoreHandle);
            if (Semaphore == null)
            {
                Status = Instance.WinHelper.ReferenceObjectByHandle(SemaphoreHandle, AccessMask.SemaphoreModifyState, out Semaphore);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
            }

            if (Semaphore.Shared is SharedEventKey Shared)
                return SharedObjectClient.ReleaseSemaphore(Instance, Shared, ReleaseCount, PreviousCountPtr);

            using (Semaphore.EnterStateScope())
                Instance.WinHelper.KernelObjects?.Offer(SemaphoreHandle, Semaphore);
            Status = Release(Semaphore, ReleaseCount, out int PreviousCount);

            // The semaphore moved to the home after the call resolved it. The call starts again and goes there.
            if (Status == NTSTATUS.STATUS_RETRY)
                return Instance.WinHelper.TryRetrySyscallAfterSlice(0) ? NTSTATUS.STATUS_PENDING : NTSTATUS.STATUS_UNSUCCESSFUL;

            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // NT ignores a fault on this write once the count has changed.
            if (PreviousCountPtr != 0)
                Instance._emulator.WriteMemory(PreviousCountPtr, PreviousCount);

            WakeWaiters(Instance, Semaphore, PreviousCount);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS Release(WinSemaphore Semaphore, int ReleaseCount, out int PreviousCount)
        {
            using RankedLock.Scope StateScope = Semaphore.EnterStateScope();
            PreviousCount = 0;
            if (Semaphore.IsShared)
                return NTSTATUS.STATUS_RETRY;

            return Semaphore.TryRelease(ReleaseCount, out PreviousCount) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_SEMAPHORE_LIMIT_EXCEEDED;
        }

        internal static void WakeWaiters(BinaryEmulator Instance, WinSemaphore Semaphore, int PreviousCount)
        {
            if (PreviousCount == 0 && !Semaphore.IsLent && Semaphore.CurrentCount > 0 && Instance.WakeWaitersForObject(Semaphore))
                Instance.LimitSliceAfterWake();
        }
    }
}
