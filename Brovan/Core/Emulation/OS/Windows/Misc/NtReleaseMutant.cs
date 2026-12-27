using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtReleaseMutant : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance)
        {
            ulong MutantHandle = Instance.WinHelper.GetArg(0);
            WinMutex? Mutex = LookUpMutant(Instance, MutantHandle);
            if (Mutex == null || Mutex is WinSharedMutex)
                return WinSyscallDomain.KernelLock;

            Instance.WinHelper.SetResolvedObject(MutantHandle, Mutex);
            return WinSyscallDomain.Scheduler;
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                ulong MutantHandle = Instance.WinHelper.GetArg(0);
                ulong PreviousCountPtr = Instance.WinHelper.GetArg(1);

                return HandleReleaseMutant(Instance, MutantHandle, PreviousCountPtr);
            }


            uint MutantHandle32 = (uint)Instance.WinHelper.GetArg(0);
            uint PreviousCountPtr32 = (uint)Instance.WinHelper.GetArg(1);

            return HandleReleaseMutant(Instance, MutantHandle32, PreviousCountPtr32);
        }

        private static WinMutex? LookUpMutant(BinaryEmulator Instance, ulong MutantHandle) =>
            Instance.WinHelper.HandleManager.GetObjectByHandle<WinMutex>(MutantHandle);

        private static NTSTATUS HandleReleaseMutant(BinaryEmulator Instance, ulong MutantHandle, ulong PreviousCountPtr)
        {
            if (PreviousCountPtr != 0 && !Instance._emulator.IsRangeMapped(PreviousCountPtr, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            WinMutex? Mutex = Instance.WinHelper.TakeResolvedObject<WinMutex>(MutantHandle) ?? LookUpMutant(Instance, MutantHandle);
            if (Mutex == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Mutex is WinSharedMutex Proxy)
                return SharedObjectClient.Call(Instance, SessionOperation.ObjectRelease, Proxy, 0, (Instance, Call, Status, Result, _) =>
                {
                    if (Status == NTSTATUS.STATUS_SUCCESS && PreviousCountPtr != 0 && !Call.CallerGone)
                        Instance._emulator.WriteMemory(PreviousCountPtr, (int)Result);
                    return Status;
                });

            NTSTATUS Status = Release(Mutex, (uint)Instance.CurrentThreadId, out int PreviousCount);

            // The mutex moved to the home after the call resolved it. The call starts again and finds the proxy.
            if (Status == NTSTATUS.STATUS_RETRY)
                return Instance.WinHelper.TryRetrySyscallAfterSlice(0) ? NTSTATUS.STATUS_PENDING : NTSTATUS.STATUS_UNSUCCESSFUL;

            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // NT ignores a fault on this write once the mutant has changed.
            if (PreviousCountPtr != 0)
                Instance._emulator.WriteMemory(PreviousCountPtr, PreviousCount);

            if (Mutex.Signaled && Instance.WakeWaitersForObject(Mutex))
                Instance.LimitSliceAfterWake();

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS Release(WinMutex Mutex, uint ThreadId, out int PreviousCount)
        {
            using RankedLock.Scope StateScope = Mutex.EnterStateScope();
            PreviousCount = Mutex.SignalState;
            if (Mutex.IsMoved)
                return NTSTATUS.STATUS_RETRY;

            if (Mutex.OwnerThreadId != ThreadId || Mutex.RecursionCount <= 0)
                return Mutex.Abandoned ? NTSTATUS.STATUS_ABANDONED : NTSTATUS.STATUS_MUTANT_NOT_OWNED;

            Mutex.RecursionCount--;
            if (Mutex.RecursionCount == 0)
            {
                Mutex.OwnerThreadId = 0;
                Mutex.Signaled = true;
                Mutex.Abandoned = false;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
