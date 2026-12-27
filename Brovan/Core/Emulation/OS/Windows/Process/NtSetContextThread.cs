using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtSetContextThread : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong ThreadHandle = Instance.WinHelper.GetArg(0);
            ulong ContextPtr = Instance.WinHelper.GetArg(1);

            EmulatedThread Thread = WindowsThreadContext64.ResolveThread(Instance, ThreadHandle);
            if (Thread == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (!WindowsThreadContext64.HasThreadAccess(Instance, ThreadHandle, AccessMask.ThreadSetContext))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            NTSTATUS Status = WindowsThreadContext64.TryReadContextFlags(Instance, ContextPtr, out uint Flags);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            using BinaryEmulator.ThreadClaim Claim = Instance.WaitUntilParked(Thread);

            // NT cannot queue the APC that reads or writes the context to a thread that has ended.
            if (!Claim.Parked || Thread.State == EmulatedThreadState.Terminated)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            WindowsThreadContext64.ApplyContext(Instance, Thread, ContextPtr, Flags);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
