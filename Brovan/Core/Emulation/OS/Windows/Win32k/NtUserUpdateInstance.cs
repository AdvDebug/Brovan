using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserUpdateInstance : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Handle = Instance.WinHelper.GetArg(0);
            ulong MonitorFlagsPtr = Instance.WinHelper.GetArg(1);

            if (!Instance.WinHelper.WriteUInt32(MonitorFlagsPtr, 0))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Instance.SetRawSyscallReturn(Instance.WinHelper.Dde.Contains(Handle) ? 0 : DdeInstances.DmlErrInvalidParameter);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
