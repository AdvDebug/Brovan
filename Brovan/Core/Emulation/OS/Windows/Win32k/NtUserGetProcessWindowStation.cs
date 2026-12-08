using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetProcessWindowStation : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn(Instance.WinHelper.EnsureProcessWindowStationHandle());
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
