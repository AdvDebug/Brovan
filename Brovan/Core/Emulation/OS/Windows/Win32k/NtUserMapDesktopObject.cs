using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserMapDesktopObject : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn(Instance.WinHelper.MapSessionWindow(Instance.WinHelper.GetArg(0)));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
