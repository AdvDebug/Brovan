using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiSelectClipPath : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetBooleanSyscallReturn(Win32kHelper.SelectClipPath(Instance, Instance.WinHelper.GetArg(0), unchecked((int)Instance.WinHelper.GetArg32(1))));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
