using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetDoubleClickTime : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn(Win32kHelper.DoubleClickTime);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
