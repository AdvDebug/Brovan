using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserConvertMemHandle : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn(Win32kClipboard.Of(Instance).ConvertMemory(Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg32(1)));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
