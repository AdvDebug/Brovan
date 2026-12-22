using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetPriorityClipboardFormat : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Win32kClipboard.Of(Instance).GetPriorityFormat(Instance.WinHelper.GetArg(0), (int)Instance.WinHelper.GetArg32(1));
        }
    }
}
