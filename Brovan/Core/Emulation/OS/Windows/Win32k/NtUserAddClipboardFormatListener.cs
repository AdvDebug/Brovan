using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserAddClipboardFormatListener : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Win32kClipboard.Of(Instance).AddListener(Instance.WinHelper.GetArg(0));
        }
    }
}
