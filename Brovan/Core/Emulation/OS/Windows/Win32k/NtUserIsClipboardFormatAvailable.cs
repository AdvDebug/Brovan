using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserIsClipboardFormatAvailable : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Win32kClipboard.Of(Instance).IsAvailable(Instance.WinHelper.GetArg32(0));
        }
    }
}
