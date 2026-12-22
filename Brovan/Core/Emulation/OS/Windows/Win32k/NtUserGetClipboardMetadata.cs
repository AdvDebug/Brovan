using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetClipboardMetadata : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Win32kClipboard.Of(Instance).GetMetadata(Instance.WinHelper.GetArg32(0), Instance.WinHelper.GetArg(1));
        }
    }
}
