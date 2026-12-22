using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetClipboardAccessToken : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Win32kClipboard.Of(Instance).GetAccessToken(Instance.WinHelper.GetArg(0), (AccessMask)Instance.WinHelper.GetArg32(1));
        }
    }
}
