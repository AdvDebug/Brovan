using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetClipboardData : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Win32kClipboard.Of(Instance).SetData(Instance.WinHelper.GetArg32(0), Instance.WinHelper.GetArg(1), Instance.WinHelper.GetArg(2));
        }
    }
}
