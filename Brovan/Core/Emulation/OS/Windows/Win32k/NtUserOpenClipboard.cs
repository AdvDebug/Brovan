using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserOpenClipboard : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Win32kClipboard.Of(Instance).Open(Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg(1));
        }
    }
}
