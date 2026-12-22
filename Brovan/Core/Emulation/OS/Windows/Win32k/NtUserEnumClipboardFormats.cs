using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserEnumClipboardFormats : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            return Win32kClipboard.Of(Instance).Enumerate(Instance.WinHelper.GetArg32(0));
        }
    }
}
