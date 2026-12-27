using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserSetImeInfoEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            // NT: the window station has no layout with an input method. It sets no error.
            Instance.SetBooleanSyscallReturn(false);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
