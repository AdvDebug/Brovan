using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserEndMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            MenuLoop.End(Instance);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
