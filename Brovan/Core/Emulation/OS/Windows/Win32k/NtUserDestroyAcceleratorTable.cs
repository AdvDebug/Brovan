using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserDestroyAcceleratorTable : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetBooleanSyscallReturn(Win32kHelper.DestroyAcceleratorTable(Instance, Instance.WinHelper.GetArg(0)));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
