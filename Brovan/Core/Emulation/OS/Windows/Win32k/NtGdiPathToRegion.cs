using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiPathToRegion : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn(Win32kHelper.MakeRegionOfPath(Instance, Instance.WinHelper.GetArg(0)));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
