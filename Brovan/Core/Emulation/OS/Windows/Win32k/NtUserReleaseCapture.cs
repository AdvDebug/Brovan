using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserReleaseCapture : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Win32kHelper.ChangeCapture(Instance, 0, 1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
