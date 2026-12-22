using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetWindowDC : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            return Win32kHelper.GetWindowDeviceContext(Instance, Instance.WinHelper.GetArg(0), WindowDc: true, FromCache: true);
        }
    }
}
