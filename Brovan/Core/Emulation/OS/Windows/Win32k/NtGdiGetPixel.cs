using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetPixel : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg32(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg32(2));

            Instance.SetRawSyscallReturn(Win32kHelper.GetDcPixel(Instance, Hdc, X, Y));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
