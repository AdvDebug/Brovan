using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreateRectRgn : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            GdiClipRect Rect = Win32kHelper.OrderRect((int)Instance.WinHelper.GetArg(0), (int)Instance.WinHelper.GetArg(1),
                (int)Instance.WinHelper.GetArg(2), (int)Instance.WinHelper.GetArg(3));
            Instance.SetRawSyscallReturn(Win32kHelper.CreateRectRegion(Instance, Rect));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
