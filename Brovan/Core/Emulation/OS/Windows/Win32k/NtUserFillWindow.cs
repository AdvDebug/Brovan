using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserFillWindow : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong BrushHwnd = Instance.WinHelper.GetArg(0);
            ulong PaintHwnd = Instance.WinHelper.GetArg(1);
            ulong Hdc = Instance.WinHelper.GetArg(2);
            ulong Brush = Instance.WinHelper.GetArg(3);

            WinWindow Paint = Instance.WinHelper.GetWindow(PaintHwnd);
            if (Paint == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Hdc == 0)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            WinWindow BrushWindow = Paint;
            if (BrushHwnd != 0)
            {
                BrushWindow = Instance.WinHelper.GetWindow(BrushHwnd);
                if (BrushWindow == null)
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);
            }

            if (Win32kHelper.BeginFillWindow(Instance, BrushWindow, Paint, Hdc, Brush))
                return NTSTATUS.STATUS_SUCCESS;

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
