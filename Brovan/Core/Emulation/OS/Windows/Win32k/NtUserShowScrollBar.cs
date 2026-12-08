using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // user32 turns SB_CTL into NtUserShowWindow before it gets here.
    internal class NtUserShowScrollBar : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Bar = (uint)Instance.WinHelper.GetArg(1);
            bool Show = (uint)Instance.WinHelper.GetArg(2) != 0;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Win32kHelper.IsDesktopOrMessageWindow(Window))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Bar > Win32kHelper.SbBoth || Bar == Win32kHelper.SbControl)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Win32kHelper.ShowScrollBar(Instance, Window, (int)Bar, Show))
                return NTSTATUS.STATUS_SUCCESS;

            Win32kHelper.ReturnAfterNotifications(Instance, 1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
