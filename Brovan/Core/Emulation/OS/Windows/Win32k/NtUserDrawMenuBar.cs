namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserDrawMenuBar : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Win32kHelper.IsDesktopOrMessageWindow(Window))
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // NT: the frame change computes the bar again, and the client area follows it.
            if (!Win32kHelper.IsChild(Window))
            {
                Win32kHelper.GetClientRect(Instance, Window, out int OldClientX, out int OldClientY, out int OldClientWidth, out int OldClientHeight);
                Window.MenuBarStale = true;
                Instance.WinHelper.MaterializeUserWindow(Window);
                if (Win32kHelper.SendFrameChanged(Instance, Window, OldClientX, OldClientY, OldClientWidth, OldClientHeight, 1))
                    return NTSTATUS.STATUS_SUCCESS;
            }

            Win32kHelper.ReturnAfterNotifications(Instance, 1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
