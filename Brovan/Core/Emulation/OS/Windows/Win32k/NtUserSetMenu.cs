namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong Handle = Instance.WinHelper.GetArg(1);
            bool Redraw = (uint)Instance.WinHelper.GetArg(2) != 0;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Win32kHelper.IsDesktopOrMessageWindow(Window))
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            WinMenu Menu = null;
            if (Handle != 0)
            {
                Menu = Win32kMenu.Validate(Instance, Handle);
                if (Menu == null)
                {
                    Instance.SetBooleanSyscallReturn(false);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                if ((Menu.Flags & Win32kMenu.MenuFlagPopup) != 0)
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            }

            if (Win32kHelper.IsChild(Window))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_CHILD_WINDOW_MENU);

            Win32kHelper.GetClientRect(Instance, Window, out int OldClientX, out int OldClientY, out int OldClientWidth, out int OldClientHeight);
            Window.MenuBarStale = true;
            Win32kMenu.LockWindowMenu(Instance, Window, Menu, System: false);

            // NT: xxxSetMenu changes the frame unless the window is minimized.
            if (Redraw && (Window.Style & Win32kHelper.WindowStyleMinimize) == 0
                && Win32kHelper.SendFrameChanged(Instance, Window, OldClientX, OldClientY, OldClientWidth, OldClientHeight, 1))
                return NTSTATUS.STATUS_SUCCESS;

            Win32kHelper.ReturnAfterNotifications(Instance, 1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
