namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetSystemMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong Handle = Instance.WinHelper.GetArg(1);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            WinMenu Menu = Win32kMenu.Validate(Instance, Handle);
            if (Menu == null)
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!Win32kMenu.HasSystemMenuStyle(Window))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NO_SYSTEM_MENU);

            Win32kMenu.ReplaceSystemMenu(Instance, Window, Menu);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
