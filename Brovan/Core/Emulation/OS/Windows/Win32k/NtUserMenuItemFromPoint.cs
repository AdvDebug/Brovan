namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserMenuItemFromPoint : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong Handle = Instance.WinHelper.GetArg(1);

            Win32kHelper.ReadPointArg(Instance, 2, out int X, out int Y);

            WinWindow Window = null;
            if (Hwnd != 0)
            {
                Window = Instance.WinHelper.GetWindow(Hwnd);
                if (Window == null)
                {
                    Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);
                    Instance.SetRawSyscallReturn(uint.MaxValue);
                    return NTSTATUS.STATUS_SUCCESS;
                }
            }

            if (Window != null)
                Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.GetThreadContext(Instance), Window.DpiContext);

            WinMenu Menu = Win32kMenu.Validate(Instance, Handle);
            int Result = Menu == null || Window == null ? -1 : Win32kMenu.HitTest(Instance, Window, Menu, X, Y);
            Instance.SetRawSyscallReturn((uint)Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
