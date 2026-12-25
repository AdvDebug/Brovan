namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserRedrawFrame : IWinSyscall
    {
        public virtual NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            const uint Flags = Win32kHelper.SwpNoSize | Win32kHelper.SwpNoMove | Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate | Win32kHelper.SwpFrameChanged;
            if (!Win32kHelper.SendWindowPos(Instance, Window, new Win32kHelper.Win32kDeferredWindowPos { Hwnd = Hwnd, Flags = Flags }))
                Win32kHelper.ReturnAfterNotifications(Instance, 1);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
