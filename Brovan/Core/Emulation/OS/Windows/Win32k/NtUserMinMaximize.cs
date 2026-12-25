namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserMinMaximize : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Command = (uint)Instance.WinHelper.GetArg(1);
            bool KeepsHidden = (uint)Instance.WinHelper.GetArg(2) != 0;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            bool Pending = Window.ParentHwnd == 0
                ? NtUserShowWindow.Show(Instance, Window, Command, 0)
                : new MinMaximize(Hwnd, Command, 0) { KeepsHidden = KeepsHidden, NoActivate = Command == NtUserShowWindow.SW_SHOWMAXIMIZED }.Run(Instance);
            if (!Pending)
                Win32kHelper.ReturnAfterNotifications(Instance, 0);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
