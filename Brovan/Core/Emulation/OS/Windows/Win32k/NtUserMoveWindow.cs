using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserMoveWindow : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (RemoteWindowChange.TryFinish(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg(2));
            int Width = unchecked((int)Instance.WinHelper.GetArg(3));
            int Height = unchecked((int)Instance.WinHelper.GetArg(4));
            bool Repaint = Instance.WinHelper.GetArg32(5) != 0;

            // NT: SetWindowPos with SWP_NOZORDER | SWP_NOACTIVATE, and SWP_NOREDRAW when bRepaint is FALSE.
            Win32kHelper.Win32kDeferredWindowPos Position = new Win32kHelper.Win32kDeferredWindowPos
            {
                Hwnd = Hwnd,
                X = X,
                Y = Y,
                Width = Width,
                Height = Height,
                Flags = Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate | (Repaint ? 0 : Win32kHelper.SwpNoRedraw),
            };

            WinWindow Window = Instance.WinHelper.GetSessionWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Win32kHelper.ConvertWindowPos(Instance, Window, ref Position);
            if (Window.Foreign != null)
                return RemoteWindowChange.SetPosition(Instance, Window, Position);

            Instance.SetLastWinError(0);
            if (Win32kHelper.SendWindowPos(Instance, Window, Position))
                return NTSTATUS.STATUS_SUCCESS;

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
