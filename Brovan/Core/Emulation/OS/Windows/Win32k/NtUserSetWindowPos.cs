using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetWindowPos : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (RemoteWindowChange.TryFinish(Instance, out NTSTATUS Status))
                return Status;

            Win32kHelper.Win32kDeferredWindowPos Position = new Win32kHelper.Win32kDeferredWindowPos
            {
                Hwnd = Instance.WinHelper.GetArg(0),
                InsertAfter = Instance.WinHelper.GetArg(1),
                X = unchecked((int)Instance.WinHelper.GetArg(2)),
                Y = unchecked((int)Instance.WinHelper.GetArg(3)),
                Width = unchecked((int)Instance.WinHelper.GetArg(4)),
                Height = unchecked((int)Instance.WinHelper.GetArg(5)),
                Flags = (uint)Instance.WinHelper.GetArg(6),
            };

            WinWindow Window = Instance.WinHelper.GetSessionWindow(Position.Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Win32kHelper.ConvertWindowPos(Instance, Window, ref Position);
            if (Window.Foreign != null)
                return RemoteWindowChange.SetPosition(Instance, Window, Position);

            Instance.SetLastWinError(0);
            if (Win32kHelper.SendWindowPos(Instance, Window, Position))
                return NTSTATUS.STATUS_SUCCESS;

            Win32kHelper.ReturnAfterNotifications(Instance, 1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
