using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetFocus : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            WinWindow Window = Hwnd == 0 ? null : Instance.WinHelper.GetWindow(Hwnd);
            if (Hwnd != 0 && Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            // NT: a window on another thread's queue is refused.
            if (Window != null && !Win32kHelper.SharesInputQueue(Instance, Window, Instance.CurrentThread?.ThreadId ?? 0))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_ACCESS_DENIED);

            if (Window != null && !Win32kHelper.CanTakeFocus(Instance, Window))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!new WinFocusRequest(Hwnd).Begin(Instance))
                Win32kHelper.ReturnAfterNotifications(Instance, Win32kHelper.TakeFocus(Instance, Window, Asked: false));

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
