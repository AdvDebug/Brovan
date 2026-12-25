using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetCapture : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint ThreadId = Instance.CurrentThread?.ThreadId ?? 0;
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Hwnd != 0 && Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            // NT: xxxSetCapture refuses a window of another input queue, and any while a menu is open. It sets no error.
            if (MenuLoop.LocksCapture(Instance) || (Window != null && !Win32kHelper.SharesInputQueue(Instance, Window, ThreadId)))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Win32kHelper.ChangeCapture(Instance, Hwnd, Win32kHelper.GetCaptureOfThread(Instance, ThreadId));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
