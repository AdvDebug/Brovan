using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserPostMessage : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (RemoteWindowChange.TryFinish(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Message = (uint)Instance.WinHelper.GetArg(1);
            ulong WParam = Instance.WinHelper.GetArg(2);
            ulong LParam = Instance.WinHelper.GetArg(3);

            if ((Message & 0xFFFE0000u) != 0)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Win32kHelper.IsSyncOnly(Message, WParam))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_MESSAGE_SYNC_ONLY);

            WinWindow Window = Instance.WinHelper.GetSessionWindow(Hwnd);
            if (Window != null)
                Win32kHelper.ConvertMessagePoint(Instance, Window, Message, ref LParam);
            if (Window?.Foreign != null)
                return RemoteWindowChange.PostMessage(Instance, Window, Message, WParam, LParam);

            bool Success = Hwnd == 0
                ? Win32kHelper.PostThreadMessage(Instance, Instance.CurrentThread?.ThreadId ?? 0, Message, WParam, LParam)
                : Win32kHelper.PostMessage(Instance, Hwnd, Message, WParam, LParam);
            Instance.SetLastWinError(Success ? 0u : Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);
            Instance.SetBooleanSyscallReturn(Success);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
