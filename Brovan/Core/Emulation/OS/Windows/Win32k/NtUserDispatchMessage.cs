using static Brovan.Core.Helpers.BinaryHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserDispatchMessage : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong MessagePtr = Instance.WinHelper.GetArg(0);
            if (!Win32kHelper.TryReadMessage(Instance, MessagePtr, out Win32kMessage Message))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Message.Message == Win32kHelper.WM_SYSTIMER)
                return Win32kRoutine.Start(Instance, _ => ScrollBarTrack.RunTimer(Instance, Message.Hwnd, Message.WParam));

            WinWindow Window = Message.Hwnd == 0 ? null : Instance.WinHelper.GetWindow(Message.Hwnd);
            if (Message.Hwnd != 0 && Window == null)
            {
                bool Teardown = Message.Message == Win32kHelper.WM_DESTROY || Message.Message == Win32kHelper.WM_NCDESTROY;
                Window = Teardown ? Instance.WinHelper.GetDestroyedWindow(Message.Hwnd) : null;

                if (Window == null)
                {
                    Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                if (Message.Message == Win32kHelper.WM_NCDESTROY)
                    Instance.WinHelper.ForgetDestroyedWindow(Message.Hwnd);
            }

            if (Window != null && Window.WndProc != 0
                && Win32kHelper.InvokeWindowProc(Instance, Message.Hwnd, Window.WndProc, Message.Message, Message.WParam, Message.LParam,
                    Caller: Win32kHelper.WindowProcCaller.Dispatch, Sender: TextKind.None))
                return NTSTATUS.STATUS_SUCCESS;

            ulong FallbackResult = Win32kHelper.DispatchMessage(Instance, Message, out bool Deferred);
            if (!Deferred)
                Instance.SetRawSyscallReturn(FallbackResult);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
