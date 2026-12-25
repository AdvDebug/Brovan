using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCalcMenuBar : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            int Left = (int)(uint)Instance.WinHelper.GetArg(1);
            int Right = (int)(uint)Instance.WinHelper.GetArg(2);
            int Top = (int)(uint)Instance.WinHelper.GetArg(3);
            ulong RectPtr = Instance.WinHelper.GetArg(4);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Left < 0 || Right < 0 || Top < 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            // NT: a NULL rectangle means the window rectangle. Only its width is used.
            long Width = Window.Width;
            if (RectPtr != 0)
            {
                // NT: a faulting rectangle returns 0 and leaves the last error as it was.
                if (!Win32kHelper.TryReadGuestRect(Instance, RectPtr, out GdiClipRect Rect))
                {
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Width = (long)Rect.Right - Rect.Left;
            }

            Width -= (long)Left + Right;
            if (Win32kMenu.GetBar(Window) is { Freed: false } Menu)
                return Win32kMenu.AnswerFromBar(Instance, Window, Menu, () => (uint)Win32kMenu.CalcBar(Instance, Window, Left, Top, (int)Math.Clamp(Width, 0, int.MaxValue)));

            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
