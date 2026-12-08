using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserBeginPaint : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong PaintStructPtr = Instance.WinHelper.GetArg(1);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            ulong Hdc = Win32kHelper.BeginPaint(Instance, Window, PaintStructPtr, out bool SendErase, out uint Error);
            if (Hdc == 0)
            {
                if (Error != 0)
                    return Win32kHelper.FailWithError(Instance, Error);

                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Instance.SetLastWinError(0);

            if (SendErase)
            {
                WinPaintBegin Paint = new WinPaintBegin { Hwnd = Hwnd, Hdc = Hdc, PaintStruct = PaintStructPtr };
                if (Win32kHelper.SendEraseBackground(Instance, Window, Paint))
                    return NTSTATUS.STATUS_SUCCESS;

                Window.BackgroundUnerased = true;
                Win32kHelper.WritePaintErase(Instance, PaintStructPtr, true);
            }

            Instance.SetRawSyscallReturn(Hdc);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
