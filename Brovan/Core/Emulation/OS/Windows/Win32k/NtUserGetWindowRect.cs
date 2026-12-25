using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetWindowRect : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            const uint ERROR_INVALID_WINDOW_HANDLE = 1400;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong RectPtr = Instance.WinHelper.GetArg(1);
            WinWindow Window = Instance.WinHelper.GetSessionWindow(Hwnd);

            if (Window == null)
            {
                Instance.SetLastWinError(ERROR_INVALID_WINDOW_HANDLE);
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (RectPtr == 0 || !Instance.IsRegionMapped(RectPtr, (ulong)Marshal.SizeOf<RECT>()))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Win32kHelper.GetScreenRects(Instance, Window, out GdiClipRect Outer, out _);
            Outer = Win32kDpi.ConvertRect(Outer, Window.DpiContext, Win32kDpi.GetThreadContext(Instance));
            RECT Rect = new RECT { Left = Outer.Left, Top = Outer.Top, Right = Outer.Right, Bottom = Outer.Bottom };

            if (!StructSerializer.WriteStruct(Instance, RectPtr, Rect).Success)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Instance.SetLastWinError(0);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}