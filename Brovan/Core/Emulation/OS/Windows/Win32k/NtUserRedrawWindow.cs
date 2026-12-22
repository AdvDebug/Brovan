using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserRedrawWindow : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.DesktopAsNull(Instance.WinHelper.GetArg(0));
            ulong RectPtr = Instance.WinHelper.GetArg(1);
            ulong Region = Instance.WinHelper.GetArg(2);
            uint Flags = (uint)Instance.WinHelper.GetArg32(3);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Hwnd != 0 && Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            GdiClipRect Rect = default;
            if (RectPtr != 0 && !Win32kHelper.TryReadGuestRect(Instance, RectPtr, out Rect))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            if ((Flags & Win32kHelper.RDW_RESERVED) != 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_FLAGS);

            // NT: the region wins over the rectangle, and a region it cannot read redraws nothing.
            List<GdiClipRect> Area = Win32kHelper.GetRedrawArea(Instance);
            bool BadRegion = Region != 0 && !Win32kHelper.TryReadRegion(Instance, Region, Area);
            if (Region == 0 && RectPtr != 0)
                Area.Add(Rect);

            Win32kHelper.RedrawWindow(Instance, Window, Region != 0 || RectPtr != 0 ? Area : null, Flags);
            Instance.SetLastWinError(BadRegion ? Win32kHelper.ERROR_INVALID_HANDLE : 0);

            // NT: xxxInternalInvalidate ends RDW_UPDATENOW with xxxInternalUpdateWindow.
            if ((Flags & Win32kHelper.RDW_UPDATENOW) != 0
                && Win32kHelper.UpdateWindow(Instance, Window, (Flags & Win32kHelper.RDW_NOCHILDREN) == 0, 1, out _))
            {
                return NTSTATUS.STATUS_SUCCESS;
            }

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
