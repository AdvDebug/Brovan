using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetWindowRgn : IWinSyscall
    {
        // NT: xxxSetWindowRgn. The top bit travels with the position into the messages.
        private const uint PositionFlags = 0x01000000 | Win32kHelper.SwpNoSize | Win32kHelper.SwpNoMove | Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate
            | Win32kHelper.SwpFrameChanged | Win32kHelper.SwpNoClientSize | Win32kHelper.SwpNoClientMove;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong Region = Instance.WinHelper.GetArg(1);
            bool Redraw = (uint)Instance.WinHelper.GetArg(2) != 0;

            if (Instance.WinHelper.IsDesktopWindow(Hwnd))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            GdiClipRect[] Shape = null;
            if (Region != 0)
            {
                Win32kHelper.GetRegionScratch(Instance, out List<GdiClipRect> Rects, out _, out _);
                if (!Win32kHelper.TryReadRegion(Instance, Region, Rects))
                {
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Shape = Rects.ToArray();
            }

            WinWindowPosChange Change = new WinWindowPosChange
            {
                Position = new Win32kHelper.Win32kDeferredWindowPos { Hwnd = Hwnd, Flags = PositionFlags | (Redraw ? 0 : Win32kHelper.SwpNoRedraw) },
                SetsShape = true,
                Shape = Shape,
            };

            if (!Win32kHelper.SendWindowPos(Instance, Window, Change))
                Win32kHelper.ReturnAfterNotifications(Instance, 1);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
