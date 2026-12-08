using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetScrollInfo : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Bar = (uint)Instance.WinHelper.GetArg(1);
            ulong InfoPtr = Instance.WinHelper.GetArg(2);
            bool Redraw = (uint)Instance.WinHelper.GetArg(3) != 0;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Win32kHelper.IsDesktopOrMessageWindow(Window))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Bar > Win32kHelper.SbBoth || Bar == Win32kHelper.SbControl)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            Span<byte> Raw = stackalloc byte[Win32kHelper.ScrollInfoSize];
            if (!Instance.ReadMemory(InfoPtr, Raw, Win32kHelper.ScrollInfoSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Win32kHelper.Win32kScrollInfo Info = Win32kHelper.Win32kScrollInfo.Read(Raw);
            if (Win32kHelper.SetScrollBar(Instance, Window, (int)Bar, ref Info, Redraw, out ulong Result))
                return NTSTATUS.STATUS_SUCCESS;

            Win32kHelper.ReturnAfterNotifications(Instance, Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
