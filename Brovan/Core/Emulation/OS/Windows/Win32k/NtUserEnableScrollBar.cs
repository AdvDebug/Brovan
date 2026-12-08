using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserEnableScrollBar : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Bar = (uint)Instance.WinHelper.GetArg(1);
            uint Flags = (uint)Instance.WinHelper.GetArg(2);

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

            Instance.SetRawSyscallReturn(Win32kHelper.EnableScrollArrows(Instance, Window, (int)Bar, Flags) ? 1ul : 0ul);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
