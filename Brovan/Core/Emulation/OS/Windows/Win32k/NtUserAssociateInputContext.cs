using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserAssociateInputContext : IWinSyscall
    {
        private const uint FocusContextUnchanged = 0;
        private const uint Failed = 2;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Window = Instance.WinHelper.GetSessionWindow(Instance.WinHelper.GetArg(0));
            uint Error = Window == null ? Win32kHelper.ERROR_INVALID_WINDOW_HANDLE
                : Instance.WinHelper.GetArg(1) != 0 ? Win32kHelper.ERROR_INVALID_HANDLE
                : Window.Foreign != null ? Win32kHelper.ERROR_ACCESS_DENIED
                : 0;
            if (Error != 0)
                Instance.SetLastWinError(Error);

            Instance.SetRawSyscallReturn(Error != 0 ? Failed : FocusContextUnchanged);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
