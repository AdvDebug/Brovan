using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserUpdateWindow : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Instance.WinHelper.GetArg(0));
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Win32kHelper.UpdateWindow(Instance, Window, true, 1, out _))
                return NTSTATUS.STATUS_SUCCESS;

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
