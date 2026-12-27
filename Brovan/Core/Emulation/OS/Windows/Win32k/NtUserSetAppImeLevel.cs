using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserSetAppImeLevel : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Window = Instance.WinHelper.GetSessionWindow(Instance.WinHelper.GetArg(0));
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Window.Foreign == null)
                Window.ImeLevel = (uint)Instance.WinHelper.GetArg(1);

            Instance.SetBooleanSyscallReturn(Window.Foreign == null);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
