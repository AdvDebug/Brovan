using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserInternalGetWindowText : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Window = Instance.WinHelper.GetSessionWindow(Instance.WinHelper.GetArg(0));
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            // NT sets no error for a buffer or a size that it refuses.
            int Capacity = Math.Max((int)(uint)Instance.WinHelper.GetArg(2), 0);
            Instance.SetRawSyscallReturn(Win32kHelper.WriteWindowText(Instance, Window.Title ?? string.Empty, Instance.WinHelper.GetArg(1), (ulong)Capacity, false));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
