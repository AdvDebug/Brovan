using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetParent : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (RemoteWindowChange.TryFinish(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong NewParentHwnd = Instance.WinHelper.DesktopAsNull(Instance.WinHelper.GetArg(1));

            WinWindow Window = Instance.WinHelper.GetSessionWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Window.Foreign != null)
                return RemoteWindowChange.SetParent(Instance, Window, NewParentHwnd);

            if (!Win32kHelper.TryChangeParent(Instance, Window, NewParentHwnd, out uint Error, out ulong Previous))
                return Instance.WinHelper.TryRetrySyscallAfterSlice(1) ? NTSTATUS.STATUS_PENDING : Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);

            Instance.SetLastWinError(Error);
            Instance.SetRawSyscallReturn(Previous);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
