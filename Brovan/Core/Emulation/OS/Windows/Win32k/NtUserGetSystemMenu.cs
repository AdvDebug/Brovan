namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetSystemMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            bool Revert = (uint)Instance.WinHelper.GetArg(1) != 0;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Win32kMenu.GetSystemMenu(Instance, Window, Revert, out ulong Result))
                return NTSTATUS.STATUS_SUCCESS;

            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
