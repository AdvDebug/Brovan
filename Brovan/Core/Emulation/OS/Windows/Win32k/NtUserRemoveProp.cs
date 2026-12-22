namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserRemoveProp : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Key = Instance.WinHelper.GetArg32(1);

            WinWindow Window = Instance.WinHelper.GetWindowOrDesktop(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Instance.SetRawSyscallReturn(Instance.WinHelper.RemoveWindowProperty(Window, (ushort)Key, ByName: Key >> 16 == 1));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
