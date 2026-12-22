namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetProp : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Key = Instance.WinHelper.GetArg32(1);
            ulong Data = Instance.WinHelper.GetArg(2);

            WinWindow Window = Instance.WinHelper.GetWindowOrDesktop(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if ((ushort)Key == 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            // NT: the high word says that the atom was made from a name.
            Instance.WinHelper.SetWindowProperty(Window, (ushort)Key, Data, HoldsAtom: Key >> 16 != 0);
            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
