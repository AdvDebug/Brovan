namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetProp2 : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong NamePtr = Instance.WinHelper.GetArg(1);
            ulong Data = Instance.WinHelper.GetArg(2);

            WinWindow Window = Instance.WinHelper.GetWindowOrDesktop(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Span<char> Name = stackalloc char[WinAtomTable.MaxNameLength];
            NTSTATUS Status = WinAtomTable.ReadCountedName(Instance, NamePtr, Name, out int Characters);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Status = Instance.WinHelper.SetWindowProperty(Window, Name.Slice(0, Characters), Data);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.StatusToError(Status));

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
