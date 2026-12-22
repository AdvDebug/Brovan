namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetProp2 : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong NamePtr = Instance.WinHelper.GetArg(1);

            WinWindow Window = Instance.WinHelper.GetWindowOrSystemWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            // The value is the syscall return, so a failure must read as a missing property, never as a status.
            ulong Result = 0;
            ushort Atom = 0;
            Span<char> Name = stackalloc char[WinAtomTable.MaxNameLength];
            NTSTATUS Status = WinAtomTable.ReadCountedName(Instance, NamePtr, Name, out int Characters);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Status = Instance.WinHelper.GlobalAtoms.Find(Name.Slice(0, Characters), out Atom);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Result = Window.Properties.GetValueOrDefault(Atom).Value;
            else
                Instance.SetLastWinError(Win32kHelper.StatusToError(Status));

            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
