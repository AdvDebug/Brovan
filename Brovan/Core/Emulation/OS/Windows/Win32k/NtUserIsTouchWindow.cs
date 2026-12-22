namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserIsTouchWindow : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Instance.WinHelper.GetArg(0));
            ulong FlagsPtr = Instance.WinHelper.GetArg(1);

            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Window.TouchFlags is uint Flags && FlagsPtr != 0 && !Instance._emulator.WriteMemory(FlagsPtr, Flags, sizeof(uint)))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetBooleanSyscallReturn(Window.TouchFlags != null);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
