namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetProcessUIContextInformation : IWinSyscall
    {
        // The context is the desktop, with no flags.
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            NTSTATUS Status = Instance.WinHelper.ResolveProcessHandle(Instance.WinHelper.GetArg(0), AccessMask.ProcessQueryLimitedInformation, out WinProcess Process);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Process.GetPrimaryToken().IsAppContainer)
                return Instance.WinUnimplemented;

            if (!Instance._emulator.WriteMemory(Instance.WinHelper.GetArg(1), 0UL))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
