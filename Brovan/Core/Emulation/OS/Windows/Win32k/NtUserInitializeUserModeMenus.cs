namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserInitializeUserModeMenus : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
