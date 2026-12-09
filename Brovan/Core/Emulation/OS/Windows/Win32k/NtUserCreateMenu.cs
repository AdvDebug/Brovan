namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCreateMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinMenu Menu = Win32kMenu.Create(Instance, false);
            Instance.SetRawSyscallReturn(Menu?.Handle ?? 0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
