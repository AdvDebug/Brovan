namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCreatePopupMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinMenu Menu = Win32kMenu.Create(Instance, true);
            Instance.SetRawSyscallReturn(Menu?.Handle ?? 0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
