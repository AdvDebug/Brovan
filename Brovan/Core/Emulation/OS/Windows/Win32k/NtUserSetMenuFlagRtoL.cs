namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetMenuFlagRtoL : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinMenu Menu = Win32kMenu.Validate(Instance, Instance.WinHelper.GetArg(0));
            if (Menu != null)
                Win32kMenu.SetFlags(Instance, Menu, Win32kMenu.MenuFlagRightToLeft);

            Instance.SetBooleanSyscallReturn(Menu != null);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
