namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetMenuContextHelpId : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinMenu Menu = Win32kMenu.Validate(Instance, Instance.WinHelper.GetArg(0));
            bool Result = Menu != null;
            if (Result)
                Win32kMenu.SetContextHelpId(Instance, Menu, (uint)Instance.WinHelper.GetArg(1));

            Instance.SetBooleanSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
