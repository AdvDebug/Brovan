namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserDestroyMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinMenu Menu = Win32kMenu.Validate(Instance, Instance.WinHelper.GetArg(0));
            bool Result = Menu != null;
            if (Result)
                Win32kMenu.Destroy(Instance, Menu);

            Instance.SetBooleanSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
