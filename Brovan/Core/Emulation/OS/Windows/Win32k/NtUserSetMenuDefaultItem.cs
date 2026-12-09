namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetMenuDefaultItem : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinMenu Menu = Win32kMenu.Validate(Instance, Instance.WinHelper.GetArg(0));
            uint Item = (uint)Instance.WinHelper.GetArg(1);
            bool ByPosition = (uint)Instance.WinHelper.GetArg(2) != 0;
            bool Result = Menu != null && Win32kMenu.SetDefaultItem(Instance, Menu, Item, ByPosition);

            Instance.SetBooleanSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
