namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserRemoveMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Handle = Instance.WinHelper.GetArg(0);
            uint Item = (uint)Instance.WinHelper.GetArg(1);
            uint Flags = (uint)Instance.WinHelper.GetArg(2);
            Instance.SetBooleanSyscallReturn(Win32kMenu.RemoveItem(Instance, Handle, Item, Flags, Delete: false));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
