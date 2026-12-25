namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCheckMenuItem : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Handle = Instance.WinHelper.GetArg(0);
            uint Item = (uint)Instance.WinHelper.GetArg(1);
            uint Flags = (uint)Instance.WinHelper.GetArg(2);
            Instance.SetRawSyscallReturn(Win32kMenu.ChangeItemState(Instance, Handle, Item, Flags, Win32kMenu.MfsChecked, out _));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
