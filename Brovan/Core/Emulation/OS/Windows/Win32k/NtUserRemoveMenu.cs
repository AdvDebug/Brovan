namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserRemoveMenu : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Handle = Instance.WinHelper.GetArg(0);
            uint Item = (uint)Instance.WinHelper.GetArg(1);
            uint Flags = (uint)Instance.WinHelper.GetArg(2);
            return MenuLoop.Answer(Instance, Win32kMenu.RemoveItem(Instance, Handle, Item, Flags, Delete: false) ? 1u : 0);
        }
    }
}
