namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAlpcCreatePortSection : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            return AlpcMessaging.CreatePortSection(Instance, Helper.GetArg(0), (uint)Helper.GetArg(1), Helper.GetArg(2), Helper.GetArg(3), Helper.GetArg(4), Helper.GetArg(5));
        }
    }
}
