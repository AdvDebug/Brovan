namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAlpcDeleteResourceReserve : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            return AlpcMessaging.DeleteResourceReserve(Instance, Helper.GetArg(0), (uint)Helper.GetArg(1), (uint)Helper.GetArg(2));
        }
    }
}
