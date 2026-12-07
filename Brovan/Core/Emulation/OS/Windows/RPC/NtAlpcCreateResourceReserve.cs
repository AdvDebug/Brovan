namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAlpcCreateResourceReserve : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            return AlpcMessaging.CreateResourceReserve(Instance, Helper.GetArg(0), (uint)Helper.GetArg(1), Helper.GetArg(2), Helper.GetArg(3));
        }
    }
}
