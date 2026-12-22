namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAlpcDeleteSectionView : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            return AlpcMessaging.DeleteSectionView(Instance, Helper.GetArg(0), (uint)Helper.GetArg(1), Helper.GetArg(2));
        }
    }
}
