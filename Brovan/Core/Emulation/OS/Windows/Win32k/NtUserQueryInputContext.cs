namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserQueryInputContext : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);
    }
}
