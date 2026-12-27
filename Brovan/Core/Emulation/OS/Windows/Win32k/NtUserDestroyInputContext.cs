namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserDestroyInputContext : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);
    }
}
