namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetWindowLong : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => NtUserSetWindowLongPtr.Set(Instance, sizeof(uint));
    }
}
