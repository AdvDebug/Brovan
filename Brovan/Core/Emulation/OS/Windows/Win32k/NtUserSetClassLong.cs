namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetClassLong : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => NtUserSetClassLongPtr.Set(Instance, sizeof(uint));
    }
}
