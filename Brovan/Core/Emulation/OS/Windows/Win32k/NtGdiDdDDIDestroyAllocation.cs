namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIDestroyAllocation : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => NtGdiDdDDIDestroyAllocation2.Destroy(Instance);
    }
}
