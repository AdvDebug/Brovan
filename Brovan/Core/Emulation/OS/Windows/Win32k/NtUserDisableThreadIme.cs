namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserDisableThreadIme : IWinSyscall
    {
        // NT answers this on a system without input methods, whose server information does not have the flag 4.
        public NTSTATUS Handle(BinaryEmulator Instance) => Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_CALL_NOT_IMPLEMENTED);
    }
}
