namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserGetImeHotKey : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_HOTKEY_NOT_REGISTERED);
    }
}
