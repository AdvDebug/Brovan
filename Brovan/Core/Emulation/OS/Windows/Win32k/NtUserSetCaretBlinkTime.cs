namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetCaretBlinkTime : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Win32kHelper.SetCaretBlinkTime(Instance, (uint)Instance.WinHelper.GetArg(0));
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
