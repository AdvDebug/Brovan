namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetCaretBlinkTime : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn(Win32kHelper.GetCaretBlinkTime(Instance));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
