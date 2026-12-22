namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetMessageExtraInfo : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Instance.CurrentThread);
            Instance.SetRawSyscallReturn(State.MessageExtraInfo);
            State.MessageExtraInfo = Instance.WinHelper.GetArg(0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
