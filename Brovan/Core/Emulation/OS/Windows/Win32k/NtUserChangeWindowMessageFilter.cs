namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserChangeWindowMessageFilter : IWinSyscall
    {
        private const uint MSGFLT_ADD = 1;
        private const uint MSGFLT_REMOVE = 2;

        // One integrity level here, so no message is ever filtered. Only the list is kept, which a removal has to find.
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Message = (uint)Instance.WinHelper.GetArg(0);
            uint Action = (uint)Instance.WinHelper.GetArg(1);
            if (Message > ushort.MaxValue)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Action != MSGFLT_ADD && (Action != MSGFLT_REMOVE || !Win32kHelper.DropAllowedMessage(Instance, Message)))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Action == MSGFLT_ADD)
                Win32kHelper.AllowMessage(Instance, Message);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
