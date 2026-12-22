namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserTraceLoggingSendMixedModeTelemetry : IWinSyscall
    {
        // NT answers TRUE when nobody listens, too.
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
