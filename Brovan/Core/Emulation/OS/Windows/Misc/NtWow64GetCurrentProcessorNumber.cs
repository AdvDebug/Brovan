using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtWow64GetCurrentProcessorNumber : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Self;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn((uint)Instance.CurrentProcessorNumber);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
