namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtWow64GetCurrentProcessorNumberEx : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Self;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ProcessorNumberPtr = Instance.WinHelper.GetArg(0);

            // PROCESSOR_NUMBER: Group, Number, Reserved.
            return Instance.WinHelper.WriteUInt32(ProcessorNumberPtr, (uint)Instance.CurrentProcessorNumber << 16)
                ? NTSTATUS.STATUS_SUCCESS
                : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
