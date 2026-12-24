using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryIoCompletion : IWinSyscall
    {
        private const uint IoCompletionBasicInformation = 0;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong PortHandle = Instance.WinHelper.GetArg(0);
            uint InformationClass = (uint)Instance.WinHelper.GetArg(1);
            ulong DepthPtr = Instance.WinHelper.GetArg(2);
            uint Length = (uint)Instance.WinHelper.GetArg(3);
            ulong ReturnLengthPtr = Instance.WinHelper.GetArg(4);

            if (InformationClass != IoCompletionBasicInformation)
                return NTSTATUS.STATUS_INVALID_INFO_CLASS;

            if (Length != sizeof(int))
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            if (!Instance.IsMemoryRangeMapped(DepthPtr, Length) || (ReturnLengthPtr != 0 && !Instance.IsMemoryRangeMapped(ReturnLengthPtr, sizeof(uint))))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(PortHandle, AccessMask.IoCompletionQueryState, out WinIoCompletion Port);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!Instance._emulator.WriteMemory(DepthPtr, Port.PendingCount) || (ReturnLengthPtr != 0 && !Instance._emulator.WriteMemory(ReturnLengthPtr, Length)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
