using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIQueryResourceInfo : IWinSyscall
    {
        private const int OffsetGlobalShare = 4;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int OffsetRuntimeSize = Instance.WinHelper.PointerSize == 8 ? 16 : 12;

            Span<byte> Arguments = stackalloc byte[8];
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            if (!Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkDevice Device)
                || !DxgkSharedResource.TryFindByGlobalHandle(Process, BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetGlobalShare)), out DxgkSharedResource Resource))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Sizes = stackalloc byte[16];
            NTSTATUS Status = Resource.QuerySizes(Device, Sizes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return Instance.WriteMemory(ArgumentsPtr + (ulong)OffsetRuntimeSize, Sizes) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
