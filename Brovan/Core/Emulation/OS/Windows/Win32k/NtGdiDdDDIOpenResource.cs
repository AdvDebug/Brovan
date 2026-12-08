using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIOpenResource : IWinSyscall
    {
        private const int OffsetGlobalShare = 4;
        private const int OffsetCount = 8;

        // NT: the syscall always takes D3DDDI_OPENALLOCATIONINFO2 entries, and dxcore widens the first version.
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;
            int OffsetInfos = PointerSize == 8 ? 16 : 12;
            int OffsetRuntimeData = OffsetInfos + PointerSize;
            int OffsetResourceDriverData = OffsetInfos + 3 * PointerSize;
            int OffsetTotalDriverData = OffsetInfos + 5 * PointerSize;
            int OffsetResource = OffsetTotalDriverData + PointerSize + 4;

            Span<byte> Arguments = stackalloc byte[72];
            Arguments = Arguments.Slice(0, OffsetResource + 4);
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            if (!Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkDevice Device)
                || !DxgkSharedResource.TryFindByGlobalHandle(Process, BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetGlobalShare)), out DxgkSharedResource Shared))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            DxgkOpenRequest Request = new(
                BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetCount)),
                WinSysHelper.ReadPointerField(Arguments.Slice(OffsetInfos), 0, (uint)PointerSize),
                WinSysHelper.ReadPointerField(Arguments.Slice(OffsetRuntimeData), 0, (uint)PointerSize),
                BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetRuntimeData + PointerSize)),
                BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetResourceDriverData + PointerSize)),
                WinSysHelper.ReadPointerField(Arguments.Slice(OffsetTotalDriverData), 0, (uint)PointerSize),
                BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetTotalDriverData + PointerSize)));
            NTSTATUS Status = Shared.Open(Instance, Process, Device, Request, out DxgkResource Opened);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Instance.WinHelper.WriteUInt32(ArgumentsPtr + (ulong)(OffsetTotalDriverData + PointerSize), (uint)Shared.AllocationDriverDataBytes)
                && Instance.WinHelper.WriteUInt32(ArgumentsPtr + (ulong)OffsetResource, Opened.Handle))
                return NTSTATUS.STATUS_SUCCESS;

            Process.Destroy(Instance, Opened);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
