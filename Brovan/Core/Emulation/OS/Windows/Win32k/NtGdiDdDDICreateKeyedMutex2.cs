using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDICreateKeyedMutex2 : IWinSyscall
    {
        private const int OffsetSharedHandle = 8;
        private const int OffsetHandle = 12;
        private const int OffsetData = 16;

        private const uint FlagNtSecuritySharing = 0x1;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;

            Span<byte> Arguments = stackalloc byte[32];
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetData + PointerSize + 4));
            if ((Flags & ~FlagNtSecuritySharing) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            NTSTATUS Status = DxgkKeyedMutex.TryCreate(Instance, Process, BinaryPrimitives.ReadUInt64LittleEndian(Arguments), Flags != 0,
                WinSysHelper.ReadPointerField(Arguments.Slice(OffsetData), 0, (uint)PointerSize),
                BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetData + PointerSize)), out DxgkKeyedMutex Mutex, out DxgkKeyedMutexHandle Opened);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Instance.WinHelper.WriteUInt32(ArgumentsPtr + OffsetHandle, Opened.Handle)
                && Instance.WinHelper.WriteUInt32(ArgumentsPtr + OffsetSharedHandle, Mutex.GlobalName?.GlobalHandle ?? 0))
                return NTSTATUS.STATUS_SUCCESS;

            Process.Destroy(Instance, Opened);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
