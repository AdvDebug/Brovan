using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIOpenResourceFromNtHandle : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            // Each size has the width of a pointer up to the handles.
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;
            int OffsetResource = 10 * PointerSize;
            int OffsetMutex = OffsetResource + 4;
            int OffsetMutexData = OffsetMutex + 4;
            int OffsetSync = OffsetMutexData + PointerSize + 4;

            Span<byte> Arguments = stackalloc byte[104];
            Arguments = Arguments.Slice(0, OffsetSync + 4);
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = DxgkSharedAllocation.ReferenceResource(Instance, ReadPointer(Arguments, 1, PointerSize), AccessMask.ReadControl,
                out DxgkSharedResource Resource, out DxgkSharedAllocation Shared);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            DxgkKeyedMutexHandle Mutex = null;
            DxgkOpenedSyncObject Sync = null;
            if (Shared?.Mutex != null)
                Status = Shared.Mutex.TryOpen(Instance, Process, WinSysHelper.ReadPointerField(Arguments.Slice(OffsetMutexData), 0, (uint)PointerSize),
                    BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetMutexData + PointerSize)), out Mutex);
            if (Status == NTSTATUS.STATUS_SUCCESS && Shared?.SyncObject != null)
                Status = Shared.SyncObject.TryOpen(Instance, Process, out Sync);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Status = Instance.WinHelper.WriteUInt32(ArgumentsPtr + (ulong)OffsetMutex, Mutex?.Handle ?? 0)
                    && Instance.WinHelper.WriteUInt32(ArgumentsPtr + (ulong)OffsetSync, Sync?.Handle ?? 0)
                    ? OpenResource(Instance, Process, Resource, Arguments, ArgumentsPtr, PointerSize, OffsetResource)
                    : NTSTATUS.STATUS_ACCESS_VIOLATION;
            if (Status == NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Mutex != null)
                Process.Destroy(Instance, Mutex);
            if (Sync != null)
                Process.Destroy(Instance, Sync);
            return Status;
        }

        private static NTSTATUS OpenResource(BinaryEmulator Instance, DxgkProcess Process, DxgkSharedResource Resource, ReadOnlySpan<byte> Arguments,
            ulong ArgumentsPtr, int PointerSize, int OffsetResource)
        {
            if (!Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkDevice Device))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            DxgkOpenRequest Request = new(ReadSize(Arguments, 2, PointerSize), ReadPointer(Arguments, 3, PointerSize), ReadPointer(Arguments, 5, PointerSize),
                ReadSize(Arguments, 4, PointerSize), ReadSize(Arguments, 6, PointerSize), ReadPointer(Arguments, 9, PointerSize), ReadSize(Arguments, 8, PointerSize));
            NTSTATUS Status = Resource.Open(Instance, Process, Device, Request, out DxgkResource Opened);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Instance.WinHelper.WriteUInt32(ArgumentsPtr + (ulong)(8 * PointerSize), (uint)Resource.AllocationDriverDataBytes)
                && Instance.WinHelper.WriteUInt32(ArgumentsPtr + (ulong)OffsetResource, Opened.Handle))
                return NTSTATUS.STATUS_SUCCESS;

            Process.Destroy(Instance, Opened);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        private static ulong ReadPointer(ReadOnlySpan<byte> Arguments, int Slot, int PointerSize)
            => WinSysHelper.ReadPointerField(Arguments.Slice(Slot * PointerSize), 0, (uint)PointerSize);

        private static uint ReadSize(ReadOnlySpan<byte> Arguments, int Slot, int PointerSize) => BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(Slot * PointerSize));
    }
}
