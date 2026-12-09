using System.Buffers;
using System.Buffers.Binary;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIDestroyAllocation2 : IWinSyscall
    {
        private const int OffsetResource = 4;
        private const int OffsetList = 8;

        public NTSTATUS Handle(BinaryEmulator Instance) => Destroy(Instance);

        // D3DKMT_DESTROYALLOCATION2 adds trailing flags to the common layout.
        internal static NTSTATUS Destroy(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;
            int OffsetCount = OffsetList + PointerSize;

            Span<byte> Arguments = stackalloc byte[24];
            Arguments = Arguments.Slice(0, OffsetCount + 4);
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            if (!Process.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkDevice Device))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Count = BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetCount));
            uint ResourceHandle = BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(OffsetResource));
            if (ResourceHandle != 0)
            {
                if (Count != 0)
                    return Instance.WinUnimplemented;

                if (!Process.TryGet(ResourceHandle, Device, out DxgkResource Resource))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                Process.Destroy(Instance, Resource);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Count == 0 || Count > MemoryBudget.DxgkHandles)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong ListPtr = WinSysHelper.ReadPointerField(Arguments.Slice(OffsetList), 0, (uint)PointerSize);
            DxgkAllocation[] Rented = ArrayPool<DxgkAllocation>.Shared.Rent((int)Count);
            try
            {
                Span<DxgkAllocation> Allocations = Rented.AsSpan(0, (int)Count);
                NTSTATUS Status = Process.TryResolve(Instance, Device, ListPtr, Allocations);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                foreach (DxgkAllocation Allocation in Allocations)
                {
                    if (Allocation.Resource != null)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                }

                foreach (DxgkAllocation Allocation in Allocations)
                    Process.Destroy(Instance, Allocation);

                return NTSTATUS.STATUS_SUCCESS;
            }
            finally
            {
                ArrayPool<DxgkAllocation>.Shared.Return(Rented, clearArray: true);
            }
        }
    }
}
