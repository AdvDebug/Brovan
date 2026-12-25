using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIQueryResourceInfoFromNtHandle : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;

            Span<byte> Arguments = stackalloc byte[2 * sizeof(ulong)];
            Arguments = Arguments.Slice(0, 2 * PointerSize);
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments)
                || !Instance.WinHelper.DxgkProcess.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkDevice Device))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = DxgkSharedAllocation.ReferenceResource(Instance, WinSysHelper.ReadPointerField(Arguments.Slice(PointerSize), 0, (uint)PointerSize),
                AccessMask.ReadControl, out DxgkSharedResource Resource, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Span<byte> Sizes = stackalloc byte[16];
            Status = Resource.QuerySizes(Device, Sizes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return Instance.WriteMemory(ArgumentsPtr + (ulong)(3 * PointerSize), Sizes) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
