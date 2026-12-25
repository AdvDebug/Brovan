using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIReleaseKeyedMutex : IWinSyscall
    {
        private const int OffsetKey = 8;
        private const int OffsetFenceValue = 16;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            Span<byte> Arguments = stackalloc byte[OffsetFenceValue + sizeof(ulong)];
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments)
                || !Instance.WinHelper.DxgkProcess.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkKeyedMutexHandle Giver))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            return Giver.Mutex.Release(Instance, Giver, BinaryPrimitives.ReadUInt64LittleEndian(Arguments.Slice(OffsetKey)),
                BinaryPrimitives.ReadUInt64LittleEndian(Arguments.Slice(OffsetFenceValue)));
        }
    }
}
