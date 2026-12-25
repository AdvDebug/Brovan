using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIAcquireKeyedMutex : IWinSyscall
    {
        private const int OffsetKey = 8;
        private const int OffsetTimeout = 16;
        private const int OffsetFenceValue = 24;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            Span<byte> Arguments = stackalloc byte[OffsetFenceValue];
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            long? Timeout = null;
            ulong TimeoutPtr = WinSysHelper.ReadPointerField(Arguments.Slice(OffsetTimeout), 0, (uint)Instance.WinHelper.PointerSize);
            if (TimeoutPtr != 0)
            {
                Span<byte> Interval = stackalloc byte[sizeof(long)];
                if (!Instance.ReadMemory(TimeoutPtr, Interval))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Timeout = BinaryPrimitives.ReadInt64LittleEndian(Interval);
            }

            if (!Instance.WinHelper.DxgkProcess.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkKeyedMutexHandle Taker))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            return Taker.Mutex.Acquire(Instance, Taker, BinaryPrimitives.ReadUInt64LittleEndian(Arguments.Slice(OffsetKey)), Timeout,
                ArgumentsPtr + OffsetFenceValue);
        }
    }
}
