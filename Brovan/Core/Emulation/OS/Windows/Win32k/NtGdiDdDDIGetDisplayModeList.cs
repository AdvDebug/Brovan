using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The current mode is the only one, as in NtUserEnumDisplaySettings.
    internal class NtGdiDdDDIGetDisplayModeList : IWinSyscall
    {
        // D3DKMT_GETDISPLAYMODELIST
        private const int SourceOffset = 4;
        private const int ModesOffset = 8;

        // D3DKMT_DISPLAYMODE
        private const int ModeSize = 0x2C;
        private const uint Progressive = 1;
        private const uint NoRotation = 1;
        private const uint ValidatedAgainstMonitor = 0x1;
        private const uint PreferredPhysicalMode = 0xC7;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> Arguments = stackalloc byte[ModesOffset + 8 + 4];
            Arguments = Arguments.Slice(0, ModesOffset + (int)PointerSize + 4);
            if (!Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.DxgkProcess.TryGet(BinaryPrimitives.ReadUInt32LittleEndian(Arguments), out DxgkAdapter Adapter)
                || BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(SourceOffset)) >= Adapter.SourceCount)
            {
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            int CountOffset = ModesOffset + (int)PointerSize;
            ulong Modes = WinSysHelper.ReadPointerField(Arguments.Slice(ModesOffset), 0, PointerSize);
            uint Room = BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(CountOffset));
            if (!Instance.WinHelper.WriteUInt32(ArgumentsPtr + (ulong)CountOffset, 1))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Modes == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if (Room == 0)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            uint Frequency = Instance.WinHelper.GetPrimaryDisplayFrequency();
            Span<byte> Mode = stackalloc byte[ModeSize];
            BinaryPrimitives.WriteInt32LittleEndian(Mode, HostDisplayMetrics.ScreenWidth);
            BinaryPrimitives.WriteInt32LittleEndian(Mode.Slice(0x04), HostDisplayMetrics.ScreenHeight);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x08), Win32kDxgk.FormatX8R8G8B8);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x0C), Frequency);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x10), Frequency);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x14), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x18), Progressive);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x1C), NoRotation);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x20), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x24), ValidatedAgainstMonitor);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(0x28), PreferredPhysicalMode);
            return Instance.WriteMemory(Modes, Mode) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
