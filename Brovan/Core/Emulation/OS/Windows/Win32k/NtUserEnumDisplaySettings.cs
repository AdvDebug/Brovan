using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserEnumDisplaySettings : IWinSyscall
    {
        private const uint EnumCurrentSettings = 0xFFFFFFFF;
        private const uint EnumRegistrySettings = 0xFFFFFFFE;

        internal const int DevModeSize = 0xDC;
        private const int OffsetDeviceName = 0x00;
        private const int OffsetSpecVersion = 0x40;
        private const int OffsetDriverVersion = 0x42;
        internal const int OffsetSize = 0x44;
        private const int OffsetFields = 0x48;
        private const int OffsetDisplayOrientation = 0x54;
        private const int OffsetLogPixels = 0xA6;
        private const int OffsetBitsPerPel = 0xA8;
        private const int OffsetPelsWidth = 0xAC;
        private const int OffsetPelsHeight = 0xB0;
        private const int OffsetDisplayFrequency = 0xB8;

        private const uint DmPosition = 0x00000020;
        private const uint DmDisplayOrientation = 0x00000080;
        private const uint DmBitsPerPel = 0x00040000;
        private const uint DmPelsWidth = 0x00080000;
        private const uint DmPelsHeight = 0x00100000;
        private const uint DmDisplayFlags = 0x00200000;
        private const uint DmDisplayFrequency = 0x00400000;
        private const uint DmDisplayFixedOutput = 0x20000000;

        private const uint ListedFields = DmDisplayOrientation | DmBitsPerPel | DmPelsWidth | DmPelsHeight | DmDisplayFlags | DmDisplayFrequency;

        private const ushort SpecVersion = 0x0401;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong DevicePtr = Instance.WinHelper.GetArg(0);
            uint ModeNumber = (uint)Instance.WinHelper.GetArg(1);
            ulong DevModePtr = Instance.WinHelper.GetArg(2);

            if (!Instance.IsAccessible(DevModePtr, DevModeSize, Write: true))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Span<byte> Mode = stackalloc byte[DevModeSize];
            if (!Instance.ReadMemory(DevModePtr, Mode))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (BinaryPrimitives.ReadUInt16LittleEndian(Mode.Slice(OffsetSize)) != DevModeSize)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            if (!IsDisplay(Instance, DevicePtr))
                return NTSTATUS.STATUS_INVALID_PARAMETER_1;

            // Only the current mode is advertised, so an enumerating caller stops after index 0.
            bool Listed = ModeNumber == 0;
            if (!Listed && ModeNumber != EnumCurrentSettings && ModeNumber != EnumRegistrySettings)
                return NTSTATUS.STATUS_INVALID_PARAMETER_2;

            if (Instance.WinHelper.GetPrimaryMonitorHandle() == 0)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            (uint Width, uint Height) = GetSize();
            Mode.Clear();
            Encoding.Unicode.GetBytes(Listed ? "cdd" : "CDD", Mode.Slice(OffsetDeviceName));
            BinaryPrimitives.WriteUInt16LittleEndian(Mode.Slice(OffsetSpecVersion), SpecVersion);
            BinaryPrimitives.WriteUInt16LittleEndian(Mode.Slice(OffsetDriverVersion), SpecVersion);
            BinaryPrimitives.WriteUInt16LittleEndian(Mode.Slice(OffsetSize), DevModeSize);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(OffsetFields), Listed ? ListedFields : ListedFields | DmPosition | DmDisplayFixedOutput);
            BinaryPrimitives.WriteUInt16LittleEndian(Mode.Slice(OffsetLogPixels), (ushort)(ModeNumber == EnumCurrentSettings ? HostDisplayMetrics.SystemDpi : 0));
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(OffsetBitsPerPel), Win32kHelper.DisplayBitsPerPixel);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(OffsetPelsWidth), Width);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(OffsetPelsHeight), Height);
            BinaryPrimitives.WriteUInt32LittleEndian(Mode.Slice(OffsetDisplayFrequency), Instance.WinHelper.GetPrimaryDisplayFrequency());
            return Instance.WriteMemory(DevModePtr, Mode) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        // NT reports the mode in physical pixels whatever the caller's DPI awareness.
        private static (uint Width, uint Height) GetSize()
        {
            return ((uint)Math.Max(HostDisplayMetrics.ScreenWidth, 0), (uint)Math.Max(HostDisplayMetrics.ScreenHeight, 0));
        }

        // A null name is the primary display.
        internal static bool IsDisplay(BinaryEmulator Instance, ulong DevicePtr)
        {
            return DevicePtr == 0 || (Instance.WinHelper.TryReadUnicodeString(DevicePtr, out string Name, out _)
                && string.Equals(Name, Win32kDisplayConfig.AdapterName, StringComparison.OrdinalIgnoreCase));
        }

        // NT: only a field that dmFields names has to match, and it does not match when it is 0. 24 bits per pixel are 32.
        internal static bool IsCurrentMode(BinaryEmulator Instance, ReadOnlySpan<byte> Mode)
        {
            uint Fields = BinaryPrimitives.ReadUInt32LittleEndian(Mode.Slice(OffsetFields));
            (uint Width, uint Height) = GetSize();
            uint Depth = BinaryPrimitives.ReadUInt32LittleEndian(Mode.Slice(OffsetBitsPerPel));
            return Matches(Mode, Fields, DmPelsWidth, OffsetPelsWidth, Width)
                && Matches(Mode, Fields, DmPelsHeight, OffsetPelsHeight, Height)
                && ((Fields & DmBitsPerPel) == 0 || Depth == Win32kHelper.DisplayBitsPerPixel || Depth == 24)
                && Matches(Mode, Fields, DmDisplayFrequency, OffsetDisplayFrequency, Instance.WinHelper.GetPrimaryDisplayFrequency())
                && Matches(Mode, Fields, DmDisplayOrientation, OffsetDisplayOrientation, 0);
        }

        private static bool Matches(ReadOnlySpan<byte> Mode, uint Fields, uint Field, int Offset, uint Current)
        {
            return (Fields & Field) == 0 || BinaryPrimitives.ReadUInt32LittleEndian(Mode.Slice(Offset)) == Current;
        }
    }
}
