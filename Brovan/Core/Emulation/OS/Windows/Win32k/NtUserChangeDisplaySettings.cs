using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserChangeDisplaySettings : IWinSyscall
    {
        private const int DispChangeSuccessful = 0;
        private const int DispChangeFailed = -1;
        private const int DispChangeBadMode = -2;
        private const int DispChangeBadFlags = -4;
        private const int DispChangeBadParam = -5;

        private const uint CdsUpdateRegistry = 0x00000001;
        private const uint CdsGlobal = 0x00000008;
        private const uint CdsUnsafeModes = 0x00000300;
        private const uint CdsReserved = 0x03FFF800;
        private const uint CdsRefused = 0x08000000;
        private const uint CdsNoReset = 0x10000000;
        private const uint CdsResetEx = 0x20000000;
        private const uint CdsReset = 0x40000000;

        private const int SmallestDevMode = 0xBC;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong DevicePtr = Instance.WinHelper.GetArg(0);
            ulong DevModePtr = Instance.WinHelper.GetArg(1);
            uint Flags = (uint)Instance.WinHelper.GetArg(2);

            Instance.SetRawSyscallReturn(unchecked((ulong)(long)Change(Instance, DevicePtr, DevModePtr, Flags)));
            return NTSTATUS.STATUS_SUCCESS;
        }

        // The screen has one mode. NT gives 0 for the mode that is set and sends nothing.
        private static int Change(BinaryEmulator Instance, ulong DevicePtr, ulong DevModePtr, uint Flags)
        {
            if ((Flags & CdsRefused) != 0)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                return DispChangeFailed;
            }

            Span<byte> Mode = stackalloc byte[NtUserEnumDisplaySettings.DevModeSize];
            Mode.Clear();
            if (DevModePtr != 0)
            {
                if (!Instance.ReadMemory(DevModePtr, Mode.Slice(0, SmallestDevMode)))
                    return DispChangeBadMode;

                int Size = BinaryPrimitives.ReadUInt16LittleEndian(Mode.Slice(NtUserEnumDisplaySettings.OffsetSize));
                if (Size < SmallestDevMode || Size > NtUserEnumDisplaySettings.DevModeSize)
                    return DispChangeBadMode;
            }

            if (!AreFlagsValid(Flags))
                return DispChangeBadFlags;

            if (!NtUserEnumDisplaySettings.IsDisplay(Instance, DevicePtr))
                return DispChangeBadParam;

            return NtUserEnumDisplaySettings.IsCurrentMode(Instance, Mode) ? DispChangeSuccessful : DispChangeBadMode;
        }

        private static bool AreFlagsValid(uint Flags)
        {
            if ((Flags & CdsReserved) != 0 || ((Flags & (CdsGlobal | CdsNoReset)) != 0 && (Flags & CdsUpdateRegistry) == 0))
                return false;

            uint Resets = Flags & (CdsNoReset | CdsResetEx | CdsReset);
            if ((Resets & (Resets - 1)) != 0)
                return false;

            return (Flags & CdsUnsafeModes) == 0 || (Flags & (Flags - 1)) == 0;
        }
    }
}
