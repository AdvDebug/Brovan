using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetDCPoint : IWinSyscall
    {
        private const uint ViewportExtent = 0x01;
        private const uint WindowExtent = 0x02;
        private const uint ViewportOrigin = 0x04;
        private const uint WindowOrigin = 0x08;
        private const uint AspectRatioFilter = 0x10;
        private const uint ScreenOrigin = 0x20;

        // gdi32full sets it with the origin. win32k answers every point the same with and without it.
        private const uint IgnoredBit = 0x40;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            uint Index = Instance.WinHelper.GetArg32(1);
            ulong PointPtr = Instance.WinHelper.GetArg(2);

            if (!Win32kHelper.TryGetDcMapping(Instance, Hdc, out DcMapping Mapping) || !Win32kHelper.TryGetDcScreenOrigin(Instance, Hdc, out int ScreenX, out int ScreenY))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            (int X, int Y)? Asked = (Index & ~IgnoredBit) switch
            {
                ViewportExtent => (Mapping.ViewportCx, Mapping.ViewportCy),
                WindowExtent => (Mapping.WindowCx, Mapping.WindowCy),
                ViewportOrigin => (Mapping.ViewportX, Mapping.ViewportY),
                WindowOrigin => (Mapping.WindowX, Mapping.WindowY),
                AspectRatioFilter => (0, 0),
                ScreenOrigin => (ScreenX, ScreenY),
                _ => null,
            };
            if (Asked is not (int X, int Y))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Span<byte> Point = stackalloc byte[8];
            BinaryPrimitives.WriteInt32LittleEndian(Point, X);
            BinaryPrimitives.WriteInt32LittleEndian(Point.Slice(4), Y);
            Instance.SetRawSyscallReturn(Instance.WriteMemory(PointPtr, Point) ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
