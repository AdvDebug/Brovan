using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetDCPoint : IWinSyscall
    {
        private const uint IndexViewportExtent = 1;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            uint Index = Instance.WinHelper.GetArg32(1);
            ulong PointPtr = Instance.WinHelper.GetArg(2);

            if (Index != IndexViewportExtent || !Win32kHelper.TryGetDcMapping(Instance, Hdc, out DcMapping Mapping))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Span<byte> Point = stackalloc byte[8];
            BinaryPrimitives.WriteInt32LittleEndian(Point, Mapping.ViewportCx);
            BinaryPrimitives.WriteInt32LittleEndian(Point.Slice(4), Mapping.ViewportCy);
            Instance.SetRawSyscallReturn(Instance.WriteMemory(PointPtr, Point) ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
