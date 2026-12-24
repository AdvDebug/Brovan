using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiFillRgn : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong Region = Instance.WinHelper.GetArg(1);
            ulong Brush = Instance.WinHelper.GetArg(2);

            Win32kHelper.GetRegionScratch(Instance, out List<GdiClipRect> Rects, out _, out _);
            bool Drawn = Win32kHelper.IsKnownDc(Instance, Hdc) && Win32kHelper.TryReadRegion(Instance, Region, Rects)
                && (Rects.Count == 0 || (Win32kHelper.IsPaintingBrush(Instance, Brush) && Win32kHelper.PaintRegion(Instance, Hdc, Rects, Win32kHelper.ReadMixRop(Instance, Hdc), Brush)));
            Instance.SetRawSyscallReturn(Drawn ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
