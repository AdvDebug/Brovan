using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiFrameRgn : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong Region = Instance.WinHelper.GetArg(1);
            ulong Brush = Instance.WinHelper.GetArg(2);
            int Width = unchecked((int)Instance.WinHelper.GetArg32(3));
            int Height = unchecked((int)Instance.WinHelper.GetArg32(4));
            Width = unchecked(Width < 0 ? -Width : Width);
            Height = unchecked(Height < 0 ? -Height : Height);

            List<GdiClipRect> Frame = new();
            bool Drawn = Win32kHelper.IsKnownDc(Instance, Hdc) && Width > 0 && Height > 0 && Win32kHelper.TryFrameRegion(Instance, Region, Width, Height, Frame)
                && (Frame.Count == 0 || (Win32kHelper.IsPaintingBrush(Instance, Brush) && Win32kHelper.PaintRegion(Instance, Hdc, Frame, Win32kHelper.ReadMixRop(Instance, Hdc), Brush)));
            Instance.SetRawSyscallReturn(Drawn ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
