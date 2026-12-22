using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiSetRectRgn : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Region = Instance.WinHelper.GetArg(0);
            GdiClipRect Rect = Win32kHelper.OrderRect((int)Instance.WinHelper.GetArg(1), (int)Instance.WinHelper.GetArg(2),
                (int)Instance.WinHelper.GetArg(3), (int)Instance.WinHelper.GetArg(4));

            Win32kHelper.GetRegionScratch(Instance, out List<GdiClipRect> Rects, out _, out _);
            Win32kHelper.UnionRect(Instance, Rects, Rect);
            Instance.SetBooleanSyscallReturn(Win32kHelper.WriteRegion(Instance, Region, Rects) != Win32kHelper.RegionError);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
