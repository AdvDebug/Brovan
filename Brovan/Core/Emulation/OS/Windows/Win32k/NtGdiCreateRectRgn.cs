using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreateRectRgn : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kHelper.TryGetRegionRect(Instance, out GdiClipRect Rect))
                Instance.SetRawSyscallReturn(Win32kHelper.CreateRectRegion(Instance, Rect));

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
