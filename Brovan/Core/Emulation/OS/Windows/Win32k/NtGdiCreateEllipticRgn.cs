using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreateEllipticRgn : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (!Win32kHelper.TryGetRegionRect(Instance, out GdiClipRect Rect))
                return NTSTATUS.STATUS_SUCCESS;

            RegionPath Path = new RegionPath();
            Path.AddEllipse(PathBox.OfRegion(Rect));
            ulong Region = Win32kHelper.CreatePathRegion(Instance, Path, false);
            if (Region == 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);

            Instance.SetRawSyscallReturn(Region);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
