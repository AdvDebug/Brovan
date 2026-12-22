using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiRectInRegion : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Region = Instance.WinHelper.GetArg(0);
            ulong RectPtr = Instance.WinHelper.GetArg(1);

            // NT writes the rectangle back.
            bool Inside = Win32kHelper.TryReadGuestRect(Instance, RectPtr, out GdiClipRect Rect)
                && Instance.IsAccessible(RectPtr, Win32kHelper.GuestRectSize, Write: true)
                && Win32kHelper.IsInRegion(Instance, Region, Rect);
            Instance.SetBooleanSyscallReturn(Inside);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
