using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetClipCursor : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong RectPtr = Instance.WinHelper.GetArg(0);

            if (RectPtr == 0 || !Instance.IsRegionMapped(RectPtr, 16))
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // An unclipped cursor reports the whole virtual screen, not an empty rectangle.
            uint Context = Win32kDpi.GetThreadContext(Instance);
            if (!Win32kHelper.TryGetCursorClip(Instance, Context, out GdiClipRect Clip))
                Clip = Win32kDpi.GetScreenRect(Context);

            Win32kHelper.TryWriteGuestRect(Instance, RectPtr, Clip);

            Instance.SetLastWinError(Win32kHelper.ERROR_SUCCESS);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
