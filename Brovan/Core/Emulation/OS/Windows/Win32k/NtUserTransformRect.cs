using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserTransformRect : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong RectPtr = Instance.WinHelper.GetArg(0);
            uint To = (uint)Instance.WinHelper.GetArg(1);
            uint From = (uint)Instance.WinHelper.GetArg(2);
            if (!Win32kDpi.IsValidContext(To) || !Win32kDpi.IsValidContext(From))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!Win32kHelper.TryReadGuestRect(Instance, RectPtr, out GdiClipRect Rect)
                || !Win32kHelper.TryWriteGuestRect(Instance, RectPtr, Win32kDpi.ConvertRect(Rect, From, To)))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
