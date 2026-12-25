using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiSelectBitmap : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong Bitmap = Instance.WinHelper.GetArg(1);

            // NT refuses a bitmap another DC holds, or a deleted one, without setting the last error.
            if (Win32kHelper.IsBitmapHeldElsewhere(Instance, Hdc, Bitmap))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!Win32kHelper.TryGetBitmap(Instance, Bitmap, out Win32kBitmap _) ||
                !Win32kHelper.TrySelectDcBitmap(Instance, Hdc, Bitmap, out ulong Previous))
            {
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Win32kHelper.SetLastGdiError(Instance, 0);
            Instance.SetRawSyscallReturn(Previous);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
