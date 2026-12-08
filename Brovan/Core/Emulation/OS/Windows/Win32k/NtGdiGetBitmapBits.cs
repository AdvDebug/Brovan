using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetBitmapBits : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Handle = Instance.WinHelper.GetArg(0);
            uint Count = (uint)Instance.WinHelper.GetArg(1);
            ulong Buffer = Instance.WinHelper.GetArg(2);

            uint Result = 0;
            if (Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap))
            {
                Result = Buffer == 0
                    ? Win32kHelper.GetBitmapBitsSize(Bitmap)
                    : Win32kHelper.CopyBitmapBits(Instance, Bitmap, Buffer, Count, false);
            }

            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
