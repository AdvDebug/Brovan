using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiSetPixel : IWinSyscall
    {
        private const uint ColorInvalid = 0xFFFFFFFF;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg32(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg32(2));
            uint Color = Instance.WinHelper.GetArg32(3);

            uint Drawn = ColorInvalid;
            if (!Win32kHelper.HasScale(Instance, Hdc) && Win32kHelper.IsDcAreaVisible(Instance, Hdc, X, Y, unchecked(X + 1), unchecked(Y + 1)))
            {
                uint Nearest = Win32kHelper.GetNearestColor(Instance, Hdc, Color);
                if (Win32kHelper.PatBltDcPixels(Instance, Hdc, X, Y, 1, 1, Win32kHelper.PatCopy, Nearest))
                    Drawn = Nearest;
            }

            Instance.SetRawSyscallReturn(Drawn);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
