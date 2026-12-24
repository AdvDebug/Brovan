using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiLineTo : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hdc = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg(2));

            Instance.WinHelper.ReadDcCurrentPosition(Hdc, out int StartX, out int StartY);
            if (!Win32kHelper.HostDrawsShapes(Instance, Hdc))
            {
                bool Drawn = Win32kHelper.DrawLine(Instance, Hdc, StartX, StartY, X, Y);
                if (Drawn)
                    Instance.WinHelper.WriteDcCurrentPosition(Hdc, X, Y);
                Instance.SetRawSyscallReturn(Drawn ? 1UL : 0UL);
                return NTSTATUS.STATUS_SUCCESS;
            }

            ulong Hwnd = Instance.WinHelper.GetHwndFromDc(Hdc);
            ulong PenHandle = Instance.WinHelper.ReadDcSelectedPen(Hdc);
            Win32kPenBrush Pen = Win32kHelper.ResolveDcPenBrush(Instance, Hdc, PenHandle, true);

            if (!Pen.IsNull)
                Instance.WinHelper.EnqueueGdiLine(Hwnd, Hdc, StartX, StartY, X, Y, Pen.ColorRef, Pen.PenWidth);
            Instance.WinHelper.WriteDcCurrentPosition(Hdc, X, Y);

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
