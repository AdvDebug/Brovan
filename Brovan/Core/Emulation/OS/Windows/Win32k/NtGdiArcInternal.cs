using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiArcInternal : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Kind = Instance.WinHelper.GetArg32(0);
            ulong Hdc = Instance.WinHelper.GetArg(1);
            GdiClipRect Box = new GdiClipRect { Left = Read(2), Top = Read(3), Right = Read(4), Bottom = Read(5) };
            GdiPoint From = new GdiPoint { X = Read(6), Y = Read(7) };
            GdiPoint To = new GdiPoint { X = Read(8), Y = Read(9) };

            bool Drawn = false;
            if (!Win32kHelper.IsKnownDc(Instance, Hdc))
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);
            else if (Kind > (uint)ArcKind.Pie)
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            else
                Drawn = Win32kHelper.DrawArc(Instance, Hdc, (ArcKind)Kind, Box, From, To);

            Instance.SetRawSyscallReturn(Drawn ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;

            int Read(int Index) => unchecked((int)Instance.WinHelper.GetArg32(Index));
        }
    }
}
