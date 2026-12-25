using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiAngleArc : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg32(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg32(2));
            uint Radius = Instance.WinHelper.GetArg32(3);
            float Start = BitConverter.UInt32BitsToSingle(Instance.WinHelper.GetArg32(4));
            float Length = BitConverter.UInt32BitsToSingle(Instance.WinHelper.GetArg32(5));

            bool Drawn = false;
            if (!Win32kHelper.IsKnownDc(Instance, Hdc))
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);
            else if ((long)X - Radius < int.MinValue || (long)X + Radius > int.MaxValue || (long)Y - Radius < int.MinValue || (long)Y + Radius > int.MaxValue)
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            else if (float.IsFinite(Start) && float.IsFinite(Length))
                Drawn = Win32kHelper.DrawAngleArc(Instance, Hdc, new GdiClipRect { Left = X - (int)Radius, Top = Y - (int)Radius, Right = X + (int)Radius, Bottom = Y + (int)Radius }, Start, Length);
            Instance.SetBooleanSyscallReturn(Drawn);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
