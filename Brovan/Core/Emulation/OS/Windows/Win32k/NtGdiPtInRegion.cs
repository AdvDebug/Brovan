using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiPtInRegion : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Region = Instance.WinHelper.GetArg(0);
            int X = (int)Instance.WinHelper.GetArg(1);
            int Y = (int)Instance.WinHelper.GetArg(2);

            GdiClipRect Point = new GdiClipRect { Left = X, Top = Y, Right = X, Bottom = Y };
            Instance.SetBooleanSyscallReturn(Win32kHelper.IsInRegion(Instance, Region, Point));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
