using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserTrackPopupMenuEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Menu = Instance.WinHelper.GetArg(0);
            uint Flags = Instance.WinHelper.GetArg32(1);
            int X = (int)Instance.WinHelper.GetArg32(2);
            int Y = (int)Instance.WinHelper.GetArg32(3);
            ulong Hwnd = Instance.WinHelper.GetArg(4);
            ulong Parameters = Instance.WinHelper.GetArg(5);
            return MenuLoop.Track(Instance, Menu, Flags, X, Y, Hwnd, Parameters);
        }
    }
}
