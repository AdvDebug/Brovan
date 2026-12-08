using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiSetLayout : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            uint Layout = Instance.WinHelper.GetArg32(2);

            Instance.SetRawSyscallReturn(Instance.WinHelper.TrySetDcLayout(Hdc, Layout, out uint Previous) ? Previous : Win32kHelper.GdiError);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
