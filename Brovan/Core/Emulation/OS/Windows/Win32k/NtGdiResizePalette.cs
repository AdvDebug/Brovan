using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiResizePalette : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            bool Resized = Win32kHelper.TryResizePalette(Instance, Instance.WinHelper.GetArg(0), (int)Instance.WinHelper.GetArg32(1));
            Instance.SetBooleanSyscallReturn(Resized);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
