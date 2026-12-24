using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreateHalftonePalette : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetRawSyscallReturn(Win32kHelper.CreateHalftonePalette(Instance));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
