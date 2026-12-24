using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetNearestColor : IWinSyscall
    {
        private const uint ColorInvalid = 0xFFFFFFFF;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            uint Color = Instance.WinHelper.GetArg32(1);
            Instance.SetRawSyscallReturn(Win32kHelper.IsKnownDc(Instance, Hdc) ? Win32kHelper.GetNearestColor(Instance, Hdc, Color) : ColorInvalid);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
