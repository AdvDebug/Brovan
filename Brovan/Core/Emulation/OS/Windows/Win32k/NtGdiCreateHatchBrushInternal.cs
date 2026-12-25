namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreateHatchBrushInternal : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Style = Instance.WinHelper.GetArg32(0);
            uint ColorRef = Instance.WinHelper.GetArg32(1);

            Instance.SetRawSyscallReturn(Win32kHelper.CreateHatchBrush(Instance, Style, ColorRef));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
