namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreatePatternBrushInternal : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Bitmap = Instance.WinHelper.GetArg(0);

            Instance.SetRawSyscallReturn(Win32kHelper.CreatePatternBrush(Instance, Bitmap));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
