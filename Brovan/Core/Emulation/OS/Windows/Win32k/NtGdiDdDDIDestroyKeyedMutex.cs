namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIDestroyKeyedMutex : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (!Win32kDxgk.TryGetHandleArgument(Instance, out DxgkKeyedMutexHandle Opened))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Instance.WinHelper.DxgkProcess.Destroy(Instance, Opened);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
