namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT answers from the nearest ancestor with a DWM redirection surface. Brovan windows have none, so every class
    // fails as NT fails without one, with STATUS_INVALID_PARAMETER.
    internal class NtUserHwndQueryRedirectionInfo : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            if (Instance.WinHelper.GetWindow(Hwnd) == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
        }
    }
}
