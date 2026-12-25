namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserArrangeIconicWindows : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Parent = Instance.WinHelper.GetWindow(Instance.WinHelper.GetArg(0));
            if (Parent == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (!Win32kHelper.ArrangeMinimizedWindows(Instance, Parent, out int Count))
                Win32kHelper.ReturnAfterNotifications(Instance, (ulong)Count);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
