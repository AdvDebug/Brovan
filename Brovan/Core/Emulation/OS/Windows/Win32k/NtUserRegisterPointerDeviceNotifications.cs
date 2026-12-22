namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserRegisterPointerDeviceNotifications : IWinSyscall
    {
        // The set of pointer devices does not change here, so a registered window hears nothing.
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Instance.WinHelper.GetArg(0));
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Instance.SetBooleanSyscallReturn(!Window.HearsPointerDevices);
            Window.HearsPointerDevices = true;
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
