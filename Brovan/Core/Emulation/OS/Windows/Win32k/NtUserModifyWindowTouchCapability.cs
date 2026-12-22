namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserModifyWindowTouchCapability : IWinSyscall
    {
        private const uint TWF_FINETOUCH = 0x00000001;
        private const uint TWF_WANTPALM = 0x00000002;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Instance.WinHelper.GetArg(0));
            uint Flags = (uint)Instance.WinHelper.GetArg(1);
            bool Register = (uint)Instance.WinHelper.GetArg(2) != 0;

            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if ((Flags & ~(TWF_FINETOUCH | TWF_WANTPALM)) != 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_FLAGS);

            if (!Win32kHelper.IsOwnedByCurrentThread(Instance, Window))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_ACCESS_DENIED);

            Window.TouchFlags = Register ? Flags : null;
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
