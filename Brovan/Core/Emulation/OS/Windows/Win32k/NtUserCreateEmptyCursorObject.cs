using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCreateEmptyCursorObject : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Handle = Instance.WinHelper.ReserveUserHandle(WinSysHelper.UserHandleTypeCursor);

            // The object exists before SetCursorIconDataEx fills it in, so DestroyCursor has to find it.
            if (Handle != 0)
                Win32kHelper.SetCursorIconData(Instance, Handle, new Win32kHelper.Win32kCursorIcon { IsEmpty = true });

            Instance.SetLastWinError(Handle == 0 ? Win32kHelper.ERROR_INVALID_PARAMETER : Win32kHelper.ERROR_SUCCESS);
            Instance.SetRawSyscallReturn(Handle);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
