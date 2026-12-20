using static Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCloseDesktop : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong Handle = Helper.GetArg(0);

            if (!Helper.HandleManager.TryGetHandle(Handle, out ulong Key, out HandleEntry Entry) || Entry.Object is not WinDesktop)
                return FailWithError(Instance, ERROR_INVALID_HANDLE);

            if (Helper.IsThreadDesktopHandle(Key))
                return FailWithError(Instance, ERROR_BUSY);

            // NT: a handle marked protect from close stays open and the call still answers TRUE. CloseWindowStation
            // fails for such a handle.
            if ((Entry.Flags & ObjectHandleFlags.ProtectFromClose) == 0)
                Helper.CloseHandle(Key);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
