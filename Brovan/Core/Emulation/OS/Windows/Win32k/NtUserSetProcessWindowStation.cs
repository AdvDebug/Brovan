using static Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetProcessWindowStation : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong Handle = Helper.GetArg(0);

            if (!Helper.HandleManager.TryGetHandle(Handle, out ulong Key, out HandleEntry Entry) || Entry.Object is not WinWindowStation Station)
                return FailWithError(Instance, ERROR_INVALID_HANDLE);

            Helper.SetProcessWindowStation(Key, Station);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
