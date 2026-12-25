using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCsDdeUninitialize : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            const ulong Result = 1;
            if (Instance.WinHelper.Dde.TryRemove(Instance.WinHelper.GetArg(0), out ulong Window)
                && Instance.WinHelper.DestroyWindow(Window, Result, out bool Deferred) && Deferred)
                return NTSTATUS.STATUS_SUCCESS;

            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
