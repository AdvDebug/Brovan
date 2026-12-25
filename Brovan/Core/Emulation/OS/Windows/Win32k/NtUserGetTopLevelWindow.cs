using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetTopLevelWindow : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinWindow Window = Instance.WinHelper.GetSessionWindow(Instance.WinHelper.GetArg(0));
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            ulong Root = NtUserGetAncestor.GetRoot(Instance, Window);
            Instance.SetRawSyscallReturn(Root == Win32kMessageOnlyParent.HwndMessage ? 0 : Root);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
