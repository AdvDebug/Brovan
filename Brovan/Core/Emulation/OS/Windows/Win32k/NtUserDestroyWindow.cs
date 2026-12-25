using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserDestroyWindow : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);

            // NT: xxxDestroyWindow_Phase1 ends the menu of the window first.
            if (MenuLoop.IsNotifiedBy(Instance.CurrentThread, Hwnd))
                return Win32kRoutine.Start(Instance, Routine => MenuLoop.DestroyOwner(Instance, Routine, Hwnd));

            if (!Instance.WinHelper.DestroyWindow(Hwnd, 1, out bool Deferred))
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!Deferred)
                Win32kHelper.ReturnAfterNotifications(Instance, 1);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}