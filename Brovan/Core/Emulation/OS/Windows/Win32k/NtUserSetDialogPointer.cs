using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetDialogPointer : IWinSyscall
    {
        // DLGWINDOWEXTRA of a 32-bit program, the smallest window that NT takes for a dialog.
        private const int MinDialogExtraBytes = 30;

        // DefDlgProcWorker reaches the DLG block that user32 allocated through this slot.
        private const ulong DialogPointerOffset = 0x08;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong Dialog = Instance.WinHelper.GetArg(1);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Window.WindowExtraBytes >= MinDialogExtraBytes)
            {
                Window.IsDialog = Dialog != 0;
                Win32kHelper.MarkWindowDirty(Instance, Window);
                Instance.WinHelper.MaterializeUserWindow(Window);
                if (!Instance._emulator.WriteMemory(Instance.WinHelper.GetWindowExtraBytesAddress(Window) + DialogPointerOffset, Dialog, 8))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);
            }

            Instance.SetLastWinError(0);
            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
