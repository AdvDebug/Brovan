using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetMenuItemRect : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong Handle = Instance.WinHelper.GetArg(1);
            uint Index = (uint)Instance.WinHelper.GetArg(2);
            ulong RectPtr = Instance.WinHelper.GetArg(3);

            WinWindow Window = null;
            if (Hwnd != 0)
            {
                Window = Instance.WinHelper.GetWindow(Hwnd);
                if (Window == null)
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);
            }

            WinMenu Menu = Win32kMenu.Validate(Instance, Handle);
            if (Menu == null)
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            return Win32kMenu.AnswerFromBar(Instance, Window, Menu, () => Answer(Instance, Window, Menu, Index, RectPtr) ? 1u : 0u);
        }

        private static bool Answer(BinaryEmulator Instance, WinWindow Window, WinMenu Menu, uint Index, ulong RectPtr)
        {
            // NT: the rectangle is written on failure too, empty.
            bool Found = Win32kMenu.GetItemRect(Instance, Window, Menu, Index, out GdiClipRect Rect);
            if (Window != null)
                Rect = Win32kDpi.ConvertRect(Rect, Window.DpiContext, Win32kDpi.GetThreadContext(Instance));
            if (Win32kHelper.TryWriteGuestRect(Instance, RectPtr, Rect))
                return Found;

            Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
            return false;
        }
    }
}
