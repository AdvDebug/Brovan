namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: the menu keys of xxxRealDefWindowProc.
    internal static class MenuKeys
    {
        private const uint WM_SYSCOMMAND = 0x0112;
        private const uint VkTab = 0x09;
        private const uint VkMenu = 0x12;
        private const uint VkEscape = 0x1B;
        private const uint VkF10 = 0x79;
        private const ulong AltHeld = 1UL << 29;
        private const ulong WasDown = 1UL << 30;

        internal static bool TryHandle(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, ulong LParam, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            WindowsThreadState State = WinEmulatedThread.GetState(Instance.CurrentThread);
            uint Key = (uint)WParam;
            bool Sent = false;
            switch (Message)
            {
                case WM_SYSCOMMAND when (WParam & 0xFFF0) is MenuLoop.ScKeyMenu or MenuLoop.ScMouseMenu:
                    if (Win32kHelper.GetCaptureOfThread(Instance, Instance.CurrentThread.ThreadId) == 0 && (Window.Style & Win32kHelper.WindowStyleDisabled) == 0)
                        return MenuLoop.TryStartBar(Instance, Window, (uint)WParam & 0xFFF0, LParam, out Status);
                    break;

                case Win32kHelper.WM_SYSKEYDOWN when (LParam & AltHeld) != 0:
                    State.F10Down = false;
                    if ((LParam & WasDown) != 0)
                        break;

                    State.AltAlone = Key == VkMenu && !State.AltAlone;
                    if (State.AltAlone && GetTopLevel(Instance, Window) is { } Shown)
                        return Underline(Instance, Shown, true, out Status);
                    break;

                case Win32kHelper.WM_SYSKEYDOWN when Key == VkF10:
                case Win32kHelper.WM_KEYDOWN when Key == VkF10:
                    State.F10Down = true;
                    if ((Win32kHelper.GetKeyState(Instance, Win32kHelper.VkShift) & 0x8000) != 0)
                    {
                        Status = ContextMenu.Ask(Instance, Window, ContextMenu.ByKeyboard);
                        return true;
                    }
                    break;

                case Win32kHelper.WM_KEYUP:
                case Win32kHelper.WM_SYSKEYUP:
                {
                    WinWindow Top = GetTopLevel(Instance, Window);
                    bool Starts = Key == VkMenu ? State.AltAlone : Key == VkF10 && State.F10Down;
                    State.AltAlone = State.F10Down = false;
                    if (Top == null)
                        break;

                    if (Starts)
                        Sent = Win32kHelper.InvokeWindowProc(Instance, Top.Hwnd, Top.WndProc, WM_SYSCOMMAND, MenuLoop.ScKeyMenu, 0, DeferredSyscallResult: 0);
                    else if (Key == VkMenu)
                        return Underline(Instance, Top, false, out Status);
                    break;
                }

                case Win32kHelper.WM_SYSCHAR:
                    State.AltAlone = false;
                    if ((LParam & AltHeld) == 0 || Key is 0 or VkTab or VkEscape)
                        break;

                    if (Key == ' ' && Win32kHelper.IsChild(Window))
                    {
                        if (Instance.WinHelper.GetWindow(Window.ParentHwnd) is { } Parent && Win32kHelper.IsOwnedByCurrentThread(Instance, Parent))
                            Sent = Win32kHelper.InvokeWindowProc(Instance, Parent.Hwnd, Parent.WndProc, Message, WParam, LParam, DeferredSyscallResult: 0);
                    }
                    else
                    {
                        Sent = Win32kHelper.InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_SYSCOMMAND, MenuLoop.ScKeyMenu, WParam, DeferredSyscallResult: 0);
                    }
                    break;

                default:
                    return false;
            }

            if (!Sent)
                Instance.SetRawSyscallReturn(0);
            return true;
        }

        private static bool Underline(BinaryEmulator Instance, WinWindow Window, bool Shown, out NTSTATUS Status)
        {
            Status = Win32kRoutine.Start(Instance, _ => Win32kMenu.SetBarUnderlines(Instance, Window, Shown));
            return true;
        }

        private static WinWindow GetTopLevel(BinaryEmulator Instance, WinWindow Window)
            => Instance.WinHelper.GetRootWindow(Window) is { } Root && Win32kHelper.IsOwnedByCurrentThread(Instance, Root) ? Root : null;
    }
}
