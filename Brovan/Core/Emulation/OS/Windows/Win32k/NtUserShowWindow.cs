using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserShowWindow : IWinSyscall
    {
        private const uint SW_HIDE = 0;
        private const uint SW_SHOWNORMAL = 1;
        internal const uint SW_SHOWMINIMIZED = 2;
        internal const uint SW_SHOWMAXIMIZED = 3;
        internal const uint SW_SHOWNOACTIVATE = 4;
        internal const uint SW_SHOW = 5;
        internal const uint SW_MINIMIZE = 6;
        internal const uint SW_SHOWMINNOACTIVE = 7;
        private const uint SW_SHOWNA = 8;
        internal const uint SW_RESTORE = 9;
        private const uint SW_SHOWDEFAULT = 10;
        internal const uint SW_FORCEMINIMIZE = 11;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Command = (uint)Instance.WinHelper.GetArg(1);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Command > SW_FORCEMINIMIZE)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            // NT returns the two state bits of a visible window.
            ulong Result = Window.Visible ? 24UL : 0;
            Instance.SetLastWinError(0);
            if (!Show(Instance, Window, Command, Result))
                Win32kHelper.ReturnAfterNotifications(Instance, Result);

            return NTSTATUS.STATUS_SUCCESS;
        }

        // True while a window procedure runs. The syscall then returns Result.
        internal static bool Show(BinaryEmulator Instance, WinWindow Window, uint Command, ulong Result, bool Asked = false)
        {
            bool WasVisible = Window.Visible;
            bool WasMinimized = Window.Minimized;
            bool Normal = !Window.Minimized && !Window.Maximized;

            // NT: xxxShowWindowEx ignores a command that changes nothing.
            if ((Command == SW_HIDE && !WasVisible)
                || (WasVisible && Command == SW_SHOW)
                || (WasVisible && Normal && (Command == SW_SHOWNORMAL || Command == SW_SHOWNOACTIVATE
                    || Command == SW_RESTORE || Command == SW_SHOWDEFAULT)))
            {
                return false;
            }

            bool KeepsState = Command == SW_HIDE || Command == SW_SHOW || Command == SW_SHOWNA
                || (Normal && (Command == SW_SHOWNORMAL || Command == SW_SHOWNOACTIVATE || Command == SW_RESTORE || Command == SW_SHOWDEFAULT));
            if (KeepsState && Win32kHelper.IsOwnedByCurrentThread(Instance, Window))
                return ShowByPosition(Instance, Window, Command, Result);

            if (!KeepsState && Window.ParentHwnd != 0 && Win32kHelper.IsOwnedByCurrentThread(Instance, Window))
                return new MinMaximize(Window.Hwnd, Command, Result).Run(Instance);

            if (!Asked && !KeepsState && Instance.WinHelper.Hooks.Ask(WindowHooks.HcbtMinMax, Window.Hwnd, Command, new WinHookedShow(Window.Hwnd, Command, Result)))
                return true;

            Win32kHelper.GetClientRect(Instance, Window, out int OldClientX, out int OldClientY, out int OldClientWidth, out int OldClientHeight);
            WindowPlace? NormalPlace = Window.NormalPlace;
            Win32kHelper.SetVisible(Window, Command != SW_HIDE);
            bool Activate = false;
            bool Minimizing = false;

            switch (Command)
            {
                case SW_SHOWMINIMIZED:
                case SW_MINIMIZE:
                case SW_SHOWMINNOACTIVE:
                case SW_FORCEMINIMIZE:
                    Win32kHelper.SetShowState(Window, true, Window.Maximized);
                    Activate = Command == SW_SHOWMINIMIZED;
                    Minimizing = Command == SW_MINIMIZE || Command == SW_FORCEMINIMIZE;
                    break;

                case SW_SHOWMAXIMIZED:
                    Win32kHelper.SetShowState(Window, false, true);
                    Activate = true;
                    break;

                case SW_RESTORE:
                    Win32kHelper.SetShowState(Window, false, Window.Minimized && Window.Maximized);
                    Activate = true;
                    break;

                case SW_SHOWNOACTIVATE:
                    Win32kHelper.SetShowState(Window, false, false);
                    break;

                case SW_SHOW:
                    Activate = true;
                    break;

                case SW_HIDE:
                case SW_SHOWNA:
                    break;

                default:
                    Win32kHelper.SetShowState(Window, false, false);
                    Activate = true;
                    break;
            }

            if (Window.ParentHwnd == 0)
                Instance.WinHelper.LinkTopLevelWindow(Window);

            if (Window.Visible)
            {
                Instance.WinHelper.SetThreadWindowContext(Window);

                if (!WasVisible || (WasMinimized && !Window.Minimized))
                    Win32kHelper.InvalidateWholeWindow(Instance, Window);
                else if (Window.Minimized)
                    Win32kHelper.ClearChildUpdateTrees(Instance, Window);
                else
                    Win32kHelper.MarkWindowDirty(Instance, Window);

                if (!WasVisible)
                    Win32kHelper.InvalidateParentArea(Instance, Window);
            }
            else
            {
                Win32kHelper.ClearUpdateTree(Instance, Window);
                Win32kHelper.InvalidateParentArea(Instance, Window);
            }

            // user32 answers IsWindowVisible and GetWindowLong out of the client window object.
            Instance.WinHelper.MaterializeUserWindow(Window);

            Win32kHelper.ActivateAfterShow(Instance, Window, !Window.Visible || Minimizing, Activate);

            // NT: xxxMinMaximizeEx puts a restored window back to the normal place of its checkpoint.
            if (!Normal && !Window.Minimized && !Window.Maximized && NormalPlace is { } Place)
            {
                return Win32kHelper.SendWindowPos(Instance, Window, new WinWindowPosChange
                {
                    Position = new Win32kHelper.Win32kDeferredWindowPos
                    {
                        Hwnd = Window.Hwnd,
                        X = Place.X,
                        Y = Place.Y,
                        Width = (int)Place.Width,
                        Height = (int)Place.Height,
                        Flags = Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate | Win32kHelper.SwpFrameChanged,
                    },

                    // NT: the client area of a minimized window is empty.
                    HasOldClient = true,
                    OldClientX = OldClientX,
                    OldClientY = OldClientY,
                    OldClientWidth = WasMinimized ? 0 : OldClientWidth,
                    OldClientHeight = WasMinimized ? 0 : OldClientHeight,
                    Result = Result,
                });
            }

            Instance.WinHelper.PresentDesktop();
            return Window.Visible && Win32kHelper.SendOwedSizeMove(Instance, Window, Result);
        }

        private static bool ShowByPosition(BinaryEmulator Instance, WinWindow Window, uint Command, ulong Result)
        {
            uint Flags = Win32kHelper.SwpNoSize | Win32kHelper.SwpNoMove | (Command == SW_HIDE ? Win32kHelper.SwpHideWindow : Win32kHelper.SwpShowWindow);
            if (Command == SW_SHOWNOACTIVATE || Win32kHelper.IsChild(Window) || (Command == SW_HIDE && Window.Hwnd != Instance.WinHelper.ActiveWindow))
                Flags |= Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate;
            else if (Command == SW_SHOWNA)
                Flags |= Win32kHelper.SwpNoActivate;

            return Win32kHelper.ContinueShowWindow(Instance, new WinWindowShow
            {
                Hwnd = Window.Hwnd,
                Step = WinWindowShowStep.Message,
                Shows = Command != SW_HIDE,
                PositionFlags = Flags,
                Result = Result,
            });
        }
    }
}
