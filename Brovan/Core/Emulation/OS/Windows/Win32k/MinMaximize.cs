using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: xxxMinMaximizeEx. The host does this for a top-level window.
    internal sealed class MinMaximize : WinCallbackContinuation
    {
        private enum Step
        {
            Ask,
            Limits,
            Open,
            Place,
            Focus,
            Done,
        }

        private enum Target
        {
            Normal,
            Maximized,
            Minimized,
        }

        // NT: what user32 asks for the child that stops being the maximized one.
        private const uint GiveBack = 0xCC;
        private const uint StateChanged = 0x8000;
        private const uint NoCopyBits = 0x0100;
        private const ulong Bottom = 1;

        private readonly ulong Hwnd;
        private readonly uint Command;
        private readonly ulong Result;
        private Step Next;
        private Target Wanted;
        private bool Opens;
        private uint Flags;
        private ulong Limits;
        private GdiClipRect Maximum;

        internal bool KeepsHidden;
        internal bool NoActivate;
        internal WinCallbackContinuation Then;

        internal MinMaximize(ulong Hwnd, uint Command, ulong Result)
        {
            this.Hwnd = Hwnd;
            this.Command = Command;
            this.Result = Result;
        }

        internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
        {
            // Next is the step after the one that asked.
            bool Goes = Next switch
            {
                Step.Limits => Value == 0,
                Step.Place => Value != 0,
                _ => true,
            };

            if (Goes && Run(Emulator))
                return true;

            Value = Result;
            return Then != null && Then.Resume(Emulator, ref Value);
        }

        internal bool Run(BinaryEmulator Instance)
        {
            while (Next != Step.Done)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
                if (Window == null || Window.Destroyed)
                    return false;

                switch (Next++)
                {
                    case Step.Ask:
                        if (Instance.WinHelper.Hooks.Ask(WindowHooks.HcbtMinMax, Hwnd, Command, this))
                            return true;
                        break;

                    case Step.Limits:
                        Wanted = GetTarget(Window);
                        if (Wanted == Target.Minimized)
                        {
                            Next = Step.Place;
                            break;
                        }

                        if (Wanted == Target.Maximized)
                        {
                            if (Window.Maximized && !Window.Minimized && Window.Visible)
                                return false;

                            Maximum = Win32kHelper.GetMaximizedPlace(Instance, Window);
                            if (Win32kHelper.SendMinMaxInfo(Instance, Window, Maximum, out Limits, this))
                                return true;
                        }
                        break;

                    case Step.Open:
                        if (Limits != 0)
                            Win32kHelper.ReadMaximizedPlace(Instance, Limits, ref Maximum);

                        Opens = Window.Minimized;
                        if (Opens && Win32kHelper.InvokeWindowProc(Instance, Hwnd, Window.WndProc, Win32kHelper.WM_QUERYOPEN, 0, 0, this))
                            return true;
                        break;

                    case Step.Place:
                        if (Change(Instance, Window))
                            return true;
                        break;

                    case Step.Focus:
                        if (Opens && (Flags & Win32kHelper.SwpNoActivate) == 0 && Win32kHelper.CanTakeFocus(Instance, Window))
                            Win32kHelper.TakeFocus(Instance, Window, Asked: false);
                        break;
                }
            }

            return false;
        }

        private Target GetTarget(WinWindow Window)
        {
            switch (Command)
            {
                case NtUserShowWindow.SW_SHOWMINIMIZED:
                case NtUserShowWindow.SW_MINIMIZE:
                case NtUserShowWindow.SW_SHOWMINNOACTIVE:
                case NtUserShowWindow.SW_FORCEMINIMIZE:
                    return Target.Minimized;

                case NtUserShowWindow.SW_SHOWMAXIMIZED:
                    return Target.Maximized;

                case NtUserShowWindow.SW_SHOWNOACTIVATE:
                case NtUserShowWindow.SW_RESTORE:
                    return Window.Minimized && Window.WasMaximized ? Target.Maximized : Target.Normal;

                case GiveBack:
                    return Window.MaximizedFromMinimized ? Target.Minimized : Target.Normal;

                default:
                    return Target.Normal;
            }
        }

        private bool Change(BinaryEmulator Instance, WinWindow Window)
        {
            Win32kHelper.GetClientRect(Instance, Window, out int OldX, out int OldY, out int OldWidth, out int OldHeight);
            bool WasMinimized = Window.Minimized;
            ulong InsertAfter = 0;
            GdiClipRect Place = default;

            if (NoActivate || Command is NtUserShowWindow.SW_SHOWNOACTIVATE or NtUserShowWindow.SW_MINIMIZE or NtUserShowWindow.SW_SHOWMINNOACTIVE)
                Flags |= Win32kHelper.SwpNoActivate;
            else if (Command == GiveBack)
                Flags |= Win32kHelper.SwpNoActivate | Win32kHelper.SwpNoZOrder;

            if (Wanted != Target.Minimized)
            {
                Flags |= Win32kHelper.SwpFrameChanged;
                if (Wanted == Target.Maximized || WasMinimized || Window.Maximized)
                    Flags |= StateChanged;
                if (WasMinimized)
                    Flags |= NoCopyBits;

                WindowPlace Normal = Window.NormalPlace ?? new WindowPlace(Window.X, Window.Y, Window.Width, Window.Height);
                Place = Wanted == Target.Maximized ? Maximum : Win32kHelper.MakeRect(Normal.X, Normal.Y, Normal.Width, Normal.Height);
                Window.MaximizedFromMinimized = Wanted == Target.Maximized && WasMinimized;
                Win32kHelper.SetShowState(Window, false, Wanted == Target.Maximized);
            }
            else if (WasMinimized)
            {
                if (Window.Visible)
                    return false;

                Flags |= Win32kHelper.SwpNoMove | Win32kHelper.SwpNoSize | Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate;
            }
            else
            {
                if (Command is NtUserShowWindow.SW_MINIMIZE or NtUserShowWindow.SW_SHOWMINNOACTIVE)
                    InsertAfter = Bottom;

                Place = Win32kHelper.FindMinimizedPlace(Instance, Window);
                if (Win32kHelper.IsInTree(Instance, Window, Instance.WinHelper.FocusWindow))
                    Win32kHelper.TakeFocus(Instance, Instance.WinHelper.GetWindow(Window.ParentHwnd), Asked: false);

                Win32kHelper.SetShowState(Window, true, Window.Maximized);
                Flags |= StateChanged | NoCopyBits | Win32kHelper.SwpFrameChanged;
            }

            Instance.WinHelper.MaterializeUserWindow(Window);
            if (!KeepsHidden && (!Window.Visible || Wanted == Target.Minimized))
                Flags |= Win32kHelper.SwpShowWindow;

            return Win32kHelper.SendWindowPos(Instance, Window, new WinWindowPosChange
            {
                Position = new Win32kHelper.Win32kDeferredWindowPos
                {
                    Hwnd = Hwnd,
                    InsertAfter = InsertAfter,
                    X = Place.Left,
                    Y = Place.Top,
                    Width = Place.Right - Place.Left,
                    Height = Place.Bottom - Place.Top,
                    Flags = Flags,
                },

                // NT: the client area of a minimized window is empty.
                HasOldClient = true,
                OldClientX = OldX,
                OldClientY = OldY,
                OldClientWidth = WasMinimized ? 0 : OldWidth,
                OldClientHeight = WasMinimized ? 0 : OldHeight,
                Result = Result,
                Then = this,
            });
        }
    }
}
