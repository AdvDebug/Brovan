using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // tagPOPUPMENU. The popup of a menu window belongs to its window, the one of a menu bar to the loop.
    internal sealed class MenuPopup
    {
        internal readonly MenuLoop Loop;
        internal WinWindow Window;
        internal MenuPopup Previous;
        internal MenuPopup Next;
        internal int Selected = -1;
        internal int Dropped = -1;
        internal bool IsMenuBar;
        internal bool HasMenuBar;
        internal bool IsSystemMenu;
        internal bool IsTrackPopup;
        internal bool DroppedLeft;
        internal bool HierarchyDropped;
        internal bool DropNextPopup;
        internal bool Toggle;
        internal bool AboutToHide;
        internal bool ShowTimer;
        internal bool HideTimer;
        internal bool OwesUninit;
        internal bool Gone;

        internal WinMenu Menu { get; private set; }

        // The menu that a bar switches to: its system menu, or the bar while the system menu is open.
        internal WinMenu Alternate { get; private set; }

        internal MenuPopup(MenuLoop Loop, WinMenu Menu)
        {
            this.Loop = Loop;
            this.Menu = Menu;
            if (Menu != null)
                Win32kMenu.Hold(Menu);
        }

        internal void SetBarMenus(WinMenu Main, WinMenu Other, bool System)
        {
            Menu = Main;
            Alternate = Other;
            IsSystemMenu = System;
            Win32kMenu.Hold(Main);
            if (Other != null)
                Win32kMenu.Hold(Other);
        }

        internal void SwitchMenus()
        {
            (Menu, Alternate) = (Alternate, Menu);
            IsSystemMenu = !IsSystemMenu;
        }

        // NT looks at an inserted item without a sign, so a popup that has no item selected gets its first one.
        internal void ShiftItems(int From, bool Inserted)
        {
            Selected = Shift(Selected);
            if (HierarchyDropped)
                Dropped = Shift(Dropped);

            int Shift(int Index) => Inserted ? ((uint)Index >= (uint)From ? Index + 1 : Index) : Index == From ? -1 : Index > From ? Index - 1 : Index;
        }

        internal WinMenuItem Item(int Index) => Menu != null && (uint)Index < (uint)Menu.Items.Count ? Menu.Items[Index] : null;

        // Runs no guest code. The loop finds the popup gone.
        internal void Release(BinaryEmulator Instance)
        {
            if (Gone)
                return;

            Gone = true;
            if (Previous != null && Previous.Next == this)
            {
                Previous.Next = null;
                Previous.HierarchyDropped = false;
            }

            if (Next != null)
                Next.Previous = null;
            if (Loop.Active == this)
                Loop.Active = Previous is { IsMenuBar: false } ? Previous : null;

            LetGo(Instance, Menu);
            LetGo(Instance, Alternate);
        }

        private static void LetGo(BinaryEmulator Instance, WinMenu Menu)
        {
            if (Menu == null)
                return;

            Win32kMenu.ClearHilite(Instance, Menu);
            Win32kMenu.LetGo(Instance, Menu);
        }
    }

    internal readonly struct MenuHit
    {
        internal readonly MenuPopup Popup;
        internal readonly int Item;
        internal readonly bool Alternate;

        internal MenuHit(MenuPopup Popup, int Item, bool Alternate = false)
        {
            this.Popup = Popup;
            this.Item = Item;
            this.Alternate = Alternate;
        }
    }

    // tagMENUSTATE with xxxMNLoop and the functions around it. Names in comments are those of win32kfull. A program can do
    // anything while a step runs, so each step is followed by a look at what is still there.
    internal sealed class MenuLoop
    {
        private const uint TpmRightButton = 0x0002;
        private const uint TpmCenterAlign = 0x0004;
        private const uint TpmRightAlign = 0x0008;
        private const uint TpmVCenterAlign = 0x0010;
        private const uint TpmBottomAlign = 0x0020;
        private const uint TpmVertical = 0x0040;
        private const uint TpmNoNotify = 0x0080;
        private const uint TpmReturnCommand = 0x0100;
        private const uint TpmSystemMenu = 0x0200;
        private const uint TpmRecurse = 0x0001;
        private const uint TpmLayoutRtl = 0x8000;
        private const uint TpmWorkArea = 0x10000;
        private const uint TpmValid = 0x1FFFF;
        private const uint TpmParamsSize = 20;

        private const uint WM_SETCURSOR = 0x0020;
        private const uint WM_HELP = 0x0053;
        private const uint WM_ENTERIDLE = 0x0121;
        internal const uint WM_MENUSELECT = 0x011F;
        private const uint WM_MENUCHAR = 0x0120;
        private const uint WM_MENURBUTTONUP = 0x0122;
        private const uint WM_MENUCOMMAND = 0x0126;
        private const uint WM_ENTERMENULOOP = 0x0211;
        private const uint WM_EXITMENULOOP = 0x0212;
        private const uint WM_NEXTMENU = 0x0213;
        private const uint WM_INITMENU = 0x0116;
        private const uint WM_INITMENUPOPUP = 0x0117;
        private const uint WM_UNINITMENUPOPUP = 0x0125;
        private const uint WM_COMMAND = 0x0111;
        private const uint WM_SYSCOMMAND = 0x0112;
        private const uint WM_NCLBUTTONDOWN = 0x00A1;
        private const uint WM_NCLBUTTONUP = 0x00A2;
        private const uint WM_NCLBUTTONDBLCLK = 0x00A3;
        private const uint WM_NCRBUTTONDOWN = 0x00A4;
        private const uint WM_NCRBUTTONUP = 0x00A5;
        private const uint WM_NCRBUTTONDBLCLK = 0x00A6;
        private const uint WM_NCMOUSEMOVE = 0x00A0;
        private const uint WM_LBUTTONDBLCLK = 0x0203;
        private const uint WM_RBUTTONDBLCLK = 0x0206;

        private const int MsgfMenu = 2;
        private const uint MenuSelectMouse = 0x8000;
        private const uint MenuSelectSystem = 0x2000;
        private const uint MenuSelectPopup = 0x0010;
        private const uint MenuCharClose = 1;
        private const uint MenuCharExecute = 2;
        private const uint MenuCharSelect = 3;

        private const ulong ShowTimerId = 0xFFFE;
        private const ulong HideTimerId = 0xFFFF;
        internal const int ScrollUp = -3;
        internal const int ScrollDown = -4;

        private const byte VkLeftButton = 0x01;
        private const byte VkRightButton = 0x02;
        private const uint VkCancel = 0x03;
        private const uint VkReturn = 0x0D;
        private const uint VkMenu = 0x12;
        private const uint VkEscape = 0x1B;
        private const uint VkLeft = 0x25;
        private const uint VkUp = 0x26;
        private const uint VkRight = 0x27;
        private const uint VkDown = 0x28;
        private const uint VkF1 = 0x70;
        private const uint VkF10 = 0x79;

        private readonly BinaryEmulator Instance;
        private readonly MenuLoop Outer;
        private readonly ulong Notify;

        internal ulong NotifyHandle => Notify;

        // NT: also when the user wants them always, or no visual effects.
        internal bool Underlines
        {
            get
            {
                const ulong KeyboardCues = 0x20;
                const ulong UiEffects = 0x80000000;

                ulong Preferences = Win32kHelper.GetUserPreferencesMask(Instance);
                return KeyUsed || (Preferences & KeyboardCues) != 0 || (Preferences & UiEffects) == 0;
            }
        }

        internal MenuPopup Root;
        internal MenuPopup Active;
        private bool KeyUsed;
        private bool RightToLeft;
        private bool RightButton;
        private bool ReturnsCommand;
        private bool NoNotify;
        private bool FirstClick;
        private bool ByPosition;
        private bool ByKeyboard;
        private bool ButtonIsDown;
        private bool Cancelled;
        private bool Inside;
        private bool HoldsCapture;
        private int LastX;
        private int LastY;
        private ulong Command;
        private uint Activation;

        private MenuLoop(BinaryEmulator Instance, WinWindow Notify, MenuLoop Outer)
        {
            this.Instance = Instance;
            this.Notify = Notify.Hwnd;
            this.Outer = Outer;
            Activation = Instance.WinHelper.ActivationChanges;
        }

        internal static MenuLoop Of(EmulatedThread Thread) => WinEmulatedThread.TryGetState(Thread)?.MenuLoop;

        // NT: QF_CAPTURELOCKED. The program can neither take nor release the capture of a menu.
        internal static bool LocksCapture(BinaryEmulator Instance) => Of(Instance.CurrentThread) is { HoldsCapture: true };

        internal static void Describe(EmulatedThread Thread, out ulong Owner, out bool Popup, out bool System)
        {
            MenuLoop Loop = Of(Thread);
            Owner = Loop?.Notify ?? 0;
            Popup = Loop?.Root is { IsTrackPopup: true };
            System = Loop?.Root is { IsSystemMenu: true };
        }

        // NT: NtUserEndMenu succeeds also without a menu.
        internal static void End(BinaryEmulator Instance)
        {
            if (Of(Instance.CurrentThread) is { } Loop)
                Loop.Inside = false;
        }

        // For a press on another program that takes no activation from this one. NT: xxxDeactivate tells the capture first.
        internal static void EndAll(BinaryEmulator Instance)
        {
            foreach (EmulatedThread Thread in Instance.Threads.Values)
            {
                if (Of(Thread) is { } Loop)
                    Win32kHelper.PostNotification(Instance, Loop.Notify, Win32kHelper.WM_CANCELMODE, 0, 0, WithoutSender: true);
            }
        }

        // NT: MNGetPopupFromMenu.
        internal static MenuPopup FindShown(BinaryEmulator Instance, WinMenu Menu)
        {
            if (Menu.Notify == 0 || Instance.WinHelper.GetWindow(Menu.Notify) is not { } Window
                || !Instance.Threads.TryGetValue(Window.OwnerThreadId, out EmulatedThread Thread) || Of(Thread) is not { Inside: true } Loop)
            {
                return null;
            }

            MenuPopup Popup = Loop.Root;
            while (Popup != null && Popup.Menu != Menu)
                Popup = Popup.Next;
            return Popup is { IsMenuBar: false, Gone: false } ? Popup : null;
        }

        // Ends a syscall that can change a menu. NT brings the popups that show it up to date first.
        internal static NTSTATUS Answer(BinaryEmulator Instance, ulong Result)
        {
            List<MenuPopup> Changed = Win32kMenu.GetChangedPopups(Instance);
            if (Changed.Count == 0)
            {
                Instance.SetRawSyscallReturn(Result);
                return NTSTATUS.STATUS_SUCCESS;
            }

            MenuPopup[] Popups = Changed.ToArray();
            Changed.Clear();
            return Win32kRoutine.Start(Instance, Routine => UpdateShown(Routine, Popups, Result));
        }

        private static IEnumerator<RoutineStep> UpdateShown(Win32kRoutine R, MenuPopup[] Popups, ulong Result)
        {
            foreach (MenuPopup Popup in Popups)
                yield return RoutineStep.Call(Popup.Loop.Update(Popup));
            R.ReturnValue = Result;
        }

        // NT: xxxMNUpdateShownMenu, which scrolls the items below an inserted one.
        private IEnumerator<RoutineStep> Update(MenuPopup Popup)
        {
            if (Popup.Gone)
                yield break;

            if (Popup.Menu.Width == 0)
            {
                yield return RoutineStep.Call(MenuDrawing.MeasureItems(Instance, Popup.Menu, Notify, Win32kMenu.GetMetrics(Instance, Popup.Window).FontHeight));
                if (Popup.Gone)
                    yield break;

                uint Flags = Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoActivate | (Popup.Window.Visible ? 0 : Win32kHelper.SwpNoMove);
                MenuWindow.PlaceAgain(Instance, Popup, out GdiClipRect Rect);
                yield return RoutineStep.Do(E => MenuWindow.Show(E, Popup, Rect, (int)Flags));
            }

            if (!Popup.Gone)
                Win32kHelper.InvalidateWholeWindow(Instance, Popup.Window);
        }

        // NT: QF_ACTIVATIONCHANGE ends a menu, also when it is the window of the menu that becomes active.
        private bool Runs => Inside && !Root.Gone && Activation == Instance.WinHelper.ActivationChanges;

        private WinWindow NotifyWindow => Instance.WinHelper.GetWindow(Notify);

        // NT: NtUserTrackPopupMenuEx, xxxTrackPopupMenuEx.
        internal static NTSTATUS Track(BinaryEmulator Instance, ulong Handle, uint Flags, int X, int Y, ulong Hwnd, ulong Parameters)
        {
            if ((Flags & ~TpmValid) != 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_FLAGS);

            WinMenu Menu = Win32kMenu.Get(Instance, Handle);
            if (Menu == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_MENU_HANDLE);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null && !Instance.WinHelper.IsDesktopWindow(Hwnd))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            GdiClipRect? Exclude = null;
            if (Parameters != 0)
            {
                if (!Instance.WinHelper.TryReadUInt32(Parameters, out uint Size) || !Win32kHelper.TryReadGuestRect(Instance, Parameters + 4, out GdiClipRect Given))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);
                if (Size != TpmParamsSize)
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
                Exclude = Given;
            }

            if (Window == null || !Win32kHelper.IsOwnedByCurrentThread(Instance, Window))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            WindowsThreadState State = WinEmulatedThread.GetState(Instance.CurrentThread);
            if (State.MenuLoop != null && (Flags & TpmRecurse) == 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_POPUP_ALREADY_ACTIVE);

            if (Instance.WinHelper.BeginClientPfnFetch())
                return NTSTATUS.STATUS_SUCCESS;

            MenuLoop Loop = OpenPopup(Instance, State, Window, Menu, Flags);
            return Win32kRoutine.Start(Instance, Routine => Loop.RunPopup(Routine, State, Flags, X, Y, Exclude));
        }

        // NT makes the command of a double click on that part of the caption the default item.
        internal static IEnumerator<RoutineStep> TrackSystemMenu(BinaryEmulator Instance, Win32kRoutine R, WinWindow Window, uint Default, int X, int Y)
        {
            const uint Flags = TpmSystemMenu | TpmRightButton;

            yield return RoutineStep.Do(E => Window.SystemMenu == null && Win32kMenu.GetSystemMenu(E, Window, false, out _));
            WindowsThreadState State = WinEmulatedThread.GetState(Instance.CurrentThread);
            WinMenu Menu = Win32kMenu.Get(Instance, Win32kMenu.SystemSubMenu(Instance, Window));
            if (Menu == null || State.MenuLoop != null || Instance.WinHelper.GetWindow(Window.Hwnd) != Window)
                yield break;

            Win32kMenu.UpdateSystemMenu(Instance, Window);
            Win32kMenu.SetDefaultItem(Instance, Menu, Default, ByPosition: false);
            yield return RoutineStep.Call(OpenPopup(Instance, State, Window, Menu, Flags).RunPopup(R, State, Flags, X, Y, null));
            R.ReturnValue = 0;
        }

        private static MenuLoop OpenPopup(BinaryEmulator Instance, WindowsThreadState State, WinWindow Window, WinMenu Menu, uint Flags)
        {
            MenuLoop Loop = new MenuLoop(Instance, Window, State.MenuLoop)
            {
                RightButton = (Flags & TpmRightButton) != 0,
                ReturnsCommand = (Flags & TpmReturnCommand) != 0,
                NoNotify = (Flags & TpmNoNotify) != 0,
                RightToLeft = (Flags & TpmLayoutRtl) != 0 || (Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0,
            };
            Loop.FirstClick = Loop.IsButtonHeld;
            Loop.KeyUsed = Win32kHelper.LastInputIsKey(Instance);
            Loop.Root = new MenuPopup(Loop, Menu)
            {
                IsTrackPopup = true,
                IsSystemMenu = (Flags & TpmSystemMenu) != 0,
                DroppedLeft = (Menu.Flags & Win32kMenu.MenuFlagRightToLeft) != 0,
            };
            State.MenuLoop = Loop;
            return Loop;
        }

        private bool IsButtonHeld => (Win32kHelper.GetKeyState(Instance, RightButton ? VkRightButton : VkLeftButton) & 0x8000) != 0;

        private IEnumerator<RoutineStep> RunPopup(Win32kRoutine R, WindowsThreadState State, uint Flags, int X, int Y, GdiClipRect? Exclude)
        {
            const int ShowMenuWindow = (int)(Win32kHelper.SwpShowWindow | Win32kHelper.SwpNoActivate);

            try
            {
                yield return RoutineStep.Do(E => MenuWindow.BeginCreate(E, Root, 0, RightToLeft));
                if (Root.Window == null || Root.Gone)
                    yield break;

                Active = Root;
                if (!NoNotify)
                    yield return RoutineStep.Send(Notify, WM_ENTERMENULOOP, Root.IsSystemMenu ? 0u : 1u, 0);

                yield return RoutineStep.Call(StartMenu(R, false));
                if (R.Answer != 0 && !NoNotify)
                {
                    yield return RoutineStep.Send(Notify, WM_INITMENUPOPUP, Root.Menu.Handle, Root.IsSystemMenu ? 0x10000u : 0);
                    Root.OwesUninit = true;
                }

                if (R.Answer == 0 || Root.Gone || Root.Menu.Items.Count == 0)
                {
                    yield return RoutineStep.Do(GiveCaptureBack);
                    if (!NoNotify)
                        yield return RoutineStep.Send(Notify, WM_EXITMENULOOP, Root.IsSystemMenu ? 0u : 1u, 0);
                    yield return RoutineStep.Do(E => MenuWindow.BeginDestroy(E, Root));
                    yield break;
                }

                yield return RoutineStep.Call(MenuDrawing.MeasureItems(Instance, Root.Menu, Notify, Win32kMenu.GetMetrics(Instance, Root.Window).FontHeight));
                if (Root.Gone)
                    yield break;

                MenuWindow.Place(Instance, Root, (Flags & TpmRightAlign) != 0 ? -1 : (Flags & TpmCenterAlign) != 0 ? 0 : 1,
                    (Flags & TpmBottomAlign) != 0 ? -1 : (Flags & TpmVCenterAlign) != 0 ? 0 : 1, (Flags & TpmVertical) != 0, (Flags & TpmWorkArea) != 0,
                    X, Y, Exclude, out GdiClipRect Rect);
                yield return RoutineStep.Do(E => MenuWindow.Show(E, Root, Rect, ShowMenuWindow));
                if (!Root.Gone)
                    Win32kHelper.BringPopupToFront(Instance, Root.Window, Notify);
                ButtonIsDown = FirstClick;
                yield return RoutineStep.Call(Loop(R));
                Win32kHelper.KeepForegroundAfterPopup(Instance, Notify);
                R.ReturnValue = ReturnsCommand ? Command : 1;
            }
            finally
            {
                Leave(State);
            }
        }

        private bool Leave(WindowsThreadState State)
        {
            bool Shown = Root.IsMenuBar && Root.Item(Root.Selected) != null;
            Inside = false;
            if (HoldsCapture)
                Win32kHelper.ForgetCapture(Instance, Notify);

            HoldsCapture = false;
            for (MenuPopup Popup = Root; Popup != null;)
            {
                MenuPopup Next = Popup.Next;
                Popup.Release(Instance);
                Popup = Next;
            }

            if (State.MenuLoop == this)
                State.MenuLoop = Outer;
            return Shown;
        }

        private bool GiveCaptureBack(BinaryEmulator Instance)
        {
            if (!HoldsCapture)
                return false;

            HoldsCapture = false;
            return Win32kHelper.MoveCapture(Instance, Outer is { HoldsCapture: true } ? Outer.Notify : 0, 0);
        }

        // NT: xxxMNStartMenu.
        private IEnumerator<RoutineStep> StartMenu(Win32kRoutine R, bool Keyboard)
        {
            R.Answer = 0;
            if (NotifyWindow == null || Root.Gone)
                yield break;

            ByKeyboard = Keyboard;
            ButtonIsDown = IsButtonHeld;
            yield return RoutineStep.Do(E =>
            {
                HoldsCapture = true;
                return Win32kHelper.MoveCapture(E, Notify, 0);
            });
            yield return RoutineStep.Send(Notify, WM_SETCURSOR, Notify, MsgfMenu);
            ulong Told = Root.Menu?.Handle ?? 0;
            if (Root.IsMenuBar || Root.IsSystemMenu)
            {
                yield return RoutineStep.Do(E => NotifyWindow is { SystemMenu: null } Window && Win32kMenu.GetSystemMenu(E, Window, false, out _));
                Told = GetInitMenu(out WinMenu System)?.Handle ?? 0;
                if (Root.IsMenuBar && !TryTakeBarMenus(System, Told))
                {
                    yield return RoutineStep.Do(GiveCaptureBack);
                    R.Answer = 0;
                    yield break;
                }
            }

            if (!NoNotify)
                yield return RoutineStep.Send(Notify, WM_INITMENU, Told, 0);

            ByPosition = (Root.Menu.Flags & Win32kMenu.MnsNotifyByPos) != 0;
            R.Answer = NotifyWindow == null || Root.Gone ? 0u : 1u;
        }

        // NT: xxxGetInitMenuParam. The system menu is set up only where it is the answer.
        private WinMenu GetInitMenu(out WinMenu System)
        {
            System = NotifyWindow is { } Window && Win32kMenu.HasSystemMenuStyle(Window) ? Window.SystemMenu : null;
            if (NotifyWindow is { Minimized: false } Shown && Win32kMenu.GetBar(Shown) is { Items.Count: > 0 } Bar)
                return Bar;

            if (System != null)
                Win32kMenu.UpdateSystemMenu(Instance, NotifyWindow);
            return System;
        }

        private bool TryTakeBarMenus(WinMenu System, ulong First)
        {
            if (First == 0 || NotifyWindow is not { } Window)
                return false;

            bool OnlySystem = System?.Handle == First;
            if (!OnlySystem && System != null)
                Win32kMenu.UpdateSystemMenu(Instance, Window);

            Win32kMenu.PlaceSystemMenu(Instance, Window);
            Root.SetBarMenus(Win32kMenu.Get(Instance, First), OnlySystem ? null : System, OnlySystem);
            return true;
        }

        // NT: xxxMNLoop. A press stays in the queue until the menu takes it, so one beside the menu goes to the program.
        private IEnumerator<RoutineStep> Loop(Win32kRoutine R)
        {
            bool Idle = true;
            Inside = true;
            Command = 0;
            Activation = Instance.WinHelper.ActivationChanges;
            Win32kHelper.GetLastCursorPosition(Instance, out LastX, out LastY);
            while (Runs)
            {
                yield return RoutineStep.Receive;
                if (!Runs)
                    break;

                if (NotifyWindow is not { } Window || (Root.IsMenuBar && !IsActive(Window)))
                    break;

                if (!TryPeek(0, false, out Win32kMessage Message))
                {
                    if (!Idle)
                    {
                        yield return RoutineStep.WaitForMessage(Win32kHelper.QS_ALLINPUT);
                        continue;
                    }

                    Idle = false;
                    MenuPopup Shown = Active ?? (Root.IsMenuBar ? null : Root);
                    yield return RoutineStep.Send(Notify, WM_ENTERIDLE, MsgfMenu, Shown?.Window?.Hwnd ?? 0);
                    continue;
                }

                bool Press = Message.Message is Win32kHelper.WM_LBUTTONDOWN or Win32kHelper.WM_RBUTTONDOWN or WM_NCLBUTTONDOWN or WM_NCRBUTTONDOWN;
                if (!Press)
                    Win32kHelper.TakeRead(Instance, ref Message, Instance.CurrentThread.ThreadId);

                if (TryGetTimer(Message, out MenuPopup Timed))
                {
                    yield return RoutineStep.Call(RunTimer(R, Timed, Message.WParam));
                    continue;
                }

                yield return RoutineStep.Do(E => CallFilter(E, Message));
                bool Handled = R.StepResult != 0;
                if (!Handled && Runs)
                {
                    yield return RoutineStep.Call(Handle(R, Message));
                    Handled = R.Answer != 0;
                }

                if (Press && Runs)
                    Win32kHelper.TakeRead(Instance, ref Message, Instance.CurrentThread.ThreadId);

                if (!Handled)
                {
                    Win32kHelper.TranslateMessage(Instance, Message, 0);
                    yield return RoutineStep.Do(E => Dispatch(E, Message));
                }

                Idle |= Message.Message is not (Win32kHelper.WM_TIMER or Win32kHelper.WM_PAINT);
            }

            // NT: xxxEndMenuLoop.
            yield return RoutineStep.Call(Root.IsMenuBar ? EndFromOutside(R) : Cancel(R, 0, 0, 0));
        }

        // NT: xxxEndMenu gives the capture back first.
        private IEnumerator<RoutineStep> EndFromOutside(Win32kRoutine R)
        {
            Inside = false;
            if (!Cancelled)
                yield return RoutineStep.Do(GiveCaptureBack);
            yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
        }

        // NT: a menu bar runs while its window or a child of it is active.
        private bool IsActive(WinWindow Window) => Instance.WinHelper.GetWindow(Instance.WinHelper.ActiveWindow) is { } Shown
            && Shown == (Instance.WinHelper.GetRootWindow(Window) ?? Window);

        private bool TryPeek(uint Kind, bool Remove, out Win32kMessage Message)
            => Win32kHelper.TryGetMessage(Instance, 0, Kind, Kind, Win32kHelper.QS_ALLINPUT, Remove, Instance.CurrentThread.ThreadId, out Message);

        private bool CallFilter(BinaryEmulator Instance, in Win32kMessage Message)
        {
            if (!Instance.WinHelper.Hooks.Watches(WindowHookKind.MessageFilter) && !Instance.WinHelper.Hooks.Watches(WindowHookKind.SystemMessageFilter))
                return false;

            byte[] Data = new byte[Win32kHelper.MessageSize(Instance.WinHelper.PointerSize == 8)];
            Win32kHelper.FormatMessage(Instance, Message, WinEmulatedThread.TryGetState(Instance.CurrentThread), Data);
            return new WinMessageFilter(new WindowHookEvent { Code = MsgfMenu, Data = Data }).Begin(Instance);
        }

        private static bool Dispatch(BinaryEmulator Instance, in Win32kMessage Message)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Message.Hwnd);
            ulong Procedure = Message.Message == Win32kHelper.WM_TIMER && Message.LParam != 0 ? Message.LParam : Window?.WndProc ?? 0;
            ulong LParam = Procedure == Message.LParam && Procedure != 0 ? (uint)Instance.EmulatedTickCount64 : Message.LParam;
            return (Window != null || Message.Hwnd == 0) && Procedure != 0
                && Win32kHelper.InvokeWindowProc(Instance, Message.Hwnd, Procedure, Message.Message, Message.WParam, LParam,
                    Caller: Win32kHelper.WindowProcCaller.Dispatch);
        }

        private bool TryGetTimer(in Win32kMessage Message, out MenuPopup Popup)
        {
            Popup = Message.Message == Win32kHelper.WM_TIMER ? Instance.WinHelper.GetWindow(Message.Hwnd)?.Popup : null;
            return Popup is { Gone: false } && Popup.Loop == this;
        }

        private IEnumerator<RoutineStep> RunTimer(Win32kRoutine R, MenuPopup Popup, ulong Id)
        {
            switch (Id)
            {
                case ShowTimerId:
                    StopShowTimer(Popup);
                    Popup.Toggle = false;
                    yield return RoutineStep.Call(Open(R, Popup));
                    break;

                case HideTimerId:
                    Popup.Toggle = false;
                    yield return RoutineStep.Call(Close(R, Popup));
                    break;

                default:
                    Scroll(Popup, (int)Id, false);
                    break;
            }
        }

        // The point of a real input. NT gives the menu screen coordinates in lParam, and a posted message brings its own.
        private void ReadPoint(in Win32kMessage Message, out int X, out int Y)
        {
            X = (short)Message.LParam;
            Y = (short)(Message.LParam >> 16);
            if (Message.IsInput)
                (X, Y) = Win32kHelper.PointIn(Root.Window, Message.X, Message.Y);
        }

        // NT: xxxHandleMenuMessages. The answer is whether the menu took the message.
        private IEnumerator<RoutineStep> Handle(Win32kRoutine R, Win32kMessage Message)
        {
            MenuPopup Popup = Active ?? Root;
            bool Taken = true;
            ReadPoint(Message, out int X, out int Y);
            switch (Message.Message)
            {
                case Win32kHelper.WM_LBUTTONDOWN:
                case WM_NCLBUTTONDOWN:
                case WM_LBUTTONDBLCLK:
                case WM_NCLBUTTONDBLCLK:
                case Win32kHelper.WM_RBUTTONDOWN when RightButton:
                case WM_NCRBUTTONDOWN when RightButton:
                    yield return RoutineStep.Call(PressAt(R, X, Y));
                    break;

                case Win32kHelper.WM_RBUTTONDOWN:
                case WM_NCRBUTTONDOWN:
                case WM_RBUTTONDBLCLK:
                case WM_NCRBUTTONDBLCLK:
                    if (Find(Root, X, Y).Popup == null)
                        yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
                    break;

                case Win32kHelper.WM_LBUTTONUP:
                case WM_NCLBUTTONUP:
                case Win32kHelper.WM_RBUTTONUP when RightButton:
                case WM_NCRBUTTONUP when RightButton:
                    if (ButtonIsDown)
                        yield return RoutineStep.Call(ReleaseAt(R, X, Y));
                    break;

                case Win32kHelper.WM_RBUTTONUP:
                    if (!ButtonIsDown && !NoNotify && Popup.Selected >= 0)
                        yield return RoutineStep.Send(Notify, WM_MENURBUTTONUP, (uint)Popup.Selected, Popup.Menu.Handle);
                    Taken = ButtonIsDown;
                    break;

                case Win32kHelper.WM_MOUSEMOVE:
                case WM_NCMOUSEMOVE:
                    if (X != LastX || Y != LastY)
                    {
                        (LastX, LastY) = (X, Y);
                        yield return RoutineStep.Call(Move(R, X, Y));
                    }
                    break;

                case Win32kHelper.WM_KEYDOWN:
                case Win32kHelper.WM_SYSKEYDOWN:
                {
                    uint Key = (uint)Message.WParam;
                    if (ButtonIsDown && Key != VkF1)
                        break;

                    ByKeyboard = true;
                    KeyUsed = true;
                    Win32kHelper.NoteMenuInput(Instance, true);
                    Taken = Key is VkLeft or VkUp or VkRight or VkDown or VkF1 or VkF10 or VkCancel or VkReturn or VkMenu or VkEscape;
                    if (Taken)
                        yield return RoutineStep.Call(PressKey(R, Popup, Key));
                    else
                        Win32kHelper.TranslateMessage(Instance, Message, 0);

                    Taken = true;
                    break;
                }

                case Win32kHelper.WM_KEYUP:
                    Win32kHelper.TranslateMessage(Instance, Message, 0);
                    break;

                case Win32kHelper.WM_SYSKEYUP:
                    if ((uint)Message.WParam is not (VkMenu or VkF10))
                        Win32kHelper.TranslateMessage(Instance, Message, 0);
                    break;

                case Win32kHelper.WM_CHAR:
                case Win32kHelper.WM_SYSCHAR:
                    yield return RoutineStep.Call(PressCharacter(R, Popup, (char)Message.WParam));
                    break;

                default:
                    Taken = false;
                    break;
            }

            R.Answer = Taken ? 1u : 0;
        }

        private IEnumerator<RoutineStep> PressAt(Win32kRoutine R, int X, int Y)
        {
            ByKeyboard = false;
            (LastX, LastY) = (X, Y);
            MenuHit Hit = Find(Root, X, Y);
            if (Hit.Popup == null)
            {
                yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
                yield break;
            }

            if (Hit.Alternate)
                yield return RoutineStep.Call(Switch(R));
            if (Runs && !Hit.Popup.Gone)
                yield return RoutineStep.Call(Press(R, Hit.Popup, Hit.Item, true));
        }

        // NT: xxxMNFindWindowFromPoint.
        private MenuHit Find(MenuPopup Popup, int X, int Y)
        {
            if (Popup == null)
                return default;

            MenuHit Hit = Find(Popup.Next, X, Y);
            if (Hit.Popup != null || Popup.Window is not { Destroyed: false } || Popup.Gone)
                return Hit;

            if (Popup.IsMenuBar)
            {
                int Item = Win32kMenu.HitTest(Instance, Popup.Window, Popup.Menu, X, Y);
                if (Item >= 0)
                    return new MenuHit(Popup, Item);

                Item = Popup.Alternate == null ? -1 : Win32kMenu.HitTest(Instance, Popup.Window, Popup.Alternate, X, Y);
                return Item >= 0 ? new MenuHit(Popup, Item, Alternate: true) : default;
            }

            Win32kHelper.GetScreenRects(Instance, Popup.Window, out GdiClipRect Rect, out _);
            return X >= Rect.Left && X < Rect.Right && Y >= Rect.Top && Y < Rect.Bottom
                ? new MenuHit(Popup, Win32kMenu.HitTest(Instance, Popup.Window, Popup.Menu, X, Y))
                : default;
        }

        private static bool OpensSubMenu(WinMenuItem Item) => Item is { SubMenu: not null } && (Item.State & Win32kMenu.MfsDisabledGrayed) == 0;

        // NT: xxxMNMouseMove.
        private IEnumerator<RoutineStep> Move(Win32kRoutine R, int X, int Y)
        {
            MenuHit Hit = Find(Root, X, Y);
            if (ByKeyboard)
            {
                if (Hit.Popup == null)
                    yield break;
                ByKeyboard = false;
            }

            MenuPopup Popup = Hit.Popup;
            if (Popup is { IsMenuBar: true })
            {
                yield return RoutineStep.Call(MoveOnBar(R, Hit));
                yield break;
            }

            if (Popup == null)
            {
                yield return RoutineStep.Call(Select(R, Active ?? Root, -1));
                yield break;
            }

            yield return RoutineStep.Call(Select(R, Popup, Hit.Item));
            WinMenuItem Item = Popup.Item(Hit.Item);
            if (!Popup.Gone && OpensSubMenu(Item) && !StartShowTimer(Popup))
                yield return RoutineStep.Call(HideNext(R, Popup));
        }

        private IEnumerator<RoutineStep> MoveOnBar(Win32kRoutine R, MenuHit Hit)
        {
            if (Hit.Alternate)
            {
                if (!ButtonIsDown)
                    yield break;

                yield return RoutineStep.Call(Switch(R));
            }

            if (Root.Selected == Hit.Item)
            {
                yield return RoutineStep.Call(HideNext(R, Root));
                yield break;
            }

            bool Drops = Root.DropNextPopup;
            yield return RoutineStep.Call(Select(R, Root, Hit.Item));
            if (Runs && Drops && Root.Selected == Hit.Item && OpensSubMenu(Root.Item(Hit.Item)))
                yield return RoutineStep.Call(Open(R, Root));
        }

        // NT: xxxMNButtonDown.
        private IEnumerator<RoutineStep> Press(Win32kRoutine R, MenuPopup Popup, int Index, bool Clicked)
        {
            if (Popup.Selected == Index)
            {
                Popup.Toggle = true;
                if (Popup.Next != null)
                    yield return RoutineStep.Call(HideNext(R, Popup));
                else if (Clicked && OpensSubMenu(Popup.Item(Index)))
                {
                    yield return RoutineStep.Call(Open(R, Popup));
                    Popup.Toggle = false;
                }
            }
            else
            {
                bool Drops = Popup.DropNextPopup;
                Popup.Toggle = false;
                yield return RoutineStep.Call(Select(R, Popup, Index));
                if (Runs && !Popup.Gone && Popup.Selected == Index && OpensSubMenu(Popup.Item(Index)) && (Clicked || Drops))
                    yield return RoutineStep.Call(Open(R, Popup));
            }

            ButtonIsDown = true;
            if (!Popup.Gone)
                Scroll(Popup, Index, true);
        }

        private IEnumerator<RoutineStep> ReleaseAt(Win32kRoutine R, int X, int Y)
        {
            MenuHit Hit = Find(Root, X, Y);
            if (Hit.Popup != null)
            {
                FirstClick = false;
                yield return RoutineStep.Call(ReleaseOn(R, Hit.Popup, Hit.Item));
                yield break;
            }

            // The release of the click that opened a popup menu does not close it.
            bool Opened = FirstClick && !Root.HasMenuBar;
            FirstClick = false;
            ButtonIsDown = false;
            if (!Opened)
                yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
        }

        // NT: xxxMNButtonUp.
        private IEnumerator<RoutineStep> ReleaseOn(Win32kRoutine R, MenuPopup Popup, int Index)
        {
            if (!ButtonIsDown)
                yield break;

            if (Index == Popup.Selected && Index >= 0)
            {
                WinMenuItem Item = Popup.Item(Index);
                if (Popup.IsMenuBar && Popup.HierarchyDropped)
                {
                    if (Popup.Toggle)
                        yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
                }
                else if (Popup.ShowTimer)
                    yield return RoutineStep.Call(Open(R, Popup));
                else if (Item is { SubMenu: null } && (Item.State & Win32kMenu.MfsDisabledGrayed) == 0 && (Item.Type & Win32kMenu.MftSeparator) == 0)
                    yield return RoutineStep.Call(Choose(R, Popup, Index, (uint)(ushort)LastX | (uint)(ushort)LastY << 16));
            }

            ButtonIsDown = false;
        }

        // NT: xxxMNDismissWithNotify.
        private IEnumerator<RoutineStep> Choose(Win32kRoutine R, MenuPopup Popup, int Index, uint LParam)
        {
            uint Id = Popup.Item(Index).Id;
            return Popup.IsSystemMenu ? Cancel(R, WM_SYSCOMMAND, Id, LParam)
                : ByPosition ? Cancel(R, WM_MENUCOMMAND, (uint)Index, Popup.Menu.Handle)
                : Cancel(R, WM_COMMAND, Id, 0);
        }

        // NT: xxxMNCancel.
        private IEnumerator<RoutineStep> Cancel(Win32kRoutine R, uint Message, uint WParam, ulong LParam)
        {
            Inside = false;
            ButtonIsDown = false;
            if (Cancelled)
                yield break;

            Cancelled = true;
            if (!Root.Gone)
            {
                yield return RoutineStep.Call(Close(R, Root));
                yield return RoutineStep.Call(Select(R, Root, -1));
            }

            yield return RoutineStep.Do(GiveCaptureBack);
            if (Root.IsTrackPopup)
                yield return RoutineStep.Do(E => MenuWindow.BeginDestroy(E, Root));

            yield return RoutineStep.Call(TellSelection(R, null, null, -1));
            if (!NoNotify)
                yield return RoutineStep.Send(Notify, WM_EXITMENULOOP, Root.IsTrackPopup && !Root.IsSystemMenu ? 1u : 0, 0);

            if (Message == 0)
                yield break;

            Command = WParam;
            if (!ReturnsCommand)
                Win32kHelper.PostMessage(Instance, Notify, Message, WParam, LParam);
        }

        internal const uint ScMouseMenu = 0xF090;
        internal const uint ScKeyMenu = 0xF100;

        // NT: xxxMNStartMenuState. For a top level window the menu is that of the active window.
        internal static bool TryStartBar(BinaryEmulator Instance, WinWindow Window, uint Command, ulong LParam, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (Win32kHelper.IsChild(Window))
            {
                while (Win32kHelper.IsChild(Window) && !Win32kMenu.HasSystemMenuStyle(Window) && Instance.WinHelper.GetWindow(Window.ParentHwnd) is { } Parent)
                    Window = Parent;
            }
            else
            {
                Window = Instance.WinHelper.GetWindow(Instance.WinHelper.ActiveWindow);
            }

            WindowsThreadState State = WinEmulatedThread.GetState(Instance.CurrentThread);
            if (State.MenuLoop != null || Window is not { Popup: null } || !Win32kHelper.IsOwnedByCurrentThread(Instance, Window)
                || (Win32kMenu.GetBar(Window) == null && !Win32kMenu.HasSystemMenuStyle(Window)))
            {
                Instance.SetRawSyscallReturn(0);
                return true;
            }

            if (Instance.WinHelper.BeginClientPfnFetch())
                return true;

            MenuLoop Loop = new MenuLoop(Instance, Window, null)
            {
                RightToLeft = (Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0,
            };
            Loop.Root = new MenuPopup(Loop, null) { IsMenuBar = true, HasMenuBar = true, Window = Window };
            State.MenuLoop = Loop;
            Status = Win32kRoutine.Start(Instance, Routine => Loop.RunBar(Routine, State, Command, LParam));
            return true;
        }

        private IEnumerator<RoutineStep> RunBar(Win32kRoutine R, WindowsThreadState State, uint Command, ulong LParam)
        {
            bool Left = false;
            try
            {
                yield return RoutineStep.Call(AskForBar(R, Command, LParam));
                if (Inside)
                    yield return RoutineStep.Call(Loop(R));

                bool Outdated = Leave(State);
                Left = true;
                if (NotifyWindow is { } Window && (Outdated || Window.MenuUnderlines))
                {
                    Window.MenuUnderlines = false;
                    yield return RoutineStep.Call(Win32kMenu.RedrawBar(Instance, Window));
                }
            }
            finally
            {
                if (!Left)
                    Leave(State);
            }
        }

        private IEnumerator<RoutineStep> AskForBar(Win32kRoutine R, uint Command, ulong LParam)
        {
            yield return RoutineStep.Do(E => E.WinHelper.Hooks.Ask(WindowHooks.HcbtSysCommand, Command, LParam, null));
            if (R.StepResult != 0 || NotifyWindow == null)
                yield break;

            yield return RoutineStep.Send(Notify, WM_ENTERMENULOOP, 0, 0);
            if (Command == ScKeyMenu)
                yield return RoutineStep.Call(StartByKey(R, (char)LParam));
            else
                yield return RoutineStep.Call(StartByPress(R, (short)LParam, (short)(LParam >> 16)));
        }

        // NT: the start of xxxMNLoop. A press that is over already opens nothing.
        private IEnumerator<RoutineStep> StartByPress(Win32kRoutine R, int X, int Y)
        {
            if (!IsButtonHeld)
            {
                yield return RoutineStep.Send(Notify, WM_EXITMENULOOP, 0, 0);
                yield break;
            }

            yield return RoutineStep.Call(StartMenu(R, false));
            if (R.Answer == 0)
                yield break;

            Inside = true;
            yield return RoutineStep.Call(PressAt(R, X, Y));
        }

        // NT: xxxMNKeyFilter.
        private IEnumerator<RoutineStep> StartByKey(Win32kRoutine R, char Key)
        {
            KeyUsed = true;
            if (NotifyWindow is { } Window)
                yield return RoutineStep.Call(Win32kMenu.SetBarUnderlines(Instance, Window, true));
            yield return RoutineStep.Call(StartMenu(R, true));
            if (R.Answer == 0)
                yield break;

            Inside = true;
            if (Key == 0)
            {
                yield return RoutineStep.Call(Select(R, Root, 0));
                yield break;
            }

            if (Key == ' ' || (Key == '-' && Win32kHelper.IsChild(NotifyWindow)))
            {
                if (!Root.IsSystemMenu)
                    yield return RoutineStep.Call(Switch(R));
                if (Root.IsSystemMenu)
                {
                    yield return RoutineStep.Call(Select(R, Root, 0));
                    yield return RoutineStep.Call(Open(R, Root));
                    Root.Toggle = false;
                    yield break;
                }
            }
            else
            {
                yield return RoutineStep.Call(PressCharacter(R, Root, Key));
                if (Root.Selected != -1 || !Inside)
                    yield break;
            }

            yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
        }

        // NT: xxxMNSwitchToAlternateMenu.
        private IEnumerator<RoutineStep> Switch(Win32kRoutine R)
        {
            if (Root.Alternate == null || !Root.IsMenuBar)
                yield break;

            yield return RoutineStep.Call(Select(R, Root, -1));
            if (!Root.Gone)
                Root.SwitchMenus();
        }

        internal static bool IsNotifiedBy(EmulatedThread Thread, ulong Hwnd) => Of(Thread) is { } Loop && Loop.Notify == Hwnd;

        // For WM_CANCELMODE. The loop finds itself ended when it runs again.
        internal static IEnumerator<RoutineStep> CancelFromWindow(BinaryEmulator Instance, Win32kRoutine R) => Of(Instance.CurrentThread).EndFromOutside(R);

        internal static IEnumerator<RoutineStep> DestroyOwner(BinaryEmulator Instance, Win32kRoutine R, ulong Hwnd)
        {
            yield return RoutineStep.Call(Of(Instance.CurrentThread).EndFromOutside(R));
            bool Found = false;
            yield return RoutineStep.Do(E =>
            {
                Found = E.WinHelper.DestroyWindow(Hwnd, 1, out bool Entered);
                return Entered;
            });
            R.ReturnValue = Found ? 1u : 0;
        }

        // NT: xxxMNCloseHierarchy.
        private IEnumerator<RoutineStep> Close(Win32kRoutine R, MenuPopup Popup)
        {
            if (Popup.HideTimer)
            {
                Popup.HideTimer = false;
                Win32kHelper.KillTimer(Instance, Popup.Window.Hwnd, HideTimerId);
            }

            MenuPopup Next = Popup.Next;
            if (Next == null)
                yield break;

            yield return RoutineStep.Call(Close(R, Next));
            yield return RoutineStep.Do(E => MenuWindow.BeginDestroy(E, Next));
            if (Popup.Next == Next)
                Popup.Next = null;

            Popup.HierarchyDropped = false;
            Active = Popup.IsMenuBar ? null : Popup;
            if (Inside && Popup.Selected != -1 && !Popup.Gone)
                yield return RoutineStep.Call(TellSelection(R, Popup.Window, Popup.Menu, Popup.Selected));
        }

        // NT: xxxMNDestroyHandler.
        internal IEnumerator<RoutineStep> CloseDestroyed(Win32kRoutine R, MenuPopup Popup)
        {
            yield return RoutineStep.Call(Close(R, Popup));
            if (!Popup.OwesUninit)
                yield break;

            Popup.OwesUninit = false;
            yield return RoutineStep.Send(Notify, WM_UNINITMENUPOPUP, Popup.Menu.Handle, Popup.IsSystemMenu ? 0x20000000u : 0);
        }

        // NT: xxxMNHideNextHierarchy.
        private IEnumerator<RoutineStep> HideNext(Win32kRoutine R, MenuPopup Popup)
        {
            MenuPopup Next = Popup.Next;
            if (Next == null)
                yield break;

            if (Next != Active)
                yield return RoutineStep.Call(Close(R, Next));
            if (!Next.Gone)
                yield return RoutineStep.Call(Select(R, Next, -1));
        }

        private uint MenuDelay => Win32kHelper.MenuShowDelay;

        // NT: MNSetTimerToOpenHierarchy. False when there is nothing to wait for.
        private bool StartShowTimer(MenuPopup Popup)
        {
            if (Popup.Dropped == Popup.Selected && Popup.HierarchyDropped)
                return false;

            if (!Popup.ShowTimer)
            {
                Popup.ShowTimer = true;
                Win32kHelper.SetTimer(Instance, Popup.Window.Hwnd, ShowTimerId, MenuDelay, 0);
            }

            return true;
        }

        private void StopShowTimer(MenuPopup Popup)
        {
            if (!Popup.ShowTimer)
                return;

            Popup.ShowTimer = false;
            Win32kHelper.KillTimer(Instance, Popup.Window.Hwnd, ShowTimerId);
        }

        private void StartHideTimer(MenuPopup Popup)
        {
            if (Popup.HideTimer)
                return;

            Popup.HideTimer = true;
            Popup.Next.AboutToHide = true;
            Win32kHelper.SetTimer(Instance, Popup.Window.Hwnd, HideTimerId, MenuDelay, 0);
        }

        // NT: xxxMNSelectItem.
        private IEnumerator<RoutineStep> Select(Win32kRoutine R, MenuPopup Popup, int Index)
        {
            if (Popup.Selected == Index || Popup.Gone)
                yield break;

            StopShowTimer(Popup);
            if (Popup.AboutToHide && Popup.Previous is { } Above)
            {
                Popup.AboutToHide = false;
                if (Above.HideTimer)
                {
                    Above.HideTimer = false;
                    Win32kHelper.KillTimer(Instance, Above.Window.Hwnd, HideTimerId);
                }

                StopShowTimer(Above);
                yield return RoutineStep.Call(Reselect(R, Above));
                if (Popup.Gone)
                    yield break;
            }

            if (Popup.Selected >= 0)
            {
                if (Popup.Next != null)
                {
                    if (Popup.IsMenuBar)
                        yield return RoutineStep.Call(Close(R, Popup));
                    else
                        StartHideTimer(Popup);
                }

                yield return RoutineStep.Call(Hilite(R, Popup, Popup.Selected, false));
                if (Popup.Gone)
                    yield break;
            }

            if (Popup.Selected is ScrollUp or ScrollDown)
                Win32kHelper.KillTimer(Instance, Popup.Window.Hwnd, (uint)Popup.Selected);

            Popup.Selected = Index;
            if (Index != -1)
            {
                if (ButtonIsDown)
                    Scroll(Popup, Index, true);
                yield return RoutineStep.Call(Hilite(R, Popup, Index, true));
            }
            else if (Popup.Previous is { } Parent)
            {
                yield return RoutineStep.Call(TellSelection(R, Parent.Window, Parent.Menu, Parent.Selected));
            }
        }

        // The pointer came back into a submenu that was about to close.
        private IEnumerator<RoutineStep> Reselect(Win32kRoutine R, MenuPopup Popup)
        {
            if (Popup.Selected == Popup.Dropped)
                yield break;

            int Old = Popup.Selected;
            Popup.Selected = Popup.Dropped;
            yield return RoutineStep.Call(Hilite(R, Popup, Old, false));
            yield return RoutineStep.Call(Hilite(R, Popup, Popup.Dropped, true));
        }

        // NT: xxxMNInvertItem.
        private IEnumerator<RoutineStep> Hilite(Win32kRoutine R, MenuPopup Popup, int Index, bool On)
        {
            WinMenuItem Item = Popup.Item(Index);
            if (Item != null && (Item.Type & Win32kMenu.MftSeparator) == 0 && Popup.Window is { Destroyed: false })
            {
                if (On && ByKeyboard)
                    ScrollIntoView(Popup, Index);

                if (Win32kMenu.SetHilite(Instance, Popup.Menu, Index, On))
                    yield return RoutineStep.Call(MenuWindow.RedrawItem(Instance, Popup, Index));
            }

            if (On && Index >= 0)
                yield return RoutineStep.Call(TellSelection(R, Popup.Window, Popup.Menu, Index));
        }

        // NT: xxxSendMenuSelect.
        private IEnumerator<RoutineStep> TellSelection(Win32kRoutine R, WinWindow Window, WinMenu Menu, int Index)
        {
            uint WParam = 0xFFFF0000;
            ulong LParam = 0;
            if (Menu != null && (uint)Index < (uint)Menu.Items.Count)
            {
                WParam = Win32kMenu.GetSelectionParameter(Menu.Items[Index], Index, (ByKeyboard ? 0 : MenuSelectMouse) | (Root.IsSystemMenu ? MenuSelectSystem : 0));
                LParam = Menu.Handle;
            }
            else if (Menu != null)
            {
                yield break;
            }

            Win32kMessage Message = new Win32kMessage(Window?.Hwnd ?? 0, WM_MENUSELECT, WParam, LParam, 0, 0, 0);
            yield return RoutineStep.Do(E => CallFilter(E, Message));
            if (R.StepResult == 0)
                yield return RoutineStep.Send(Notify, WM_MENUSELECT, WParam, LParam);
        }

        // NT: xxxMNOpenHierarchy.
        private IEnumerator<RoutineStep> Open(Win32kRoutine R, MenuPopup Popup)
        {
            if (Popup.HierarchyDropped)
            {
                if (!Popup.HideTimer)
                    yield break;

                yield return RoutineStep.Call(Close(R, Popup));
            }

            StopShowTimer(Popup);
            int Index = Popup.Selected;
            WinMenu Menu = Popup.Item(Index)?.SubMenu;
            if (Menu == null || Popup.Gone)
                yield break;

            MenuPopup Next = new MenuPopup(this, Menu)
            {
                Previous = Popup,
                HasMenuBar = Popup.HasMenuBar,
                IsSystemMenu = Popup.IsSystemMenu,
                DroppedLeft = Popup.DroppedLeft,
                OwesUninit = true,
            };
            try
            {
                if (!NoNotify)
                    yield return RoutineStep.Send(Notify, WM_INITMENUPOPUP, Menu.Handle, (uint)Index | (Popup.IsSystemMenu ? 0x10000u : 0));

                if (CanOpen(Popup, Index, Menu))
                    yield return RoutineStep.Do(E => MenuWindow.BeginCreate(E, Next, Notify, RightToLeft));

                if (!CanOpen(Popup, Index, Menu) || Next.Window == null || Next.Gone)
                {
                    if (Next.Window != null)
                        yield return RoutineStep.Do(E => MenuWindow.BeginDestroy(E, Next));
                    else
                        yield return RoutineStep.Send(Notify, WM_UNINITMENUPOPUP, Menu.Handle, Popup.IsSystemMenu ? 0x20000000u : 0);
                    yield break;
                }

                Popup.Next = Next;
                Popup.HierarchyDropped = true;
                Popup.Dropped = Index;
                Popup.DropNextPopup |= Popup.IsMenuBar;
                Active = Next;
                yield return RoutineStep.Call(MenuDrawing.MeasureItems(Instance, Menu, Notify, Win32kMenu.GetMetrics(Instance, Next.Window).FontHeight));
                if (Next.Gone || Popup.Gone || Popup.Item(Index) == null)
                    yield break;

                MenuWindow.PlaceBeside(Instance, Popup, Index, Next, out GdiClipRect Rect);
                yield return RoutineStep.Do(E => NotifyWindow is { } Window && Win32kHelper.UpdateWindow(E, Window, false, 0, out _));
                if (Next.Gone)
                    yield break;

                yield return RoutineStep.Do(E => MenuWindow.Show(E, Next, Rect, (int)(Win32kHelper.SwpShowWindow | Win32kHelper.SwpNoActivate)));
                if (ByKeyboard && !Next.Gone)
                    yield return RoutineStep.Call(Select(R, Next, Win32kMenu.FindNextItem(Next.Menu, -1, 1)));
                if (!Next.Gone)
                    yield return RoutineStep.Do(E => Win32kHelper.UpdateWindow(E, Next.Window, false, 0, out _));
            }
            finally
            {
                if (Next.Window == null || Popup.Next != Next)
                    Next.Release(Instance);
            }
        }

        private bool CanOpen(MenuPopup Popup, int Index, WinMenu Menu)
            => Runs && !Popup.Gone && Popup.Selected == Index && OpensSubMenu(Popup.Item(Index)) && Popup.Item(Index).SubMenu == Menu && Menu.Items.Count != 0;

        // NT: xxxMNKeyDown.
        private IEnumerator<RoutineStep> PressKey(Win32kRoutine R, MenuPopup Popup, uint Key)
        {
            WinMenuItem Item = Popup.Item(Popup.Selected);
            if (RightToLeft && Key is VkLeft or VkRight)
                Key = VkLeft + VkRight - Key;

            switch (Key)
            {
                case VkReturn:
                    if (Item == null || (Item.State & Win32kMenu.MfsDisabledGrayed) != 0)
                        yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
                    else if (Item.SubMenu != null)
                        yield return RoutineStep.Call(Open(R, Popup));
                    else
                        yield return RoutineStep.Call(Choose(R, Popup, Popup.Selected, 0));
                    break;

                case VkEscape when Popup.Previous is { } Above:
                    if (Above.IsMenuBar)
                        Above.DropNextPopup = false;
                    yield return RoutineStep.Call(Close(R, Above));
                    break;

                case VkUp when Popup.IsMenuBar:
                case VkDown when Popup.IsMenuBar:
                    yield return RoutineStep.Call(Open(R, Popup));
                    break;

                case VkEscape:
                case VkCancel:
                case VkMenu:
                case VkF10:
                    yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
                    break;

                case VkUp:
                case VkDown:
                    yield return RoutineStep.Call(Select(R, Popup, Win32kMenu.FindNextItem(Popup.Menu, Popup.Selected, Key == VkUp ? -1 : 1)));
                    break;

                case VkF1:
                    if (Item != null)
                        yield return RoutineStep.SendData(Notify, WM_HELP, 0, MakeHelp(Popup, Item));
                    break;

                case VkLeft when Popup.IsMenuBar:
                case VkRight when Popup.IsMenuBar:
                    yield return RoutineStep.Call(StepOnBar(R, Key == VkLeft ? -1 : 1));
                    break;

                case VkRight when Popup.Next == null && OpensSubMenu(Item):
                    yield return RoutineStep.Call(Open(R, Popup));
                    break;

                case VkLeft:
                case VkRight:
                {
                    int Beside = Win32kMenu.FindItemBeside(Popup.Menu, Popup.Selected, Key == VkLeft ? -1 : 1);
                    if (Beside >= 0)
                        yield return RoutineStep.Call(Select(R, Popup, Beside));
                    else if (Popup.HasMenuBar && (Key == VkRight || Popup.Previous is { IsMenuBar: true }))
                        yield return RoutineStep.Call(StepOnBar(R, Key == VkLeft ? -1 : 1));
                    else if (Key == VkLeft && Popup.Previous is { } Parent)
                        yield return RoutineStep.Call(Close(R, Parent));
                    break;
                }
            }
        }

        // Past its ends a menu bar goes on in the system menu, and that one goes back to the bar.
        private IEnumerator<RoutineStep> StepOnBar(Win32kRoutine R, int Step)
        {
            bool Drops = Root.Next != null || Root.DropNextPopup;
            int Index = Win32kMenu.FindItemBeside(Root.Menu, Root.Selected, Step, Rows: true);
            if (Index < 0)
            {
                yield return RoutineStep.SendData(Notify, WM_NEXTMENU, Step < 0 ? VkLeft : VkRight, MakeNextMenu());
                yield return RoutineStep.Call(Switch(R));
                Index = Win32kMenu.FindNextItem(Root.Menu, -1, Step);
            }

            if (Index < 0 || !Runs)
                yield break;

            yield return RoutineStep.Call(Select(R, Root, Index));
            if (Drops && Runs && Root.Selected == Index)
                yield return RoutineStep.Call(Open(R, Root));
        }

        // MDINEXTMENU. NT goes to the menu that the answer names.
        private byte[] MakeNextMenu()
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            byte[] Next = new byte[3 * PointerSize];
            WinSysHelper.WritePointerField(Next, 0, PointerSize, (Root.IsSystemMenu ? Root.Item(0)?.SubMenu : Root.Menu)?.Handle ?? 0);
            return Next;
        }

        // HELPINFO.
        private byte[] MakeHelp(MenuPopup Popup, WinMenuItem Item)
        {
            const uint HelpInfoMenuItem = 2;

            bool Wide = Instance.WinHelper.PointerSize == 8;
            uint PointerSize = Wide ? 8u : 4u;
            byte[] Help = new byte[Wide ? 0x28 : 0x1C];
            Win32kHelper.GetLastCursorPosition(Instance, out int X, out int Y);
            WinSysHelper.WriteU32(Help, 0, (uint)Help.Length);
            WinSysHelper.WriteU32(Help, 4, HelpInfoMenuItem);
            WinSysHelper.WriteU32(Help, 8, Item.Id);
            int Rest = Wide ? 0x10 : 0x0C;
            WinSysHelper.WritePointerField(Help.AsSpan(Rest), 0, PointerSize, Popup.Menu.Handle);
            WinSysHelper.WritePointerField(Help.AsSpan(Rest), 1, PointerSize, Popup.Menu.ContextHelpId);
            WinSysHelper.WriteU32(Help, Rest + 2 * (int)PointerSize, (uint)X);
            WinSysHelper.WriteU32(Help, Rest + 2 * (int)PointerSize + 4, (uint)Y);
            return Help;
        }

        // NT: xxxMNChar.
        private IEnumerator<RoutineStep> PressCharacter(Win32kRoutine R, MenuPopup Popup, char Character)
        {
            int Index = Win32kMenu.FindCharacter(Popup.Menu, Character, Popup.Selected, out bool Only);
            if (Index == -1 && Popup.IsMenuBar && (Character == ' ' || (Popup.Alternate != null && Win32kMenu.FindCharacter(Popup.Alternate, Character, 0, out _) != -1)))
            {
                if (!Popup.IsSystemMenu)
                    yield return RoutineStep.Call(Switch(R));
                if (Popup.IsSystemMenu)
                    (Index, Only) = (0, true);
            }

            if (Index == -2)
            {
                yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
                yield break;
            }

            if (Index < 0)
            {
                uint Flags = (Popup.IsMenuBar ? 0 : MenuSelectPopup) | (Popup.IsSystemMenu ? MenuSelectSystem : 0);
                yield return RoutineStep.Send(Notify, WM_MENUCHAR, Character | Flags << 16, Popup.Menu.Handle);
                uint Action = (uint)R.StepResult >> 16;
                Index = (ushort)R.StepResult;
                Only = Action == MenuCharExecute;
                if (Action == MenuCharClose)
                    yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
                else if (Action == 0 && Popup.IsMenuBar)
                    yield return RoutineStep.Call(Cancel(R, 0, 0, 0));
                if (Action is not (MenuCharExecute or MenuCharSelect) || Popup.Gone || Popup.Item(Index) == null)
                    yield break;
            }

            yield return RoutineStep.Call(Select(R, Popup, Index));
            if (Only && Runs && !Popup.Gone && Popup.Selected == Index)
                yield return RoutineStep.Call(PressKey(R, Popup, VkReturn));
        }

        // NT: xxxMNDoScroll.
        private void Scroll(MenuPopup Popup, int Index, bool First)
        {
            const uint FirstDelay = 400;
            const uint NextDelay = 50;

            if (Index is not (ScrollUp or ScrollDown))
                return;

            if (MenuWindow.SetTop(Instance, Popup, Popup.Menu.TopItem + (Index == ScrollUp ? -1 : 1)))
                Win32kHelper.SetTimer(Instance, Popup.Window.Hwnd, (uint)Index, First ? FirstDelay : NextDelay, 0);
            else if (!First)
                Win32kHelper.KillTimer(Instance, Popup.Window.Hwnd, (uint)Index);
        }

        private void ScrollIntoView(MenuPopup Popup, int Index)
        {
            WinMenu Menu = Popup.Menu;
            if (!Menu.Scrolls)
                return;

            int Top = Menu.TopItem;
            if (Index < Top)
                Top = Index;
            while (Top < Index && Menu.Items[Index].Y + Menu.Items[Index].Height - Menu.Items[Top].Y > Menu.Height)
                Top++;
            MenuWindow.SetTop(Instance, Popup, Top);
        }
    }
}
