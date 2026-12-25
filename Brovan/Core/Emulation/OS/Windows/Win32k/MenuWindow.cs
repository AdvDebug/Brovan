using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The windows of class #32768 (xxxMenuWindowProc) and how their items look. A flat menu, as Windows 11 has without a theme.
    internal static class MenuWindow
    {
        private const int FrameWidth = 3;
        private const ushort ClassAtom = 32768;

        private const uint WM_MOUSEACTIVATE = 0x0021;
        private const uint WM_NCCALCSIZE = 0x0083;
        private const uint MN_GETHMENU = 0x01E1;
        private const ulong MaNoActivate = 3;

        internal static bool BeginCreate(BinaryEmulator Instance, MenuPopup Popup, ulong Owner, bool RightToLeft)
        {
            const uint Style = Win32kHelper.WindowStylePopup | Win32kHelper.WindowStyleBorder;
            const uint ExStyle = Win32kHelper.WindowExStyleToolWindow | Win32kHelper.WindowExStyleWindowEdge | Win32kHelper.WindowExStyleDlgModalFrame
                | Win32kHelper.WindowExStyleTopmost;
            const int FirstSize = 100;

            WinSysHelper Helper = Instance.WinHelper;
            WinWindowClass Class = EnsureClass(Helper);
            ulong Hwnd = Class == null ? 0 : Helper.ReserveUserHandle(WinSysHelper.UserHandleTypeWindow);
            if (Hwnd == 0)
                return false;

            WinWindow Window = new WinWindow
            {
                Hwnd = Hwnd,
                ClassAtom = Class.Atom,
                Title = string.Empty,
                ClassName = Class.Name,
                Style = Style,
                ExStyle = ExStyle | (RightToLeft ? Win32kHelper.WindowExStyleLayoutRtl : 0),
                InstanceHandle = Class.InstanceHandle,
                OwnerThreadId = Instance.CurrentThread.ThreadId,
                WndProc = Class.WndProc,
                DpiContext = Win32kDpi.GetCreationContext(Instance, null),
                WindowExtraBytes = Class.WindowExtraBytes,
                Dirty = false,
                Popup = Popup,
            };
            Popup.Window = Window;
            return Helper.BeginWindowCreation(Window, new WinWindowCreation
            {
                Hwnd = Hwnd,
                Class = Class,
                ClassAtom = Class.Atom,
                Owner = Owner,
                Style = Style,
                Width = FirstSize,
                Height = FirstSize,
            });
        }

        private static WinWindowClass EnsureClass(WinSysHelper Helper)
        {
            const uint SaveBits = 0x0800;

            if (Helper.GetWindowClass(ClassAtom) is { } Known)
                return Known;

            ulong Procedure = Helper.GetClientProcedure(Win32kHelper.FnidMenu - Win32kHelper.FnidScrollBar, Ansi: false);
            return Procedure == 0 ? null : Helper.RegisterWindowClass(new WinWindowClass
            {
                Name = "#32768",
                InstanceHandle = Helper.GetUserModuleHandle(),
                WndProc = Procedure,
                Style = SaveBits,
                WindowExtraBytes = Helper.PointerSize,
                BackgroundBrush = Win32kHelper.COLOR_MENU + 1,
                FunctionId = Win32kHelper.FnidMenu,
            });
        }

        internal static bool BeginDestroy(BinaryEmulator Instance, MenuPopup Popup)
            => Popup.Window is { Destroyed: false } Window && Instance.WinHelper.GetWindow(Window.Hwnd) == Window && Instance.WinHelper.BeginWindowDestruction(Window, 0);

        internal static bool Show(BinaryEmulator Instance, MenuPopup Popup, in GdiClipRect Rect, int Flags)
        {
            return Popup is { Gone: false } && Win32kHelper.SendWindowPos(Instance, Popup.Window, new Win32kHelper.Win32kDeferredWindowPos
            {
                Hwnd = Popup.Window.Hwnd,
                X = Rect.Left,
                Y = Rect.Top,
                Width = Rect.Right - Rect.Left,
                Height = Rect.Bottom - Rect.Top,
                Flags = (uint)Flags | (Popup.Menu.Scrolls ? Win32kHelper.SwpFrameChanged : 0),
            });
        }

        private static GdiClipRect MakeRect(int X, int Y, int Width, int Height) => new() { Left = X, Top = Y, Right = X + Width, Bottom = Y + Height };

        private static void Measure(BinaryEmulator Instance, MenuPopup Popup, in GdiClipRect Bounds, out int Width, out int Height)
        {
            Popup.Menu.Notify = Popup.Loop.NotifyHandle;
            Win32kMenu.ComputePopup(Instance, Popup.Window, Popup.Menu, Bounds.Bottom - Bounds.Top, out Width, out Height);
            Width += 2 * FrameWidth;
            Height += 2 * FrameWidth;
        }

        // NT: xxxTrackPopupMenuEx and FindBestPosOld. A direction is -1, 0 or 1 for the side of the point the menu goes to.
        internal static void Place(BinaryEmulator Instance, MenuPopup Popup, int Horizontal, int Vertical, bool PreferVertical, bool UseWorkArea,
            int X, int Y, in GdiClipRect? Exclude, out GdiClipRect Rect)
        {
            Measure(Instance, Popup, Win32kDpi.GetScreenRect(Popup.Window.DpiContext), out int Width, out int Height);
            Rect = FindPlace(Popup, Width, Height, Horizontal, Vertical, PreferVertical, UseWorkArea, X, Y, Exclude);
        }

        // NT: MN_SIZEWINDOW leaves the frame out when it looks for the place.
        internal static void PlaceAgain(BinaryEmulator Instance, MenuPopup Popup, out GdiClipRect Rect)
        {
            Win32kHelper.GetScreenRects(Instance, Popup.Window, out GdiClipRect Old, out _);
            Measure(Instance, Popup, Win32kDpi.GetScreenRect(Popup.Window.DpiContext), out int Width, out int Height);
            GdiClipRect Place = FindPlace(Popup, Width - 2 * FrameWidth, Height - 2 * FrameWidth, 1, 1, false, false, Old.Left, Old.Top, null);
            Rect = MakeRect(Place.Left, Place.Top, Width, Height);
        }

        private static GdiClipRect FindPlace(MenuPopup Popup, int Width, int Height, int Horizontal, int Vertical, bool PreferVertical, bool UseWorkArea,
            int X, int Y, in GdiClipRect? Exclude)
        {
            GdiClipRect Screen = Win32kDpi.GetScreenRect(Popup.Window.DpiContext);
            GdiClipRect Work = Win32kDpi.GetWorkArea(Popup.Window.DpiContext);
            (int PointX, int PointY) = (X, Y);
            X = Win32kHelper.SaturatingAdd(X, Horizontal < 0 ? -Width : Horizontal == 0 ? -Width / 2 : 0);
            Y = Win32kHelper.SaturatingAdd(Y, Vertical < 0 ? -Height : Vertical == 0 ? -Height / 2 : 0);

            GdiClipRect Bounds = UseWorkArea || (PointX >= Work.Left && PointX < Work.Right && PointY >= Work.Top && PointY < Work.Bottom) ? Work : Screen;
            GdiClipRect Avoid = Exclude is { } Given ? Win32kHelper.Intersect(Given, Bounds) : MakeRect(X, Y, 0, 0);

            if ((long)X + Width > Bounds.Right)
                X = Bounds.Right - Width;
            X = Math.Max(X, Bounds.Left);
            if (Horizontal < 0 && X + Width > Bounds.Right)
                X = Bounds.Right - Width;

            if ((long)Y + Height > Bounds.Bottom)
                Y = Vertical == 0 || (long)Y - Height < Bounds.Top || Y >= Bounds.Bottom ? Bounds.Bottom - Height : Y - Height;
            Y = Math.Max(Y, Bounds.Top);

            GdiClipRect Rect = MakeRect(X, Y, Width, Height);
            if (Win32kHelper.IsEmpty(Win32kHelper.Intersect(Rect, Avoid)))
                return Rect;

            for (int Try = 0; Try < 4; Try++)
            {
                bool Sideways = Try < 2 != PreferVertical;
                bool Before = (Try & 1) == 0 == (Sideways ? Horizontal < 0 : Vertical < 0);
                GdiClipRect Beside = Sideways
                    ? MakeRect(Before ? Avoid.Left - Width : Avoid.Right, Y, Width, Height)
                    : MakeRect(X, Before ? Avoid.Top - Height : Avoid.Bottom, Width, Height);
                bool Fits = Sideways ? Beside.Left >= Work.Left && Beside.Right <= Work.Right : Beside.Top >= Work.Top && Beside.Bottom <= Work.Bottom;
                if (Fits && Win32kHelper.IsEmpty(Win32kHelper.Intersect(Beside, Avoid)))
                    return Beside;
            }

            return Rect;
        }

        // NT: xxxMNPositionHierarchy.
        internal static void PlaceBeside(BinaryEmulator Instance, MenuPopup Popup, int Index, MenuPopup Next, out GdiClipRect Rect)
        {
            GdiClipRect Screen = Win32kDpi.GetScreenRect(Popup.Window.DpiContext);
            Measure(Instance, Next, Screen, out int Width, out int Height);
            Win32kHelper.GetScreenRects(Instance, Popup.Window, out GdiClipRect Window, out _);
            WinMenu Menu = Popup.Menu;
            WinMenuItem Item = Menu.Items[Index];
            bool RightToLeft = (Popup.Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0;

            int X;
            int Y;
            if (Popup.IsMenuBar)
            {
                X = RightToLeft ? Window.Right - Item.X - Width : Popup.DroppedLeft ? Window.Left + Item.X + Item.Width - Width : Window.Left + Item.X;
                Y = Window.Top + Item.Y + Item.Height;
                X = Math.Min(X, Screen.Right - Width);
                if (Y + Height > Screen.Bottom)
                {
                    Y -= Height + Item.Height;
                    if (Y < Screen.Top)
                        Y = Screen.Bottom - Height;
                }
            }
            else
            {
                bool Leftward = RightToLeft != Popup.DroppedLeft;
                int LeftSide = Window.Left - Width + FrameWidth;
                X = Leftward ? LeftSide : Window.Left + Item.X + Item.Width;
                if (Leftward && X < Screen.Left)
                    X = Window.Left + Item.X + Item.Width;
                if (X + Width > Screen.Right)
                    X = LeftSide;

                Y = Window.Top + Item.Y;
                if (Menu.Scrolls)
                    Y += Win32kMenu.GetScrollBand(Instance, Popup.Window) - Menu.Items[Menu.TopItem].Y;
                if (Y + Height > Screen.Bottom)
                {
                    Y += Item.Height + 2 * FrameWidth - Height;
                    if (Y < Screen.Top || Y + Height > Screen.Bottom)
                        Y = Screen.Bottom - Height;
                }
            }

            Rect = MakeRect(Math.Max(X, Screen.Left), Math.Max(Y, Screen.Top), Width, Height);
        }

        // NT: xxxMNSetTop. False when the menu cannot scroll further.
        internal static bool SetTop(BinaryEmulator Instance, MenuPopup Popup, int Top)
        {
            WinMenu Menu = Popup.Menu;
            Top = Math.Clamp(Top, 0, Menu.MaxTop);
            if (!Menu.Scrolls || Top == Menu.TopItem || Popup.Window is not { Destroyed: false })
                return false;

            Menu.TopItem = Top;
            Win32kHelper.InvalidateWholeWindow(Instance, Popup.Window);
            DrawFrame(Instance, Popup.Window);
            return true;
        }

        // True when the message runs a routine or is answered here. NT: xxxMenuWindowProc.
        internal static bool TryHandle(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, ulong LParam, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            MenuPopup Popup = Window.Popup;
            ulong Result = 0;
            switch (Message)
            {
                case Win32kHelper.WM_PAINT:
                    Status = Win32kRoutine.Start(Instance, _ => Paint(Instance, Window));
                    return true;

                case WindowPrint.WM_PRINTCLIENT:
                    Status = Win32kRoutine.Start(Instance, _ => DrawItems(Instance, Popup, WParam));
                    return true;

                case WindowPrint.WM_PRINT:
                    Status = Win32kRoutine.Start(Instance, Routine => Print(Instance, Routine, Window, WParam, LParam));
                    return true;

                case Win32kHelper.WM_NCPAINT:
                    DrawFrame(Instance, Window);
                    break;

                case WM_NCCALCSIZE:
                    if (Win32kHelper.TryReadGuestRect(Instance, LParam, out GdiClipRect Rect))
                    {
                        int Band = Popup.Menu.Scrolls ? Win32kMenu.GetScrollBand(Instance, Window) : 0;
                        Win32kHelper.TryWriteGuestRect(Instance, LParam, new GdiClipRect
                        {
                            Left = Rect.Left + FrameWidth,
                            Top = Rect.Top + FrameWidth + Band,
                            Right = Rect.Right - FrameWidth,
                            Bottom = Rect.Bottom - FrameWidth - Band,
                        });
                    }
                    break;

                case Win32kHelper.WM_ERASEBKGND:
                    Win32kHelper.GetClientSize(Instance, Window, out int Width, out int Height);
                    FillClient(Instance, Popup.Menu, WParam, MakeRect(0, 0, Width, Height), Popup.Menu.Scrolls ? Win32kMenu.GetScrollBand(Instance, Window) : 0);
                    Result = 1;
                    break;

                case WM_MOUSEACTIVATE:
                    Result = MaNoActivate;
                    break;

                case MN_GETHMENU:
                    Result = Popup.Gone ? 0 : Popup.Menu.Handle;
                    break;

                // The procedure of this class in user32 leaves the default to win32k.
                case Win32kHelper.WM_WINDOWPOSCHANGED:
                    Win32kHelper.Win32kDeferredWindowPos Position = default;
                    Win32kHelper.ReadWindowPos(Instance, LParam, ref Position);
                    Status = Win32kRoutine.Start(Instance, _ => TellPlace(Instance, Window, Position.Flags));
                    return true;

                // NT moves the open submenu without SWP_NOACTIVATE, and the activation ends the menu.
                case Win32kHelper.WM_MOVE or Win32kHelper.WM_SIZE when Popup.Next is { Gone: false, Window: not null } Next && Popup.Item(Popup.Dropped) != null:
                    PlaceBeside(Instance, Popup, Popup.Dropped, Next, out GdiClipRect Place);
                    Status = Win32kRoutine.Start(Instance, _ => Move(Next, Place));
                    return true;

                case Win32kHelper.WM_NCDESTROY when Popup.OwesUninit || Popup.Next != null:
                    Status = Win32kRoutine.Start(Instance, Routine => Popup.Loop.CloseDestroyed(Routine, Popup));
                    return true;

                default:
                    return false;
            }

            Instance.SetRawSyscallReturn(Result);
            return true;
        }

        // NT: xxxHandleWindowPosChanged.
        private static IEnumerator<RoutineStep> TellPlace(BinaryEmulator Instance, WinWindow Window, uint Flags)
        {
            if ((Flags & Win32kHelper.SwpNoClientMove) == 0)
            {
                Win32kHelper.GetScreenRects(Instance, Window, out _, out GdiClipRect Client);
                yield return RoutineStep.Send(Window.Hwnd, Win32kHelper.WM_MOVE, 0, HostEventQueue.MakeLParam(Client.Left, Client.Top));
            }

            if ((Flags & Win32kHelper.SwpNoClientSize) == 0 && !Window.Destroyed)
            {
                Win32kHelper.GetClientSize(Instance, Window, out int Width, out int Height);
                yield return RoutineStep.Send(Window.Hwnd, Win32kHelper.WM_SIZE, 0, HostEventQueue.MakeLParam(Width, Height));
            }
        }

        private static IEnumerator<RoutineStep> Move(MenuPopup Popup, GdiClipRect Place)
        {
            const int Flags = (int)(Win32kHelper.SwpNoSize | Win32kHelper.SwpNoZOrder | Win32kHelper.SwpNoSendChanging);
            yield return RoutineStep.Do(E => Show(E, Popup, Place, Flags));
        }

        private static IEnumerator<RoutineStep> Paint(BinaryEmulator Instance, WinWindow Window)
        {
            WinPaintBegin Begin = new WinPaintBegin { Hwnd = Window.Hwnd, KeepsDc = true };
            try
            {
                yield return RoutineStep.Do(E => Win32kHelper.ContinuePaint(E, Begin, 0, out _));
                if (Begin.Hdc != 0 && !Window.Destroyed)
                    yield return RoutineStep.Call(DrawItems(Instance, Window.Popup, Begin.Hdc));
            }
            finally
            {
                if (Begin.Hdc != 0)
                    Win32kHelper.ReleaseDeviceContext(Instance, Begin.Hdc, EndsPaint: true);
            }
        }

        private static IEnumerator<RoutineStep> Print(BinaryEmulator Instance, Win32kRoutine Routine, WinWindow Window, ulong Hdc, ulong Flags)
        {
            bool HasFrame = (Flags & WindowPrint.PrfNonClient) != 0;
            Instance.WinHelper.ReadDcWindowOrigin(Hdc, out int X, out int Y);
            if (HasFrame)
            {
                DrawFrame(Instance, Window, Hdc);
                Win32kHelper.GetFrameInsets(Instance, Window, out int Left, out int Top, out _, out _);
                Instance.WinHelper.SetDcWindowOrigin(Hdc, X - Left, Y - Top);
            }

            yield return RoutineStep.Call(WindowPrint.Print(Instance, Routine, Window, Hdc, Flags & ~WindowPrint.PrfNonClient));
            if (HasFrame)
                Instance.WinHelper.SetDcWindowOrigin(Hdc, X, Y);
        }

        private static void Fill(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, uint Color) => Win32kHelper.FillDcRect(Instance, Hdc, Rect, Color);

        private static GdiClipRect[] GetSides(in GdiClipRect Rect, int Width) =>
        [
            MakeRect(Rect.Left, Rect.Top, Rect.Right - Rect.Left, Width),
            MakeRect(Rect.Left, Rect.Bottom - Width, Rect.Right - Rect.Left, Width),
            MakeRect(Rect.Left, Rect.Top, Width, Rect.Bottom - Rect.Top),
            MakeRect(Rect.Right - Width, Rect.Top, Width, Rect.Bottom - Rect.Top),
        ];

        // NT: MNEraseBackground. In a menu that scrolls a pattern goes with the items and starts at the corner of the window.
        internal static void FillClient(BinaryEmulator Instance, WinMenu Menu, ulong Hdc, in GdiClipRect Rect, int Band)
        {
            if (Menu.Scrolls)
                FillFrom(Instance, Menu, Hdc, Rect, -FrameWidth, -FrameWidth - Band - GetScroll(Menu));
            else
                Win32kMenu.FillBackground(Instance, Menu, false, Hdc, Rect);
        }

        private static void FillFrom(BinaryEmulator Instance, WinMenu Menu, ulong Hdc, in GdiClipRect Rect, int OriginX, int OriginY)
        {
            Instance.WinHelper.ReadDcBrushOrigin(Hdc, out int X, out int Y);
            Instance.WinHelper.WriteDcBrushOrigin(Hdc, OriginX, OriginY);
            Win32kMenu.FillBackground(Instance, Menu, false, Hdc, Rect);
            Instance.WinHelper.WriteDcBrushOrigin(Hdc, X, Y);
        }

        private static void DrawFrame(BinaryEmulator Instance, WinWindow Window)
        {
            ulong Hdc = Window.Visible ? Win32kHelper.CreateDeviceContext(Instance, Window.Hwnd, true) : 0;
            if (Hdc == 0)
                return;

            DrawFrame(Instance, Window, Hdc);
            Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
        }

        // NT: xxxMNDrawFullNC.
        private static void DrawFrame(BinaryEmulator Instance, WinWindow Window, ulong Hdc)
        {
            WinMenu Menu = Window.Popup.Menu;
            GdiClipRect Rect = MakeRect(0, 0, (int)Window.Width, (int)Window.Height);
            uint Shadow = Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_BTNSHADOW);
            foreach (GdiClipRect Side in GetSides(Rect, 1))
                Fill(Instance, Hdc, Side, Shadow);
            foreach (GdiClipRect Side in GetSides(MakeRect(1, 1, Rect.Right - 2, Rect.Bottom - 2), FrameWidth - 1))
                Win32kMenu.FillBackground(Instance, Menu, false, Hdc, Side);
            if (!Menu.Scrolls)
                return;

            MenuMetrics Metrics = Win32kMenu.GetMetrics(Instance, Window);
            int Band = Metrics.LineHeight;
            int Bottom = Rect.Bottom - FrameWidth - Band;
            FillFrom(Instance, Menu, Hdc, MakeRect(FrameWidth, FrameWidth, Rect.Right - 2 * FrameWidth, Band), 0, -GetScroll(Menu));
            FillFrom(Instance, Menu, Hdc, MakeRect(FrameWidth, Bottom, Rect.Right - 2 * FrameWidth, Band), 0, -GetScroll(Menu));
            MenuGlyphs.DrawScrollArrow(Instance, Hdc, Metrics, FrameWidth, FrameWidth, Up: true, Enabled: Menu.TopItem > 0);
            MenuGlyphs.DrawScrollArrow(Instance, Hdc, Metrics, FrameWidth, Bottom, Up: false, Enabled: Menu.TopItem < Menu.MaxTop);
        }

        private static MenuCanvas GetCanvas(BinaryEmulator Instance, MenuPopup Popup, ulong Hdc)
            => new(Hdc, Win32kMenu.GetMetrics(Instance, Popup.Window), false, Popup.Loop.Underlines, Popup.Loop.NotifyHandle);

        // NT: xxxMenuDraw. The program can change the menu when it draws an item.
        private static IEnumerator<RoutineStep> DrawItems(BinaryEmulator Instance, MenuPopup Popup, ulong Hdc)
        {
            WinMenu Menu = Popup.Menu;
            MenuCanvas Canvas = GetCanvas(Instance, Popup, Hdc);
            for (int i = Menu.Scrolls ? Menu.TopItem : 0; i < Menu.Items.Count && !Popup.Gone; i++)
            {
                WinMenuItem Item = Menu.Items[i];
                int Shift = GetScroll(Menu);
                if (Menu.Scrolls && Item.Y - Shift >= Menu.Height)
                    break;

                if ((Item.Type & Win32kMenu.MftBarBreak) != 0)
                    MenuDrawing.DrawColumnLine(Instance, Hdc, Item.X, Menu.Height);
                yield return RoutineStep.Call(MenuDrawing.DrawItem(Instance, Menu, Item, Canvas, Shift, false));
            }
        }

        private static int GetScroll(WinMenu Menu) => Menu.Scrolls && Menu.TopItem < Menu.Items.Count ? Menu.Items[Menu.TopItem].Y : 0;

        internal static IEnumerator<RoutineStep> RedrawItem(BinaryEmulator Instance, MenuPopup Popup, int Index)
        {
            WinWindow Window = Popup.Window;
            bool Bar = Popup.IsMenuBar;
            if (Popup.Gone || !Window.Visible || (Bar && Popup.IsSystemMenu))
                yield break;

            ulong Hdc = Win32kHelper.CreateDeviceContext(Instance, Window.Hwnd, Bar);
            if (Hdc == 0)
                yield break;

            try
            {
                MenuCanvas Canvas = Bar ? Win32kMenu.GetBarCanvas(Instance, Window, Hdc) : GetCanvas(Instance, Popup, Hdc);
                yield return RoutineStep.Call(MenuDrawing.DrawItem(Instance, Popup.Menu, Popup.Menu.Items[Index], Canvas, Bar ? 0 : GetScroll(Popup.Menu), true));
            }
            finally
            {
                Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
            }
        }
    }
}
