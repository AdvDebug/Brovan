using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The windows of class #32768 (xxxMenuWindowProc) and how their items look. A flat menu, as Windows 11 has without a theme.
    internal static class MenuWindow
    {
        private const int FrameWidth = 3;
        private const ushort ClassAtom = 32768;

        private const uint WM_PRINT = 0x0317;
        private const uint WM_PRINTCLIENT = 0x0318;
        private const uint WM_MOUSEACTIVATE = 0x0021;
        private const uint WM_NCCALCSIZE = 0x0083;
        private const uint MN_GETHMENU = 0x01E1;
        private const uint PrfNonClient = 0x02;
        private const uint PrfClient = 0x04;
        private const uint PrfEraseBackground = 0x08;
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
            Win32kMenu.ComputePopup(Instance, Popup.Window, Popup.Menu, Bounds.Bottom - Bounds.Top, out Width, out Height);
            Width += 2 * FrameWidth;
            Height += 2 * FrameWidth;
        }

        // NT: xxxTrackPopupMenuEx and FindBestPosOld. A direction is -1, 0 or 1 for the side of the point the menu goes to.
        internal static void Place(BinaryEmulator Instance, MenuPopup Popup, int Horizontal, int Vertical, bool PreferVertical, bool UseWorkArea,
            int X, int Y, in GdiClipRect? Exclude, out GdiClipRect Rect)
        {
            GdiClipRect Screen = Win32kDpi.GetScreenRect(Popup.Window.DpiContext);
            GdiClipRect Work = Win32kDpi.GetWorkArea(Popup.Window.DpiContext);
            Measure(Instance, Popup, Screen, out int Width, out int Height);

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

            Rect = MakeRect(X, Y, Width, Height);
            if (Win32kHelper.IsEmpty(Win32kHelper.Intersect(Rect, Avoid)))
                return;

            for (int Try = 0; Try < 4; Try++)
            {
                bool Sideways = Try < 2 != PreferVertical;
                bool Before = (Try & 1) == 0 == (Sideways ? Horizontal < 0 : Vertical < 0);
                GdiClipRect Beside = Sideways
                    ? MakeRect(Before ? Avoid.Left - Width : Avoid.Right, Y, Width, Height)
                    : MakeRect(X, Before ? Avoid.Top - Height : Avoid.Bottom, Width, Height);
                bool Fits = Sideways ? Beside.Left >= Work.Left && Beside.Right <= Work.Right : Beside.Top >= Work.Top && Beside.Bottom <= Work.Bottom;
                if (Fits && Win32kHelper.IsEmpty(Win32kHelper.Intersect(Beside, Avoid)))
                {
                    Rect = Beside;
                    return;
                }
            }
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

                case WM_PRINTCLIENT:
                    Status = Win32kRoutine.Start(Instance, _ => DrawItems(Instance, Popup, WParam));
                    return true;

                case WM_PRINT:
                    Status = Win32kRoutine.Start(Instance, _ => Print(Instance, Popup, WParam, (uint)LParam));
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
                    Fill(Instance, WParam, MakeRect(0, 0, Width, Height), Win32kMenu.GetBackground(Instance, Popup.Menu, false));
                    Result = 1;
                    break;

                case WM_MOUSEACTIVATE:
                    Result = MaNoActivate;
                    break;

                case MN_GETHMENU:
                    Result = Popup.Gone ? 0 : Popup.Menu.Handle;
                    break;

                case Win32kHelper.WM_NCDESTROY when Popup.OwesUninit || Popup.Next != null:
                    Status = Win32kRoutine.Start(Instance, Routine => Popup.Loop.CloseDestroyed(Routine, Popup));
                    return true;

                default:
                    return false;
            }

            Instance.SetRawSyscallReturn(Result);
            return true;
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

        // For a DC of the program, so the client area goes where its origin is moved to.
        private static IEnumerator<RoutineStep> Print(BinaryEmulator Instance, MenuPopup Popup, ulong Hdc, uint Flags)
        {
            WinWindow Window = Popup.Window;
            Win32kHelper.GetFrameInsets(Instance, Window, out int Left, out int Top, out _, out _);
            if ((Flags & PrfNonClient) != 0)
                DrawFrame(Instance, Window, Hdc);
            if ((Flags & (PrfClient | PrfEraseBackground)) == 0 || !Instance.WinHelper.MoveDcOrigin(Hdc, Left, Top))
                yield break;

            try
            {
                if ((Flags & PrfEraseBackground) != 0)
                {
                    Win32kHelper.GetClientSize(Instance, Window, out int Width, out int Height);
                    Fill(Instance, Hdc, MakeRect(0, 0, Width, Height), Win32kMenu.GetBackground(Instance, Popup.Menu, false));
                }

                if ((Flags & PrfClient) != 0)
                    yield return RoutineStep.Call(DrawItems(Instance, Popup, Hdc));
            }
            finally
            {
                Instance.WinHelper.MoveDcOrigin(Hdc, -Left, -Top);
            }
        }

        private static void Fill(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, uint Color) => Win32kHelper.FillDcRect(Instance, Hdc, Rect, Color);

        private static void Fill(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, uint Color)
            => Win32kHelper.FillDcRect(Instance, Hdc, MakeRect(X, Y, Width, Height), Color);

        private static void Outline(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, int Width, uint Color)
        {
            Fill(Instance, Hdc, Rect.Left, Rect.Top, Rect.Right - Rect.Left, Width, Color);
            Fill(Instance, Hdc, Rect.Left, Rect.Bottom - Width, Rect.Right - Rect.Left, Width, Color);
            Fill(Instance, Hdc, Rect.Left, Rect.Top, Width, Rect.Bottom - Rect.Top, Color);
            Fill(Instance, Hdc, Rect.Right - Width, Rect.Top, Width, Rect.Bottom - Rect.Top, Color);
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
            uint Background = Win32kMenu.GetBackground(Instance, Menu, false);
            GdiClipRect Rect = MakeRect(0, 0, (int)Window.Width, (int)Window.Height);
            Outline(Instance, Hdc, Rect, 1, Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_BTNSHADOW));
            Outline(Instance, Hdc, MakeRect(1, 1, Rect.Right - 2, Rect.Bottom - 2), FrameWidth - 1, Background);
            if (!Menu.Scrolls)
                return;

            MenuMetrics Metrics = Win32kMenu.GetMetrics(Instance, Window);
            int Band = Metrics.LineHeight;
            int Bottom = Rect.Bottom - FrameWidth - Band;
            Fill(Instance, Hdc, FrameWidth, FrameWidth, Rect.Right - 2 * FrameWidth, Band, Background);
            Fill(Instance, Hdc, FrameWidth, Bottom, Rect.Right - 2 * FrameWidth, Band, Background);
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
