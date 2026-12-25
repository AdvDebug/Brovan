using System.Buffers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The metrics of DPIMETRICS that menus use, at the DPI of a window.
    internal readonly record struct MenuMetrics(uint Dpi, int CharWidth, int FontHeight, int FontAscent, int LineHeight, int RowHeight,
        int CheckSize, int SizeWidth);

    // Where an item is drawn and what the pixels below it are.
    internal readonly record struct MenuCanvas(ulong Hdc, MenuMetrics Metrics, bool Bar, bool Underlines, ulong Notify, bool Inactive = false);

    // NT: xxxDrawMenuItem and xxxRealDrawMenuItem. NT draws the glyphs with the Marlett font, which not every host has.
    internal static class MenuDrawing
    {
        private const uint WM_DRAWITEM = 0x002B;
        private const uint WM_MEASUREITEM = 0x002C;
        private const uint TypeMenu = 1;
        private const uint ActionDrawEntire = 1;
        private const uint ActionSelect = 2;
        private const uint StateSelected = 0x01;
        private const uint StateGrayed = 0x06;
        private const uint StateDefault = 0x20;
        private const uint StateHotLight = 0x40;
        private const uint StateInactive = 0x80;
        private const uint StateNoAccelerator = 0x100;
        private const uint GrayedBlend = 0x01660000;
        private const int MaxItemExtent = 0x4000;

        internal static IEnumerator<RoutineStep> MeasureItems(BinaryEmulator Instance, WinMenu Menu, ulong Notify, int FontHeight)
        {
            for (int i = 0; i < Menu.Items.Count; i++)
            {
                WinMenuItem Item = Menu.Items[i];
                if (!Win32kMenu.IsMeasuredByOwner(Item) || Item.BitmapWidth >= 0)
                    continue;

                bool Wide = Instance.WinHelper.PointerSize == 8;
                byte[] Data = new byte[Wide ? 32 : 24];
                WinSysHelper.WriteU32(Data, 0, TypeMenu);
                WinSysHelper.WriteU32(Data, 8, Item.Id);
                WinSysHelper.WriteU32(Data, 16, (uint)FontHeight);
                WinSysHelper.WritePointerField(Data.AsSpan(Wide ? 24 : 20), 0, Wide ? 8u : 4u, Item.ItemData);
                yield return RoutineStep.SendData(Notify, WM_MEASUREITEM, 0, Data);
                Item.BitmapWidth = Math.Clamp(BitConverter.ToInt32(Data, 12), 0, MaxItemExtent);
                Item.BitmapHeight = Math.Clamp(BitConverter.ToInt32(Data, 16), 0, MaxItemExtent);
            }
        }

        internal static IEnumerator<RoutineStep> DrawItem(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, MenuCanvas Canvas, int Scroll, bool Selecting)
        {
            int Top = Item.Y - Scroll;
            GdiClipRect Rect = new() { Left = Item.X, Top = Top, Right = Item.X + Item.Width, Bottom = Top + Item.Height };
            bool OwnerDrawn = (Item.Type & Win32kMenu.MftOwnerDraw) != 0;
            if (!OwnerDrawn && (Item.Type & Win32kMenu.MftSeparator) != 0)
            {
                if (!Canvas.Bar)
                    DrawSeparator(Instance, Canvas.Hdc, Rect);
                yield break;
            }

            if (!OwnerDrawn)
                DrawPlainItem(Instance, Menu, Item, Canvas, Top, Selecting);
            if (!Win32kMenu.IsMeasuredByOwner(Item))
                yield break;

            OwnerDraw Draw = BeginOwnerDraw(Instance, Menu, Item, Canvas, Rect, Selecting);
            try
            {
                yield return RoutineStep.SendData(Canvas.Notify, WM_DRAWITEM, 0, Draw.Data);
            }
            finally
            {
                EndOwnerDraw(Instance, Canvas, Draw);
            }

            if (OwnerDrawn && !Canvas.Bar && Item.SubMenu != null && Menu.Items.Contains(Item))
                DrawSubMenuArrow(Instance, Canvas, Rect, Color(Instance, Win32kHelper.COLOR_MENUTEXT));
        }

        // For a change that no syscall of the program waits for. The program draws its item when the thread reads its queue.
        internal static void DrawItemWhileReading(BinaryEmulator Instance, WinWindow Window, WinMenu Menu, WinMenuItem Item)
        {
            if (Win32kMenu.IsMeasuredByOwner(Item))
                Win32kHelper.QueueSend(Instance, Window.Hwnd, WM_DRAWITEM, 0, 0, new QueuedDraw(Instance.CurrentThread, Window.Hwnd, Menu, Item));

            if ((Item.Type & (Win32kMenu.MftOwnerDraw | Win32kMenu.MftSeparator)) != 0)
                return;

            ulong Hdc = Win32kHelper.CreateDeviceContext(Instance, Window.Hwnd, true);
            if (Hdc == 0)
                return;

            DrawPlainItem(Instance, Menu, Item, Win32kMenu.GetBarCanvas(Instance, Window, Hdc), Item.Y, false);
            Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
        }

        private sealed class QueuedDraw : WinSentMessageReply
        {
            private readonly WinMenu Menu;
            private readonly WinMenuItem Item;
            private MenuCanvas Canvas;
            private OwnerDraw Draw;

            internal QueuedDraw(EmulatedThread Thread, ulong Hwnd, WinMenu Menu, WinMenuItem Item) : base(Thread, 0, Hwnd, WM_DRAWITEM, false)
            {
                this.Menu = Menu;
                this.Item = Item;
            }

            // The program can take the item away before it reads.
            internal override bool TryPrepare(BinaryEmulator Instance)
            {
                if (Instance.WinHelper.GetWindow(Hwnd) is not { Visible: true } Window || Win32kMenu.GetBar(Window) != Menu || Menu.Freed || !Menu.Items.Contains(Item))
                    return false;

                ulong Hdc = Win32kHelper.CreateDeviceContext(Instance, Hwnd, true);
                if (Hdc == 0)
                    return false;

                Canvas = Win32kMenu.GetBarCanvas(Instance, Window, Hdc);
                GdiClipRect Rect = new() { Left = Item.X, Top = Item.Y, Right = Item.X + Item.Width, Bottom = Item.Y + Item.Height };
                Draw = BeginOwnerDraw(Instance, Menu, Item, Canvas, Rect, false);
                Data = Draw.Data;
                return true;
            }

            protected override void Answer(BinaryEmulator Instance)
            {
                if (Canvas.Hdc == 0)
                    return;

                EndOwnerDraw(Instance, Canvas, Draw);
                Win32kHelper.ReleaseDeviceContext(Instance, Canvas.Hdc);
            }
        }

        // Data is the DRAWITEMSTRUCT. Hdc is not the DC of the menu for an item that is drawn in one colour.
        private readonly record struct OwnerDraw(byte[] Data, ulong Hdc, ulong Font, GdiClipRect Item, bool Moved);

        private static OwnerDraw BeginOwnerDraw(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuCanvas Canvas, GdiClipRect Rect, bool Selecting)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong Hdc = Canvas.Hdc;
            GdiClipRect Place = Rect;
            bool Moved = false;
            if ((Item.Type & Win32kMenu.MftOwnerDraw) != 0)
            {
                Helper.SetDcColors(Hdc, Color(Instance, Win32kHelper.COLOR_MENUTEXT), Color(Instance, Win32kHelper.COLOR_MENU));
            }
            else
            {
                Selecting = false;
                Helper.SetDcColors(Hdc, GetTextColor(Instance, Menu, Item, Canvas), GetItemBackground(Instance, Menu, Item, Canvas));
                if (IsOneColor(Instance, Menu, Item, Canvas))
                    Hdc = Win32kHelper.CreateKernelMonoDc(Instance, Item.Width, Item.Height);
                else
                    Moved = Helper.MoveDcOrigin(Hdc, Rect.Left, Rect.Top);

                // NT: the rectangle counts from the left end of the menu, although the DC starts at the item.
                int Left = Item.X + GetImageLeft(Menu, Item, Canvas);
                int Top = (Item.Height - Item.BitmapHeight) / 2;
                Rect = new GdiClipRect { Left = Left, Top = Top, Right = Left + Item.BitmapWidth, Bottom = Top + Item.BitmapHeight };
            }

            ulong Font = Helper.SelectDcFont(Hdc, Helper.EnsureMenuFontHandle(Canvas.Metrics.Dpi, (Item.State & Win32kMenu.MfsDefault) != 0));
            return new OwnerDraw(DescribeOwnerDraw(Instance, Menu, Item, Canvas, Hdc, Rect, Selecting), Hdc, Font, Place, Moved);
        }

        private static void EndOwnerDraw(BinaryEmulator Instance, in MenuCanvas Canvas, in OwnerDraw Draw)
        {
            if (Draw.Hdc != Canvas.Hdc)
            {
                DrawOneColorCopy(Instance, Canvas, Draw);
                Win32kHelper.ReleaseDeviceContext(Instance, Draw.Hdc);
                return;
            }

            Instance.WinHelper.SelectDcFont(Draw.Hdc, Draw.Font);
            if (Draw.Moved)
                Instance.WinHelper.MoveDcOrigin(Draw.Hdc, -Draw.Item.Left, -Draw.Item.Top);
        }

        private static void DrawOneColorCopy(BinaryEmulator Instance, in MenuCanvas Canvas, in OwnerDraw Draw)
        {
            const uint White = 0xFFFFFF;
            int Width = Draw.Item.Right - Draw.Item.Left;
            int Height = Draw.Item.Bottom - Draw.Item.Top;
            if (!Win32kHelper.TryGetBitmap(Instance, Win32kHelper.GetDcSelectedBitmap(Instance, Draw.Hdc), out Win32kBitmap Bitmap)
                || !Win32kHelper.IsBlitExtentValid(Width, Height))
            {
                return;
            }

            uint[] Rented = ArrayPool<uint>.Shared.Rent(Width * Height);
            try
            {
                Span<uint> Pixels = Rented.AsSpan(0, Width * Height);
                if (!Win32kHelper.TryReadBitmapBlock(Instance, Bitmap, 0, 0, Width, Height, Pixels))
                    return;

                foreach (ref uint Pixel in Pixels)
                    Pixel &= White;
                if (!Canvas.Inactive)
                    FillShape(Instance, Canvas.Hdc, Draw.Item.Left + 1, Draw.Item.Top + 1, Width, Height, Pixels, White, Color(Instance, Win32kHelper.COLOR_BTNHIGHLIGHT));
                FillShape(Instance, Canvas.Hdc, Draw.Item.Left, Draw.Item.Top, Width, Height, Pixels, White, Color(Instance, Win32kHelper.COLOR_BTNSHADOW));
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        private static bool IsGrayed(WinMenuItem Item) => (Item.State & 1) != 0;

        private static bool IsDimmed(WinMenuItem Item, in MenuCanvas Canvas) => (IsGrayed(Item) || Canvas.Inactive) && !Win32kMenu.IsSystemBitmapOnly(Item);

        private static uint GetItemBackground(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuCanvas Canvas)
            => Win32kMenu.IsLit(Item) ? Color(Instance, Win32kHelper.COLOR_MENUHILIGHT) : Win32kMenu.GetBackground(Instance, Menu, Canvas.Bar);

        // NT draws such an item in a bitmap of one bit first.
        private static bool IsOneColor(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuCanvas Canvas)
            => IsDimmed(Item, Canvas) && !Win32kMenu.IsLit(Item) && GetItemBackground(Instance, Menu, Item, Canvas) == Color(Instance, Win32kHelper.COLOR_BTNFACE);

        private static uint GetTextColor(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuCanvas Canvas)
            => Color(Instance, IsOneColor(Instance, Menu, Item, Canvas) ? Win32kHelper.COLOR_BTNSHADOW
                : IsDimmed(Item, Canvas) ? Win32kHelper.COLOR_GRAYTEXT
                : Win32kMenu.IsLit(Item) ? Win32kHelper.COLOR_HIGHLIGHTTEXT
                : Win32kHelper.COLOR_MENUTEXT);

        internal static void DrawPlainItem(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuCanvas Canvas, int ItemTop, bool Selecting)
        {
            bool Bar = Canvas.Bar;
            GdiClipRect Rect = new() { Left = Item.X, Top = ItemTop, Right = Item.X + Item.Width, Bottom = ItemTop + Item.Height };
            bool Lit = Win32kMenu.IsLit(Item);
            uint Back = GetItemBackground(Instance, Menu, Item, Canvas);
            if (Lit)
            {
                Fill(Instance, Canvas.Hdc, Rect.Left, Rect.Top, Item.Width, Item.Height, Back);
                Outline(Instance, Canvas.Hdc, Rect, Color(Instance, Win32kHelper.COLOR_HIGHLIGHT));
            }
            else if (Bar)
            {
                // NT: the two colours of a pattern are those of the item here.
                if (Menu.Background != 0)
                    Instance.WinHelper.SetDcColors(Canvas.Hdc, Color(Instance, Win32kHelper.COLOR_MENUTEXT), Color(Instance, Win32kHelper.COLOR_MENUBAR));
                Win32kMenu.FillBackground(Instance, Menu, true, Canvas.Hdc, Rect);
            }
            else if (Selecting)
            {
                MenuWindow.FillClient(Instance, Menu, Canvas.Hdc, Rect, Canvas.Metrics.LineHeight);
            }

            bool OneColor = IsOneColor(Instance, Menu, Item, Canvas);
            if (OneColor && !Canvas.Inactive)
                DrawContent(Instance, Menu, Item, Canvas, ItemTop, 1, Color(Instance, Win32kHelper.COLOR_BTNHIGHLIGHT), Back, OneColor: true);

            uint Text = GetTextColor(Instance, Menu, Item, Canvas);
            DrawContent(Instance, Menu, Item, Canvas, ItemTop, 0, Text, Back, OneColor);
        }

        // DRAWITEMSTRUCT.
        private static byte[] DescribeOwnerDraw(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuCanvas Canvas, ulong Hdc, in GdiClipRect Rect, bool Selecting)
        {
            bool Wide = Instance.WinHelper.PointerSize == 8;
            uint PointerSize = Wide ? 8u : 4u;
            uint State = (Win32kMenu.IsHilited(Item) ? StateSelected : 0) | ((Item.State & Win32kMenu.MfsHotTrack) != 0 ? StateHotLight : 0) | ((Item.State & 1) != 0 ? StateGrayed : 0)
                | (Item.State & Win32kMenu.MfsChecked) | ((Item.State & Win32kMenu.MfsDefault) != 0 ? StateDefault : 0)
                | (Canvas.Inactive ? StateInactive : 0) | (Canvas.Underlines ? 0 : StateNoAccelerator);
            byte[] Data = new byte[Wide ? 64 : 48];
            WinSysHelper.WriteU32(Data, 0, TypeMenu);
            WinSysHelper.WriteU32(Data, 8, Item.Id);
            WinSysHelper.WriteU32(Data, 12, Selecting ? ActionSelect : ActionDrawEntire);
            WinSysHelper.WriteU32(Data, 16, State);
            int Rest = Wide ? 24 : 20;
            WinSysHelper.WritePointerField(Data.AsSpan(Rest), 0, PointerSize, Menu.Handle);
            WinSysHelper.WritePointerField(Data.AsSpan(Rest), 1, PointerSize, Hdc);
            Rest += 2 * (int)PointerSize;
            Win32kHelper.WriteGuestRect(Data.AsSpan(Rest), Rect);
            WinSysHelper.WritePointerField(Data.AsSpan(Rest + 16), 0, PointerSize, Item.ItemData);
            return Data;
        }

        private static uint Color(BinaryEmulator Instance, int Index) => Instance.WinHelper.GetSystemColor(Index);

        private static void Fill(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, uint Color)
            => Win32kHelper.FillDcRect(Instance, Hdc, new GdiClipRect { Left = X, Top = Y, Right = X + Width, Bottom = Y + Height }, Color);

        private static void Outline(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, uint Color)
        {
            int Width = Rect.Right - Rect.Left;
            int Height = Rect.Bottom - Rect.Top;
            Fill(Instance, Hdc, Rect.Left, Rect.Top, Width, 1, Color);
            Fill(Instance, Hdc, Rect.Left, Rect.Bottom - 1, Width, 1, Color);
            Fill(Instance, Hdc, Rect.Left, Rect.Top, 1, Height, Color);
            Fill(Instance, Hdc, Rect.Right - 1, Rect.Top, 1, Height, Color);
        }

        private static void DrawSeparator(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect)
        {
            int Y = Rect.Top + (Rect.Bottom - Rect.Top) / 2 - 1;
            int Width = Rect.Right - Rect.Left - 2;
            Fill(Instance, Hdc, Rect.Left + 1, Y, Width, 1, Color(Instance, Win32kHelper.COLOR_BTNSHADOW));
            Fill(Instance, Hdc, Rect.Left + 1, Y + 1, Width, 1, Color(Instance, Win32kHelper.COLOR_BTNHIGHLIGHT));
        }

        internal static void DrawColumnLine(BinaryEmulator Instance, ulong Hdc, int X, int Height)
        {
            Fill(Instance, Hdc, X - 3, 0, 1, Height, Color(Instance, Win32kHelper.COLOR_BTNSHADOW));
            Fill(Instance, Hdc, X - 2, 0, 1, Height, Color(Instance, Win32kHelper.COLOR_BTNHIGHLIGHT));
        }

        private static bool ShowsCheck(WinMenuItem Item) => (Item.State & Win32kMenu.MfsChecked) != 0 || Item.UncheckedBitmap != 0;

        private static bool ShowsImage(WinMenu Menu, WinMenuItem Item)
            => Item.ItemBitmap != 0 && ((Menu.Flags & Win32kMenu.MnsCheckOrBitmap) == 0 || !ShowsCheck(Item) || (Menu.Flags & Win32kMenu.MenuFlagPopup) == 0);

        private static int GetImageLeft(WinMenu Menu, WinMenuItem Item, in MenuCanvas Canvas)
        {
            if (Canvas.Bar)
                return Item.Text != null && Item.ItemBitmap is > Win32kMenu.HbmMenuPopupMinimize and not Win32kMenu.HbmMenuCallback ? Canvas.Metrics.CharWidth : 0;
            if ((Menu.Flags & Win32kMenu.MnsNoCheck) != 0)
                return 4;
            return (Menu.Flags & Win32kMenu.MnsCheckOrBitmap) != 0 && ShowsImage(Menu, Item) ? 2 : Canvas.Metrics.CheckSize + 4;
        }

        private static void DrawContent(BinaryEmulator Instance, WinMenu Menu, WinMenuItem Item, in MenuCanvas Canvas, int Top, int Shift, uint Text, uint Back, bool OneColor)
        {
            MenuMetrics Metrics = Canvas.Metrics;
            int Left = Item.X + Shift;
            Top += Shift;
            if (!Canvas.Bar && (Menu.Flags & Win32kMenu.MnsNoCheck) == 0 && ShowsCheck(Item))
                DrawCheck(Instance, Item, Canvas, Left, Top, Text, Back);

            int TextLeft = GetImageLeft(Menu, Item, Canvas);
            if (ShowsImage(Menu, Item))
            {
                int ImageTop = Canvas.Bar ? 0 : Math.Max((Item.Height - Item.BitmapHeight) / 2, 0);
                if (Item.ItemBitmap <= Win32kMenu.HbmMenuPopupMinimize)
                    MenuGlyphs.DrawSystemBitmap(Instance, Canvas, Item, Left + TextLeft, Top, Text, Back, OneColor);
                else if (Item.ItemBitmap != Win32kMenu.HbmMenuCallback)
                    DrawImage(Instance, Canvas.Hdc, Item.ItemBitmap, Left + TextLeft, Top + ImageTop, Item.BitmapWidth, Item.BitmapHeight, Text, Back, OneColor, Shift != 0,
                        Win32kMenu.IsHilited(Item), IsDimmed(Item, Canvas), OnPattern: !Win32kMenu.IsLit(Item) && !Win32kMenu.HasOneColor(Instance, Menu));
            }

            if (!Canvas.Bar && Menu.TextLeft != 0)
                TextLeft = Menu.TextLeft;
            else if (Item.ItemBitmap != 0)
                TextLeft += Item.BitmapWidth + 2;
            else if (Canvas.Bar)
                TextLeft = Metrics.CharWidth;

            if (!string.IsNullOrEmpty(Item.Text))
                DrawItemText(Instance, Item, Canvas, Left, Top, TextLeft, Text, Smooth: !OneColor);

            if (!Canvas.Bar && Item.SubMenu != null)
                DrawSubMenuArrow(Instance, Canvas, new GdiClipRect { Left = Left, Top = Top, Right = Left + Item.Width, Bottom = Top + Item.Height }, Text);
        }

        private static void DrawItemText(BinaryEmulator Instance, WinMenuItem Item, in MenuCanvas Canvas, int Left, int Top, int TextLeft, uint Color, bool Smooth)
        {
            MenuMetrics Metrics = Canvas.Metrics;
            GdiClipRect Clip = new() { Left = Left, Top = Top, Right = Left + Item.Width, Bottom = Top + Item.Height };
            IntPtr Font = Instance.WinHelper.EnsureMenuFont(Metrics.Dpi, (Item.State & Win32kMenu.MfsDefault) != 0, Smooth);
            int Room = Item.Height - Metrics.FontHeight - 1;
            int Y = Top + Math.Max(Room, 0) / 2;

            Win32kMenu.SplitText(Item.Text, out string Before, out string After, out bool Right);
            Before = Win32kMenu.RemovePrefix(Before, out int Mnemonic);
            DrawText(Instance, Canvas.Hdc, Font, Before, Left + TextLeft, Y, Clip, Color);
            if (Mnemonic >= 0 && Canvas.Underlines)
            {
                Instance.WinHelper.MeasureText(Font, Before.Substring(0, Mnemonic), out int Skipped, out _);
                Instance.WinHelper.MeasureText(Font, Before.Substring(Mnemonic, 1), out int Width, out _);
                Fill(Instance, Canvas.Hdc, Left + TextLeft + Skipped, Y + Metrics.FontAscent + 1, Width, 1, Color);
            }

            if (After.Length == 0 || Canvas.Bar)
                return;

            int X = Left + Item.TabWidth + Metrics.CharWidth;
            if (Right)
            {
                Instance.WinHelper.MeasureText(Font, Item.Text, out int Width, out _);
                X = Left + Item.Width - Metrics.CheckSize - 2 - Width;
            }

            DrawText(Instance, Canvas.Hdc, Font, After, X, Y, Clip, Color);
        }

        private static void DrawText(BinaryEmulator Instance, ulong Hdc, IntPtr Font, string Text, int X, int Y, in GdiClipRect Clip, uint Color)
        {
            if (Text.Length == 0)
                return;

            ulong Hwnd = Instance.WinHelper.GetHwndFromDc(Hdc);
            if (Hwnd != 0)
                Instance.WinHelper.EnqueueTextRender(Hwnd, Hdc, Font, Text, X, Y, Clip.Left, Clip.Top, Clip.Right, Clip.Bottom, ITextMetricsSupport.EtoClipped, Color, 0, false);
            else
                Win32kHelper.TryRenderTextToDcBitmap(Instance, Hdc, Text, null, X, Y, ITextMetricsSupport.EtoClipped, 0, Clip, Color, 0, false, Font);
        }

        // NT: DrawMenuItemCheckMark.
        private static void DrawCheck(BinaryEmulator Instance, WinMenuItem Item, in MenuCanvas Canvas, int Left, int Top, uint Text, uint Back)
        {
            bool Checked = (Item.State & Win32kMenu.MfsChecked) != 0;
            int Size = Canvas.Metrics.CheckSize;
            int Y = Top + Math.Max(Item.Height - Size, 0) / 2;
            ulong Bitmap = Checked ? Item.CheckedBitmap : Item.UncheckedBitmap;
            if (Bitmap != 0)
                DrawImage(Instance, Canvas.Hdc, Bitmap, Left + 2, Y, Size, Size, Text, Back, false, false, false, false, AsMask: true);
            else if (Checked)
                MenuGlyphs.DrawCheck(Instance, Canvas.Hdc, Left, Y, Size, (Item.Type & Win32kMenu.MftRadioCheck) != 0, Text);
        }

        private static void DrawSubMenuArrow(BinaryEmulator Instance, in MenuCanvas Canvas, in GdiClipRect Rect, uint Color)
            => MenuGlyphs.DrawSubMenuArrow(Instance, Canvas.Hdc, Rect, Canvas.Metrics.CheckSize, Color);

        // The pixels below are known where they have one colour, so the mix is made here. A window cannot be read.
        private static void DrawImage(BinaryEmulator Instance, ulong Hdc, ulong Handle, int X, int Y, int Width, int Height, uint Text, uint Back, bool OneColor, bool Behind,
            bool Hilited, bool Grayed, bool AsMask = false, bool OnPattern = false)
        {
            if (!Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap))
                return;

            Width = Math.Min(Width, Bitmap.Width);
            Height = Math.Min(Height, Bitmap.Height);
            if (!Win32kHelper.IsBlitExtentValid(Width, Height))
                return;

            bool Mono = Bitmap.BitsPerPixel == 1;
            bool Alpha = Bitmap.DibSection && Bitmap.BitsPerPixel == 32;
            if (Alpha && Behind)
                return;

            int Count = Width * Height;
            uint[] Rented = ArrayPool<uint>.Shared.Rent(Count);
            try
            {
                Span<uint> Pixels = Rented.AsSpan(0, Count);
                if (!Win32kHelper.TryReadBitmapBlock(Instance, Bitmap, 0, 0, Width, Height, Pixels))
                    return;

                uint Under = HostColor.FromColorRef(Back);
                uint Ink = HostColor.FromColorRef(Text);
                uint Mix = Grayed ? GrayedBlend : Win32kHelper.PremultipliedSourceOver;
                for (int i = 0; i < Count; i++)
                {
                    uint Pixel = Pixels[i];
                    if (Alpha)
                        Pixels[i] = OnPattern ? Grayed ? ToGray(Pixel) : Pixel : HostColor.Blend(Mix, Grayed ? ToGray(Pixel) : Pixel, Under);
                    else if (OneColor)
                        Pixels[i] = (Pixel & 0xFFFFFF) == 0xFFFFFF ? Under : Ink;
                    else if (Mono || AsMask)
                        Pixels[i] = (Ink & ~Pixel) | (Under & Pixel);
                    else if (Hilited)
                        Pixels[i] = ~Pixel;
                }

                if (Behind)
                    FillShape(Instance, Hdc, X, Y, Width, Height, Pixels, Under, Text);
                else
                    Win32kHelper.BlitBlockToDc(Instance, Hdc, X, Y, Width, Height, Pixels, Width, Height, Win32kHelper.SrcCopyRop, Alpha && OnPattern ? Mix : null);
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        private static void FillShape(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, ReadOnlySpan<uint> Pixels, uint Under, uint Color)
        {
            for (int Row = 0; Row < Height; Row++)
            {
                ReadOnlySpan<uint> Line = Pixels.Slice(Row * Width, Width);
                for (int Start = 0; Start < Width;)
                {
                    bool Set = Line[Start] != Under;
                    int End = Start + 1;
                    while (End < Width && Line[End] != Under == Set)
                        End++;
                    if (Set)
                        Fill(Instance, Hdc, X + Start, Y + Row, End - Start, 1, Color);
                    Start = End;
                }
            }
        }

        private static uint ToGray(uint Pixel)
        {
            uint Gray = (29 * ((Pixel >> 16) & 0xFF) + 150 * ((Pixel >> 8) & 0xFF) + 77 * (Pixel & 0xFF) + 129) >> 8;
            return (Pixel & 0xFF000000) | Gray << 16 | Gray << 8 | Gray;
        }
    }

    // The shapes of the Marlett glyphs that menus show, by the size of their cell.
    internal static class MenuGlyphs
    {
        private static void Fill(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, uint Color)
            => Win32kHelper.FillDcRect(Instance, Hdc, new GdiClipRect { Left = X, Top = Y, Right = X + Width, Bottom = Y + Height }, Color);

        internal static void DrawCheck(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Size, bool Radio, uint Color)
        {
            if (Radio)
            {
                int Dot = Math.Max((Size - 1) / 3, 2);
                X += (Size - 3) / 2;
                Y += (Size - Dot) / 2;
                int Corner = Dot > 3 ? 1 : 0;
                for (int Row = 0; Row < Dot; Row++)
                {
                    int Cut = Row == 0 || Row == Dot - 1 ? Corner : 0;
                    Fill(Instance, Hdc, X + Cut, Y + Row, Dot - 2 * Cut, 1, Color);
                }

                return;
            }

            int Falls = Math.Max((Size + 4) / 8, 1);
            int Rises = (Size + 1) / 4;
            int Stroke = Math.Max((Size + 1) / 5, 1);
            X += (Size + 1) / 4;
            Y += (Size - Rises - Stroke) / 2;
            for (int Column = 0; Column <= Falls + Rises; Column++)
                Fill(Instance, Hdc, X + Column, Y + Rises - Falls + (Column <= Falls ? Column : 2 * Falls - Column), 1, Stroke, Color);
        }

        internal static void DrawSubMenuArrow(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, int Size, uint Color)
        {
            int Half = Math.Max((Size - 1) / 4, 1);
            int X = Rect.Right - (2 * Size + 1) / 3;
            int Y = Rect.Top + Math.Max((Rect.Bottom - Rect.Top - Size - 2) / 2, 0) + (Size - 2) / 2;
            for (int Column = 0; Column <= Half; Column++)
                Fill(Instance, Hdc, X + Column, Y - Half + Column, 1, 2 * (Half - Column) + 1, Color);
        }

        // NT: MNDrawArrow. An arrow that leads nowhere is embossed.
        internal static void DrawScrollArrow(BinaryEmulator Instance, ulong Hdc, in MenuMetrics Metrics, int X, int Y, bool Up, bool Enabled)
        {
            int Rows = (Metrics.CheckSize + 2) / 3;
            int Center = X + Metrics.CheckSize + (Metrics.CheckSize + 1) / 2;
            Y += (Metrics.LineHeight - Rows + (Up ? 0 : 1)) / 2;
            if (Enabled)
            {
                Draw(Center, Y, Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_MENUTEXT));
                return;
            }

            Draw(Center + 1, Y + 1, Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_BTNHIGHLIGHT));
            Draw(Center, Y, Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_BTNSHADOW));

            void Draw(int CenterX, int Top, uint Color)
            {
                for (int Row = 0; Row < Rows; Row++)
                {
                    int Half = Up ? Row : Rows - 1 - Row;
                    Fill(Instance, Hdc, CenterX - Half, Top + Row, 2 * Half + 1, 1, Color);
                }
            }
        }

        internal static void DrawSystemBitmap(BinaryEmulator Instance, in MenuCanvas Canvas, WinMenuItem Item, int X, int Y, uint Color, uint Back, bool OneColor)
        {
            if (Item.ItemBitmap == Win32kMenu.HbmMenuSystem)
            {
                DrawIcon(Instance, Canvas, Item, X, Y);
                return;
            }

            if (Item.ItemBitmap < Win32kMenu.HbmMenuPopupClose)
            {
                DrawBarButton(Instance, Canvas, Item, X, Y, Color, Back, OneColor);
                return;
            }

            GlyphPen Pen = new(Instance, Canvas.Hdc, Canvas.Metrics.SizeWidth, X, Y + Math.Max(Item.Height - Canvas.Metrics.SizeWidth, 0) / 2, Color);
            switch (Item.ItemBitmap)
            {
                case Win32kMenu.HbmMenuPopupClose:
                    Pen.Cross(2, 5, 13);
                    break;

                case Win32kMenu.HbmMenuPopupMaximize:
                    Pen.Frame(1, 6, 14, 13);
                    break;

                case Win32kMenu.HbmMenuPopupMinimize:
                    Pen.Line(1, 17, 10);
                    break;

                case Win32kMenu.HbmMenuPopupRestore:
                    Pen.Windows(0, 6, 10, 8, 4, 5);
                    break;
            }
        }

        // NT: GetWindowSmIcon of the window that the item names.
        private static void DrawIcon(BinaryEmulator Instance, in MenuCanvas Canvas, WinMenuItem Item, int X, int Y)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (Helper.GetWindow(Item.ItemData) is not { ClassAtom: not 0 } Window || Helper.GetWindowClass(Window.ClassAtom) is not { } Class
                || !Win32kHelper.TryGetCursorIcon(Instance, Class.SmallIconHandle != 0 ? Class.SmallIconHandle : Class.IconHandle, out Win32kHelper.Win32kCursorIcon Icon))
            {
                return;
            }

            int Height = Item.Height - 2;
            int Width = Item.Width - 4;
            NtUserDrawIconEx.Draw(Instance, Canvas.Hdc, X + 4, Y + 1, Canvas.Bar ? Width : Math.Min(Width, Height), Height, Icon);
        }

        // NT: the caption buttons of an MDI child in the bar of its frame.
        private static void DrawBarButton(BinaryEmulator Instance, in MenuCanvas Canvas, WinMenuItem Item, int X, int Y, uint Color, uint Back, bool OneColor)
        {
            bool Disabled = Item.ItemBitmap is Win32kMenu.HbmMenuMbarCloseD or Win32kMenu.HbmMenuMbarMinimizeD;
            bool Pressed = !Disabled && (Item.State & Win32kMenu.MfsHilite) != 0;
            int Width = Canvas.Metrics.SizeWidth - 2;
            int Height = Canvas.Metrics.RowHeight - 4;
            X += Item.ItemBitmap is Win32kMenu.HbmMenuMbarMinimize or Win32kMenu.HbmMenuMbarMinimizeD ? 2 : 0;
            Y += 2;
            if (OneColor)
            {
                Fill(Instance, Canvas.Hdc, X, Y, Width, Height, Color);
                Color = Back;
            }
            else
            {
                Edge(Instance, Canvas.Hdc, X, Y, Width, Height, Pressed ? Win32kHelper.COLOR_3DDKSHADOW : Win32kHelper.COLOR_BTNHIGHLIGHT,
                    Pressed ? Win32kHelper.COLOR_BTNHIGHLIGHT : Win32kHelper.COLOR_3DDKSHADOW);
                Edge(Instance, Canvas.Hdc, X + 1, Y + 1, Width - 2, Height - 2, Pressed ? Win32kHelper.COLOR_BTNSHADOW : Win32kHelper.COLOR_3DLIGHT,
                    Pressed ? Win32kHelper.COLOR_3DLIGHT : Win32kHelper.COLOR_BTNSHADOW);
                Fill(Instance, Canvas.Hdc, X + 2, Y + 2, Width - 4, Height - 4, Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_BTNFACE));
                Color = Instance.WinHelper.GetSystemColor(Disabled ? Win32kHelper.COLOR_BTNSHADOW : Win32kHelper.COLOR_BTNTEXT);
            }

            int Shift = Pressed ? 1 : 0;
            if (Disabled && !OneColor)
                DrawButtonGlyph(Item.ItemBitmap, new GlyphPen(Instance, Canvas.Hdc, Canvas.Metrics.SizeWidth, X + 1, Y + 1, Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_BTNHIGHLIGHT)));
            DrawButtonGlyph(Item.ItemBitmap, new GlyphPen(Instance, Canvas.Hdc, Canvas.Metrics.SizeWidth, X + Shift, Y + Shift, Color));
        }

        private static void DrawButtonGlyph(ulong Bitmap, in GlyphPen Pen)
        {
            switch (Bitmap)
            {
                case Win32kMenu.HbmMenuMbarClose:
                case Win32kMenu.HbmMenuMbarCloseD:
                    Pen.Cross(5, 4, 11);
                    break;

                case Win32kMenu.HbmMenuMbarMinimize:
                case Win32kMenu.HbmMenuMbarMinimizeD:
                    Pen.Line(5, 14, 8);
                    break;

                case Win32kMenu.HbmMenuMbarRestore:
                    Pen.Windows(4, 5, 9, 7, 3, 4);
                    break;
            }
        }

        private static void Edge(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, int TopLeft, int BottomRight)
        {
            uint Near = Instance.WinHelper.GetSystemColor(TopLeft);
            uint Far = Instance.WinHelper.GetSystemColor(BottomRight);
            Fill(Instance, Hdc, X, Y, Width, 1, Near);
            Fill(Instance, Hdc, X, Y, 1, Height, Near);
            Fill(Instance, Hdc, X, Y + Height - 1, Width, 1, Far);
            Fill(Instance, Hdc, X + Width - 1, Y, 1, Height, Far);
        }

        // Shapes in a cell of 24 units, which is the size of SM_CXMENUSIZE at 120 DPI.
        private readonly struct GlyphPen(BinaryEmulator Instance, ulong Hdc, int Size, int X, int Y, uint Color)
        {
            private const int Units = 24;
            private int Thick => Math.Max(Size / 12, 1);

            private int Scale(int Value) => Size * Value / Units;

            private void Fill(int Left, int Top, int Width, int Height) => MenuGlyphs.Fill(Instance, Hdc, X + Left, Y + Top, Width, Height, Color);

            internal void Cross(int Left, int Top, int Extent)
            {
                int Length = Scale(Extent);
                int Stroke = Math.Max(Size / 8, 2);
                for (int Row = 0; Row < Length; Row++)
                {
                    int First = Math.Min(Row, Length - 1 - Row);
                    int Cut = First == 0 ? 1 : 0;
                    int Start = First - 1 + Cut;
                    Fill(Scale(Left) + Start, Scale(Top) + Row, Stroke - Cut, 1);
                    Fill(Scale(Left) + Length - Start - Stroke + Cut, Scale(Top) + Row, Stroke - Cut, 1);
                }
            }

            internal void Line(int Left, int Top, int Width) => Fill(Scale(Left), Scale(Top), Scale(Width), Thick);

            internal void Frame(int Left, int Top, int Width, int Height) => Outline(Scale(Left), Scale(Top), Scale(Width), Scale(Height));

            private void Outline(int Left, int Top, int Width, int Height)
            {
                Fill(Left, Top, Width, Thick);
                Fill(Left, Top, 1, Height);
                Fill(Left + Width - 1, Top, 1, Height);
                Fill(Left, Top + Height - 1, Width, 1);
            }

            internal void Windows(int Left, int Top, int Width, int Height, int Over, int Down)
            {
                (Left, Top, Width, Height, Over, Down) = (Scale(Left), Scale(Top), Scale(Width), Scale(Height), Scale(Over), Scale(Down));
                Fill(Left + Over, Top, Width, Thick);
                Fill(Left + Over, Top, 1, Down);
                Fill(Left + Over + Width - 1, Top, 1, Height);
                Fill(Left + Width, Top + Height - 1, Over, 1);
                Outline(Left, Top + Down, Width, Height);
            }
        }
    }
}
