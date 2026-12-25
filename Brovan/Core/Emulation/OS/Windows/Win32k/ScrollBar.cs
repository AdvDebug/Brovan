using Brovan.Core.Emulation.OS.SharedHelpers;
using System.Buffers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The control of the same name is code of user32.
    internal static class ScrollBar
    {
        internal const uint LineUp = 0;
        internal const uint LineDown = 1;
        internal const uint PageUp = 2;
        internal const uint PageDown = 3;
        internal const uint ThumbPosition = 4;
        internal const uint ThumbTrack = 5;
        internal const uint EndScroll = 8;
        internal const uint Nothing = uint.MaxValue;

        internal const uint DisableUp = 1;
        internal const uint DisableDown = 2;
        internal const uint DisableBoth = 3;

        internal static uint GetDisabledArrows(WinWindow Window, bool Vertical)
            => (Vertical ? Window.ScrollDisableFlags >> 2 : Window.ScrollDisableFlags) & DisableBoth;

        // NT: xxxDrawWindowFrame draws each bar and fills the size box where they meet.
        internal static void DrawAll(BinaryEmulator Instance, WinWindow Window, ulong Hdc)
        {
            Win32kHelper.GetScrollBarRects(Instance, Window, out GdiClipRect Vertical, out GdiClipRect Horizontal);
            if (!Win32kHelper.IsEmpty(Vertical))
                Draw(Instance, Window, Hdc, true);

            if (!Win32kHelper.IsEmpty(Horizontal))
                Draw(Instance, Window, Hdc, false);

            if (!Win32kHelper.IsEmpty(Vertical) && !Win32kHelper.IsEmpty(Horizontal))
            {
                DrawCorner(Instance, Hdc, new GdiClipRect { Left = Vertical.Left, Top = Horizontal.Top, Right = Vertical.Right, Bottom = Horizontal.Bottom },
                    Win32kHelper.GetSizedFrame(Instance, Window) != null, Vertical.Left < Horizontal.Left);
            }
        }

        internal static void Redraw(BinaryEmulator Instance, WinWindow Window, bool Vertical)
        {
            if (Window.Minimized || !Win32kHelper.IsWindowShown(Instance, Window))
                return;

            Win32kHelper.GetScrollBarRects(Instance, Window, out GdiClipRect VerticalRect, out GdiClipRect HorizontalRect);
            if (Win32kHelper.IsEmpty(Vertical ? VerticalRect : HorizontalRect))
                return;

            ulong Hdc = Win32kHelper.CreateDeviceContext(Instance, Window.Hwnd, true);
            if (Hdc == 0)
                return;

            Draw(Instance, Window, Hdc, Vertical);
            Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
        }

        // For a thumb that the pointer holds, which is not where the position of the bar puts it.
        internal static void RedrawThumb(BinaryEmulator Instance, WinWindow Window, in ScrollBarLayout Layout)
        {
            ulong Hdc = Win32kHelper.IsWindowShown(Instance, Window) ? Win32kHelper.CreateDeviceContext(Instance, Window.Hwnd, true) : 0;
            if (Hdc == 0)
                return;

            DrawThumb(Instance, Hdc, Layout, 0, Nothing);
            Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
        }

        // NT: xxxDrawSB2.
        private static void Draw(BinaryEmulator Instance, WinWindow Window, ulong Hdc, bool Vertical)
        {
            ScrollBarLayout Layout = ScrollBarLayout.Compute(Instance, Window, Vertical);
            if (Layout.UpArrow <= Layout.Start || Layout.CrossEnd <= Layout.CrossStart)
                return;

            uint Disabled = GetDisabledArrows(Window, Vertical);
            uint Pressed = ScrollBarTrack.GetPressedPart(Instance, Window, Vertical);
            DrawArrow(Instance, Hdc, Layout, Layout.GetRect(Layout.Start, Layout.UpArrow), false, (Disabled & DisableUp) != 0, Pressed == LineUp);
            DrawArrow(Instance, Hdc, Layout, Layout.GetRect(Layout.DownArrow, Layout.End), true, (Disabled & DisableDown) != 0, Pressed == LineDown);
            DrawThumb(Instance, Hdc, Layout, Disabled, Pressed);
        }

        // NT: DrawThumb2.
        private static void DrawThumb(BinaryEmulator Instance, ulong Hdc, in ScrollBarLayout Layout, uint Disabled, uint Pressed)
        {
            if (Disabled == DisableBoth || Layout.DownArrow - Layout.UpArrow < Layout.Thumb)
            {
                DrawGroove(Instance, Hdc, Layout, Layout.UpArrow, Layout.DownArrow, false);
                return;
            }

            DrawGroove(Instance, Hdc, Layout, Layout.UpArrow, Layout.ThumbTop, Pressed == PageUp);
            DrawGroove(Instance, Hdc, Layout, Layout.ThumbBottom, Layout.DownArrow, Pressed == PageDown);
            GdiClipRect Button = Layout.GetRect(Layout.ThumbTop, Layout.ThumbBottom);
            DrawRaisedButton(Instance, Hdc, ref Button);
        }

        // NT: the 50% gray brush that DefWindowProc answers WM_CTLCOLORSCROLLBAR with, from the origin of the window.
        private static void DrawGroove(BinaryEmulator Instance, ulong Hdc, in ScrollBarLayout Layout, int From, int To, bool Pressed)
        {
            if (From >= To || Win32kHelper.GetDcClipBox(Instance, Hdc, out GdiClipRect Box) == Win32kHelper.RegionNull)
                return;

            // A window can be larger than any memory.
            GdiClipRect Rect = Win32kHelper.Intersect(Layout.GetRect(From, To), Box);
            uint Even = HostColor.FromColorRef(Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_BTNFACE));
            uint Odd = HostColor.FromColorRef(Instance.WinHelper.GetSystemColor(Win32kHelper.COLOR_BTNHIGHLIGHT));
            if (Pressed)
                (Even, Odd) = (~Even & 0xFFFFFF, ~Odd & 0xFFFFFF);

            const int StripLines = 64;
            int Width = Rect.Right - Rect.Left;
            int Height = Rect.Bottom - Rect.Top;
            if (!Win32kHelper.IsBlitExtentValid(Width, Height))
                return;

            int Lines = Math.Min(Height, StripLines);
            uint[] Rented = ArrayPool<uint>.Shared.Rent(Width * Lines);
            try
            {
                Span<uint> Pixels = Rented.AsSpan(0, Width * Lines);
                for (int Y = 0; Y < Lines; Y++)
                {
                    for (int X = 0; X < Width; X++)
                        Pixels[Y * Width + X] = ((Rect.Left + X + Rect.Top + Y) & 1) == 0 ? Even : Odd;
                }

                for (int Y = 0; Y < Height; Y += StripLines)
                {
                    int Rest = Math.Min(Height - Y, StripLines);
                    Win32kHelper.BlitBlockToDcPixels(Instance, Hdc, Rect.Left, Rect.Top + Y, Width, Rest, Pixels.Slice(0, Width * Rest), Width, Rest, Win32kHelper.SrcCopyRop);
                }
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        // NT: DrawSize. The numbers of the grip are those of the Marlett font for a cell of Size pixels.
        private static void DrawCorner(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, bool HasGrip, bool OnLeft)
        {
            const int Ridges = 3;

            Fill(Instance, Hdc, Rect, Win32kHelper.COLOR_BTNFACE);
            int Size = Math.Min(Rect.Right - Rect.Left, Rect.Bottom - Rect.Top);
            int Pitch = (Size + 2) / 4;
            int Shadow = (Size + 4) / 8;
            int Light = (Size + 8) / 16;
            int Edge = (Size - 8) / 8;
            if (!HasGrip || Edge < 0)
                return;

            (int Left, int Right) = (Rect.Left, Rect.Right);
            for (int Row = 0; Row < Size; Row++)
            {
                int Y = Rect.Bottom - 1 - Row;
                for (int Ridge = 0; Ridge < Ridges; Ridge++)
                {
                    int First = Edge + Ridge * Pitch - Row;
                    DrawPart(First, First + Shadow, Win32kHelper.COLOR_BTNSHADOW);
                    DrawPart(First + Shadow, First + Shadow + Light, Win32kHelper.COLOR_BTNHIGHLIGHT);
                }

                void DrawPart(int From, int To, int Color)
                {
                    From = Math.Max(From, 0);
                    if (From < To)
                    {
                        Fill(Instance, Hdc, OnLeft
                            ? new GdiClipRect { Left = Left + From, Top = Y, Right = Left + To, Bottom = Y + 1 }
                            : new GdiClipRect { Left = Right - To, Top = Y, Right = Right - From, Bottom = Y + 1 }, Color);
                    }
                }
            }
        }

        private static void Fill(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, int Color)
        {
            if (Rect.Right > Rect.Left && Rect.Bottom > Rect.Top)
            {
                Win32kHelper.PatBltDcPixels(Instance, Hdc, Rect.Left, Rect.Top, Rect.Right - Rect.Left, Rect.Bottom - Rect.Top, Win32kHelper.PatCopy,
                    Instance.WinHelper.GetSystemColor(Color));
            }
        }

        // NT: DrawEdge with EDGE_RAISED, BF_RECT and BF_MIDDLE.
        private static void DrawRaisedButton(BinaryEmulator Instance, ulong Hdc, ref GdiClipRect Rect)
        {
            Win32kHelper.DrawFrameLine(Instance, Hdc, ref Rect, Win32kHelper.COLOR_3DLIGHT, Win32kHelper.COLOR_3DDKSHADOW);
            Win32kHelper.DrawFrameLine(Instance, Hdc, ref Rect, Win32kHelper.COLOR_BTNHIGHLIGHT, Win32kHelper.COLOR_BTNSHADOW);
            Fill(Instance, Hdc, Rect, Win32kHelper.COLOR_BTNFACE);
        }

        // NT: DrawFrameControl with DFC_SCROLL, and with DFCS_PUSHED and DFCS_FLAT for a pressed one. An inactive arrow is etched.
        private static void DrawArrow(BinaryEmulator Instance, ulong Hdc, in ScrollBarLayout Layout, GdiClipRect Rect, bool Far, bool Inactive, bool Pressed)
        {
            int Width = Rect.Right - Rect.Left;
            int Height = Rect.Bottom - Rect.Top;
            int Size = Math.Min(Width, Height);
            int X = Rect.Left + (Width - Size) / 2;
            int Y = Rect.Top + (Height - Size) / 2;
            if (Pressed)
            {
                Win32kHelper.DrawFrameLine(Instance, Hdc, ref Rect, Win32kHelper.COLOR_BTNSHADOW, Win32kHelper.COLOR_BTNSHADOW);
                Fill(Instance, Hdc, Rect, Win32kHelper.COLOR_BTNFACE);
                X++;
                Y++;
            }
            else
            {
                DrawRaisedButton(Instance, Hdc, ref Rect);
            }

            if (Size <= 0)
                return;

            bool Forward = Far != (Layout.IsMirrored && !Layout.Vertical);
            if (Inactive)
                DrawGlyph(Instance, Hdc, X + 1, Y + 1, Size, Layout.Vertical, Forward, Win32kHelper.COLOR_BTNHIGHLIGHT);
            DrawGlyph(Instance, Hdc, X, Y, Size, Layout.Vertical, Forward, Inactive ? Win32kHelper.COLOR_BTNSHADOW : Win32kHelper.COLOR_BTNTEXT);
        }

        // The arrows of the Marlett font, whose hinted outline gives these numbers for a cell of Size pixels.
        private static void DrawGlyph(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Size, bool Vertical, bool Forward, int Color)
        {
            int Rows = Math.Max((5 * Size - 12) / 16, 1);
            int Center = (15 * Size + 3) / 32;
            int Tip = Forward ? (11 * Size - (Vertical ? 21 : 20)) / 16 : Vertical ? (5 * Size + 19) / 16 : (Size + 6) / 4;
            for (int Row = 0; Row < Rows; Row++)
            {
                int Along = Forward ? Tip - Row : Tip + Row;
                GdiClipRect Line = Vertical
                    ? new GdiClipRect { Left = X + Center - Row, Top = Y + Along, Right = X + Center + Row + 1, Bottom = Y + Along + 1 }
                    : new GdiClipRect { Left = X + Along, Top = Y + Center - Row, Right = X + Along + 1, Bottom = Y + Center + Row + 1 };
                Fill(Instance, Hdc, Line, Color);
            }
        }
    }
}
