using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // SBCALC of a bar in a window frame. A mirrored window counts from its right edge, and only GetRect turns that into window pixels.
    internal struct ScrollBarLayout
    {
        internal int Minimum;
        internal int Maximum;
        internal int Position;
        internal uint Page;
        internal bool Vertical;
        internal int Start;
        internal int End;
        internal int CrossStart;
        internal int CrossEnd;
        internal int UpArrow;
        internal int DownArrow;
        internal int Thumb;
        internal int ThumbTop;
        private int Travel;
        private int WindowWidth;
        private bool Mirrored;

        internal readonly int ThumbBottom => ThumbTop + Thumb;
        internal readonly int LastThumbTop => UpArrow + Travel;
        internal readonly bool IsMirrored => Mirrored;

        // NT: CalcSBStuff and CalcSBStuff2. A bar that is not there has the length of the client area and no width.
        internal static ScrollBarLayout Compute(BinaryEmulator Instance, WinWindow Window, bool Vertical)
        {
            WinScrollBarInfo Data = Vertical ? Window.VerticalScroll : Window.HorizontalScroll;
            uint Dpi = Win32kDpi.GetDpi(Window.DpiContext);
            Win32kHelper.GetClientRect(Instance, Window, out int Left, out int Top, out int Width, out int Height);
            Win32kHelper.GetPresentScrollBars(Instance, Window, out int BarWidth, out int BarHeight);
            Left -= Window.X;
            Top -= Window.Y;
            ScrollBarLayout Layout = new ScrollBarLayout
            {
                Minimum = Data.Minimum,
                Maximum = Data.Maximum,
                Position = Data.Position,
                Page = Data.Page,
                Vertical = Vertical,
                WindowWidth = (int)Window.Width,
                Mirrored = (Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0,
            };
            if (Layout.Mirrored)
                Left = Layout.WindowWidth - Left - Width;

            int Right = Left + Width;
            int Bottom = Top + Height;
            if (Vertical)
            {
                bool OnLeft = (Window.ExStyle & Win32kHelper.WindowExStyleLeftScrollBar) != 0;
                (Layout.Start, Layout.End) = (Top, Bottom);
                (Layout.CrossStart, Layout.CrossEnd) = OnLeft ? (Left - BarWidth, Left) : (Right, Right + BarWidth);
            }
            else
            {
                (Layout.Start, Layout.End) = (Left, Right);
                (Layout.CrossStart, Layout.CrossEnd) = (Bottom, Bottom + BarHeight);
            }

            int Metric = WinSysHelper.ScaleDpiMetric(Vertical ? WinSysHelper.DpiMetricVScrollArrow : WinSysHelper.DpiMetricHScrollArrow, Dpi);
            int Arrow = Math.Min((Layout.End - Layout.Start) / 2, Metric);
            Layout.UpArrow = Layout.Start + Arrow;
            Layout.DownArrow = Layout.End - Arrow;

            long Range = (long)Data.Maximum - Data.Minimum + 1;
            Layout.Thumb = Metric;
            if (Data.Page != 0 && Range != 0)
                Layout.Thumb = (int)Math.Max(Win32kHelper.MulDiv(Layout.DownArrow - Layout.UpArrow, Data.Page, Range), Metric / 2);

            Layout.Travel = Layout.DownArrow - Layout.UpArrow - Layout.Thumb;
            long Steps = Range - Math.Max(Data.Page, 1u);
            Layout.ThumbTop = Steps != 0 ? (int)(Layout.UpArrow + Win32kHelper.MulDiv(Layout.Travel, (long)Data.Position - Data.Minimum, Steps)) : Layout.UpArrow - 1;
            return Layout;
        }

        // NT: SBPosFromPx.
        internal readonly int GetPosition(int Pixel)
        {
            if (Pixel < UpArrow)
                return Minimum;

            int Highest = unchecked(Maximum - (Page != 0 ? (int)(Page - 1) : 0));
            if (Pixel >= UpArrow + Travel)
                return Highest;

            return Travel != 0 ? unchecked((int)(Minimum + Win32kHelper.MulDiv((long)Highest - Minimum, Pixel - UpArrow, Travel))) : Minimum - 1;
        }

        internal readonly GdiClipRect GetArea(int From, int To) => MakeRect(From, To, CrossStart, CrossEnd);

        // NT: CalcTrackDragRect.
        internal readonly GdiClipRect GetDragArea(WinWindow Window)
        {
            int Along = 2 * WinSysHelper.ScaleDpiMetric(Vertical ? WinSysHelper.DpiMetricVThumb : WinSysHelper.DpiMetricHThumb, Win32kDpi.GetDpi(Window.DpiContext));
            int Across = 8 * (CrossEnd - CrossStart);
            return MakeRect(Start - Along, End + Along, CrossStart - Across, CrossEnd + Across);
        }

        internal readonly GdiClipRect GetRect(int From, int To)
        {
            GdiClipRect Rect = GetArea(From, To);
            if (Mirrored)
                (Rect.Left, Rect.Right) = (WindowWidth - Rect.Right, WindowWidth - Rect.Left);
            return Rect;
        }

        private readonly GdiClipRect MakeRect(int From, int To, int CrossFrom, int CrossTo) => Vertical
            ? new GdiClipRect { Left = CrossFrom, Top = From, Right = CrossTo, Bottom = To }
            : new GdiClipRect { Left = From, Top = CrossFrom, Right = To, Bottom = CrossTo };
    }
}
