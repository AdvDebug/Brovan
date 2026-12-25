using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal static partial class Win32kHelper
    {
        private const uint MixCopyPen = 13;

        // Products of two lengths in 1/16 pixels stay in 64 bits.
        private const int MaxShapeCoordinate = 1 << 24;

        // The host draws into its windows itself, but only with R2_COPYPEN.
        internal static bool HostDrawsShapes(BinaryEmulator Instance, ulong Hdc)
            => GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && Dc.Hwnd != 0 && Dc.IsPlain
                && Instance.WinHelper.ReadDcMix(Hdc) == MixCopyPen;

        private static readonly byte[] MixRops = { 0x00, 0x05, 0x0A, 0x0F, 0x50, 0x55, 0x5A, 0x5F, 0xA0, 0xA5, 0xAA, 0xAF, 0xF0, 0xF5, 0xFA, 0xFF };

        internal static uint ReadMixRop(BinaryEmulator Instance, ulong Hdc) => (uint)MixRops[(Instance.WinHelper.ReadDcMix(Hdc) - 1) & 15] << 16;

        private const int MaxThinPixels = 1 << 24;
        private const long MaxExcludedPairs = 1L << 26;

        private readonly ref struct ShapeFigures
        {
            internal ReadOnlySpan<GdiPoint> Points { get; init; }
            internal ReadOnlySpan<uint> Counts { get; init; }
            internal bool Closed { get; init; }
            internal bool Curves { get; init; }
        }

        private sealed class ShapePainter
        {
            private readonly BinaryEmulator Instance;
            private readonly ulong Hdc;
            private readonly uint Mix;
            private readonly uint Rop;
            private readonly GdiClipRect Bounds;
            private readonly List<GdiClipRect> Area;
            private readonly List<GdiClipRect> Edge;
            private readonly List<GdiClipRect> Rest;
            internal readonly Win32kPenBrush Pen;
            internal readonly Win32kPenBrush Brush;
            private long ThinPixels;

            internal ShapePainter(BinaryEmulator Instance, ulong Hdc)
            {
                this.Instance = Instance;
                this.Hdc = Hdc;
                Mix = Instance.WinHelper.ReadDcMix(Hdc);
                Rop = ReadMixRop(Instance, Hdc);
                Pen = ResolveDcPenBrush(Instance, Hdc, Instance.WinHelper.ReadDcSelectedPen(Hdc), true);
                Brush = ResolveDcPenBrush(Instance, Hdc, Instance.WinHelper.ReadDcSelectedBrush(Hdc), false);

                Win32kState State = GetState(Instance);
                Area = State.ShapeArea;
                Edge = State.ShapeEdge;
                Rest = State.ShapeRest;
                List<GdiClipRect> Visible = State.DcArea;
                Visible.Clear();
                if (State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                    GetDcEffectiveArea(Instance, Dc, Visible);
                GetRegionBounds(Visible, out Bounds);
                Instance.WinHelper.ReadDcOrigin(Hdc, out int X, out int Y);
                Bounds.Left -= X;
                Bounds.Right -= X;
                Bounds.Top -= Y;
                Bounds.Bottom -= Y;
            }

            internal RegionPath NewPath() => new RegionPath { Visible = Bounds };

            internal bool IsWide => !Pen.IsNull && Pen.PenWidth > 1;

            // NT: with R2_COPYPEN the fill comes first, and it makes lines of the curves that the pen then follows.
            internal bool WidensCurves => IsWide && (Brush.IsNull || Mix != MixCopyPen);

            // Trace is an outline that is followed already, and a frame is the outline of a wide pen, two boxes with nothing inside.
            internal bool Draw(RegionPath Inside, bool Winding, scoped in ShapeFigures Figures, List<PathSegment> Trace = null, RegionPath Frame = null)
            {
                bool Drawn = !HasScale(Instance, Hdc) && DrawParts(Inside, Winding, Figures, Trace, Frame);
                Trim(Area);
                Trim(Edge);
                Trim(Rest);
                return Drawn;
            }

            private static void Trim(List<GdiClipRect> Scratch)
            {
                Scratch.Clear();
                if (Scratch.Capacity > MaxRegionRects)
                    Scratch.Capacity = 0;
            }

            private bool DrawParts(RegionPath Inside, bool Winding, scoped in ShapeFigures Figures, List<PathSegment> Trace, RegionPath Frame)
            {
                bool Fills = Inside != null && !Brush.IsNull;

                // NT fills up to the outline when the mode mixes with the target.
                bool Excludes = Fills && Mix != MixCopyPen && !Pen.IsNull;
                Edge.Clear();
                if (IsWide)
                {
                    RegionPath Outline = Frame ?? Widen(Figures, Trace);
                    if (Outline == null || !Outline.TryFill(Frame == null, Edge, RegionPath.MaxDrawnRects))
                        return FailTooLarge();
                }
                else if (Excludes && !DrawThinLines(Figures, Trace, Collect: true))
                {
                    return false;
                }

                if (Fills)
                {
                    if (!Inside.TryFill(Winding, Area, RegionPath.MaxDrawnRects) || (Excludes && !TryExcludeEdge()))
                        return FailTooLarge();
                    if (!Paint(Excludes ? Rest : Area, Brush.ColorRef))
                        return false;
                }

                return IsWide || Excludes ? Paint(Edge, Pen.ColorRef) : Pen.IsNull || DrawThinLines(Figures, Trace, Collect: false);
            }

            private static bool FailTooLarge()
            {
                Utils.LogError("[-] win32k: a shape with too many rows or edges is not drawn.");
                return false;
            }

            private bool TryExcludeEdge()
            {
                RegionPath Outline = NewPath();
                foreach (GdiClipRect Rect in Edge)
                    Outline.AddBox(Rect.Left * 16L, Rect.Top * 16L, Rect.Right * 16L, Rect.Bottom * 16L);
                List<GdiClipRect> Outlined = new List<GdiClipRect>();
                return Outline.TryFill(true, Outlined, RegionPath.MaxDrawnRects) && (long)Area.Count * Outlined.Count <= MaxExcludedPairs
                    && CombineRegions(Area, Outlined, RgnDiff, Rest);
            }

            private bool Paint(List<GdiClipRect> Rects, uint Color)
            {
                foreach (GdiClipRect Rect in Rects)
                {
                    if (!Paint(Rect, Color))
                        return false;
                }

                return true;
            }

            private bool Paint(in GdiClipRect Rect, uint Color)
            {
                int Left = Math.Max(Rect.Left, Bounds.Left);
                int Top = Math.Max(Rect.Top, Bounds.Top);
                int Right = Math.Min(Rect.Right, Bounds.Right);
                int Bottom = Math.Min(Rect.Bottom, Bounds.Bottom);
                return Left >= Right || Top >= Bottom || PatBltDcPixels(Instance, Hdc, Left, Top, Right - Left, Bottom - Top, Rop, Color);
            }

            private RegionPath Widen(scoped in ShapeFigures Figures, List<PathSegment> Trace)
            {
                RegionPath Outline = NewPath();
                WidePen Wide = new WidePen(Math.Min(Pen.PenWidth, WidePen.MaxWidth));
                if (Trace != null)
                    AddWide(Wide, Trace, true, Trace[0].From, Outline);

                int First = 0;
                foreach (uint Count in Figures.Counts)
                {
                    GdiPoint Start = Figures.Points[First];
                    RegionPath Path = new RegionPath { Trace = new List<PathSegment>(), KeepsCurves = true };
                    Path.Follow(Figures.Points.Slice(First, (int)Count), Figures.Curves, Figures.Closed);
                    if (Path.IsTooLarge || Outline.IsTooLarge)
                        return null;

                    AddWide(Wide, Path.Trace, Figures.Closed, (Start.X * 16L, Start.Y * 16L), Outline);
                    First += (int)Count;
                }

                return Outline;
            }

            private static void AddWide(WidePen Wide, List<PathSegment> Segments, bool Closed, (long X, long Y) Start, RegionPath Outline)
            {
                Segments.RemoveAll(static Segment => Segment.From == Segment.To);
                if (Segments.Count == 0)
                    Wide.AddDot(Start, Outline);
                else
                    Wide.AddOutline(Segments, Closed, Outline);
            }

            // NT gives a rectangle square corners, and flat ends when it is one pixel wide.
            internal RegionPath MakeFrame(int Left, int Top, int Right, int Bottom)
            {
                RegionPath Outline = NewPath();
                long Reach = 8L * Math.Min(Pen.PenWidth, WidePen.MaxWidth);
                long X1 = Left * 16L, Y1 = Top * 16L, X2 = Right * 16L - 16, Y2 = Bottom * 16L - 16;
                if (X1 == X2 && Y1 == Y2)
                    new WidePen((int)(Reach / 8)).AddDot((X1, Y1), Outline);
                else
                    Outline.AddBox(X1 - (Y1 == Y2 ? 0 : Reach), Y1 - (X1 == X2 ? 0 : Reach), X2 + (Y1 == Y2 ? 0 : Reach), Y2 + (X1 == X2 ? 0 : Reach));

                if (X2 - X1 > 2 * Reach && Y2 - Y1 > 2 * Reach)
                    Outline.AddBox(X1 + Reach, Y1 + Reach, X2 - Reach, Y2 - Reach);
                return Outline;
            }

            private bool DrawThinLines(scoped in ShapeFigures Figures, List<PathSegment> Trace, bool Collect)
            {
                if (Trace != null && !DrawThinLines(Trace, Collect))
                    return false;

                RegionPath Path = new RegionPath { Trace = new List<PathSegment>() };
                int Step = Figures.Curves ? 3 : 1;
                int First = 0;
                foreach (uint Count in Figures.Counts)
                {
                    ReadOnlySpan<GdiPoint> Points = Figures.Points.Slice(First, (int)Count);
                    First += (int)Count;
                    Path.Start(Points[0]);
                    for (int i = 1; i + Step <= Points.Length; i += Step)
                    {
                        Path.Extend(Points.Slice(i, Step));
                        if (!DrawThinLines(Path.Trace, Collect))
                            return false;
                    }

                    if (Figures.Closed)
                    {
                        Path.Close();
                        if (!DrawThinLines(Path.Trace, Collect))
                            return false;
                    }
                }

                return !Path.IsTooLarge || FailTooLarge();
            }

            private bool DrawThinLines(List<PathSegment> Lines, bool Collect)
            {
                foreach (PathSegment Line in Lines)
                {
                    if (!DrawThinLine(Line, Collect))
                        return false;
                }

                Lines.Clear();
                return true;
            }

            // NT: a pixel belongs to the line that leaves its diamond, and a line halfway between two pixels takes the left or upper one.
            private bool DrawThinLine(in PathSegment Line, bool Collect)
            {
                long DeltaX = Line.To.X - Line.From.X;
                long DeltaY = Line.To.Y - Line.From.Y;
                bool Steep = Math.Abs(DeltaY) > Math.Abs(DeltaX);
                (long Major, long Minor) From = Steep ? (Line.From.Y, Line.From.X) : Line.From;
                (long Major, long Minor) To = Steep ? (Line.To.Y, Line.To.X) : Line.To;
                bool Forward = To.Major > From.Major;

                long First = FirstPixel(From, Forward);
                long Last = FirstPixel(To, Forward);
                if (!Forward)
                    (First, Last) = (Last + 1, First + 1);
                First = Math.Max(First, Steep ? Bounds.Top : Bounds.Left);
                Last = Math.Min(Last, Steep ? Bounds.Bottom : Bounds.Right);
                ThinPixels += 1 + Math.Max(Last - First, 0);
                if (ThinPixels > MaxThinPixels)
                    return FailTooLarge();

                long Length = Math.Abs(To.Major - From.Major);
                long Rise = Forward ? To.Minor - From.Minor : From.Minor - To.Minor;
                long Run = First;
                long RunMinor = 0;
                for (long At = First; At < Last; At++)
                {
                    long Minor = HalfDown(From.Minor * Length + (At * 16 - From.Major) * Rise, 16 * Length);
                    if (At != First && Minor != RunMinor)
                    {
                        if (!DrawRun(Steep, Run, At, RunMinor, Collect))
                            return false;
                        Run = At;
                    }

                    RunMinor = Minor;
                }

                return Run >= Last || DrawRun(Steep, Run, Last, RunMinor, Collect);
            }

            private bool DrawRun(bool Steep, long From, long To, long Minor, bool Collect)
            {
                GdiClipRect Run = Steep
                    ? new GdiClipRect { Left = (int)Minor, Top = (int)From, Right = (int)Minor + 1, Bottom = (int)To }
                    : new GdiClipRect { Left = (int)From, Top = (int)Minor, Right = (int)To, Bottom = (int)Minor + 1 };
                if (!Collect)
                    return Paint(Run, Pen.ColorRef);

                Edge.Add(Run);
                return Edge.Count <= RegionPath.MaxDrawnRects || FailTooLarge();
            }

            private static long HalfDown(long Value, long By) => -FloorDivide(By - 2 * Value, 2 * By);

            private static long FloorDivide(long Value, long By)
            {
                long Quotient = Math.DivRem(Value, By, out long Rest);
                return Rest < 0 ? Quotient - 1 : Quotient;
            }

            // The first pixel in the direction of the line whose diamond the point has not left yet.
            private static long FirstPixel((long Major, long Minor) Point, bool Forward)
            {
                long Beside = Math.Abs(Point.Minor - 16 * HalfDown(Point.Minor, 16));
                if (Forward)
                {
                    long Pixel = (Point.Major + 8) >> 4;
                    return Point.Major - 16 * Pixel < 8 - Beside ? Pixel : Pixel + 1;
                }

                long Behind = (Point.Major + 7) >> 4;
                return 16 * Behind - Point.Major < 8 - Beside ? Behind : Behind - 1;
            }
        }

        private static bool IsShapeCoordinate(int Value) => Value >= -MaxShapeCoordinate && Value <= MaxShapeCoordinate;

        private static bool OrderShape(ref int Left, ref int Top, ref int Right, ref int Bottom)
        {
            if (Left > Right)
                (Left, Right) = (Right, Left);
            if (Top > Bottom)
                (Top, Bottom) = (Bottom, Top);
            return IsShapeCoordinate(Left) && IsShapeCoordinate(Top) && IsShapeCoordinate(Right) && IsShapeCoordinate(Bottom);
        }

        internal static bool DrawLine(BinaryEmulator Instance, ulong Hdc, int X1, int Y1, int X2, int Y2)
        {
            ReadOnlySpan<GdiPoint> Points = stackalloc GdiPoint[] { new GdiPoint { X = X1, Y = Y1 }, new GdiPoint { X = X2, Y = Y2 } };
            return DrawFigures(Instance, Hdc, Points, [2], Closed: false, Curves: false);
        }

        internal static bool DrawRectangle(BinaryEmulator Instance, ulong Hdc, int Left, int Top, int Right, int Bottom)
        {
            if (!IsKnownDc(Instance, Hdc) || !OrderShape(ref Left, ref Top, ref Right, ref Bottom))
                return false;

            if (Left == Right || Top == Bottom)
                return true;

            ReadOnlySpan<GdiPoint> Corners = stackalloc GdiPoint[]
            {
                new GdiPoint { X = Left, Y = Top }, new GdiPoint { X = Right - 1, Y = Top },
                new GdiPoint { X = Right - 1, Y = Bottom - 1 }, new GdiPoint { X = Left, Y = Bottom - 1 },
            };
            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            RegionPath Inside = Painter.NewPath();
            Inside.AddFigure(Corners);
            return Painter.Draw(Inside, false, new ShapeFigures { Points = Corners, Counts = [4], Closed = true },
                Frame: Painter.IsWide ? Painter.MakeFrame(Left, Top, Right, Bottom) : null);
        }

        // Both corner sizes are null for an ellipse.
        internal static bool DrawRound(BinaryEmulator Instance, ulong Hdc, int Left, int Top, int Right, int Bottom, int? CornerWidth, int? CornerHeight)
        {
            if (!IsKnownDc(Instance, Hdc) || !OrderShape(ref Left, ref Top, ref Right, ref Bottom))
                return false;

            GdiClipRect Rect = new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom };
            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            int Least = Painter.Pen.IsNull ? 2 : 1;
            if ((long)Right - Left < Least || (long)Bottom - Top < Least)
                return true;

            // NT: EBOX. A shape without a pen has the box of a region.
            List<PathSegment> Outline = null;
            if (!Painter.Pen.IsNull)
                Follow(new RegionPath { Trace = Outline = new List<PathSegment>(), KeepsCurves = Painter.WidensCurves });
            return Painter.Draw(Follow(Painter.NewPath()), false, default, Outline);

            RegionPath Follow(RegionPath Path)
            {
                if (CornerWidth is int Width && CornerHeight is int Height)
                    Path.AddRoundRect(Rect, Width, Height, !Painter.Pen.IsNull);
                else
                    Path.AddEllipse(Rect, !Painter.Pen.IsNull);
                return Path;
            }
        }

        // Each figure has a point at least.
        internal static bool DrawFigures(BinaryEmulator Instance, ulong Hdc, ReadOnlySpan<GdiPoint> Points, ReadOnlySpan<uint> Counts, bool Closed, bool Curves)
        {
            if (!IsKnownDc(Instance, Hdc))
                return false;

            foreach (GdiPoint Point in Points)
            {
                if (!IsShapeCoordinate(Point.X) || !IsShapeCoordinate(Point.Y))
                    return false;
            }

            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            RegionPath Inside = null;
            if (Closed && !Painter.Brush.IsNull)
            {
                Inside = Painter.NewPath();
                int First = 0;
                foreach (uint Count in Counts)
                {
                    Inside.AddFigure(Points.Slice(First, (int)Count));
                    First += (int)Count;
                }
            }

            return Painter.Draw(Inside, Instance.WinHelper.ReadDcWindingFill(Hdc), new ShapeFigures { Points = Points, Counts = Counts, Closed = Closed, Curves = Curves });
        }
    }
}
