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
            => GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && Dc.Hwnd != 0 && Dc.IsPlain && !Dc.PathIsOpen && !Instance.WinHelper.HadDcWorldTransform(Hdc)
                && Instance.WinHelper.ReadDcMix(Hdc, out bool Advanced) == MixCopyPen && !Advanced
                && IsHostPen(ResolvePenBrush(Instance, Instance.WinHelper.ReadDcSelectedPen(Hdc), true))
                && ResolvePenBrush(Instance, Instance.WinHelper.ReadDcSelectedBrush(Hdc), false).Pattern == null;

        // NT: a wide pen of CreatePen has no dashes.
        private static bool IsHostPen(in Win32kPenBrush Pen)
            => Pen.Extended == null && (Pen.PenWidth <= 1 ? Pen.Style is PenStyleSolid or PenStyleNull or PenStyleInsideFrame : Pen.Style != PenStyleInsideFrame);

        private static readonly byte[] MixRops = { 0x00, 0x05, 0x0A, 0x0F, 0x50, 0x55, 0x5A, 0x5F, 0xA0, 0xA5, 0xAA, 0xAF, 0xF0, 0xF5, 0xFA, 0xFF };

        internal static uint ReadMixRop(BinaryEmulator Instance, ulong Hdc) => GetMixRop(Instance.WinHelper.ReadDcMix(Hdc, out _));

        private static uint GetMixRop(uint Mix) => (uint)MixRops[(Mix - 1) & 15] << 16;

        private const int MaxThinPixels = 1 << 24;
        private const long MaxExcludedPairs = 1L << 26;

        // The points are in 1/16 pixels from the pixel of logical 0,0.
        private readonly ref struct ShapeFigures
        {
            internal ReadOnlySpan<GdiPoint> Points { get; init; }
            internal ReadOnlySpan<uint> Counts { get; init; }
            internal bool Closed { get; init; }
            internal bool Curves { get; init; }

            // From the current position, so the dashes go on too.
            internal bool Continues { get; init; }

            // The types of a GdiPath, where each figure has its own mix of lines and curves.
            internal ReadOnlySpan<byte> Types { get; init; }

            internal int StepAt(int Point) => (Types.IsEmpty ? Curves : (Types[Point] & GdiPath.CurveType) != 0) ? 3 : 1;

            internal bool ClosesAt(int Last) => Closed || (!Types.IsEmpty && (Types[Last] & GdiPath.CloseBit) != 0);

            internal void Follow(int First, int Count, RegionPath Path)
            {
                Path.Start(Points[First]);
                int End = First + Count;
                for (int i = First + 1, Step; i < End && i + (Step = StepAt(i)) <= End && !Path.IsTooLarge; i += Step)
                    Path.Extend(Points.Slice(i, Step));
            }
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
            private readonly DcTransform Transform;

            // NT rounds to whole pixels in GM_COMPATIBLE only.
            internal readonly bool Advanced;
            private readonly bool IsOpaque;
            private readonly (long X, long Y) PenAcross;
            private readonly (long X, long Y) PenUp;
            private readonly Win32kDeviceContext Dc;
            private readonly ThinDashes Dashes;
            private readonly bool PenChanged;

            // NT: only a pen of CreatePen fills its gaps, all of them before the first dash.
            private readonly bool FillsGaps;
            private readonly Win32kPenBrush Gap;
            private bool DrawsGaps;

            // The path that takes the shapes of the DC. They draw nothing then.
            internal readonly GdiPath Record;
            internal readonly bool IsWide;
            internal readonly Win32kPenBrush Pen;
            internal readonly Win32kPenBrush Brush;
            private long ThinPixels;
            private int DashPosition;

            internal bool FillsWinding => Instance.WinHelper.ReadDcWindingFill(Hdc);

            // NT: a frame that is smaller than a pen inside it is filled with the pen.
            internal bool IsFilledByPen { get; private set; }

            internal ShapePainter(BinaryEmulator Instance, ulong Hdc, bool Strokes = true, bool Fills = true, GdiPath Into = null)
            {
                this.Instance = Instance;
                this.Hdc = Hdc;
                Mix = Instance.WinHelper.ReadDcMix(Hdc, out Advanced);
                Rop = GetMixRop(Mix);
                Instance.WinHelper.ReadDcTextColors(Hdc, out _, out uint BackColor, out IsOpaque);
                ulong PenHandle = Instance.WinHelper.ReadDcSelectedPen(Hdc);
                Pen = Strokes ? ResolveDcPenBrush(Instance, Hdc, PenHandle, true) : new Win32kPenBrush { IsPen = true, Style = PenStyleNull };
                Brush = Fills ? ResolveDcPenBrush(Instance, Hdc, Instance.WinHelper.ReadDcSelectedBrush(Hdc), false) : new Win32kPenBrush { Style = BrushStyleNull };

                Win32kState State = GetState(Instance);
                Area = State.ShapeArea;
                Edge = State.ShapeEdge;
                Rest = State.ShapeRest;
                List<GdiClipRect> Visible = State.DcArea;
                Visible.Clear();
                if (!State.DeviceContexts.TryGetValue(Hdc, out Dc))
                    return;

                Record = GetOpenPath(Dc) ?? Into;
                if (Record == null)
                {
                    if (Strokes)
                    {
                        PenChanged = Dc.DrawnPen != PenHandle;
                        Dc.DrawnPen = PenHandle;
                    }

                    GetDcEffectiveArea(Instance, Dc, Visible);
                    GetRegionBounds(Visible, out Bounds);
                }

                Transform = GetDcTransform(Instance, Dc, out _);
                Bounds = ShiftRect(Bounds, -(long)Transform.OriginX, -(long)Transform.OriginY);

                int Width = Math.Min(Pen.PenWidth, WidePen.MaxWidth);
                PenAcross = Transform.ToFixLength(Width, 0);
                PenUp = Transform.ToFixLength(0, -Width);
                if (Pen.Extended != null)
                {
                    Dashes = Pen.Extended.ThinDashes;
                    IsWide = Pen.Extended.IsGeometric;
                    return;
                }

                IsWide = !Pen.IsNull && Width != 0 && !IsPenThin(Dc.World == WorldTransform.Identity);
                if (IsWide)
                    return;

                Dashes = ThinDashes.Of(Pen.Style, null);
                FillsGaps = IsOpaque;
                Gap = new Win32kPenBrush { IsPen = true, ColorRef = BackColor };
            }

            // NT: bOldPenNominal, and without a world transform it asks for the first axis only.
            private bool IsPenThin(bool FirstAxisOnly)
            {
                const long Limit = 24;
                if (FirstAxisOnly)
                    return Math.Abs(PenAcross.X) < Limit;

                return PenAcross.X * PenAcross.X + PenAcross.Y * PenAcross.Y < Limit * Limit && PenUp.X * PenUp.X + PenUp.Y * PenUp.Y < Limit * Limit;
            }

            internal RegionPath NewPath() => new RegionPath { Visible = Bounds, PointUnit = 1 };

            private static RegionPath NewTrace(bool KeepsCurves) => new RegionPath { Trace = new List<PathSegment>(), KeepsCurves = KeepsCurves, PointUnit = 1 };

            // What a placed point lacks to a device point.
            private (long X, long Y) Origin => Record != null ? default : (Transform.OriginX * 16L, Transform.OriginY * 16L);

            // NT keeps the current position in 1/16 pixels, until MoveToEx or another transform. False beyond the limits.
            internal bool TryPlacePosition(out (long X, long Y) Position, out bool HasMoved)
            {
                HasMoved = Instance.WinHelper.TakeDcMoved(Hdc) || !Dc.PositionTransform.Equals(Transform);
                if (!HasMoved)
                {
                    Position = (Dc.Position.X - Origin.X, Dc.Position.Y - Origin.Y);
                    return true;
                }

                Instance.WinHelper.ReadDcCurrentPosition(Hdc, out int X, out int Y);
                bool Fits = TryPlace(X, Y, out Position);
                KeepPosition(Position, Fits ? Transform : default);
                return Fits;
            }

            private void KeepPosition((long X, long Y) Position, in DcTransform By)
            {
                Dc.Position = new GdiPoint { X = unchecked((int)(Position.X + Origin.X)), Y = unchecked((int)(Position.Y + Origin.Y)) };
                Dc.PositionTransform = By;
            }

            internal void SetPosition((long X, long Y) Position, (int X, int Y)? Logical = null)
            {
                KeepPosition(Position, Transform);
                (int X, int Y) = Logical ?? Transform.ToLogical(Dc.Position.X >> 4, Dc.Position.Y >> 4);
                Instance.WinHelper.WriteDcCurrentPosition(Hdc, X, Y);
            }

            // NT: EBOX orders the sides by the device in GM_COMPATIBLE and by their numbers in GM_ADVANCED. SetArcDirection swaps the top and the bottom.
            internal GdiClipRect OrderSides(GdiClipRect Rect)
            {
                bool Clockwise = Dc.ArcsClockwise;
                bool Mirrors = !Advanced && Transform.MirrorsX;
                bool Flips = !Advanced && Transform.MirrorsY;
                if (Rect.Left > Rect.Right != Mirrors)
                    (Rect.Left, Rect.Right) = (Rect.Right, Rect.Left);
                if (Rect.Top > Rect.Bottom != (Flips != Clockwise))
                    (Rect.Top, Rect.Bottom) = (Rect.Bottom, Rect.Top);
                return Rect;
            }

            internal bool TryPlace(int X, int Y, out (long X, long Y) Point)
            {
                if (!Transform.TryToPath(X, Y, MaxShapeCoordinate * 16L, !Advanced, out Point) || !IsShapeCoordinate(X) || !IsShapeCoordinate(Y))
                    return false;
                if (Record == null)
                    return true;

                Point = (Point.X + Transform.OriginX * 16L, Point.Y + Transform.OriginY * 16L);
                return IsShapeCoordinate(Point.X >> 4) && IsShapeCoordinate(Point.Y >> 4);
            }

            internal bool TryPlace(Span<GdiPoint> Points)
            {
                foreach (ref GdiPoint Point in Points)
                {
                    if (!TryPlace(Point.X, Point.Y, out (long X, long Y) Placed))
                        return false;

                    Point = new GdiPoint { X = (int)Placed.X, Y = (int)Placed.Y };
                }

                return true;
            }

            internal bool TryTakeDevicePoints(ReadOnlySpan<GdiPoint> Points, Span<GdiPoint> Placed)
            {
                (long X, long Y) = Origin;
                for (int i = 0; i < Points.Length; i++)
                {
                    (long X, long Y) At = (Points[i].X - X, Points[i].Y - Y);
                    if (!IsShapeCoordinate(At.X >> 4) || !IsShapeCoordinate(At.Y >> 4))
                        return FailTooLarge();

                    Placed[i] = new GdiPoint { X = (int)At.X, Y = (int)At.Y };
                }

                return true;
            }

            internal bool TryPlaceCorners(in GdiClipRect Rect, out PathBox Box)
            {
                Box = default;
                if (!TryPlace(Rect.Right, Rect.Top, out (long X, long Y) RightTop) || !TryPlace(Rect.Left, Rect.Top, out (long X, long Y) LeftTop)
                    || !TryPlace(Rect.Left, Rect.Bottom, out (long X, long Y) LeftBottom))
                    return false;

                Box = new PathBox(RightTop, LeftTop, LeftBottom);
                return true;
            }

            // NT: EBOX. In GM_COMPATIBLE the last row and column of pixels are not part of the shape, and a shape can have nothing left.
            internal bool TryPlaceBox(in GdiClipRect Rect, bool Round, out PathBox Box, out bool IsEmpty)
            {
                IsEmpty = false;
                if (!TryPlaceCorners(Rect, out Box))
                    return false;

                if (IsWide && Pen.DashStyle == PenStyleInsideFrame)
                {
                    Box = PlaceInside(Rect, Box);
                    return true;
                }

                ((long X, long Y) RightTop, (long X, long Y) LeftTop, (long X, long Y) LeftBottom) = Box;

                bool Grows = Round && Pen.IsNull;

                // NT: GrepRectangle draws a thin frame without an EBOX.
                bool IsThinFrame = !Round && !IsWide && Transform.KeepsAxes && Record == null;
                if (!Advanced && (IsThinFrame || !Instance.WinHelper.HadDcWorldTransform(Hdc)))
                {
                    long Before = Grows ? 4 : 0;
                    long Lost = Grows ? 32 : 16;
                    long Left = Math.Min(LeftTop.X, RightTop.X) - Before;
                    long Top = Math.Min(LeftTop.Y, LeftBottom.Y) - Before;
                    long Right = Math.Max(LeftTop.X, RightTop.X) + Before - Lost;
                    long Bottom = Math.Max(LeftTop.Y, LeftBottom.Y) + Before - Lost;
                    IsEmpty = Right < Left || Bottom < Top;
                    if (Dc.ArcsClockwise)
                        (Top, Bottom) = (Bottom, Top);
                    Box = new PathBox((Right, Top), (Left, Top), (Left, Bottom));
                    return true;
                }

                if (IsThinFrame)
                {
                    RightTop = RoundUp(RightTop);
                    LeftTop = RoundUp(LeftTop);
                    LeftBottom = RoundUp(LeftBottom);
                }
                else if (Grows && ((RightTop.X | RightTop.Y | LeftBottom.X | LeftBottom.Y) & 15) == 0)
                {
                    int Across = RightTop.X > LeftBottom.X ? 4 : -4;
                    int Down = LeftBottom.Y > RightTop.Y ? 4 : -4;
                    RightTop = (RightTop.X + Across, RightTop.Y - Down);
                    LeftTop = (LeftTop.X - Across, LeftTop.Y - Down);
                    LeftBottom = (LeftBottom.X - Across, LeftBottom.Y + Down);
                }

                Box = new PathBox(RightTop, LeftTop, LeftBottom);
                return true;

                static (long X, long Y) RoundUp((long X, long Y) Point) => ((Point.X + 15) & ~15L, (Point.Y + 15) & ~15L);
            }

            private PathBox PlaceInside(in GdiClipRect Rect, in PathBox Box)
            {
                int Width = Pen.PenWidth;
                IsFilledByPen = Width > Math.Abs((long)Rect.Right - Rect.Left) || Width > Math.Abs((long)Rect.Bottom - Rect.Top);
                if (IsFilledByPen)
                    return Box;

                int Right = Rect.Right < Rect.Left ? -Width : Width;
                int Down = Rect.Bottom < Rect.Top ? -Width : Width;
                (long X, long Y) Along = Halve(Transform.ToFixLength(Right, Down));
                (long X, long Y) Across = Halve(Transform.ToFixLength(-Right, Down));
                return new PathBox((Box.RightTop.X + Across.X, Box.RightTop.Y + Across.Y), (Box.LeftTop.X + Along.X, Box.LeftTop.Y + Along.Y),
                    (Box.LeftBottom.X - Across.X, Box.LeftBottom.Y - Across.Y));

                static (long X, long Y) Halve((long X, long Y) Length) => ((Length.X + 1) >> 1, (Length.Y + 1) >> 1);
            }

            // NT: with R2_COPYPEN the fill comes first, and it makes lines of the curves that the pen then follows.
            internal bool WidensCurves => IsWide && (Brush.IsNull || Mix != MixCopyPen);

            // Trace is an outline that is followed already, and a frame is the outline of a wide pen.
            internal bool Draw(RegionPath Inside, bool Winding, scoped in ShapeFigures Figures, List<PathSegment> Trace = null, RegionPath Frame = null,
                bool TraceIsOpen = false)
            {
                if (Record != null)
                {
                    Utils.LogError("[-] win32k: a shape does not record itself in the open path.");
                    return false;
                }

                bool Drawn = DrawParts(Inside, Winding, Figures, Trace, Frame, TraceIsOpen);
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

            private bool DrawParts(RegionPath Inside, bool Winding, scoped in ShapeFigures Figures, List<PathSegment> Trace, RegionPath Frame, bool TraceIsOpen)
            {
                if (IsFilledByPen)
                    return Inside.TryFill(Winding, Area, RegionPath.MaxDrawnRects) ? Paint(Area, Pen) : FailTooLarge();

                bool Fills = Inside != null && !Brush.IsNull;

                // NT fills up to a wide outline when the mode mixes with the target.
                bool Excludes = Fills && Mix != MixCopyPen && IsWide;
                Edge.Clear();
                if (IsWide)
                {
                    if (IsPenTooWide)
                        return FailTooLarge();

                    RegionPath Outline = Frame ?? Widen(Figures, Trace, TraceIsOpen);
                    if (Outline == null || !Outline.TryFill(true, Edge, RegionPath.MaxDrawnRects))
                        return FailTooLarge();
                }

                if (Fills)
                {
                    if (!Inside.TryFill(Winding, Area, RegionPath.MaxDrawnRects) || (Excludes && !TryExcludeEdge()))
                        return FailTooLarge();
                    if (!Paint(Excludes ? Rest : Area, Brush))
                        return false;
                }

                return IsWide ? Paint(Edge, Pen) : Pen.IsNull || DrawThinLines(Figures, Trace);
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

            private bool Paint(List<GdiClipRect> Rects, in Win32kPenBrush With)
            {
                foreach (GdiClipRect Rect in Rects)
                {
                    if (!Paint(Rect, With))
                        return false;
                }

                return true;
            }

            private bool Paint(in GdiClipRect Rect, in Win32kPenBrush With)
            {
                int Left = Math.Max(Rect.Left, Bounds.Left);
                int Top = Math.Max(Rect.Top, Bounds.Top);
                int Right = Math.Min(Rect.Right, Bounds.Right);
                int Bottom = Math.Min(Rect.Bottom, Bounds.Bottom);
                return Left >= Right || Top >= Bottom || FillDcPixels(Instance, Hdc, Left, Top, Right - Left, Bottom - Top, Rop, With, With.Pattern != null && !IsOpaque
                    && With.Pattern.IsHatch);
            }

            private bool IsPenTooWide => Math.Max(Math.Max(Math.Abs(PenAcross.X), Math.Abs(PenAcross.Y)), Math.Max(Math.Abs(PenUp.X), Math.Abs(PenUp.Y)))
                > WidePen.MaxWidth * 16L;

            private PenShape PenShapeOfDc => Pen.Extended is ExtendedPen Extended
                ? new PenShape(Extended.End, Extended.Join, Pen.PenWidth, Extended.WideDashes, Dc.MiterLimit)
                : new PenShape(PenEnd.Round, PenJoin.Round, Pen.PenWidth);

            private RegionPath Widen(scoped in ShapeFigures Figures, List<PathSegment> Trace, bool TraceIsOpen)
            {
                WidePen Wide = NewWidePen(PenShapeOfDc);
                if (Trace != null && !TryAddWide(Wide, Trace, !TraceIsOpen, Trace[0].From))
                    return null;

                return TryAddWide(Wide, Figures, Figures.Types.IsEmpty || WidensCurves) ? NewOutline(Wide) : null;
            }

            // NT: a thin pen of CreatePen widens a path to one pixel, and a cosmetic one of ExtCreatePen does not.
            internal bool RecordWidened(scoped in ShapeFigures Figures)
            {
                if (IsPenTooWide)
                    return false;

                WidePen Wide = IsWide ? NewWidePen(PenShapeOfDc) : new WidePen(default, default, new PenShape(PenEnd.Round, PenJoin.Round, 0), Transform);
                if (!TryAddWide(Wide, Figures, KeepsCurves: true))
                    return false;

                for (int i = 0; i < Wide.FigureCount; i++)
                {
                    ReadOnlySpan<(long X, long Y)> Points = Wide.GetFigure(i);
                    Record.MoveTo(Points[0]);
                    foreach ((long X, long Y) Point in Points.Slice(1))
                        Record.LineTo(Point);
                    Record.Close();
                }

                return true;
            }

            private RegionPath NewOutline(WidePen Wide)
            {
                RegionPath Outline = NewPath();
                for (int i = 0; i < Wide.FigureCount; i++)
                    Outline.AddFigure(Wide.GetFigure(i));
                return Outline;
            }

            private WidePen NewWidePen(in PenShape Shape) => new WidePen(PenAcross, PenUp, Shape, Transform);

            private static bool TryAddWide(WidePen Wide, scoped in ShapeFigures Figures, bool KeepsCurves)
            {
                int First = 0;
                foreach (uint Count in Figures.Counts)
                {
                    GdiPoint Start = Figures.Points[First];
                    bool Closes = Figures.ClosesAt(First + (int)Count - 1);
                    RegionPath Path = NewTrace(KeepsCurves);
                    Figures.Follow(First, (int)Count, Path);
                    if (Closes)
                        Path.Close();
                    if (Path.IsTooLarge || !TryAddWide(Wide, Path.Trace, Closes, (Start.X, Start.Y)))
                        return false;

                    First += (int)Count;
                }

                return true;
            }

            private static bool TryAddWide(WidePen Wide, List<PathSegment> Segments, bool Closed, (long X, long Y) Start)
            {
                DropEmpty(Segments);
                if (Segments.Count != 0)
                    return Wide.TryAddOutline(Segments, Closed);

                Wide.AddDot(Start);
                return !Wide.IsTooLarge;
            }

            // The last of the segments left out says how the line goes on.
            private static void DropEmpty(List<PathSegment> Segments)
            {
                int Kept = 0;
                for (int i = 0; i < Segments.Count; i++)
                {
                    PathSegment Segment = Segments[i];
                    if (Segment.From != Segment.To)
                        Segments[Kept++] = Segment;
                    else if (Kept != 0)
                        Segments[Kept - 1] = Segments[Kept - 1] with { InCurve = Segment.InCurve };
                }

                Segments.RemoveRange(Kept, Segments.Count - Kept);
            }

            // NT: GrepRectangle keeps the fill off a thin frame, also where a dash leaves it open.
            internal RegionPath MakeInside(in PathBox Box, ReadOnlySpan<GdiPoint> Corners)
            {
                RegionPath Inside = NewPath();
                if (IsWide || Pen.IsNull || !Transform.KeepsAxes)
                {
                    Inside.AddFigure(Corners);
                    return Inside;
                }

                long Left = Math.Min(Box.LeftTop.X, Box.RightTop.X) + 16;
                long Top = Math.Min(Box.LeftTop.Y, Box.LeftBottom.Y) + 16;
                long Right = Math.Max(Box.LeftTop.X, Box.RightTop.X);
                long Bottom = Math.Max(Box.LeftTop.Y, Box.LeftBottom.Y);
                if (Left < Right && Top < Bottom)
                    Inside.AddBox(Left, Top, Right, Bottom);
                return Inside;
            }

            // NT gives a rectangle pointed corners with a pen of CreatePen.
            internal RegionPath MakeFrame(ReadOnlySpan<GdiPoint> Corners)
            {
                if (!IsWide || IsPenTooWide || Pen.Extended != null || IsFilledByPen)
                    return null;

                WidePen Wide = NewWidePen(new PenShape(PenEnd.Flat, PenJoin.Miter, Pen.PenWidth));
                return TryAddWide(Wide, new ShapeFigures { Points = Corners, Counts = [(uint)Corners.Length], Closed = true }, KeepsCurves: false) && Wide.FigureCount != 0
                    ? NewOutline(Wide) : null;
            }

            private bool DrawThinLines(scoped in ShapeFigures Figures, List<PathSegment> Trace)
            {
                if (Dashes == null)
                    return DrawAllThinLines(Figures, Trace);

                if (Instance.WinHelper.TakeDcDashRestart(Hdc) || PenChanged)
                    Dc.DashPosition = 0;
                int Start = Figures.Continues ? Dc.DashPosition % Dashes.Length : 0;
                if (FillsGaps && !DrawPass(true, Start, Figures, Trace))
                    return false;
                if (!DrawPass(false, Start, Figures, Trace))
                    return false;

                Dc.DashPosition = DashPosition;
                return true;
            }

            private bool DrawPass(bool OfGaps, int Start, scoped in ShapeFigures Figures, List<PathSegment> Trace)
            {
                DrawsGaps = OfGaps;
                DashPosition = Start;
                return DrawAllThinLines(Figures, Trace);
            }

            private bool DrawAllThinLines(scoped in ShapeFigures Figures, List<PathSegment> Trace)
            {
                if (Trace != null && !DrawThinLines(Trace))
                    return false;

                RegionPath Path = NewTrace(KeepsCurves: false);
                int First = 0;
                foreach (uint Count in Figures.Counts)
                {
                    if (First != 0)
                        DashPosition = 0;
                    int End = First + (int)Count;
                    Path.Start(Figures.Points[First]);
                    for (int i = First + 1, Step; i < End && i + (Step = Figures.StepAt(i)) <= End; i += Step)
                    {
                        Path.Extend(Figures.Points.Slice(i, Step));
                        if (!DrawThinLines(Path.Trace))
                            return false;
                        Path.Trace.Clear();
                    }

                    First = End;
                    if (Figures.ClosesAt(End - 1))
                    {
                        Path.Close();
                        if (!DrawThinLines(Path.Trace))
                            return false;
                        Path.Trace.Clear();
                    }
                }

                return !Path.IsTooLarge || FailTooLarge();
            }

            private bool DrawThinLines(List<PathSegment> Lines)
            {
                foreach (PathSegment Line in Lines)
                {
                    if (!DrawThinLine(Line))
                        return false;
                }

                return true;
            }

            // NT: a pixel belongs to the line that leaves its diamond, and a line halfway between two pixels takes the left or upper one.
            private bool DrawThinLine(in PathSegment Line)
            {
                long DeltaX = Line.To.X - Line.From.X;
                long DeltaY = Line.To.Y - Line.From.Y;
                bool Steep = Math.Abs(DeltaY) > Math.Abs(DeltaX);
                (long Major, long Minor) From = Steep ? (Line.From.Y, Line.From.X) : Line.From;
                (long Major, long Minor) To = Steep ? (Line.To.Y, Line.To.X) : Line.To;
                bool Forward = To.Major > From.Major;

                bool Climbs = DeltaY < 0 && Math.Abs(DeltaX) == -DeltaY;
                long First = FirstPixel(From, Forward, Climbs);
                long Last = FirstPixel(To, Forward, Climbs);
                if (!Forward)
                    (First, Last) = (Last + 1, First + 1);
                (long First, long Last) Whole = (First, Last);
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
                        if (!DrawDashes(Steep, Run, At, RunMinor, Forward, Whole))
                            return false;
                        Run = At;
                    }

                    RunMinor = Minor;
                }

                if (Run < Last && !DrawDashes(Steep, Run, Last, RunMinor, Forward, Whole))
                    return false;
                if (Dashes != null)
                    DashPosition = (int)((DashPosition + Math.Max(Whole.Last - Whole.First, 0)) % Dashes.Length);
                return true;
            }

            private bool DrawDashes(bool Steep, long From, long To, long Minor, bool Forward, (long First, long Last) Whole)
            {
                if (Dashes == null)
                    return DrawRun(Steep, From, To, Minor, Pen);

                while (From < To)
                {
                    long Passed = Forward ? From - Whole.First : Whole.Last - 1 - From;
                    int Position = (int)((DashPosition + Passed) % Dashes.Length);
                    bool IsDash = Dashes.IsDash(Position, out int Start, out int End);
                    long Next = Math.Min(To, From + (Forward ? End - Position : Position - Start + 1));
                    if (IsDash != DrawsGaps && !DrawRun(Steep, From, Next, Minor, IsDash ? Pen : Gap))
                        return false;

                    From = Next;
                }

                return true;
            }

            private bool DrawRun(bool Steep, long From, long To, long Minor, in Win32kPenBrush With)
            {
                GdiClipRect Run = Steep
                    ? new GdiClipRect { Left = (int)Minor, Top = (int)From, Right = (int)Minor + 1, Bottom = (int)To }
                    : new GdiClipRect { Left = (int)From, Top = (int)Minor, Right = (int)To, Bottom = (int)Minor + 1 };
                return Paint(Run, With);
            }

            private static long HalfDown(long Value, long By) => -FloorDivide(By - 2 * Value, 2 * By);

            private static long FloorDivide(long Value, long By)
            {
                long Quotient = Math.DivRem(Value, By, out long Rest);
                return Rest < 0 ? Quotient - 1 : Quotient;
            }

            // The first pixel in the direction of the line whose diamond the point has not left yet. The lower and the right corner of a
            // diamond are part of it, and a line that climbs at 45 degrees has not left the lower edges either.
            private static long FirstPixel((long Major, long Minor) Point, bool Forward, bool Climbs)
            {
                long Below = Point.Minor - 16 * HalfDown(Point.Minor, 16);
                long Room = 8 - Math.Abs(Below);
                long Pixel = (Point.Major + 7) >> 4;
                long Past = Forward ? Point.Major - 16 * Pixel : 16 * Pixel - Point.Major;
                if (Past < Room || (Past == Room && (Room is 0 or 8 || (Climbs && Below > 0))))
                    return Pixel;

                return Forward ? Pixel + 1 : Pixel - 1;
            }
        }

        private static bool IsShapeCoordinate(long Value) => Value >= -MaxShapeCoordinate && Value <= MaxShapeCoordinate;

        private static bool OrderShape(ref int Left, ref int Top, ref int Right, ref int Bottom)
        {
            if (Left > Right)
                (Left, Right) = (Right, Left);
            if (Top > Bottom)
                (Top, Bottom) = (Bottom, Top);
            return IsShapeCoordinate(Left) && IsShapeCoordinate(Top) && IsShapeCoordinate(Right) && IsShapeCoordinate(Bottom);
        }

        internal static bool DrawLine(BinaryEmulator Instance, ulong Hdc, int X, int Y)
        {
            Span<GdiPoint> Points = stackalloc GdiPoint[] { default, new GdiPoint { X = X, Y = Y } };
            return DrawFigures(Instance, Hdc, Points, [2], Closed: false, Curves: false, Continues: true);
        }

        internal static bool DrawRectangle(BinaryEmulator Instance, ulong Hdc, int Left, int Top, int Right, int Bottom)
        {
            if (!IsKnownDc(Instance, Hdc) || !OrderShape(ref Left, ref Top, ref Right, ref Bottom))
                return false;

            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            if (!Painter.TryPlaceBox(Painter.OrderSides(new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom }), false, out PathBox Box, out bool IsEmpty))
                return false;
            if (IsEmpty)
                return true;

            ReadOnlySpan<GdiPoint> Corners = stackalloc GdiPoint[] { ToPoint(Box.RightTop), ToPoint(Box.LeftTop), ToPoint(Box.LeftBottom), ToPoint(Box.RightBottom) };
            if (Painter.Record != null)
                return Painter.Record.AddFigures(Corners, [4], Closed: true, Curves: false);

            return Painter.Draw(Painter.MakeInside(Box, Corners), false, new ShapeFigures { Points = Corners, Counts = [4], Closed = true }, Frame: Painter.MakeFrame(Corners));

            static GdiPoint ToPoint((long X, long Y) At) => new GdiPoint { X = (int)At.X, Y = (int)At.Y };
        }

        // Both corner sizes are null for an ellipse.
        internal static bool DrawRound(BinaryEmulator Instance, ulong Hdc, int Left, int Top, int Right, int Bottom, int? CornerWidth, int? CornerHeight)
        {
            if (CornerWidth == 0 || CornerHeight == 0)
                return DrawRectangle(Instance, Hdc, Left, Top, Right, Bottom);

            if (!IsKnownDc(Instance, Hdc) || !OrderShape(ref Left, ref Top, ref Right, ref Bottom))
                return false;

            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            GdiClipRect Rect = Painter.OrderSides(new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom });
            if (!Painter.TryPlaceBox(Rect, true, out PathBox Box, out bool IsEmpty))
                return false;
            if (IsEmpty)
                return true;

            if (Painter.Record != null)
            {
                Follow(new RegionPath { Record = Painter.Record });
                return !Painter.Record.IsTooLarge;
            }

            List<PathSegment> Outline = null;
            if (!Painter.Pen.IsNull)
                Follow(new RegionPath { Trace = Outline = new List<PathSegment>(), KeepsCurves = Painter.WidensCurves });
            return Painter.Draw(Follow(Painter.NewPath()), false, default, Outline);

            RegionPath Follow(RegionPath Path)
            {
                if (CornerWidth is int Width && CornerHeight is int Height)
                    Path.AddRoundRect(Box, Rect, Width, Height);
                else
                    Path.AddEllipse(Box);
                return Path;
            }
        }

        internal static bool DrawArc(BinaryEmulator Instance, ulong Hdc, ArcKind Kind, GdiClipRect Rect, in GdiPoint From, in GdiPoint To)
        {
            if (!IsKnownDc(Instance, Hdc))
                return false;

            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            Rect = Painter.OrderSides(Rect);
            if (!Painter.TryPlaceBox(Rect, true, out PathBox Box, out bool IsEmpty))
                return false;

            return IsEmpty || DrawArc(Painter, Kind, Box, ArcPoint.Along(Rect, From, To));
        }

        // NT: GrepAngleArc. The angles count against the clock, and the box keeps its last row and column.
        internal static bool DrawAngleArc(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, float Start, float Length)
        {
            if (!IsKnownDc(Instance, Hdc))
                return false;

            GdiClipRect Turned = Length < 0 ? new GdiClipRect { Left = Rect.Left, Top = Rect.Bottom, Right = Rect.Right, Bottom = Rect.Top } : Rect;
            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            return Painter.TryPlaceCorners(Turned, out PathBox Box)
                && DrawArc(Painter, ArcKind.ArcTo, Box, ArcPoint.Sweep(Length < 0 ? -Start : Start, MathF.Abs(Length)));
        }

        private static bool DrawArc(ShapePainter Painter, ArcKind Kind, in PathBox Box, in ArcSpan Span)
        {
            (long X, long Y) Start = default;
            bool HasMoved = false;
            if (Kind == ArcKind.ArcTo && !Painter.TryPlacePosition(out Start, out HasMoved))
                return false;

            (long X, long Y) End;
            if (Painter.Record != null)
            {
                if (Kind == ArcKind.ArcTo)
                    Painter.Record.ContinueFrom(Start, HasMoved);
                End = new RegionPath { Record = Painter.Record }.AddArc(Box, Kind, Span, Start);
                if (Painter.Record.IsTooLarge)
                    return false;
            }
            else
            {
                bool Closed = Kind is ArcKind.Chord or ArcKind.Pie;
                RegionPath Outline = new RegionPath { Trace = new List<PathSegment>(), KeepsCurves = Closed ? Painter.WidensCurves : Painter.IsWide };
                End = Outline.AddArc(Box, Kind, Span, Start);
                RegionPath Inside = null;
                if (Closed)
                {
                    Inside = Painter.NewPath();
                    Inside.AddArc(Box, Kind, Span, Start);
                }

                if (!Painter.Draw(Inside, false, default, Painter.Pen.IsNull ? null : Outline.Trace, TraceIsOpen: !Closed))
                    return false;
            }

            if (Kind == ArcKind.ArcTo)
                Painter.SetPosition(End);
            return true;
        }

        // Each figure has a point at least. The points become device points, and the first one of a figure that goes on is the current position.
        internal static bool DrawFigures(BinaryEmulator Instance, ulong Hdc, Span<GdiPoint> Points, ReadOnlySpan<uint> Counts, bool Closed, bool Curves, bool Continues)
        {
            if (!IsKnownDc(Instance, Hdc))
                return false;

            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            (int X, int Y) End = (Points[^1].X, Points[^1].Y);
            bool HasMoved = false;
            if (Continues)
            {
                if (Points.Length == 1)
                    return true;
                if (!Painter.TryPlacePosition(out (long X, long Y) Position, out HasMoved))
                    return false;

                Points[0] = new GdiPoint { X = (int)Position.X, Y = (int)Position.Y };
            }

            if (!Painter.TryPlace(Continues ? Points.Slice(1) : Points)
                || !(Painter.Record?.AddFigures(Points, Counts, Closed, Curves, Continues && !HasMoved) ?? Draw(Painter, Points, Counts, Closed, Curves, Continues)))
                return false;

            if (Continues)
                Painter.SetPosition((Points[^1].X, Points[^1].Y), End);
            return true;
        }

        private static bool Draw(ShapePainter Painter, ReadOnlySpan<GdiPoint> Points, ReadOnlySpan<uint> Counts, bool Closed, bool Curves, bool Continues)
        {
            ShapeFigures Figures = new ShapeFigures { Points = Points, Counts = Counts, Closed = Closed, Curves = Curves, Continues = Continues };
            return Painter.Draw(Closed && !Painter.Brush.IsNull ? FollowAll(Figures, Painter.NewPath()) : null, Painter.FillsWinding, Figures);
        }
    }
}
