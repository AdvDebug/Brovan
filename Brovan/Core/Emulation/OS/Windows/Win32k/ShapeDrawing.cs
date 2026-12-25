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
            internal readonly bool IsWide;
            internal readonly Win32kPenBrush Pen;
            internal readonly Win32kPenBrush Brush;
            private long ThinPixels;
            private int DashPosition;

            // NT: a frame that is smaller than a pen inside it is filled with the pen.
            internal bool IsFilledByPen { get; private set; }

            internal ShapePainter(BinaryEmulator Instance, ulong Hdc)
            {
                this.Instance = Instance;
                this.Hdc = Hdc;
                Mix = Instance.WinHelper.ReadDcMix(Hdc, out Advanced);
                Rop = GetMixRop(Mix);
                Instance.WinHelper.ReadDcTextColors(Hdc, out _, out uint BackColor, out IsOpaque);
                ulong PenHandle = Instance.WinHelper.ReadDcSelectedPen(Hdc);
                Pen = ResolveDcPenBrush(Instance, Hdc, PenHandle, true);
                Brush = ResolveDcPenBrush(Instance, Hdc, Instance.WinHelper.ReadDcSelectedBrush(Hdc), false);

                Win32kState State = GetState(Instance);
                Area = State.ShapeArea;
                Edge = State.ShapeEdge;
                Rest = State.ShapeRest;
                List<GdiClipRect> Visible = State.DcArea;
                Visible.Clear();
                if (!State.DeviceContexts.TryGetValue(Hdc, out Dc))
                    return;

                PenChanged = Dc.DrawnPen != PenHandle;
                Dc.DrawnPen = PenHandle;
                GetDcEffectiveArea(Instance, Dc, Visible);
                GetRegionBounds(Visible, out Bounds);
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

            private RegionPath NewTrace(bool KeepsCurves) => new RegionPath { Trace = new List<PathSegment>(), KeepsCurves = KeepsCurves, PointUnit = 1 };

            internal (int X, int Y) ToLogical((long X, long Y) Point)
                => Transform.ToLogical((int)(Point.X >> 4) + Transform.OriginX, (int)(Point.Y >> 4) + Transform.OriginY);

            // NT: EBOX orders the sides by the device in GM_COMPATIBLE and by their numbers in GM_ADVANCED.
            internal GdiClipRect OrderSides(GdiClipRect Rect, bool Clockwise)
            {
                bool Mirrors = !Advanced && Transform.MirrorsX;
                bool Flips = !Advanced && Transform.MirrorsY;
                if (Rect.Left > Rect.Right != Mirrors)
                    (Rect.Left, Rect.Right) = (Rect.Right, Rect.Left);
                if (Rect.Top > Rect.Bottom != (Flips != Clockwise))
                    (Rect.Top, Rect.Bottom) = (Rect.Bottom, Rect.Top);
                return Rect;
            }

            internal bool TryPlace(int X, int Y, out (long X, long Y) Point)
                => Transform.TryToPath(X, Y, MaxShapeCoordinate * 16L, !Advanced, out Point) && IsShapeCoordinate(X) && IsShapeCoordinate(Y);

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

            // NT: EBOX. In GM_COMPATIBLE the last row and column of pixels are not part of the shape, and a shape can have nothing left.
            internal bool TryPlaceBox(in GdiClipRect Rect, bool Round, out PathBox Box, out bool IsEmpty)
            {
                Box = default;
                IsEmpty = false;
                if (!TryPlace(Rect.Right, Rect.Top, out (long X, long Y) RightTop) || !TryPlace(Rect.Left, Rect.Top, out (long X, long Y) LeftTop)
                    || !TryPlace(Rect.Left, Rect.Bottom, out (long X, long Y) LeftBottom))
                    return false;

                if (IsWide && Pen.DashStyle == PenStyleInsideFrame)
                {
                    Box = PlaceInside(Rect, new PathBox(RightTop, LeftTop, LeftBottom));
                    return true;
                }

                bool Grows = Round && Pen.IsNull;
                if (!Advanced)
                {
                    long Before = Grows ? 4 : 0;
                    long Lost = Grows ? 32 : 16;
                    long Left = Math.Min(LeftTop.X, RightTop.X) - Before;
                    long Top = Math.Min(LeftTop.Y, LeftBottom.Y) - Before;
                    long Right = Math.Max(LeftTop.X, RightTop.X) + Before - Lost;
                    long Bottom = Math.Max(LeftTop.Y, LeftBottom.Y) + Before - Lost;
                    IsEmpty = Right < Left || Bottom < Top;
                    Box = new PathBox((Right, Top), (Left, Top), (Left, Bottom));
                    return true;
                }

                if (!Round && !IsWide && Transform.KeepsAxes)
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
                long Width = Pen.PenWidth;
                IsFilledByPen = Width > (long)Rect.Right - Rect.Left || Width > (long)Rect.Bottom - Rect.Top;
                if (IsFilledByPen)
                    return Box;

                (long X, long Y) Along = Halve(Transform.ToFixLength(Pen.PenWidth, Pen.PenWidth));
                (long X, long Y) Across = Halve(Transform.ToFixLength(-Pen.PenWidth, Pen.PenWidth));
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

            private RegionPath Widen(scoped in ShapeFigures Figures, List<PathSegment> Trace, bool TraceIsOpen)
            {
                RegionPath Outline = NewPath();
                ExtendedPen Extended = Pen.Extended;
                WidePen Wide = NewWidePen(Extended == null ? new PenShape(PenEnd.Round, PenJoin.Round, Pen.PenWidth)
                    : new PenShape(Extended.End, Extended.Join, Pen.PenWidth, Extended.WideDashes));
                if (Trace != null && !TryAddWide(Wide, Trace, !TraceIsOpen, Trace[0].From, Outline))
                    return null;

                int First = 0;
                foreach (uint Count in Figures.Counts)
                {
                    GdiPoint Start = Figures.Points[First];
                    RegionPath Path = NewTrace(KeepsCurves: true);
                    Path.Follow(Figures.Points.Slice(First, (int)Count), Figures.Curves, Figures.Closed);
                    if (Path.IsTooLarge || Outline.IsTooLarge || !TryAddWide(Wide, Path.Trace, Figures.Closed, (Start.X, Start.Y), Outline))
                        return null;

                    First += (int)Count;
                }

                return Outline;
            }

            private WidePen NewWidePen(in PenShape Shape) => new WidePen(PenAcross, PenUp, Shape, Transform);

            private static bool TryAddWide(WidePen Wide, List<PathSegment> Segments, bool Closed, (long X, long Y) Start, RegionPath Outline)
            {
                DropEmpty(Segments);
                if (Segments.Count != 0)
                    return Wide.TryAddOutline(Segments, Closed, Outline);

                Wide.AddDot(Start, Outline);
                return true;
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

                RegionPath Path = NewTrace(KeepsCurves: false);
                Path.Follow(Corners, Curves: false, Closed: true);
                DropEmpty(Path.Trace);
                if (Path.Trace.Count == 0)
                    return null;

                RegionPath Outline = NewPath();
                NewWidePen(new PenShape(PenEnd.Flat, PenJoin.Miter, Pen.PenWidth)).TryAddOutline(Path.Trace, true, Outline);
                return Outline;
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
                int Step = Figures.Curves ? 3 : 1;
                int First = 0;
                foreach (uint Count in Figures.Counts)
                {
                    ReadOnlySpan<GdiPoint> Points = Figures.Points.Slice(First, (int)Count);
                    if (First != 0)
                        DashPosition = 0;
                    First += (int)Count;
                    Path.Start(Points[0]);
                    for (int i = 1; i + Step <= Points.Length; i += Step)
                    {
                        Path.Extend(Points.Slice(i, Step));
                        if (!DrawThinLines(Path.Trace))
                            return false;
                        Path.Trace.Clear();
                    }

                    if (Figures.Closed)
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
            Span<GdiPoint> Points = stackalloc GdiPoint[] { new GdiPoint { X = X1, Y = Y1 }, new GdiPoint { X = X2, Y = Y2 } };
            return DrawFigures(Instance, Hdc, Points, [2], Closed: false, Curves: false, Continues: true);
        }

        internal static bool DrawRectangle(BinaryEmulator Instance, ulong Hdc, int Left, int Top, int Right, int Bottom)
        {
            if (!IsKnownDc(Instance, Hdc) || !OrderShape(ref Left, ref Top, ref Right, ref Bottom))
                return false;

            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            if (!Painter.TryPlaceBox(new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom }, false, out PathBox Box, out bool IsEmpty))
                return false;
            if (IsEmpty)
                return true;

            ReadOnlySpan<GdiPoint> Corners = stackalloc GdiPoint[] { ToPoint(Box.RightTop), ToPoint(Box.LeftTop), ToPoint(Box.LeftBottom), ToPoint(Box.RightBottom) };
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

            GdiClipRect Rect = new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom };
            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            if (!Painter.TryPlaceBox(Rect, true, out PathBox Box, out bool IsEmpty))
                return false;
            if (IsEmpty)
                return true;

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
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            Rect = Painter.OrderSides(Rect, Dc.ArcsClockwise);
            if (!Painter.TryPlaceBox(Rect, true, out PathBox Box, out bool IsEmpty))
                return false;
            if (IsEmpty)
                return true;

            // NT: GM_COMPATIBLE sorts the corners, so the turned way comes after it.
            if (Dc.ArcsClockwise && Box.LeftTop.Y < Box.LeftBottom.Y && !Painter.Advanced)
                Box = new PathBox(Box.RightBottom, Box.LeftBottom, Box.LeftTop);

            (long X, long Y) Start = default;
            if (Kind == ArcKind.ArcTo)
            {
                Instance.WinHelper.ReadDcCurrentPosition(Hdc, out int X, out int Y);
                if (!Painter.TryPlace(X, Y, out Start))
                    return false;
            }

            bool Closed = Kind is ArcKind.Chord or ArcKind.Pie;
            (ArcPoint First, ArcPoint Last) = ArcPoint.Along(Rect, From, To);
            RegionPath Outline = new RegionPath { Trace = new List<PathSegment>(), KeepsCurves = Closed ? Painter.WidensCurves : Painter.IsWide };
            (long X, long Y) End = Outline.AddArc(Box, Kind, First, Last, Start);
            RegionPath Inside = null;
            if (Closed)
            {
                Inside = Painter.NewPath();
                Inside.AddArc(Box, Kind, First, Last, Start);
            }

            if (!Painter.Draw(Inside, false, default, Painter.Pen.IsNull ? null : Outline.Trace, TraceIsOpen: !Closed))
                return false;

            if (Kind == ArcKind.ArcTo)
            {
                (int X, int Y) = Painter.ToLogical(End);
                Instance.WinHelper.WriteDcCurrentPosition(Hdc, X, Y);
            }

            return true;
        }

        // Each figure has a point at least. The points become device points.
        internal static bool DrawFigures(BinaryEmulator Instance, ulong Hdc, Span<GdiPoint> Points, ReadOnlySpan<uint> Counts, bool Closed, bool Curves, bool Continues)
        {
            if (!IsKnownDc(Instance, Hdc))
                return false;

            ShapePainter Painter = new ShapePainter(Instance, Hdc);
            if (!Painter.TryPlace(Points))
                return false;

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

            return Painter.Draw(Inside, Instance.WinHelper.ReadDcWindingFill(Hdc), new ShapeFigures
            {
                Points = Points,
                Counts = Counts,
                Closed = Closed,
                Curves = Curves,
                Continues = Continues,
            });
        }
    }
}
