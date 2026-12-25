using System;
using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: ARCTYPE.
    internal enum ArcKind : uint
    {
        Arc,
        ArcTo,
        Chord,
        Pie,
    }

    // Three corners of a box that can be turned, in 1/16 pixels.
    internal readonly record struct PathBox((long X, long Y) RightTop, (long X, long Y) LeftTop, (long X, long Y) LeftBottom)
    {
        internal (long X, long Y) RightBottom => (LeftBottom.X + RightTop.X - LeftTop.X, LeftBottom.Y + RightTop.Y - LeftTop.Y);

        // NT: EBOX. The box of a region is a little larger on each side.
        internal static PathBox OfRegion(in GdiClipRect Rect)
        {
            const int Before = 4;
            const int After = 28;
            (long Left, long Top) = (Rect.Left * 16L - Before, Rect.Top * 16L - Before);
            return new PathBox((Rect.Right * 16L - After, Top), (Left, Top), (Left, Rect.Bottom * 16L - After));
        }
    }

    // In 1/16 pixels.
    internal sealed class RegionPath
    {
        private const int Unit = 16;
        private const int MaxCoordinate = 1 << 27;
        private const int MaxScanWork = 1 << 26;
        internal const int MaxEdges = 1 << 20;
        internal const int MaxPoints = 1 << 16;
        internal const int MaxDrawnRects = 1 << 20;

        // NT: 1 - 4 * (sqrt(2) - 1) / 3 as a fraction of 2^32, how far a Bezier control point is from the corner of a quarter of an ellipse.
        private const long CornerControl = 1922922357;

        // The crossing with a row is Pixel, and one more when Error is above 0. Error counts to Span.
        private struct Edge
        {
            public int Top;
            public int Bottom;
            public int Direction;
            public long Pixel;
            public long Error;
            public long Span;
            public long PixelStep;
            public long ErrorStep;

            public readonly long Crossing => Error > 0 ? Pixel + 1 : Pixel;
            public readonly bool IsVertical => PixelStep == 0 && ErrorStep == 0;

            public void Advance()
            {
                Pixel += PixelStep;
                Error += ErrorStep;
                if (Error >= Span)
                {
                    Error -= Span;
                    Pixel++;
                }
            }
        }

        private readonly List<Edge> Edges = new List<Edge>();
        private (long X, long Y) First;
        private (long X, long Y) Drawn;

        // Where the next curve starts. The last drawn point of a flattened curve can be 1/16 beside it.
        private (long X, long Y) Current;

        // A path with a trace is followed by a pen and makes no region.
        internal List<PathSegment> Trace;

        // A path with a record gives it all points and makes neither a trace nor a region.
        internal GdiPath Record;

        // The rest of a path that is drawn at once is left out.
        internal GdiClipRect? Visible;

        // What a point of a caller counts, a pixel or a 1/16 of it.
        internal int PointUnit { private get; init; } = Unit;

        private int Lines;

        internal bool IsTooLarge => Lines > MaxScanWork || Edges.Count > MaxEdges || Trace?.Count > MaxEdges;

        // NT: the widener follows a curve itself, from the last drawn point and along its tangents. A fill has made lines of it before.
        internal bool KeepsCurves;

        internal static bool IsCoordinate(int Value) => Value >= -MaxCoordinate && Value < MaxCoordinate;

        // NT: bEllipse.
        internal void AddEllipse(in PathBox Box) => AddCorners(Box, 1, 1, false);

        // NT: bRoundRect.
        internal void AddRoundRect(in PathBox Box, in GdiClipRect Rect, int CornerWidth, int CornerHeight)
        {
            float HalfWidth = Math.Abs((long)Rect.Right - Rect.Left) / 2f;
            float HalfHeight = Math.Abs((long)Rect.Bottom - Rect.Top) / 2f;
            bool Flat = HalfWidth == 0 || HalfHeight == 0;
            AddCorners(Box, Flat ? 0 : Math.Min(Math.Abs((float)CornerWidth) / HalfWidth, 2) * 0.5f,
                Flat ? 0 : Math.Min(Math.Abs((float)CornerHeight) / HalfHeight, 2) * 0.5f, true);
        }

        private void AddCorners(in PathBox Box, float ShareX, float ShareY, bool HasSides)
        {
            (long X, long Y) RightTop = Box.RightTop, LeftTop = Box.LeftTop, LeftBottom = Box.LeftBottom, RightBottom = Box.RightBottom;
            (long X, long Y) Across = Radius(RightTop, LeftTop, ShareX);
            (long X, long Y) Up = Radius(LeftTop, LeftBottom, ShareY);

            MoveTo(HasSides ? Minus(RightTop, Up) : Plus(RightBottom, Up));
            RoundCorner(Box, 0, Across, Up);
            if (HasSides)
                LineTo(Plus(LeftTop, Across));
            RoundCorner(Box, 1, Across, Up);
            if (HasSides)
                LineTo(Plus(LeftBottom, Up));
            RoundCorner(Box, 2, Across, Up);
            if (HasSides)
                LineTo(Minus(RightBottom, Across));
            RoundCorner(Box, 3, Across, Up);
            Close();

            static (long X, long Y) Radius((long X, long Y) To, (long X, long Y) From, float Share)
            {
                (long X, long Y) Half = HalfOf(To, From);
                return Share == 1 ? Half
                    : ((long)MathF.Round(Half.X * Share, MidpointRounding.AwayFromZero), (long)MathF.Round(Half.Y * Share, MidpointRounding.AwayFromZero));
            }
        }

        private static (long X, long Y) HalfOf((long X, long Y) To, (long X, long Y) From) => ((To.X - From.X + 1) >> 1, (To.Y - From.Y + 1) >> 1);

        private void RoundCorner(in PathBox Box, int Quadrant, (long X, long Y) Across, (long X, long Y) Up)
        {
            (long X, long Y) NearAcross = ((CornerControl * Across.X) >> 32, (CornerControl * Across.Y) >> 32);
            (long X, long Y) NearUp = ((CornerControl * Up.X) >> 32, (CornerControl * Up.Y) >> 32);
            switch (Quadrant)
            {
                case 0:
                    CurveTo(Minus(Box.RightTop, NearUp), Minus(Box.RightTop, NearAcross), Minus(Box.RightTop, Across));
                    break;
                case 1:
                    CurveTo(Plus(Box.LeftTop, NearAcross), Minus(Box.LeftTop, NearUp), Minus(Box.LeftTop, Up));
                    break;
                case 2:
                    CurveTo(Plus(Box.LeftBottom, NearUp), Plus(Box.LeftBottom, NearAcross), Plus(Box.LeftBottom, Across));
                    break;
                default:
                    CurveTo(Minus(Box.RightBottom, NearAcross), Plus(Box.RightBottom, NearUp), Plus(Box.RightBottom, Up));
                    break;
            }
        }

        // NT: bPartialArc.
        internal (long X, long Y) AddArc(in PathBox Box, ArcKind Kind, in ArcSpan Span, (long X, long Y) Start)
        {
            (long X, long Y) Across = HalfOf(Box.RightTop, Box.LeftTop);
            (long X, long Y) Up = HalfOf(Box.LeftTop, Box.LeftBottom);
            (long X, long Y) Center = Plus(Plus(Box.LeftBottom, Across), Up);

            (long X, long Y) FirstPoint = Place(Span.From.X, Span.From.Y);
            if (Kind == ArcKind.ArcTo)
            {
                First = Drawn = Current = Start;
                LineTo(FirstPoint);
            }
            else
            {
                MoveTo(FirstPoint);
            }

            CurveBetween(Box, Span.From, Span.To, Span.IsOneCurve);
            for (int Turn = 0; Turn < Span.Turns; Turn++)
            {
                CurveBetween(Box, Span.To, Span.From, Span.IsRestOneCurve);
                CurveBetween(Box, Span.From, Span.To, Span.IsOneCurve);
            }

            (long X, long Y) End = Current;
            if (Kind == ArcKind.Pie)
                LineTo(Center);
            if (Kind is ArcKind.Pie or ArcKind.Chord)
                Close();
            return End;

            (long X, long Y) Place(float X, float Y)
                => (Center.X + ToLong(Up.X * Y + Across.X * X), Center.Y + ToLong(Up.Y * Y + Across.Y * X));

            static long ToLong(float Value) => (long)MathF.Round(Value, MidpointRounding.AwayFromZero);

            void CurveBetween(in PathBox Box, in ArcPoint From, in ArcPoint To, bool IsOneCurve)
            {
                if (IsOneCurve)
                {
                    CurveWithin(From, To);
                    return;
                }

                int Quadrant = (From.Quadrant + 1) & 3;
                CurveWithin(From, ArcPoint.OfAxis(Quadrant));
                for (; Quadrant != To.Quadrant; Quadrant = (Quadrant + 1) & 3)
                    RoundCorner(Box, Quadrant, Across, Up);
                CurveWithin(ArcPoint.OfAxis(Quadrant), To);
            }

            // NT: bPartialQuadrantArc. The control points are on the way to the point where the two tangents meet.
            void CurveWithin(in ArcPoint Begin, in ArcPoint Finish)
            {
                const float Epsilon = 1 / 65536f;
                float Cross = MathF.Abs(Begin.X * Finish.Y - Begin.Y * Finish.X);
                (float X, float Y) Control1 = (Begin.X, Begin.Y);
                (float X, float Y) Control2 = (Finish.X, Finish.Y);
                if (Epsilon < Cross)
                {
                    float MeetX = (Finish.Y - Begin.Y) / Cross;
                    float MeetY = (Begin.X - Finish.X) / Cross;
                    float Cosine = MathF.Abs(ArcPoint.Cos((Finish.Angle - Begin.Angle) * 0.5f));
                    float Share = 4 / 3f * Cosine / (Cosine + 1);
                    float Kept = 1 - Share;
                    Control1 = (Kept * Begin.X + Share * MeetX, Kept * Begin.Y + Share * MeetY);
                    Control2 = (Kept * Finish.X + Share * MeetX, Kept * Finish.Y + Share * MeetY);
                }

                CurveTo(Place(Control1.X, Control1.Y), Place(Control2.X, Control2.Y), Place(Finish.X, Finish.Y));
            }
        }

        private static (long X, long Y) Plus((long X, long Y) A, (long X, long Y) B) => (A.X + B.X, A.Y + B.Y);

        private static (long X, long Y) Minus((long X, long Y) A, (long X, long Y) B) => (A.X - B.X, A.Y - B.Y);

        internal void AddFigure(ReadOnlySpan<GdiPoint> Points)
        {
            // NT: a coordinate beyond the limit loses its upper bits.
            MoveTo((unchecked(Points[0].X * PointUnit), unchecked(Points[0].Y * PointUnit)));
            foreach (GdiPoint Point in Points.Slice(1))
                LineTo((unchecked(Point.X * PointUnit), unchecked(Point.Y * PointUnit)));
            Close();
        }

        internal void Start(in GdiPoint Point) => MoveTo(ToUnits(Point));

        // One point is the end of a line, and three are a curve.
        internal void Extend(ReadOnlySpan<GdiPoint> Next)
        {
            if (Next.Length == 1)
                LineTo(ToUnits(Next[0]));
            else
                CurveTo(ToUnits(Next[0]), ToUnits(Next[1]), ToUnits(Next[2]));
        }

        private (long X, long Y) ToUnits(in GdiPoint Point) => ((long)Point.X * PointUnit, (long)Point.Y * PointUnit);

        internal void AddBox(long X1, long Y1, long X2, long Y2)
        {
            MoveTo((X1, Y1));
            LineTo((X2, Y1));
            LineTo((X2, Y2));
            LineTo((X1, Y2));
            Close();
        }

        internal void AddFigure(ReadOnlySpan<(long X, long Y)> Points)
        {
            MoveTo(Points[0]);
            foreach ((long X, long Y) Point in Points.Slice(1))
                LineTo(Point);
            Close();
        }

        // NT: bPenFlatten, from one end of an axis of the ellipse to the other.
        internal static List<PathSegment> TraceHalfEllipse((long X, long Y) Across, (long X, long Y) Up)
        {
            (long X, long Y) Zero = default;
            (long X, long Y) NearAcross = (Across.X - ((CornerControl * Across.X) >> 32), Across.Y - ((CornerControl * Across.Y) >> 32));
            (long X, long Y) NearUp = (Up.X - ((CornerControl * Up.X) >> 32), Up.Y - ((CornerControl * Up.Y) >> 32));
            RegionPath Path = new RegionPath { Trace = new List<PathSegment>() };
            Path.MoveTo(Across);
            Path.CurveTo(Plus(Across, NearUp), Plus(Up, NearAcross), Up);
            Path.CurveTo(Minus(Up, NearAcross), Minus(NearUp, Across), Minus(Zero, Across));
            return Path.Trace;
        }

        private void MoveTo((long X, long Y) To)
        {
            First = Drawn = Current = To;
            Record?.MoveTo(To);
        }

        private void LineTo((long X, long Y) To)
        {
            if (Record != null)
                Record.LineTo(To);
            else
                Draw(To);
            Current = To;
        }

        internal void Close()
        {
            if (Record != null)
                Record.Close();
            else
                LineTo(First);
        }

        private void Draw((long X, long Y) To)
        {
            (long X, long Y) From = Drawn;
            Drawn = To;
            Lines++;
            if (IsTooLarge)
                return;

            if (Trace != null)
            {
                Trace.Add(new PathSegment(From, To, (To.X - From.X, To.Y - From.Y)));
                return;
            }

            int Direction = 1;
            if (To.Y < From.Y)
                (From, To, Direction) = (To, From, -1);

            // A row counts where its top edge is inside.
            int Top = (int)((From.Y + Unit - 1) >> 4);
            int Bottom = (int)((To.Y + Unit - 1) >> 4);
            if (Visible is GdiClipRect Shown)
            {
                Top = Math.Max(Top, Shown.Top);
                Bottom = Math.Min(Bottom, Shown.Bottom);
            }

            if (Top >= Bottom)
                return;

            long Height = To.Y - From.Y;
            (long Step, long Rest) = DivideDown(To.X - From.X, Height);
            (long Start, long StartRest) = DivideDown(((long)Top * Unit - From.Y) * (To.X - From.X), Height);
            Start += From.X;
            Edges.Add(new Edge
            {
                Top = Top,
                Bottom = Bottom,
                Direction = Direction,
                Pixel = Start >> 4,
                Error = (Start & (Unit - 1)) * Height + StartRest,
                Span = Height * Unit,
                PixelStep = Step,
                ErrorStep = Rest * Unit,
            });
        }

        private static (long Quotient, long Remainder) DivideDown(long Value, long By)
        {
            (long Quotient, long Remainder) = Math.DivRem(Value, By);
            return Remainder < 0 ? (Quotient - 1, Remainder + By) : (Quotient, Remainder);
        }

        // NT: hybrid forward differencing, whose step halves and doubles with the error of each part. BEZIER32 takes a curve below
        // 1024 pixels. BEZIER64 first cuts a larger one into pieces with whole control points, and that moves its edge a little.
        private void CurveTo((long X, long Y) Control1, (long X, long Y) Control2, (long X, long Y) End)
        {
            if (Record != null)
            {
                Record.CurveTo(Control1, Control2, End);
                Current = End;
                return;
            }

            (long X, long Y) Start = KeepsCurves ? Drawn : Current;
            int Before = Trace?.Count ?? 0;
            Flatten(Start, Control1, Control2, End);
            if (KeepsCurves && Trace.Count - Before > 1)
            {
                Turn(Before, (Control1.X - Start.X, Control1.Y - Start.Y));
                Turn(Trace.Count - 1, (End.X - Control2.X, End.Y - Control2.Y));
                for (int i = Before; i < Trace.Count - 1; i++)
                    Trace[i] = Trace[i] with { InCurve = true };
            }
        }

        private void Turn(int Index, (long X, long Y) Along)
        {
            if (Along != (0, 0))
                Trace[Index] = Trace[Index] with { Along = Along };
        }

        private void Flatten((long X, long Y) Start, (long X, long Y) Control1, (long X, long Y) Control2, (long X, long Y) End)
        {
            const int SmallExtent = 0x4000;
            const int FirstError = 0xFFC0;
            const long SmallError = 0x7FE00;
            const long CutError = 0x300000000000;
            const long PieceError = 0x400000000;

            Current = End;

            long OriginX = Math.Min(Math.Min(Start.X, Control1.X), Math.Min(Control2.X, End.X));
            long OriginY = Math.Min(Math.Min(Start.Y, Control1.Y), Math.Min(Control2.Y, End.Y));
            long ExtentX = Math.Max(Math.Max(Start.X, Control1.X), Math.Max(Control2.X, End.X)) - OriginX;
            long ExtentY = Math.Max(Math.Max(Start.Y, Control1.Y), Math.Max(Control2.Y, End.Y)) - OriginY;
            bool Small = Math.Max(ExtentX, ExtentY) < SmallExtent;
            int Fraction = Small ? 10 : 28;
            CurveAxis X = new CurveAxis(Fraction, Start.X - OriginX, Control1.X - OriginX, Control2.X - OriginX, End.X - OriginX);
            CurveAxis Y = new CurveAxis(Fraction, Start.Y - OriginY, Control1.Y - OriginY, Control2.Y - OriginY, End.Y - OriginY);

            int Steps = 1;
            if (Small)
            {
                int Shift = 0;
                for (; Math.Max(X.Error, Y.Error) > (long)FirstError << Shift; Steps *= 2)
                {
                    Shift += 2;
                    X.HalveEarly(Shift);
                    Y.HalveEarly(Shift);
                }

                X.Settle(Shift);
                Y.Settle(Shift);
                Walk(X, Y, Steps, SmallError, OriginX, OriginY);
                return;
            }

            Refine(ref X, ref Y, ref Steps, CutError);
            while (true)
            {
                CurveAxis PieceX = X.TakePiece();
                CurveAxis PieceY = Y.TakePiece();
                int PieceSteps = 1;
                Refine(ref PieceX, ref PieceY, ref PieceSteps, PieceError);
                Walk(PieceX, PieceY, PieceSteps, PieceError, OriginX, OriginY);
                if (--Steps == 0)
                    return;

                X.Step();
                Y.Step();
                Adjust(ref X, ref Y, ref Steps, CutError);
            }
        }

        private void Walk(CurveAxis X, CurveAxis Y, int Steps, long MaxError, long OriginX, long OriginY)
        {
            while (true)
            {
                X.Step();
                Y.Step();
                Draw((OriginX + X.Position, OriginY + Y.Position));
                if (--Steps == 0)
                    return;

                Adjust(ref X, ref Y, ref Steps, MaxError);
            }
        }

        private static void Refine(ref CurveAxis X, ref CurveAxis Y, ref int Steps, long MaxError)
        {
            for (; Math.Max(X.Error, Y.Error) > MaxError; Steps *= 2)
            {
                X.Halve();
                Y.Halve();
            }
        }

        private static void Adjust(ref CurveAxis X, ref CurveAxis Y, ref int Steps, long MaxError)
        {
            if (Math.Max(X.Error, Y.Error) > MaxError)
            {
                X.Halve();
                Y.Halve();
                Steps *= 2;
            }

            for (; (Steps & 1) == 0 && Math.Max(X.ParentError, Y.ParentError) <= MaxError; Steps >>= 1)
            {
                X.Double();
                Y.Double();
            }
        }

        // NT: HFDBASIS32 and HFDBASIS64.
        private struct CurveAxis
        {
            private int Fraction;
            private long E0;
            private long E1;
            private long E2;
            private long E3;

            public CurveAxis(int Fraction, long P1, long P2, long P3, long P4)
            {
                this.Fraction = Fraction;
                E0 = P1 << Fraction;
                E1 = (P4 - P1) << Fraction;
                E2 = (6 * (P2 - 2 * P3 + P4)) << Fraction;
                E3 = (6 * (P1 - 2 * P2 + P3)) << Fraction;
            }

            public readonly long Error => Math.Max(Math.Abs(E2), Math.Abs(E3));
            public readonly long ParentError => 4 * Math.Max(Math.Abs(E3), Math.Abs(E3 - 2 * E2));
            public readonly long Position => Round(E0);

            private readonly long Round(long Value) => (Value + (1L << (Fraction - 1))) >> Fraction;

            public readonly CurveAxis TakePiece()
            {
                long Slope = 6 * E1 - E2;
                return new CurveAxis(Fraction, Round(E0), Round(E0 + (Slope - 2 * E3) / 18), Round(E0 + (2 * Slope - E3) / 18), Round(E0 + E1));
            }

            public void HalveEarly(int Shift)
            {
                E2 = (E2 + E3) >> 1;
                E1 = (E1 - (E2 >> Shift)) >> 1;
            }

            public void Settle(int Shift)
            {
                Fraction += 3;
                E0 <<= 3;
                E1 <<= 3;
                E2 = (E2 << 3) >> Shift;
                E3 = (E3 << 3) >> Shift;
            }

            public void Halve()
            {
                E2 = (E2 + E3) >> 3;
                E1 = (E1 - E2) >> 1;
                E3 >>= 2;
            }

            public void Double()
            {
                E1 = 2 * E1 + E2;
                E3 *= 4;
                E2 = 8 * E2 - E3;
            }

            public void Step()
            {
                E0 += E1;
                E1 += E2;
                (E2, E3) = (2 * E2 - E3, E2);
            }
        }

        // NT: RGNMEMOBJ::vCreate. False when the region is too large to make.
        internal bool TryFill(bool Winding, List<GdiClipRect> Rects, int MaxRects = Win32kHelper.MaxRegionRects)
        {
            Rects.Clear();
            if (IsTooLarge)
                return false;

            GdiClipRect Shown = Visible ?? new GdiClipRect { Left = int.MinValue, Right = int.MaxValue };
            Edges.Sort(static (A, B) => A.Top.CompareTo(B.Top));

            Edge[] Active = new Edge[Edges.Count];
            int ActiveCount = 0;
            int Next = 0;
            int Row = 0;
            int Above = 0;
            long Work = 0;
            while (true)
            {
                int Kept = 0;
                for (int i = 0; i < ActiveCount; i++)
                {
                    if (Active[i].Bottom > Row)
                        Active[Kept++] = Active[i];
                }

                ActiveCount = Kept;
                if (ActiveCount == 0)
                {
                    if (Next == Edges.Count)
                        return true;

                    Row = Edges[Next].Top;
                }

                while (Next < Edges.Count && Edges[Next].Top == Row)
                    Active[ActiveCount++] = Edges[Next++];

                for (int i = 1; i < ActiveCount; i++)
                {
                    Edge Moved = Active[i];
                    int At = i;
                    for (; At > 0 && Active[At - 1].Crossing > Moved.Crossing; At--)
                        Active[At] = Active[At - 1];
                    Active[At] = Moved;

                    Work += i - At;
                    if (Work > MaxScanWork)
                        return false;
                }

                Work += ActiveCount;
                if (Work > MaxScanWork)
                    return false;

                Span<Edge> Crossed = Active.AsSpan(0, ActiveCount);
                int Bottom = GetEndOfBand(Crossed, Row, Next < Edges.Count ? Edges[Next].Top : int.MaxValue);
                AddBand(Crossed, Winding, Row, Bottom, Shown, Rects, ref Above);
                if (Rects.Count > MaxRects)
                    return false;

                if (Bottom == Row + 1)
                {
                    foreach (ref Edge Edge in Crossed)
                        Edge.Advance();
                }

                Row = Bottom;
            }
        }

        private static int GetEndOfBand(ReadOnlySpan<Edge> Crossed, int Row, int NextTop)
        {
            int Bottom = NextTop;
            foreach (ref readonly Edge Edge in Crossed)
            {
                if (!Edge.IsVertical)
                    return Row + 1;

                Bottom = Math.Min(Bottom, Edge.Bottom);
            }

            return Bottom;
        }

        private static void AddBand(ReadOnlySpan<Edge> Crossed, bool Winding, int Top, int Bottom, in GdiClipRect Shown, List<GdiClipRect> Rects, ref int Above)
        {
            int First = Rects.Count;
            int Turns = 0;
            long Left = 0;
            foreach (ref readonly Edge Edge in Crossed)
            {
                if (Turns == 0)
                    Left = Edge.Crossing;

                Turns = Winding ? Turns + Edge.Direction : 1 - Turns;
                if (Turns != 0)
                    continue;

                Left = Math.Max(Left, Shown.Left);
                long Right = Math.Min(Edge.Crossing, Shown.Right);
                if (Left >= Right)
                    continue;

                if (Rects.Count > First && Rects[^1].Right == Left)
                    Rects[^1] = Rects[^1] with { Right = (int)Right };
                else
                    Rects.Add(new GdiClipRect { Left = (int)Left, Top = Top, Right = (int)Right, Bottom = Bottom });
            }

            if (!Win32kHelper.TryExtendBand(Rects, Above, First, Bottom))
                Above = First;
        }
    }
}
