using System;
using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // In 1/16 pixels.
    internal sealed class RegionPath
    {
        private const int Unit = 16;
        private const int MaxCoordinate = 1 << 27;
        private const int MaxScanWork = 1 << 26;
        private const int MaxEdges = 1 << 20;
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

        // The rest of a path that is drawn at once is left out.
        internal GdiClipRect? Visible;

        private int Lines;

        internal bool IsTooLarge => Lines > MaxScanWork || Edges.Count > MaxEdges || Trace?.Count > MaxEdges;

        // NT: the widener follows a curve itself, from the last drawn point and along its tangents. A fill has made lines of it before.
        internal bool KeepsCurves;

        internal static bool IsCoordinate(int Value) => Value >= -MaxCoordinate && Value < MaxCoordinate;

        // NT: bEllipse.
        internal void AddEllipse(in GdiClipRect Rect, bool Drawn = false) => AddCorners(Rect, 1, 1, false, Drawn);

        // NT: bRoundRect.
        internal void AddRoundRect(in GdiClipRect Rect, int CornerWidth, int CornerHeight, bool Drawn = false)
        {
            float HalfWidth = ((long)Rect.Right - Rect.Left) / 2f;
            float HalfHeight = ((long)Rect.Bottom - Rect.Top) / 2f;
            bool Flat = HalfWidth == 0 || HalfHeight == 0;
            AddCorners(Rect, Flat ? 0 : Math.Min(Math.Abs((float)CornerWidth) / HalfWidth, 2) * 0.5f,
                Flat ? 0 : Math.Min(Math.Abs((float)CornerHeight) / HalfHeight, 2) * 0.5f, true, Drawn);
        }

        // NT: EBOX. The box that a pen follows ends one pixel earlier, and the box of a region is a little larger on each side.
        private void AddCorners(in GdiClipRect Rect, float ShareX, float ShareY, bool HasSides, bool Drawn)
        {
            int Before = Drawn ? 0 : 4;
            int After = Drawn ? 16 : 28;
            long Left = (long)Rect.Left * Unit - Before;
            long Top = (long)Rect.Top * Unit - Before;
            long Right = (long)Rect.Right * Unit - After;
            long Bottom = (long)Rect.Bottom * Unit - After;
            long Across = (long)MathF.Round(((Right - Left + 1) >> 1) * ShareX, MidpointRounding.AwayFromZero);
            long Up = (long)MathF.Round(((Top - Bottom + 1) >> 1) * ShareY, MidpointRounding.AwayFromZero);
            long NearAcross = (CornerControl * Across) >> 32;
            long NearUp = (CornerControl * Up) >> 32;

            MoveTo(Right, HasSides ? Top - Up : Bottom + Up);
            CurveTo((Right, Top - NearUp), (Right - NearAcross, Top), (Right - Across, Top));
            if (HasSides)
                LineTo(Left + Across, Top);
            CurveTo((Left + NearAcross, Top), (Left, Top - NearUp), (Left, Top - Up));
            if (HasSides)
                LineTo(Left, Bottom + Up);
            CurveTo((Left, Bottom + NearUp), (Left + NearAcross, Bottom), (Left + Across, Bottom));
            if (HasSides)
                LineTo(Right - Across, Bottom);
            CurveTo((Right - NearAcross, Bottom), (Right, Bottom + NearUp), (Right, Bottom + Up));
            Close();
        }

        internal void AddFigure(ReadOnlySpan<GdiPoint> Points)
        {
            // NT: a coordinate beyond the limit loses its upper bits.
            MoveTo(unchecked(Points[0].X * Unit), unchecked(Points[0].Y * Unit));
            foreach (GdiPoint Point in Points.Slice(1))
                LineTo(unchecked(Point.X * Unit), unchecked(Point.Y * Unit));
            Close();
        }

        // Curves takes the points after the first in threes, two control points and an end.
        internal void Follow(ReadOnlySpan<GdiPoint> Points, bool Curves, bool Closed)
        {
            Start(Points[0]);
            int Step = Curves ? 3 : 1;
            for (int i = 1; i + Step <= Points.Length && !IsTooLarge; i += Step)
                Extend(Points.Slice(i, Step));

            if (Closed)
                Close();
        }

        internal void Start(in GdiPoint Point) => MoveTo((long)Point.X * Unit, (long)Point.Y * Unit);

        // One point is the end of a line, and three are a curve.
        internal void Extend(ReadOnlySpan<GdiPoint> Next)
        {
            if (Next.Length == 1)
                LineTo((long)Next[0].X * Unit, (long)Next[0].Y * Unit);
            else
                CurveTo(ToUnits(Next[0]), ToUnits(Next[1]), ToUnits(Next[2]));
        }

        private static (long X, long Y) ToUnits(in GdiPoint Point) => ((long)Point.X * Unit, (long)Point.Y * Unit);

        internal void AddBox(long X1, long Y1, long X2, long Y2)
        {
            MoveTo(X1, Y1);
            LineTo(X2, Y1);
            LineTo(X2, Y2);
            LineTo(X1, Y2);
            Close();
        }

        // Figures that turn one way join in a winding fill.
        internal void AddTurnedFigure(List<(long X, long Y)> Points)
        {
            long Area = 0;
            for (int i = 0; i < Points.Count; i++)
            {
                (long X, long Y) From = Points[i];
                (long X, long Y) To = Points[(i + 1) % Points.Count];
                Area += (From.X - Points[0].X) * (To.Y - Points[0].Y) - (To.X - Points[0].X) * (From.Y - Points[0].Y);
            }

            if (Area <= 0)
                Points.Reverse();
            MoveTo(Points[0].X, Points[0].Y);
            for (int i = 1; i < Points.Count; i++)
                LineTo(Points[i].X, Points[i].Y);
            Close();
        }

        // NT: bPenFlatten.
        internal static List<PathSegment> TraceHalfCircle(long Radius)
        {
            long NearX = Radius - ((CornerControl * Radius) >> 32);
            long NearY = -Radius - ((CornerControl * -Radius) >> 32);
            RegionPath Path = new RegionPath { Trace = new List<PathSegment>() };
            Path.MoveTo(Radius, 0);
            Path.CurveTo((Radius, NearY), (NearX, -Radius), (0, -Radius));
            Path.CurveTo((-NearX, -Radius), (-Radius, NearY), (-Radius, 0));
            return Path.Trace;
        }

        private void MoveTo(long X, long Y) => First = Drawn = Current = (X, Y);

        private void LineTo(long X, long Y)
        {
            Draw((X, Y));
            Current = (X, Y);
        }

        internal void Close() => LineTo(First.X, First.Y);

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
            (long X, long Y) Start = KeepsCurves ? Drawn : Current;
            int Before = Trace?.Count ?? 0;
            Flatten(Start, Control1, Control2, End);
            if (KeepsCurves && Trace.Count - Before > 1)
            {
                Turn(Before, (Control1.X - Start.X, Control1.Y - Start.Y));
                Turn(Trace.Count - 1, (End.X - Control2.X, End.Y - Control2.Y));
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
