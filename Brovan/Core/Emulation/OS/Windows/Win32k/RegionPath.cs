using System;
using System.Collections.Generic;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // Closed outlines in 1/16 pixels that become a region.
    internal sealed class RegionPath
    {
        private const int Unit = 16;
        private const int MaxCoordinate = 1 << 27;
        private const int MaxScanWork = 1 << 24;
        internal const int MaxPoints = 1 << 16;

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

        internal static bool IsCoordinate(int Value) => Value >= -MaxCoordinate && Value < MaxCoordinate;

        // NT: bEllipse.
        internal static RegionPath FromEllipse(in GdiClipRect Rect) => FromCorners(Rect, 1, 1, false);

        // NT: bRoundRect.
        internal static RegionPath FromRoundRect(in GdiClipRect Rect, int CornerWidth, int CornerHeight)
        {
            float HalfWidth = ((long)Rect.Right - Rect.Left) / 2f;
            float HalfHeight = ((long)Rect.Bottom - Rect.Top) / 2f;
            if (HalfWidth == 0 || HalfHeight == 0)
                return FromCorners(Rect, 0, 0, true);

            return FromCorners(Rect, Math.Min(Math.Abs((float)CornerWidth) / HalfWidth, 2) * 0.5f, Math.Min(Math.Abs((float)CornerHeight) / HalfHeight, 2) * 0.5f, true);
        }

        private static RegionPath FromCorners(in GdiClipRect Rect, float ShareX, float ShareY, bool HasSides)
        {
            long Left = (long)Rect.Left * Unit - 4;
            long Top = (long)Rect.Top * Unit - 4;
            long Right = (long)Rect.Right * Unit - 28;
            long Bottom = (long)Rect.Bottom * Unit - 28;
            long Across = (long)MathF.Round(((Right - Left + 1) >> 1) * ShareX, MidpointRounding.AwayFromZero);
            long Up = (long)MathF.Round(((Top - Bottom + 1) >> 1) * ShareY, MidpointRounding.AwayFromZero);
            long NearAcross = (CornerControl * Across) >> 32;
            long NearUp = (CornerControl * Up) >> 32;

            RegionPath Path = new RegionPath();
            Path.MoveTo(Right, HasSides ? Top - Up : Bottom + Up);
            Path.CurveTo((Right, Top - NearUp), (Right - NearAcross, Top), (Right - Across, Top));
            if (HasSides)
                Path.LineTo(Left + Across, Top);
            Path.CurveTo((Left + NearAcross, Top), (Left, Top - NearUp), (Left, Top - Up));
            if (HasSides)
                Path.LineTo(Left, Bottom + Up);
            Path.CurveTo((Left, Bottom + NearUp), (Left + NearAcross, Bottom), (Left + Across, Bottom));
            if (HasSides)
                Path.LineTo(Right - Across, Bottom);
            Path.CurveTo((Right - NearAcross, Bottom), (Right, Bottom + NearUp), (Right, Bottom + Up));
            Path.Close();
            return Path;
        }

        internal void AddFigure(ReadOnlySpan<GdiPoint> Points)
        {
            // NT: a coordinate beyond the limit loses its upper bits.
            MoveTo(unchecked(Points[0].X * Unit), unchecked(Points[0].Y * Unit));
            foreach (GdiPoint Point in Points.Slice(1))
                LineTo(unchecked(Point.X * Unit), unchecked(Point.Y * Unit));
            Close();
        }

        private void MoveTo(long X, long Y) => First = Drawn = Current = (X, Y);

        private void LineTo(long X, long Y)
        {
            Draw((X, Y));
            Current = (X, Y);
        }

        private void Close() => LineTo(First.X, First.Y);

        private void Draw((long X, long Y) To)
        {
            (long X, long Y) From = Drawn;
            Drawn = To;
            int Direction = 1;
            if (To.Y < From.Y)
                (From, To, Direction) = (To, From, -1);

            // A row counts where its top edge is inside.
            int Top = (int)((From.Y + Unit - 1) >> 4);
            int Bottom = (int)((To.Y + Unit - 1) >> 4);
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
            const int SmallExtent = 0x4000;
            const int FirstError = 0xFFC0;
            const long SmallError = 0x7FE00;
            const long CutError = 0x300000000000;
            const long PieceError = 0x400000000;

            (long X, long Y) Start = Current;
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
        internal bool TryFill(bool Winding, List<GdiClipRect> Rects)
        {
            Rects.Clear();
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
                AddBand(Crossed, Winding, Row, Bottom, Rects, ref Above);
                if (Rects.Count > Win32kHelper.MaxRegionRects)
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

        private static void AddBand(ReadOnlySpan<Edge> Crossed, bool Winding, int Top, int Bottom, List<GdiClipRect> Rects, ref int Above)
        {
            int First = Rects.Count;
            int Turns = 0;
            long Left = 0;
            foreach (ref readonly Edge Edge in Crossed)
            {
                if (Turns == 0)
                    Left = Edge.Crossing;

                Turns = Winding ? Turns + Edge.Direction : 1 - Turns;
                long Right = Edge.Crossing;
                if (Turns != 0 || Left == Right)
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
