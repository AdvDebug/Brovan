using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // In 1/16 pixels. Along gives the direction, which at the ends of a curve is its tangent.
    internal readonly record struct PathSegment((long X, long Y) From, (long X, long Y) To, (long X, long Y) Along)
    {
        // The next segment goes on in the same curve.
        internal bool InCurve { get; init; }

        internal (long X, long Y) Length => (To.X - From.X, To.Y - From.Y);
    }

    internal enum PenEnd : byte
    {
        Round,
        Square,
        Flat,
    }

    internal enum PenJoin : byte
    {
        Round,
        Bevel,
        Miter,
    }

    // The width and the dashes are logical units.
    internal readonly record struct PenShape(PenEnd End, PenJoin Join, int Width, float[] Dashes = null, float MiterLimit = WidePen.DefaultMiterLimit);

    // NT: win32kfull pathwide::WIDENER.
    internal sealed class WidePen
    {
        internal const int MaxWidth = 1 << 16;
        private const int MaxDashes = 1 << 20;
        internal const float DefaultMiterLimit = 10;

        // NT: bHobbyize, half of each polygon for the widths 1 to 6.
        private static readonly (int X, int Y)[][] SmallPens =
        {
            new[] { (0, 8), (8, 0) },
            new[] { (8, 16), (16, 0), (8, -16) },
            new[] { (24, 8), (24, -8), (8, -24), (-8, -24) },
            new[] { (32, 8), (32, -8), (24, -24), (8, -32), (-8, -32), (-24, -24) },
            new[] { (40, 8), (40, -8), (32, -24), (24, -32), (8, -40), (-8, -40), (-24, -32), (-32, -24) },
            new[] { (48, 8), (48, -8), (40, -24), (24, -40), (8, -48), (-8, -48), (-24, -40), (-40, -24) },
        };

        private readonly record struct Side(int Vertex, (long X, long Y) Offset, bool IsPastVertex);

        private readonly (long X, long Y)[] Vertices;
        private readonly int Half;
        private readonly PenShape Shape;
        private readonly DcTransform Transform;
        private readonly float HalfWidth;

        // NT takes the corners of the pen as the edges of a line where only round ends show them.
        private readonly bool UsesVertices;

        // The finished figures, then the right side of the one that is followed. Ends has the end of each finished one.
        private readonly List<(long X, long Y)> Right = new();
        private readonly List<int> Ends = new();
        private readonly List<(long X, long Y)> Left = new();

        // NT: bPolygonizePen. Across and Up are the width along each axis of the world.
        internal WidePen((long X, long Y) Across, (long X, long Y) Up, in PenShape Shape, in DcTransform Transform)
        {
            this.Shape = Shape;
            this.Transform = Transform;
            HalfWidth = Shape.Width * 0.5f;
            UsesVertices = Shape.Join == PenJoin.Round && Shape.End != PenEnd.Flat;
            List<(long X, long Y)> First = new();
            if (!TryTakeSmall(Across, Up, First) && !TryThicken(Halve(Across), Halve(Up), First))
            {
                if (Across.X * Up.Y >= Across.Y * Up.X)
                    Up = (-Up.X, -Up.Y);
                List<PathSegment> Arc = RegionPath.TraceHalfEllipse(Halve(Across), Halve(Up));
                Arc.RemoveAll(static Segment => Segment.From == Segment.To);
                First.Add((-Arc[^1].From.X, -Arc[^1].From.Y));
                for (int i = 0; i < Arc.Count - 1; i++)
                    First.Add(Arc[i].From);
            }

            Half = First.Count;
            Vertices = new (long X, long Y)[2 * Half];
            for (int i = 0; i < Half; i++)
            {
                Vertices[i] = First[i];
                Vertices[i + Half] = (-First[i].X, -First[i].Y);
            }
        }

        private static (long X, long Y) Halve((long X, long Y) Length) => ((Length.X + (Length.X < 0 ? 0 : 1)) >> 1, (Length.Y + (Length.Y < 0 ? 0 : 1)) >> 1);

        private static bool TryTakeSmall((long X, long Y) Across, (long X, long Y) Up, List<(long X, long Y)> First)
        {
            bool IsCircle = (Across.X == Up.Y && Across.Y == -Up.X) || (Across.X == -Up.Y && Across.Y == Up.X);
            int Index = 0;
            while (Index < SmallPens.Length && Across.X * Across.X + Across.Y * Across.Y >= (16 * Index + 24) * (16 * Index + 24))
                Index++;

            if (!IsCircle || Index == SmallPens.Length)
                return false;

            foreach ((int X, int Y) in SmallPens[Index])
                First.Add((X, Y));
            return true;
        }

        // NT: bThicken. An ellipse that is nearly a line gets a width of one pixel.
        private static bool TryThicken((long X, long Y) Across, (long X, long Y) Up, List<(long X, long Y)> First)
        {
            const long MaxExtent = 0xFFF;
            if (Math.Max(Math.Max(Math.Abs(Across.X), Math.Abs(Across.Y)), Math.Max(Math.Abs(Up.X), Math.Abs(Up.Y))) > MaxExtent)
                return false;

            long AcrossSquare = Across.X * Across.X + Across.Y * Across.Y;
            long UpSquare = Up.X * Up.X + Up.Y * Up.Y;
            long Square = Math.Max(AcrossSquare, UpSquare);
            long Area = Across.X * Up.Y - Across.Y * Up.X;
            if (16 * Square < Area * Area)
                return false;

            (long X, long Y) Long = Square < 64 ? (8, 0) : AcrossSquare > UpSquare ? Across : Up;
            First.Add(Long);
            First.Add(Math.Abs(Long.Y) <= Long.X ? (0, -8) : Math.Abs(Long.X) <= -Long.Y ? (-8, 0) : Math.Abs(Long.Y) <= -Long.X ? (0, 8) : (8, 0));
            return true;
        }

        private int FindVertex((long X, long Y) Along)
        {
            int Vertex = FindTurn(Along, out bool Turned);
            return Opposite(Vertex, Turned);
        }

        // NT: vDetermineDrawVertex, a binary search for the edge that turns back.
        private int FindTurn((long X, long Y) Along, out bool First)
        {
            First = TurnsBack(0, Along);
            int Low = 0;
            int High = Half;
            while (true)
            {
                int Middle = Low + (High - Low) / 2;
                if (TurnsBack(Middle, Along) != First)
                {
                    if (Middle == Low + 1)
                        return Middle;
                    High = Middle;
                }
                else
                {
                    if (High == Middle + 1)
                        return High;
                    Low = Middle;
                }
            }
        }

        private int Opposite(int Vertex, bool Turned) => (Vertex + (Turned ? Half : 0)) % Vertices.Length;

        private bool TurnsBack(int Edge, (long X, long Y) Along)
        {
            (long X, long Y) From = Vertices[Edge];
            (long X, long Y) To = Vertices[(Edge + 1) % Vertices.Length];
            return Along.X * (To.Y - From.Y) - Along.Y * (To.X - From.X) < 0;
        }

        // NT: vecInDraw rounds the edge of a line to half pixels.
        private (long X, long Y) EdgeOffset(int Vertex) => (ToHalfPixel(Vertices[Vertex].X), ToHalfPixel(Vertices[Vertex].Y));

        private static long ToHalfPixel(long Value) => (Value + (Value < 0 ? 3 : 4)) & ~7L;

        internal int FigureCount => Ends.Count;

        internal bool IsTooLarge => Right.Count + Left.Count > RegionPath.MaxEdges;

        internal ReadOnlySpan<(long X, long Y)> GetFigure(int Index)
        {
            int First = Index == 0 ? 0 : Ends[Index - 1];
            return CollectionsMarshal.AsSpan(Right).Slice(First, Ends[Index] - First);
        }

        // NT: WIDENER::bWiden. The order of the points is what GetPath shows after WidenPath.
        internal bool TryAddOutline(List<PathSegment> Segments, bool Closed)
        {
            float[] Dashes = Shape.Dashes;
            int Dash = 0;
            float Rest = Dashes?[0] ?? float.PositiveInfinity;
            bool IsDrawn = true;
            int Drawn = 0;
            int FirstFigure = Ends.Count;
            int FirstPoint = Right.Count;
            for (int i = 0; i < Segments.Count; i++)
            {
                if (IsTooLarge)
                    return false;

                PathSegment Segment = Segments[i];
                if (Dashes != null)
                {
                    // NT: STYLER::vNextStyleEvent. A dash ends at the end of a segment, and a gap goes on past it.
                    float Length = Transform.ToLogicalLength(Segment.Length);
                    float Rested = Length;
                    float Done = 0;
                    while (IsDrawn ? Rest <= Rested : Rest < Rested)
                    {
                        Rested -= Rest;
                        Done += Rest;
                        AddEnd(GetPoint(Segment, Length, Done), Segment.Along, IsDrawn);
                        if (IsDrawn)
                            FinishFigure();

                        IsDrawn = !IsDrawn;
                        Dash = (Dash + 1) % Dashes.Length;
                        Rest = Dashes[Dash];
                        if (++Drawn > MaxDashes || IsTooLarge)
                            return false;
                    }

                    Rest -= Rested;
                    if (!IsDrawn)
                        continue;
                }

                bool IsLast = i + 1 == Segments.Count;
                if (IsLast && !Closed)
                {
                    AddEnd(Segment.To, Segment.Along, true);
                    FinishFigure();
                }
                else
                {
                    AddJoin(Segment, Segments[IsLast ? 0 : i + 1]);
                }
            }

            if (Closed && IsDrawn)
                CloseFigure(FirstFigure, FirstPoint);
            else
                StartFirst(Segments[0], FirstFigure, FirstPoint);
            return !IsTooLarge;
        }

        private void FinishFigure()
        {
            TakeLeft();
            Ends.Add(Right.Count);
        }

        private void TakeLeft()
        {
            Left.Reverse();
            Right.AddRange(Left);
            Left.Clear();
        }

        // A closed line without a gap has its two sides as figures of their own. Otherwise the last dash goes on in the first.
        private void CloseFigure(int FirstFigure, int FirstPoint)
        {
            int Whole = Right.Count;
            if (Ends.Count == FirstFigure)
            {
                Ends.Add(Whole);
                FinishFigure();
                return;
            }

            int LastPoint = Ends[^1];
            List<(long X, long Y)> Dash = Right.GetRange(LastPoint, Whole - LastPoint);
            Right.RemoveRange(LastPoint, Whole - LastPoint);
            Left.Reverse();
            Dash.InsertRange(0, Left);
            Left.Clear();
            Prepend(Dash, FirstFigure, FirstPoint);
        }

        // NT adds the start of an open line last, in front of its first figure.
        private void StartFirst(in PathSegment Segment, int FirstFigure, int FirstPoint)
        {
            int Whole = Right.Count;
            AddEnd(Segment.From, Segment.Along, false);
            List<(long X, long Y)> Cap = Right.GetRange(Whole, Right.Count - Whole);
            Right.RemoveRange(Whole, Right.Count - Whole);
            Prepend(Cap, FirstFigure, FirstPoint);
        }

        private void Prepend(List<(long X, long Y)> Points, int FirstFigure, int FirstPoint)
        {
            Right.InsertRange(FirstPoint, Points);
            for (int i = FirstFigure; i < Ends.Count; i++)
                Ends[i] += Points.Count;
        }

        // NT: ptfxFraction.
        private static (long X, long Y) GetPoint(in PathSegment Segment, float Length, float Done)
        {
            if (Length == 0)
                return Segment.From;

            float Each = 1 / Length;
            (long X, long Y) Whole = Segment.Length;
            return (Segment.From.X + ToWhole(Each * Whole.X * Done), Segment.From.Y + ToWhole(Each * Whole.Y * Done));
        }

        private static long ToWhole(float Value) => (long)MathF.Round(Value, MidpointRounding.AwayFromZero);

        private Side SideOf((long X, long Y) Along, bool AtVertex)
        {
            if (!AtVertex)
                return GetSide(Along);

            int Vertex = FindVertex(Along);
            return new Side(Vertex, EdgeOffset(Vertex), false);
        }

        // NT: bComputeIntersect.
        private static bool TryIntersect((long X, long Y) From, (long X, long Y) Along, (long X, long Y) To, (long X, long Y) Back, out (long X, long Y) At)
        {
            At = default;
            float Under = (float)Along.Y * Back.X - (float)Along.X * Back.Y;
            if (Under == 0)
                return false;

            float Share = ((float)(To.Y - From.Y) * Back.X - (float)(To.X - From.X) * Back.Y) / Under;
            float X = Share * Along.X;
            float Y = Share * Along.Y;
            const float Limit = 1 << 30;
            if (!(MathF.Abs(X) < Limit && MathF.Abs(Y) < Limit))
                return false;

            At = (From.X + (long)MathF.Round(X, MidpointRounding.AwayFromZero), From.Y + (long)MathF.Round(Y, MidpointRounding.AwayFromZero));
            return true;
        }

        // NT: vVecPerpCompute, the point of the pen that is square to the line.
        private Side GetSide((long X, long Y) Along)
        {
            int Vertex = FindTurn(Along, out bool Turned);
            (long X, long Y) Before = Vertices[Vertex - 1];
            (long X, long Y) At = Vertices[Vertex];
            (long X, long Y) After = Vertices[(Vertex + 1) % Vertices.Length];
            long Reached = Math.Abs(Along.X * (At.Y - Before.Y) - Along.Y * (At.X - Before.X));
            long Left = Math.Abs(Along.X * (After.Y - At.Y) - Along.Y * (After.X - At.X));
            (long X, long Y) Edge = Reached > Left ? (After.X - At.X, After.Y - At.Y) : (At.X - Before.X, At.Y - Before.Y);
            long X = At.X - (Edge.X >> 1) + TakeShare(Edge.X);
            long Y = At.Y - (Edge.Y >> 1) + TakeShare(Edge.Y);
            if (Turned)
                (X, Y) = (-X, -Y);
            return new Side(Opposite(Vertex, Turned), ((X + (X < 0 ? 4 : 3)) & ~7L, ToHalfPixel(Y)), Reached > Left);

            long TakeShare(long Length)
            {
                long Whole = Reached + Left;
                if (Whole == 0)
                    return 0;

                (Int128 Share, Int128 Rest) = Int128.DivRem((Int128)Reached * Math.Abs(Length), Whole);
                return Math.Sign(Length) * ((long)Share + (Rest >= Whole >> 1 ? 1 : 0));
            }
        }

        // NT draws a figure without a length only with round ends.
        internal void AddDot((long X, long Y) At)
        {
            if (Shape.End != PenEnd.Round)
                return;

            AddEnd(At, (16, 0), false);
            AddEnd(At, (16, 0), true);
            FinishFigure();
        }

        private void AddEnd((long X, long Y) At, (long X, long Y) Along, bool Ahead)
        {
            Side Edge = SideOf(Along, UsesVertices && Shape.End == PenEnd.Round);
            if (Shape.End == PenEnd.Square)
            {
                // NT: vVecSquareCompute.
                float Length = Transform.ToLogicalLength(Along);
                float Share = Length == 0 ? 0 : HalfWidth / Length;
                (long X, long Y) Out = (ToWhole(Along.X * Share), ToWhole(Along.Y * Share));
                At = Ahead ? (At.X + Out.X, At.Y + Out.Y) : (At.X - Out.X, At.Y - Out.Y);
            }

            Add(Right, At, Edge.Offset, Ahead);
            if (Shape.End == PenEnd.Round)
            {
                int First = Opposite(Edge.Vertex, !Ahead);
                AddArc(Right, At, First, Opposite(First, true), true, !UsesVertices && !Edge.IsPastVertex, !UsesVertices && Edge.IsPastVertex);
            }

            Add(Right, At, Edge.Offset, !Ahead);
        }

        private static void Add(List<(long X, long Y)> Points, (long X, long Y) At, (long X, long Y) Offset, bool Ahead)
            => Points.Add(Ahead ? (At.X + Offset.X, At.Y + Offset.Y) : (At.X - Offset.X, At.Y - Offset.Y));

        // NT: bTurnLeftRandom, which looks at the signs first and so gives a turn back a side.
        private static bool TurnsLeft((long X, long Y) In, (long X, long Y) Out)
            => (In.X ^ In.Y ^ Out.X ^ Out.Y) < 0 ? (In.X ^ Out.Y) < 0 : In.X * Out.Y < In.Y * Out.X;

        // NT: vAddJoin and vAddRoundJoin.
        private void AddJoin(in PathSegment In, in PathSegment Out)
        {
            (long X, long Y) At = In.To;
            bool IsRound = In.InCurve || Shape.Join == PenJoin.Round;
            bool AtVertex = In.InCurve || UsesVertices;
            Side InSide = SideOf(In.Along, AtVertex);
            Side OutSide = SideOf(Out.Along, AtVertex);
            Add(Right, At, InSide.Offset, true);
            Add(Left, At, InSide.Offset, false);
            if (InSide.Offset == OutSide.Offset)
                return;

            bool Forward = TurnsLeft(In.Along, Out.Along);
            (List<(long X, long Y)> Outer, List<(long X, long Y)> Inner) = Forward ? (Right, Left) : (Left, Right);
            if (IsRound)
            {
                bool HasArc = AddCorners(Outer, At, InSide, OutSide, Forward, !AtVertex);
                Inner.Add(At);
                if (!UsesVertices)
                {
                    Add(Inner, At, OutSide.Offset, !Forward);
                    if (HasArc)
                        AddCorners(Inner, At, OutSide, InSide, !Forward, !AtVertex);
                    Add(Inner, At, InSide.Offset, !Forward);
                    Inner.Add(At);
                }
            }
            else
            {
                if (Shape.Join == PenJoin.Miter && TryIntersect(InSide.Offset, In.Length, OutSide.Offset, Out.Length, out (long X, long Y) Miter) && IsInMiterLimit(Miter))
                    Add(Outer, At, Miter, Forward);
                Inner.Add(At);
            }

            Add(Right, At, OutSide.Offset, true);
            Add(Left, At, OutSide.Offset, false);
        }

        private bool IsInMiterLimit((long X, long Y) Miter)
        {
            float Limit = HalfWidth * Shape.MiterLimit;
            return Limit * Limit >= Transform.ToLogicalSquare(Miter);
        }

        // NT: cptAddRound.
        private bool AddCorners(List<(long X, long Y)> Points, (long X, long Y) At, in Side A, in Side B, bool Forward, bool WithEnds)
        {
            int From = Opposite(A.Vertex, !Forward);
            int To = Opposite(B.Vertex, !Forward);
            if (From == To)
                return false;

            int Before = Points.Count;
            bool WithFrom = WithEnds && A.IsPastVertex != Forward;
            bool WithTo = WithEnds && B.IsPastVertex == Forward;
            AddArc(Points, At, From, To, Forward, WithFrom, WithTo);
            return Points.Count - Before > (WithFrom ? 1 : 0) + (WithTo ? 1 : 0);
        }

        private void AddArc(List<(long X, long Y)> Points, (long X, long Y) At, int From, int To, bool Forward, bool WithFrom, bool WithTo)
        {
            int Step = Forward ? 1 : Vertices.Length - 1;
            if (WithFrom)
                AddCorner(Points, At, From);

            // NT keeps the start of one half of the pen at the end of the other half too, and going back it takes both.
            if (!Forward && From % Half == 1)
                AddCorner(Points, At, From);
            for (int i = (From + Step) % Vertices.Length; i != To; i = (i + Step) % Vertices.Length)
                AddCorner(Points, At, i);
            if (WithTo)
                AddCorner(Points, At, To);
        }

        // NT: vAddNice pulls the pen in by 1/16 at a whole pixel, which keeps it symmetric there.
        private void AddCorner(List<(long X, long Y)> Points, (long X, long Y) At, int Vertex)
        {
            (long X, long Y) = Vertices[Vertex];
            Points.Add(((At.X | At.Y) & 15) == 0 ? (At.X + X - Math.Sign(X), At.Y + Y - Math.Sign(Y)) : (At.X + X, At.Y + Y));
        }
    }
}
