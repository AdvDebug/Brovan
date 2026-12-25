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
    internal readonly record struct PenShape(PenEnd End, PenJoin Join, int Width, float[] Dashes = null);

    // NT: win32kfull pathwide::WIDENER.
    internal sealed class WidePen
    {
        internal const int MaxWidth = 1 << 16;
        private const int MaxDashes = 1 << 20;
        private const float MiterLimit = 10;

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

        private readonly record struct BarEnd((long X, long Y) At, (long X, long Y) Offset);

        private readonly (long X, long Y)[] Vertices;
        private readonly int Half;
        private readonly PenShape Shape;
        private readonly DcTransform Transform;
        private readonly float HalfWidth;

        // NT takes the corners of the pen as the edges of a line where only round ends show them.
        private readonly bool UsesVertices;
        private readonly List<(long X, long Y)> Figure = new();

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

        internal bool TryAddOutline(List<PathSegment> Segments, bool Closed, RegionPath Path)
        {
            float[] Dashes = Shape.Dashes;
            int Dash = 0;
            float Rest = Dashes?[0] ?? float.PositiveInfinity;
            bool IsDrawn = true;
            int Drawn = 0;

            // How the first bar starts shows only at the end of the figure.
            BarEnd? FirstEnd = null;
            BarEnd Start = default;
            for (int i = 0; i < Segments.Count && !Path.IsTooLarge; i++)
            {
                PathSegment Segment = Segments[i];
                if (Dashes != null)
                {
                    // NT: STYLER::vNextStyleEvent. A dash ends at the end of a segment, and a gap goes on past it.
                    float Length = Transform.ToLogicalLength(Segment.Length);
                    float Left = Length;
                    float Done = 0;
                    while (IsDrawn ? Rest <= Left : Rest < Left)
                    {
                        Left -= Rest;
                        Done += Rest;
                        BarEnd End = AddEnd(GetPoint(Segment, Length, Done), Segment.Along, IsDrawn, Path);
                        if (IsDrawn)
                            EndBar(End);
                        else
                            Start = End;

                        IsDrawn = !IsDrawn;
                        Dash = (Dash + 1) % Dashes.Length;
                        Rest = Dashes[Dash];
                        if (++Drawn > MaxDashes || Path.IsTooLarge)
                            return false;
                    }

                    Rest -= Left;
                    if (!IsDrawn)
                        continue;
                }

                bool IsLast = i + 1 == Segments.Count;
                if (IsLast && !Closed)
                {
                    EndBar(AddEnd(Segment.To, Segment.Along, true, Path));
                    continue;
                }

                PathSegment Next = Segments[IsLast ? 0 : i + 1];
                bool IsSmooth = Segment.InCurve && !UsesVertices;
                Side In = SideOf(Segment.Along, IsSmooth || UsesVertices);
                Side Out = SideOf(Next.Along, IsSmooth || UsesVertices);
                EndBar(new BarEnd(Segment.To, In.Offset));
                AddJoin(Segment, In, Next, Out, IsSmooth, Path);
                Start = new BarEnd(Segment.To, Out.Offset);
            }

            if (!Closed || !IsDrawn)
                Start = AddEnd(Segments[0].From, Segments[0].Along, false, Path);
            if (FirstEnd is BarEnd Last)
                AddBar(Start, Last, Path);
            return true;

            void EndBar(in BarEnd End)
            {
                if (FirstEnd != null)
                    AddBar(Start, End, Path);
                FirstEnd ??= End;
            }
        }

        private void AddBar(in BarEnd From, in BarEnd To, RegionPath Path)
        {
            Figure.Add((From.At.X + From.Offset.X, From.At.Y + From.Offset.Y));
            Figure.Add((To.At.X + To.Offset.X, To.At.Y + To.Offset.Y));
            Figure.Add((To.At.X - To.Offset.X, To.At.Y - To.Offset.Y));
            Figure.Add((From.At.X - From.Offset.X, From.At.Y - From.Offset.Y));
            Finish(Path);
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
        internal void AddDot((long X, long Y) At, RegionPath Path)
        {
            if (Shape.End != PenEnd.Round)
                return;

            AddEnd(At, (16, 0), true, Path);
            AddEnd(At, (16, 0), false, Path);
        }

        // A round end is a figure of its own, and a square one moves the end of the bar.
        private BarEnd AddEnd((long X, long Y) At, (long X, long Y) Along, bool Ahead, RegionPath Path)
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
            else if (Shape.End == PenEnd.Round)
            {
                (long X, long Y) Offset = Ahead ? Edge.Offset : (-Edge.Offset.X, -Edge.Offset.Y);
                int First = Opposite(Edge.Vertex, !Ahead);
                Figure.Add((At.X + Offset.X, At.Y + Offset.Y));
                AddArc(At, First, Opposite(First, true), true, !UsesVertices && !Edge.IsPastVertex, !UsesVertices && Edge.IsPastVertex);
                Figure.Add((At.X - Offset.X, At.Y - Offset.Y));
                Finish(Path);
            }

            return new BarEnd(At, Edge.Offset);
        }

        private void AddJoin(in PathSegment In, in Side InSide, in PathSegment Out, in Side OutSide, bool IsSmooth, RegionPath Path)
        {
            bool Forward = In.Along.X * Out.Along.Y < In.Along.Y * Out.Along.X;
            if (IsSmooth || Shape.Join == PenJoin.Round)
            {
                if (InSide.Vertex == OutSide.Vertex && UsesVertices)
                    return;

                bool Turns = AddWedge(In.To, InSide, OutSide, Forward, !UsesVertices && !IsSmooth, Path);

                // NT fills the inner side of the turn too where a flat end can show it.
                if (Turns && !UsesVertices)
                    AddWedge(In.To, OutSide, InSide, !Forward, !IsSmooth, Path);
                return;
            }

            if (InSide.Offset == OutSide.Offset)
                return;

            int Sign = Forward ? 1 : -1;
            Figure.Add(In.To);
            Figure.Add((In.To.X + Sign * InSide.Offset.X, In.To.Y + Sign * InSide.Offset.Y));
            if (Shape.Join == PenJoin.Miter && TryIntersect(InSide.Offset, In.Length, OutSide.Offset, Out.Length, out (long X, long Y) Miter) && IsInMiterLimit(Miter))
                Figure.Add((In.To.X + Sign * Miter.X, In.To.Y + Sign * Miter.Y));
            Figure.Add((In.To.X + Sign * OutSide.Offset.X, In.To.Y + Sign * OutSide.Offset.Y));
            Finish(Path);
        }

        private bool IsInMiterLimit((long X, long Y) Miter)
        {
            float Limit = HalfWidth * MiterLimit;
            return Limit * Limit >= Transform.ToLogicalSquare(Miter);
        }

        private bool AddWedge((long X, long Y) At, in Side A, in Side B, bool Forward, bool WithEnds, RegionPath Path)
        {
            int Sign = Forward ? 1 : -1;
            int From = Opposite(A.Vertex, !Forward);
            int To = Opposite(B.Vertex, !Forward);
            Figure.Add(At);
            Figure.Add((At.X + Sign * A.Offset.X, At.Y + Sign * A.Offset.Y));
            if (From != To)
                AddArc(At, From, To, Forward, WithEnds && A.IsPastVertex != Forward, WithEnds && B.IsPastVertex == Forward);
            Figure.Add((At.X + Sign * B.Offset.X, At.Y + Sign * B.Offset.Y));
            Finish(Path);
            return From != To;
        }

        private void AddArc((long X, long Y) At, int From, int To, bool Forward, bool WithFrom, bool WithTo)
        {
            int Step = Forward ? 1 : Vertices.Length - 1;
            if (WithFrom)
                AddCorner(At, From);
            for (int i = (From + Step) % Vertices.Length; i != To; i = (i + Step) % Vertices.Length)
                AddCorner(At, i);
            if (WithTo)
                AddCorner(At, To);
        }

        // NT: vAddNice pulls the pen in by 1/16 at a whole pixel, which keeps it symmetric there.
        private void AddCorner((long X, long Y) At, int Vertex)
        {
            (long X, long Y) = Vertices[Vertex];
            Figure.Add(((At.X | At.Y) & 15) == 0 ? (At.X + X - Math.Sign(X), At.Y + Y - Math.Sign(Y)) : (At.X + X, At.Y + Y));
        }

        private void Finish(RegionPath Path)
        {
            Path.AddTurnedFigure(Figure);
            Figure.Clear();
        }
    }
}
