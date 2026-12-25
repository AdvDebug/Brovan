namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // In 1/16 pixels. Along gives the direction, which at the ends of a curve is its tangent.
    internal readonly record struct PathSegment((long X, long Y) From, (long X, long Y) To, (long X, long Y) Along);

    // NT: win32kfull pathwide::WIDENER for a pen of CreatePen, with round ends and round joins.
    internal sealed class WidePen
    {
        internal const int MaxWidth = 1 << 16;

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

        private readonly (long X, long Y)[] Vertices;
        private readonly int Half;
        private readonly List<(long X, long Y)> Figure = new();

        // NT: bPolygonizePen. Across and Up are the width along each axis of the world.
        internal WidePen((long X, long Y) Across, (long X, long Y) Up)
        {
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

        internal void AddOutline(List<PathSegment> Segments, bool Closed, RegionPath Path)
        {
            for (int i = 0; i < Segments.Count && !Path.IsTooLarge; i++)
            {
                PathSegment Segment = Segments[i];
                int Vertex = FindVertex(Segment.Along);
                (long X, long Y) Offset = EdgeOffset(Vertex);
                Figure.Add((Segment.From.X + Offset.X, Segment.From.Y + Offset.Y));
                Figure.Add((Segment.To.X + Offset.X, Segment.To.Y + Offset.Y));
                Figure.Add((Segment.To.X - Offset.X, Segment.To.Y - Offset.Y));
                Figure.Add((Segment.From.X - Offset.X, Segment.From.Y - Offset.Y));
                Finish(Path);

                if (i + 1 < Segments.Count || Closed)
                    AddJoin(Segment, Vertex, Segments[(i + 1) % Segments.Count], Path);
                if (!Closed && i == 0)
                    AddEnd(Segment.From, Opposite(Vertex, true), Path);
                if (!Closed && i + 1 == Segments.Count)
                    AddEnd(Segment.To, Vertex, Path);
            }
        }

        // A closed figure with pointed corners.
        internal void AddFrame(List<PathSegment> Segments, RegionPath Path)
        {
            for (int i = 0; i < Segments.Count; i++)
            {
                PathSegment In = Segments[i];
                PathSegment Out = Segments[(i + 1) % Segments.Count];
                (long X, long Y) Side = GetSide(In.Along);
                (long X, long Y) NextSide = GetSide(Out.Along);
                Figure.Add((In.From.X + Side.X, In.From.Y + Side.Y));
                Figure.Add((In.To.X + Side.X, In.To.Y + Side.Y));
                Figure.Add((In.To.X - Side.X, In.To.Y - Side.Y));
                Figure.Add((In.From.X - Side.X, In.From.Y - Side.Y));
                Finish(Path);
                if (Side == NextSide)
                    continue;

                int Sign = In.Along.X * Out.Along.Y < In.Along.Y * Out.Along.X ? 1 : -1;
                Figure.Add(In.To);
                Figure.Add((In.To.X + Sign * Side.X, In.To.Y + Sign * Side.Y));
                if (TryIntersect(Side, In.Along, NextSide, Out.Along, out (long X, long Y) Miter))
                    Figure.Add((In.To.X + Sign * Miter.X, In.To.Y + Sign * Miter.Y));
                Figure.Add((In.To.X + Sign * NextSide.X, In.To.Y + Sign * NextSide.Y));
                Finish(Path);
            }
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
        private (long X, long Y) GetSide((long X, long Y) Along)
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
            return ((X + (X < 0 ? 4 : 3)) & ~7L, ToHalfPixel(Y));

            long TakeShare(long Length)
            {
                long Whole = Reached + Left;
                if (Whole == 0)
                    return 0;

                (Int128 Share, Int128 Rest) = Int128.DivRem((Int128)Reached * Math.Abs(Length), Whole);
                return Math.Sign(Length) * ((long)Share + (Rest >= Whole >> 1 ? 1 : 0));
            }
        }

        internal void AddDot((long X, long Y) At, RegionPath Path)
        {
            int Vertex = FindVertex((16, 0));
            AddEnd(At, Vertex, Path);
            AddEnd(At, Opposite(Vertex, true), Path);
        }

        private void AddEnd((long X, long Y) At, int Vertex, RegionPath Path)
        {
            (long X, long Y) Offset = EdgeOffset(Vertex);
            Figure.Add((At.X + Offset.X, At.Y + Offset.Y));
            AddArc(At, Vertex, Opposite(Vertex, true), 1);
            Figure.Add((At.X - Offset.X, At.Y - Offset.Y));
            Finish(Path);
        }

        // Only the outer side of a turn shows the pen.
        private void AddJoin(in PathSegment In, int InVertex, in PathSegment Out, RegionPath Path)
        {
            int OutVertex = FindVertex(Out.Along);
            if (InVertex == OutVertex)
                return;

            bool OnOffsetSide = In.Along.X * Out.Along.Y < In.Along.Y * Out.Along.X;
            int From = Opposite(InVertex, !OnOffsetSide);
            int To = Opposite(OutVertex, !OnOffsetSide);
            (long X, long Y) FromOffset = EdgeOffset(From);
            (long X, long Y) ToOffset = EdgeOffset(To);
            Figure.Add(In.To);
            Figure.Add((In.To.X + FromOffset.X, In.To.Y + FromOffset.Y));
            AddArc(In.To, From, To, OnOffsetSide ? 1 : Vertices.Length - 1);
            Figure.Add((In.To.X + ToOffset.X, In.To.Y + ToOffset.Y));
            Finish(Path);
        }

        private void AddArc((long X, long Y) At, int From, int To, int Step)
        {
            // NT: vAddNice pulls the pen in by 1/16 at a whole pixel, which keeps it symmetric there.
            bool Nice = ((At.X | At.Y) & 15) == 0;
            for (int i = (From + Step) % Vertices.Length; i != To; i = (i + Step) % Vertices.Length)
            {
                (long X, long Y) = Vertices[i];
                Figure.Add(Nice ? (At.X + X - Math.Sign(X), At.Y + Y - Math.Sign(Y)) : (At.X + X, At.Y + Y));
            }
        }

        private void Finish(RegionPath Path)
        {
            Path.AddTurnedFigure(Figure);
            Figure.Clear();
        }
    }
}
