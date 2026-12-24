namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // In 1/16 pixels. Along gives the direction, which at the ends of a curve is its tangent.
    internal readonly record struct PathSegment((long X, long Y) From, (long X, long Y) To, (long X, long Y) Along);

    // NT: win32kfull pathwide::WIDENER for a pen of CreatePen, with round ends and round joins.
    internal sealed class WidePen
    {
        internal const int MaxWidth = 1 << 16;

        // NT: bHobbyize, half of each polygon for the widths 2 to 6.
        private static readonly (int X, int Y)[][] SmallPens =
        {
            new[] { (8, 16), (16, 0), (8, -16) },
            new[] { (24, 8), (24, -8), (8, -24), (-8, -24) },
            new[] { (32, 8), (32, -8), (24, -24), (8, -32), (-8, -32), (-24, -24) },
            new[] { (40, 8), (40, -8), (32, -24), (24, -32), (8, -40), (-8, -40), (-24, -32), (-32, -24) },
            new[] { (48, 8), (48, -8), (40, -24), (24, -40), (8, -48), (-8, -48), (-24, -40), (-40, -24) },
        };

        private readonly (long X, long Y)[] Vertices;
        private readonly int Half;
        private readonly List<(long X, long Y)> Figure = new();

        internal WidePen(int Width)
        {
            List<(long X, long Y)> First = new();
            if (Width - 2 < SmallPens.Length)
            {
                foreach ((int X, int Y) in SmallPens[Math.Max(Width, 2) - 2])
                    First.Add((X, Y));
            }
            else
            {
                List<PathSegment> Arc = RegionPath.TraceHalfCircle(8L * Width);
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

        // NT: vDetermineDrawVertex, a binary search for the edge that turns back.
        private int FindVertex((long X, long Y) Along)
        {
            bool First = TurnsBack(0, Along);
            int Low = 0;
            int High = Half;
            while (true)
            {
                int Middle = Low + (High - Low) / 2;
                if (TurnsBack(Middle, Along) != First)
                {
                    if (Middle == Low + 1)
                        return Opposite(Middle, First);
                    High = Middle;
                }
                else
                {
                    if (High == Middle + 1)
                        return Opposite(High, First);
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
