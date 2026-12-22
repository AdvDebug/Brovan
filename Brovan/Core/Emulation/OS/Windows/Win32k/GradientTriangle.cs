using System;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // TRIVERTEX.
    [StructLayout(LayoutKind.Sequential)]
    internal struct GradientVertex
    {
        public int X;
        public int Y;
        public ushort Red;
        public ushort Green;
        public ushort Blue;
        public ushort Alpha;
    }

    // NT: bCalculateAndDrawTriangle. A color is a plane over the triangle, a 16 bit number with 48 bits behind the point.
    internal readonly struct GradientTriangle
    {
        internal struct Row
        {
            public int Left;
            public int Right;
            public Color Start;
        }

        internal struct Color
        {
            public long Red;
            public long Green;
            public long Blue;
            public long Alpha;

            public static Color operator +(in Color A, in Color B) => new Color { Red = A.Red + B.Red, Green = A.Green + B.Green, Blue = A.Blue + B.Blue, Alpha = A.Alpha + B.Alpha };
            public static Color operator *(in Color A, long By) => new Color { Red = A.Red * By, Green = A.Green * By, Blue = A.Blue * By, Alpha = A.Alpha * By };

            public static Color Of(in GradientVertex Vertex) => new Color { Red = (long)Vertex.Red << 48, Green = (long)Vertex.Green << 48, Blue = (long)Vertex.Blue << 48, Alpha = (long)Vertex.Alpha << 48 };

            public readonly uint Pixel => (uint)((ulong)Alpha >> 56 << 24 | (ulong)Red >> 56 << 16 | (ulong)Green >> 56 << 8 | (ulong)Blue >> 56);
        }

        private readonly Row[] Rows;
        private readonly int Top;
        private readonly Color Across;

        public readonly int RowCount;

        private GradientTriangle(Row[] Rows, int RowCount, int Top, in Color Across)
        {
            this.Rows = Rows;
            this.RowCount = RowCount;
            this.Top = Top;
            this.Across = Across;
        }

        // NT: bIsTriangleInBounds.
        public static bool IsInBounds(in GradientVertex A, in GradientVertex B, in GradientVertex C, in GdiClipRect Clip)
        {
            return Math.Min(Math.Min(A.X, B.X), C.X) < Clip.Right && Math.Max(Math.Max(A.X, B.X), C.X) > Clip.Left
                && Math.Min(Math.Min(A.Y, B.Y), C.Y) < Clip.Bottom && Math.Max(Math.Max(A.Y, B.Y), C.Y) > Clip.Top;
        }

        // Storage has a row for each row of the clip.
        public static bool TryCreate(GradientVertex A, GradientVertex B, GradientVertex C, in GdiClipRect Clip, Row[] Storage, out GradientTriangle Triangle)
        {
            Triangle = default;
            if (A.Y > B.Y)
                (A, B) = (B, A);
            if (B.Y > C.Y)
                (B, C) = (C, B);
            if (A.Y > B.Y)
                (A, B) = (B, A);

            long Area = (A.X - (long)C.X) * (B.Y - (long)C.Y) - (B.X - (long)C.X) * (A.Y - (long)C.Y);
            if (Area == 0)
                return false;
            if (Area < 0)
                (B, C) = (C, B);

            int Top = Math.Max(A.Y, Clip.Top);
            int Bottom = Math.Min(Math.Max(B.Y, C.Y), Clip.Bottom);
            Span<Row> Rows = Storage.AsSpan(0, Math.Max(Bottom - Top, 0));
            foreach (ref Row Row in Rows)
                (Row.Left, Row.Right) = (int.MaxValue, int.MinValue);

            LimitColors(ref A);
            LimitColors(ref B);
            LimitColors(ref C);
            GetSlopes(A, B, C, out Color Across, out Color Down, out Color Start);
            Start += Across * -(long)A.X + Down * -(long)A.Y;
            AddEdge(Rows, Top, A, B, Start, Across, Down);
            AddEdge(Rows, Top, B, C, Start, Across, Down);
            AddEdge(Rows, Top, C, A, Start, Across, Down);

            Triangle = new GradientTriangle(Storage, Rows.Length, Top, Across);
            return true;
        }

        public bool TryFillRow(int Index, int MinLeft, int MaxRight, Span<uint> Pixels, out int Left, out int Y, out int Count)
        {
            Row Row = Rows[Index];
            Left = Math.Max(Row.Left, MinLeft);
            Y = Top + Index;
            Count = Math.Min(Row.Right, MaxRight) - Left;
            if (Row.Left > Row.Right || Count <= 0)
                return false;

            Color Color = Row.Start + Across * ((long)Left - Row.Left);
            for (int i = 0; i < Count; i++)
            {
                Pixels[i] = Color.Pixel;
                Color += Across;
            }

            return true;
        }

        private static void LimitColors(ref GradientVertex Vertex)
        {
            Vertex.Red = Math.Min(Vertex.Red, (ushort)0xFF00);
            Vertex.Green = Math.Min(Vertex.Green, (ushort)0xFF00);
            Vertex.Blue = Math.Min(Vertex.Blue, (ushort)0xFF00);
        }

        // NT: bCalulateColorGradient. Start is the color at A.
        private static void GetSlopes(in GradientVertex A, in GradientVertex B, in GradientVertex C, out Color Across, out Color Down, out Color Start)
        {
            long X2 = B.X - (long)A.X, X3 = C.X - (long)A.X, Y2 = B.Y - (long)A.Y, Y3 = C.Y - (long)A.Y;
            long Area = X2 * Y3 - X3 * Y2;
            long Corner = Math.Min(Math.Min(X2, 0), X3) + Math.Min(Math.Min(Y2, 0), Y3);
            long Size = Math.Abs(Area);
            (long One, long Rest) = Math.DivRem(1L << 48, Size);
            long Half = (Size >> 1) + 1;
            Color Middle = new Color();
            Middle.Red = Middle.Green = Middle.Blue = Middle.Alpha = (long)(((Int128)Half * Rest - Corner - 1) / Size) + Corner + Half * One;
            Start = Color.Of(A) + Middle;

            (Across, Down) = (default, default);
            (Across.Red, Down.Red) = GetSlope(A.Red, B.Red, C.Red);
            (Across.Green, Down.Green) = GetSlope(A.Green, B.Green, C.Green);
            (Across.Blue, Down.Blue) = GetSlope(A.Blue, B.Blue, C.Blue);
            (Across.Alpha, Down.Alpha) = GetSlope(A.Alpha, B.Alpha, C.Alpha);

            (long, long) GetSlope(int First, int Second, int Third)
            {
                long Horizontal = Y3 * (Second - First) - Y2 * (Third - First);
                long Vertical = X2 * (Third - First) - X3 * (Second - First);
                if (Area < 0)
                    (Horizontal, Vertical) = (-Horizontal, -Vertical);

                return (DivideDown((Int128)Horizontal << 48, Size), DivideDown((Int128)Vertical << 48, Size));
            }
        }

        private static long DivideDown(Int128 Value, long By)
        {
            (Int128 Quotient, Int128 Remainder) = Int128.DivRem(Value, By);
            return (long)(Remainder < 0 ? Quotient - 1 : Quotient);
        }

        // NT: vEdgeDDA. Origin is the color at 0, 0.
        private static void AddEdge(Span<Row> Rows, int Top, GradientVertex From, GradientVertex To, in Color Origin, in Color Across, in Color Down)
        {
            if (From.Y == To.Y)
            {
                AddLevelEdge(Rows, Top, From, To);
                return;
            }

            if (From.Y > To.Y)
                (From, To) = (To, From);

            int Height = To.Y - From.Y;
            int Step = (int)DivideDown(To.X - (long)From.X, Height);
            int Rest = (int)(To.X - (long)From.X - (long)Step * Height);
            int First = Math.Max(From.Y, Top);
            long Skipped = First - (long)From.Y;
            long Carried = (Skipped * Rest + Height - 1) / Height;
            int X = (int)(From.X + Skipped * Step + Carried);
            int Error = (int)(Carried * Height - Skipped * Rest);
            Color ColorStep = Across * Step + Down;
            Color Color = Origin + Across * X + Down * First;
            int End = Math.Min(To.Y - Top, Rows.Length);
            for (int Index = First - Top; Index < End; Index++)
            {
                ref Row Row = ref Rows[Index];
                if (X < Row.Left)
                    (Row.Left, Row.Start) = (X, Color);
                Row.Right = Math.Max(Row.Right, X);

                Color += ColorStep;
                X += Step;
                Error -= Rest;
                if (Error < 0)
                {
                    X++;
                    Color += Across;
                    Error += Height;
                }
            }
        }

        // NT: vHorizontalLine.
        private static void AddLevelEdge(Span<Row> Rows, int Top, in GradientVertex From, in GradientVertex To)
        {
            int Index = From.Y - Top;
            if (Index < 0 || Index >= Rows.Length)
                return;

            Rows[Index] = From.X > To.X
                ? new Row { Left = To.X, Right = From.X, Start = Color.Of(To) }
                : new Row { Left = From.X, Right = To.X, Start = Color.Of(From) };
        }
    }
}
