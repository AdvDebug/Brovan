using System;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // The curve between the two points can start again after a turn, and the rest of a turn goes from the last point to the first.
    internal readonly record struct ArcSpan(ArcPoint From, ArcPoint To, bool IsOneCurve, bool IsRestOneCurve = false, int Turns = 0);

    // NT computes an arc in single precision, and a double gives other pixels.
    internal readonly struct ArcPoint
    {
        private const int TableSteps = 32;
        private const float StepsPerDegree = TableSteps / 90f;
        private const float PiOfNt = 3.1415925f;

        private static readonly float[] SineTable = MakeTable(TableSteps + 1, static Step => Math.Sin(Step * Math.PI / (2 * TableSteps)));

        // NT reads one entry past 45 degrees, with a weight of 0.
        private static readonly float[] ArctangentTable = MakeTable(TableSteps + 2, static Step => Math.Atan(Step / (double)TableSteps) * 180 / Math.PI);

        internal readonly float X;
        internal readonly float Y;
        internal readonly float Angle;
        internal readonly int Quadrant;

        private ArcPoint(float X, float Y, float Angle, int Quadrant)
        {
            this.X = X;
            this.Y = Y;
            this.Angle = Angle;
            this.Quadrant = Quadrant;
        }

        internal static ArcPoint OfAxis(int Quadrant) => Quadrant switch
        {
            0 => new ArcPoint(1, 0, 0, 0),
            1 => new ArcPoint(0, 1, 90, 1),
            2 => new ArcPoint(-1, 0, 180, 2),
            _ => new ArcPoint(0, -1, 270, 3),
        };

        // NT: vArctan, then vCosSin, or vCosSinPrecise for two angles that are close.
        internal static ArcSpan Along(in GdiClipRect Rect, in GdiPoint From, in GdiPoint To)
        {
            float CenterX = ((float)Rect.Left + Rect.Right) * 0.5f;
            float CenterY = ((float)Rect.Top + Rect.Bottom) * 0.5f;
            float RadiusX = ((float)Rect.Right - Rect.Left) * 0.5f;
            float RadiusY = ((float)Rect.Top - Rect.Bottom) * 0.5f;
            bool IsFlat = RadiusX == 0 || RadiusY == 0;
            (float FromAngle, int FromQuadrant) = IsFlat ? (0, 0) : Arctangent((From.X - CenterX) / RadiusX, (From.Y - CenterY) / RadiusY);
            (float ToAngle, int ToQuadrant) = IsFlat ? (0, 0) : Arctangent((To.X - CenterX) / RadiusX, (To.Y - CenterY) / RadiusY);
            bool Precise = IsClose(MathF.Abs(ToAngle - FromAngle));
            (float X, float Y) First = GetPoint(FromAngle, Precise);
            (float X, float Y) Last = GetPoint(ToAngle, Precise);
            return new ArcSpan(new ArcPoint(First.X, First.Y, FromAngle, FromQuadrant), new ArcPoint(Last.X, Last.Y, ToAngle, ToQuadrant),
                FromQuadrant == ToQuadrant && ToAngle > FromAngle);
        }

        // NT: GrepAngleArc. The length is not negative.
        internal static ArcSpan Sweep(float Start, float Length)
        {
            const float MaxAngle = 3600;
            const int MaxTurns = 8;
            const float MaxQuarters = 4294967296f;
            float End = Start + Length;
            bool Precise = IsClose(End - Start);
            (float X, float Y) First = GetPoint(Start, Precise);
            (float X, float Y) Last = GetPoint(End, Precise);
            int FromQuadrant = GetQuadrant(First.X, First.Y);
            int ToQuadrant = GetQuadrant(Last.X, Last.Y);
            float Quarters = Length * (1 / 90f);
            int Whole = Quarters < MaxQuarters ? unchecked((int)(uint)Quarters) : 0;
            int Turns = Math.Min(Whole >> 2, MaxTurns);
            int Quarter = Whole & 3;
            if (MathF.Abs(Start) > MaxAngle)
                (Start, FromQuadrant) = Arctangent(First.X, First.Y);
            if (MathF.Abs(End) > MaxAngle)
            {
                (End, ToQuadrant) = Arctangent(Last.X, Last.Y);
                Quarter = (ToQuadrant - FromQuadrant) & 3;
                if (Quarter == 0 && Start > End)
                    Quarter = 3;
            }

            return new ArcSpan(new ArcPoint(First.X, First.Y, Start, FromQuadrant), new ArcPoint(Last.X, Last.Y, End, ToQuadrant), Quarter == 0, Quarter == 3, Turns);
        }

        private static bool IsClose(float Between) => Between != 0 && Between - 3 < 0;

        private static (float X, float Y) GetPoint(float Angle, bool Precise) => Precise ? Series(Angle) : TakeFromTable(Angle);

        private static int GetQuadrant(float X, float Y)
        {
            if (Y < 0)
                return X >= 0 ? 3 : 2;

            return X > 0 ? 0 : Y == 0 ? 2 : 1;
        }

        private static (float Angle, int Quadrant) Arctangent(float X, float Y)
        {
            bool Left = X < 0;
            bool Down = Y < 0;
            float Long = MathF.Abs(X);
            float Short = MathF.Abs(Y);
            bool Steep = Short > Long;
            if (Steep)
                (Long, Short) = (Short, Long);
            if (Long == 0)
                return (0, 0);

            float Scaled = Short * TableSteps / Long;
            int Step = (int)Scaled;
            float Angle = (ArctangentTable[Step + 1] - ArctangentTable[Step]) * (Scaled - Step) + ArctangentTable[Step];
            return (Left, Down) switch
            {
                (false, false) => (Steep ? -Angle + 90 : Angle, 0),
                (true, false) => (Steep ? Angle + 90 : 180 - Angle, 1),
                (true, true) => (Steep ? 270 - Angle : Angle + 180, 2),
                _ => (Steep ? Angle + 270 : 360 - Angle, 3),
            };
        }

        // NT: vCosSin. An angle that does not fit counts as 0.
        private static (float Cosine, float Sine) TakeFromTable(float Degrees)
        {
            float Scaled = MathF.Abs(Degrees) * StepsPerDegree;
            uint Step = Scaled < 4294967296f ? (uint)Scaled : 0;
            float Part = Scaled - MathF.Truncate(Scaled);
            uint Quarter = Step / TableSteps;
            float Sine = TakeQuarter(Quarter, (int)(Step % TableSteps), Part);
            return (TakeQuarter(Quarter + 1, (int)(Step % TableSteps), Part), Degrees < 0 ? -Sine : Sine);
        }

        private static float TakeQuarter(uint Quarter, int Step, float Part)
        {
            float High = SineTable[TableSteps - Step];
            float Value = (Quarter & 1) != 0
                ? -((High - SineTable[TableSteps - 1 - Step]) * Part) + High
                : (SineTable[Step + 1] - SineTable[Step]) * Part + SineTable[Step];
            return (Quarter & 2) != 0 ? -Value : Value;
        }

        internal static float Cos(float Degrees) => TakeFromTable(Degrees).Cosine;

        private static (float Cosine, float Sine) Series(float Degrees)
        {
            const int Terms = 13;
            float Turns = Degrees / 360;
            float Angle = (Turns - MathF.Truncate(Turns)) * 360;
            bool Down = 180 - Angle < 0;
            if (Down)
                Angle = 360 - Angle;
            bool Left = 90 - Angle < 0;
            if (Left)
                Angle = 180 - Angle;

            float Radians = PiOfNt * Angle / 180;
            float Cosine = 1;
            float Sine = Radians;
            float Power = Radians;
            float Factorial = 2;
            float Factor = 2;
            for (int Term = 2; Term < Terms; Term++)
            {
                Power *= Radians;
                float Part = (Term & 2) != 0 ? -(Power / Factorial) : Power / Factorial;
                if ((Term & 1) != 0)
                    Sine += Part;
                else
                    Cosine += Part;
                Factor += 1;
                Factorial *= Factor;
            }

            return (Left ? -Cosine : Cosine, Down ? -Sine : Sine);
        }

        private static float[] MakeTable(int Count, Func<int, double> At)
        {
            float[] Table = new float[Count];
            for (int Step = 0; Step < Count; Step++)
                Table[Step] = (float)At(Step);
            return Table;
        }
    }
}
