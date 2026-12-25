using System;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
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
        internal static (ArcPoint From, ArcPoint To) Along(in GdiClipRect Rect, in GdiPoint From, in GdiPoint To)
        {
            const float Close = 3;
            float CenterX = ((float)Rect.Left + Rect.Right) * 0.5f;
            float CenterY = ((float)Rect.Top + Rect.Bottom) * 0.5f;
            float RadiusX = ((float)Rect.Right - Rect.Left) * 0.5f;
            float RadiusY = ((float)Rect.Top - Rect.Bottom) * 0.5f;
            bool IsFlat = RadiusX == 0 || RadiusY == 0;
            (float FromAngle, int FromQuadrant) = IsFlat ? (0, 0) : Arctangent((From.X - CenterX) / RadiusX, (From.Y - CenterY) / RadiusY);
            (float ToAngle, int ToQuadrant) = IsFlat ? (0, 0) : Arctangent((To.X - CenterX) / RadiusX, (To.Y - CenterY) / RadiusY);
            float Between = MathF.Abs(ToAngle - FromAngle);
            bool Precise = Between != 0 && Between - Close < 0;
            return (Place(FromAngle, FromQuadrant, Precise), Place(ToAngle, ToQuadrant, Precise));
        }

        private static ArcPoint Place(float Angle, int Quadrant, bool Precise)
        {
            (float Cosine, float Sine) = Precise ? Series(Angle) : (Cos(Angle), Sin(Angle));
            return new ArcPoint(Cosine, Sine, Angle, Quadrant);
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

        private static float Sin(float Degrees)
        {
            float Scaled = MathF.Abs(Degrees) * StepsPerDegree;
            int Step = (int)Scaled;
            float Part = Scaled - Step;
            int Quarter = Step / TableSteps;
            Step %= TableSteps;
            float High = SineTable[TableSteps - Step];
            float Value = (Quarter & 1) != 0
                ? -((High - SineTable[TableSteps - 1 - Step]) * Part) + High
                : (SineTable[Step + 1] - SineTable[Step]) * Part + SineTable[Step];
            return Degrees < 0 != ((Quarter & 2) != 0) ? -Value : Value;
        }

        internal static float Cos(float Degrees) => Sin(Degrees + 90);

        private static (float Cosine, float Sine) Series(float Degrees)
        {
            const int Terms = 13;
            float Turns = Degrees / 360;
            float Angle = (Turns - (int)Turns) * 360;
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
