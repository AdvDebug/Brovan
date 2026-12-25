using System;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT's MATRIX from the world to the device. The factors and the shift count 1/16 pixels.
    internal readonly record struct DcTransform
    {
        private const int Unit = 16;

        private readonly float M11;
        private readonly float M12;
        private readonly float M21;
        private readonly float M22;
        private readonly float ShiftX;
        private readonly float ShiftY;
        private readonly long FixX;
        private readonly long FixY;

        internal readonly bool IsShift;

        internal DcTransform(int PageX, int PageY, in WorldTransform World)
        {
            IsShift = true;
            M11 = Unit;
            M12 = 0;
            M21 = 0;
            M22 = Unit;
            ShiftX = ((float)PageX + World.Dx) * Unit;
            ShiftY = ((float)PageY + World.Dy) * Unit;
            FixX = (long)PageX * Unit + ToLong(World.Dx * Unit);
            FixY = (long)PageY * Unit + ToLong(World.Dy * Unit);
        }

        internal DcTransform(in DcMapping Mapping)
        {
            IsShift = false;
            WorldTransform Page = GetPage(Mapping);
            WorldTransform World = Mapping.World;
            M11 = World.M11 * Page.M11;
            M12 = World.M12 * Page.M22;
            M21 = World.M21 * Page.M11;
            M22 = World.M22 * Page.M22;
            ShiftX = World.Dx * Page.M11 + Page.Dx;
            ShiftY = World.Dy * Page.M22 + Page.Dy;
            FixX = ToLong(ShiftX);
            FixY = ToLong(ShiftY);
        }

        // NT: DC::vComputePageXform multiplies before it converts.
        private static WorldTransform GetPage(in DcMapping Mapping)
        {
            float ScaleX = (float)unchecked(Unit * Mapping.ViewportCx) / Mapping.WindowCx;
            float ScaleY = (float)unchecked(Unit * Mapping.ViewportCy) / Mapping.WindowCy;
            return new WorldTransform(ScaleX, 0, 0, ScaleY, (float)Unit * Mapping.ViewportX - Mapping.WindowX * ScaleX,
                (float)Unit * Mapping.ViewportY - Mapping.WindowY * ScaleY);
        }

        internal static WorldTransform GetPageToDevice(in DcMapping Mapping)
        {
            WorldTransform Page = GetPage(Mapping);
            return new WorldTransform(Page.M11 / Unit, 0, 0, Page.M22 / Unit, Page.Dx / Unit, Page.Dy / Unit);
        }

        internal bool KeepsAxes => M12 == 0 && M21 == 0;
        internal bool MirrorsX => M11 < 0;
        internal bool MirrorsY => M22 < 0;

        // The device pixel of logical 0,0.
        internal int OriginX => unchecked((int)((FixX + 8) >> 4));
        internal int OriginY => unchecked((int)((FixY + 8) >> 4));

        // How many pixels a logical unit along each axis is long.
        internal float ScaleX => MathF.Sqrt(M11 * M11 + M12 * M12) / Unit;
        internal float ScaleY => MathF.Sqrt(M21 * M21 + M22 * M22) / Unit;

        // NT: bFToL. A value that does not fit gives 0.
        private static long ToLong(float Value) => MathF.Abs(Value) < 4294967296f ? (long)MathF.Round(Value, MidpointRounding.AwayFromZero) : 0;

        internal (int X, int Y) ToFix(int X, int Y)
        {
            if (IsShift)
                return (unchecked(X * Unit + (int)FixX), unchecked(Y * Unit + (int)FixY));

            return (unchecked((int)(ToLong(X * M11 + Y * M21) + FixX)), unchecked((int)(ToLong(X * M12 + Y * M22) + FixY)));
        }

        // A distance has no shift.
        internal (long X, long Y) ToFixLength(int X, int Y) => IsShift ? ((long)X * Unit, (long)Y * Unit) : (ToLong(X * M11 + Y * M21), ToLong(X * M12 + Y * M22));

        // NT rounds a distance in pixels once, so a half goes away from 0.
        internal (long X, long Y) ToPixelLength(int X, int Y)
            => IsShift ? (X, Y) : (ToLong(X * (M11 / Unit) + Y * (M21 / Unit)), ToLong(X * (M12 / Unit) + Y * (M22 / Unit)));

        // In 1/16 pixels from the pixel of logical 0,0. False beyond Limit.
        internal bool TryToPath(int X, int Y, long Limit, bool WholePixels, out (long X, long Y) Point)
        {
            (long X, long Y) Length = ToFixLength(X, Y);
            Point = (Length.X + FixX, Length.Y + FixY);
            if (WholePixels)
                Point = ((Point.X + 8) & ~15L, (Point.Y + 8) & ~15L);
            Point = (Point.X - OriginX * (long)Unit, Point.Y - OriginY * (long)Unit);
            return Math.Abs(Point.X) <= Limit && Math.Abs(Point.Y) <= Limit;
        }

        internal (int X, int Y) ToDevice(int X, int Y)
        {
            if (IsShift)
                return (unchecked(X + OriginX), unchecked(Y + OriginY));

            (int FixedX, int FixedY) = ToFix(X, Y);
            return (((FixedX >> 3) + 1) >> 1, ((FixedY >> 3) + 1) >> 1);
        }

        // From logical 0,0.
        internal (int X, int Y) ToPixel(int X, int Y)
        {
            (int DeviceX, int DeviceY) = ToDevice(X, Y);
            return (unchecked(DeviceX - OriginX), unchecked(DeviceY - OriginY));
        }

        internal (int X, int Y) ToLogical(int X, int Y)
            => IsShift ? FixToLogical((long)X * Unit, (long)Y * Unit) : FixToLogical(unchecked(X * Unit), unchecked(Y * Unit));

        // NT rounds the scaled point and the shift each on its own.
        internal (int X, int Y) FixToLogical(long X, long Y)
        {
            if (IsShift)
                return (unchecked((int)((X + 8 - FixX) >> 4)), unchecked((int)((Y + 8 - FixY) >> 4)));

            WorldTransform Back = GetInverse();
            float DeviceX = X;
            float DeviceY = Y;
            return (unchecked((int)(ToLong(DeviceX * Back.M11 + DeviceY * Back.M21) + ToLong(Back.Dx))),
                unchecked((int)(ToLong(DeviceX * Back.M12 + DeviceY * Back.M22) + ToLong(Back.Dy))));
        }

        // NT asks for the determinant of a scale too, and one that is too small for a float is 0.
        internal bool HasInverse => IsShift || M11 * M22 - M12 * M21 != 0;

        private WorldTransform GetInverse()
        {
            if (KeepsAxes)
                return new WorldTransform(1 / M11, 0, 0, 1 / M22, 0 - ShiftX / M11, 0 - ShiftY / M22);

            float Determinant = M11 * M22 - M12 * M21;
            float Back11 = M22 / Determinant;
            float Back12 = -M12 / Determinant;
            float Back21 = -M21 / Determinant;
            float Back22 = M11 / Determinant;
            return new WorldTransform(Back11, Back12, Back21, Back22, 0 - (ShiftX * Back11 + ShiftY * Back21), 0 - (ShiftX * Back12 + ShiftY * Back22));
        }

        // NT takes a distance back in whole logical units, and without a scale it rounds down.
        internal float ToLogicalSquare((long X, long Y) Fixed)
        {
            float X, Y;
            if (IsShift)
            {
                (X, Y) = (Fixed.X >> 4, Fixed.Y >> 4);
            }
            else
            {
                WorldTransform Back = GetInverse();
                X = ToLong(Fixed.X * Back.M11 + Fixed.Y * Back.M21);
                Y = ToLong(Fixed.X * Back.M12 + Fixed.Y * Back.M22);
            }

            return X * X + Y * Y;
        }

        // NT: EFLOAT::vSqrt rounds down.
        internal float ToLogicalLength((long X, long Y) Fixed)
        {
            float Square = ToLogicalSquare(Fixed);
            float Root = MathF.Sqrt(Square);
            return (double)Root * Root > Square ? MathF.BitDecrement(Root) : Root;
        }

        internal WorldTransform WorldToDevice => new WorldTransform(M11 / Unit, M12 / Unit, M21 / Unit, M22 / Unit, ShiftX / Unit, ShiftY / Unit);

        internal WorldTransform DeviceToWorld
        {
            get
            {
                WorldTransform Back = GetInverse();
                return new WorldTransform(Back.M11 * Unit, Back.M12 * Unit, Back.M21 * Unit, Back.M22 * Unit, Back.Dx, Back.Dy);
            }
        }

        internal GdiPoint[] ToDeviceCorners(in GdiClipRect Rect)
        {
            GdiPoint At(int X, int Y, in DcTransform By)
            {
                (int DeviceX, int DeviceY) = By.ToDevice(X, Y);
                return new GdiPoint { X = DeviceX, Y = DeviceY };
            }

            return [At(Rect.Left, Rect.Top, this), At(Rect.Right, Rect.Top, this), At(Rect.Right, Rect.Bottom, this), At(Rect.Left, Rect.Bottom, this)];
        }

        // The smallest box around a logical one, with its corners in order.
        internal GdiClipRect ToDeviceBox(in GdiClipRect Rect)
        {
            (int X1, int Y1) = ToDevice(Rect.Left, Rect.Top);
            (int X2, int Y2) = ToDevice(Rect.Right, Rect.Bottom);
            GdiClipRect Box = new GdiClipRect { Left = Math.Min(X1, X2), Top = Math.Min(Y1, Y2), Right = Math.Max(X1, X2), Bottom = Math.Max(Y1, Y2) };
            if (KeepsAxes)
                return Box;

            (X1, Y1) = ToDevice(Rect.Right, Rect.Top);
            (X2, Y2) = ToDevice(Rect.Left, Rect.Bottom);
            return new GdiClipRect
            {
                Left = Math.Min(Box.Left, Math.Min(X1, X2)),
                Top = Math.Min(Box.Top, Math.Min(Y1, Y2)),
                Right = Math.Max(Box.Right, Math.Max(X1, X2)),
                Bottom = Math.Max(Box.Bottom, Math.Max(Y1, Y2)),
            };
        }

        // NT leaves the sides of a mirrored box as they fall.
        internal GdiClipRect ToLogicalBox(in GdiClipRect Rect)
        {
            (int X1, int Y1) = ToLogical(Rect.Left, Rect.Top);
            (int X2, int Y2) = ToLogical(Rect.Right, Rect.Bottom);
            if (KeepsAxes)
                return new GdiClipRect { Left = X1, Top = Y1, Right = X2, Bottom = Y2 };

            GdiClipRect Box = new GdiClipRect { Left = Math.Min(X1, X2), Top = Math.Min(Y1, Y2), Right = Math.Max(X1, X2), Bottom = Math.Max(Y1, Y2) };
            (X1, Y1) = ToLogical(Rect.Right, Rect.Top);
            (X2, Y2) = ToLogical(Rect.Left, Rect.Bottom);
            return new GdiClipRect
            {
                Left = Math.Min(Box.Left, Math.Min(X1, X2)),
                Top = Math.Min(Box.Top, Math.Min(Y1, Y2)),
                Right = Math.Max(Box.Right, Math.Max(X1, X2)),
                Bottom = Math.Max(Box.Bottom, Math.Max(Y1, Y2)),
            };
        }
    }
}
