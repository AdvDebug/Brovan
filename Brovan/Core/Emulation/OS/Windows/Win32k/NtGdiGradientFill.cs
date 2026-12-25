using System;
using System.Buffers;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGradientFill : IWinSyscall
    {
        private const uint FillHorizontal = 0;
        private const uint FillVertical = 1;
        private const uint FillTriangle = 2;
        private const int VertexSize = 16;
        private const uint MaxVertices = 0x271000;
        private const int MaxCoordinate = 1 << 27;
        private const long MaxDrawnPixels = 1L << 32;

        // What a triangle, a rectangle or one row counts besides its pixels.
        private const long StepCost = 256;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong VertexPtr = Instance.WinHelper.GetArg(1);
            uint VertexCount = (uint)Instance.WinHelper.GetArg(2);
            ulong MeshPtr = Instance.WinHelper.GetArg(3);
            uint MeshCount = (uint)Instance.WinHelper.GetArg(4);
            uint Mode = (uint)Instance.WinHelper.GetArg(5);

            uint Corners = Mode == FillTriangle ? 3U : 2U;
            if (Mode > FillTriangle || VertexPtr == 0 || MeshPtr == 0 || VertexCount == 0 || MeshCount == 0 || VertexCount > MaxVertices
                || MeshCount > (Win32kHelper.MaxGdiBufferBytes - VertexCount * VertexSize) / (Corners * sizeof(uint)))
            {
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            }

            GradientVertex[] Vertices = ArrayPool<GradientVertex>.Shared.Rent((int)VertexCount);
            uint[] Mesh = ArrayPool<uint>.Shared.Rent((int)(MeshCount * Corners));
            try
            {
                Span<GradientVertex> Points = Vertices.AsSpan(0, (int)VertexCount);
                Span<uint> Indices = Mesh.AsSpan(0, (int)(MeshCount * Corners));
                bool Drawn = Instance.ReadMemory(VertexPtr, MemoryMarshal.AsBytes(Points)) && Instance.ReadMemory(MeshPtr, MemoryMarshal.AsBytes(Indices))
                    && IsMeshValid(Points, Indices) && Draw(Instance, Hdc, Points, Indices, Mode);
                Instance.SetRawSyscallReturn(Drawn ? 1UL : 0UL);
                return NTSTATUS.STATUS_SUCCESS;
            }
            finally
            {
                ArrayPool<GradientVertex>.Shared.Return(Vertices);
                ArrayPool<uint>.Shared.Return(Mesh);
            }
        }

        private static bool IsMeshValid(ReadOnlySpan<GradientVertex> Points, ReadOnlySpan<uint> Indices)
        {
            foreach (uint Index in Indices)
            {
                if (Index >= (uint)Points.Length || !IsCoordinate(Points[(int)Index].X) || !IsCoordinate(Points[(int)Index].Y))
                    return false;
            }

            return true;
        }

        private static bool IsCoordinate(int Value) => Value >= -MaxCoordinate && Value <= MaxCoordinate;

        private static bool Draw(BinaryEmulator Instance, ulong Hdc, Span<GradientVertex> Points, ReadOnlySpan<uint> Indices, uint Mode)
        {
            int Shown = Win32kHelper.GetDcPixelBox(Instance, Hdc, out GdiClipRect Clip, out DcTransform Transform);
            if (Shown == Win32kHelper.RegionError)
                return false;
            if (Shown == Win32kHelper.RegionNull)
                return true;

            long PixelsLeft = MaxDrawnPixels;
            if (Mode != FillTriangle && !Transform.KeepsAxes)
                return DrawTurnedRects(Instance, Hdc, Transform, Points, Indices, Mode == FillVertical, Clip, ref PixelsLeft);

            if (!Transform.IsShift)
            {
                foreach (ref GradientVertex Point in Points)
                    (Point.X, Point.Y) = Transform.ToPixel(Point.X, Point.Y);

                if (!IsMeshValid(Points, Indices))
                    return false;
            }

            if (Mode != FillTriangle)
            {
                for (int i = 0; i < Indices.Length; i += 2)
                {
                    if (!DrawRect(Instance, Hdc, Points[(int)Indices[i]], Points[(int)Indices[i + 1]], Clip, Mode == FillVertical, ref PixelsLeft))
                        return false;
                }

                return true;
            }

            return DrawTriangles(Instance, Hdc, Points, Indices, Clip, ref PixelsLeft);
        }

        // NT: a turned rectangle is two triangles.
        private static bool DrawTurnedRects(BinaryEmulator Instance, ulong Hdc, in DcTransform Transform, ReadOnlySpan<GradientVertex> Points,
            ReadOnlySpan<uint> Indices, bool Vertical, in GdiClipRect Clip, ref long PixelsLeft)
        {
            Span<GradientVertex> Corners = stackalloc GradientVertex[4];
            ReadOnlySpan<uint> Halves = [0, 1, 2, 0, 2, 3];
            for (int i = 0; i < Indices.Length; i += 2)
            {
                ref readonly GradientVertex A = ref Points[(int)Indices[i]], B = ref Points[(int)Indices[i + 1]];
                (Corners[0], Corners[2]) = (A, B);
                Corners[1] = Vertical ? A : B;
                Corners[3] = Vertical ? B : A;
                (Corners[1].X, Corners[1].Y) = (B.X, A.Y);
                (Corners[3].X, Corners[3].Y) = (A.X, B.Y);
                foreach (ref GradientVertex Corner in Corners)
                    (Corner.X, Corner.Y) = Transform.ToPixel(Corner.X, Corner.Y);

                if (!IsMeshValid(Corners, Halves) || !DrawTriangles(Instance, Hdc, Corners, Halves, Clip, ref PixelsLeft))
                    return false;
            }

            return true;
        }

        private static bool DrawTriangles(BinaryEmulator Instance, ulong Hdc, ReadOnlySpan<GradientVertex> Points, ReadOnlySpan<uint> Indices,
            in GdiClipRect Clip, ref long PixelsLeft)
        {
            bool Drawn = true;
            uint[] Pixels = ArrayPool<uint>.Shared.Rent(Clip.Right - Clip.Left);
            GradientTriangle.Row[] Rows = ArrayPool<GradientTriangle.Row>.Shared.Rent(Clip.Bottom - Clip.Top);
            try
            {
                for (int i = 0; i < Indices.Length; i += 3)
                {
                    ref readonly GradientVertex A = ref Points[(int)Indices[i]], B = ref Points[(int)Indices[i + 1]], C = ref Points[(int)Indices[i + 2]];
                    if (!TryTakePixels(ref PixelsLeft, StepCost))
                        return false;
                    if (!GradientTriangle.IsInBounds(A, B, C, Clip))
                        continue;

                    // NT: bTriangleMesh returns the result of the last triangle it draws.
                    Drawn = GradientTriangle.TryCreate(A, B, C, Clip, Rows, out GradientTriangle Triangle);
                    if (Drawn && !DrawTriangle(Instance, Hdc, Triangle, Clip, Pixels, ref PixelsLeft))
                        return false;
                }
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Pixels);
                ArrayPool<GradientTriangle.Row>.Shared.Return(Rows);
            }

            return Drawn;
        }

        private static bool DrawTriangle(BinaryEmulator Instance, ulong Hdc, in GradientTriangle Triangle, in GdiClipRect Clip, uint[] Pixels, ref long PixelsLeft)
        {
            for (int Row = 0; Row < Triangle.RowCount; Row++)
            {
                if (!Triangle.TryFillRow(Row, Clip.Left, Clip.Right, Pixels, out int Left, out int Y, out int Count))
                    continue;

                if (!TryTakePixels(ref PixelsLeft, StepCost + Count)
                    || !Win32kHelper.BlitBlockToDcPixels(Instance, Hdc, Left, Y, Count, 1, Pixels.AsSpan(0, Count), Count, 1, Win32kHelper.SrcCopyRop))
                    return false;
            }

            return true;
        }

        private static bool TryTakePixels(ref long PixelsLeft, long Count)
        {
            PixelsLeft -= Count;
            if (PixelsLeft >= 0)
                return true;

            Utils.LogError($"[-] win32k: a gradient mesh that covers more than {MaxDrawnPixels} pixels is not finished.");
            return false;
        }

        // NT: bRectangleMesh. One row or column of pixels makes the rectangle.
        private static bool DrawRect(BinaryEmulator Instance, ulong Hdc, in GradientVertex A, in GradientVertex B, in GdiClipRect Clip, bool Vertical,
            ref long PixelsLeft)
        {
            bool Swapped = Vertical ? A.Y > B.Y : A.X > B.X;
            GradientVertex From = Swapped ? B : A;
            GradientVertex To = Swapped ? A : B;
            GdiClipRect Rect = Win32kHelper.OrderRect(A.X, A.Y, B.X, B.Y);
            GdiClipRect Part = Win32kHelper.Intersect(Rect, Clip);
            if (Win32kHelper.IsEmpty(Part))
                return true;
            if (!TryTakePixels(ref PixelsLeft, StepCost + (Part.Right - (long)Part.Left) * (Part.Bottom - Part.Top)))
                return false;

            int Extent = Vertical ? Rect.Bottom - Rect.Top : Rect.Right - Rect.Left;
            int Skipped = Vertical ? Part.Top - Rect.Top : Part.Left - Rect.Left;
            int Count = Vertical ? Part.Bottom - Part.Top : Part.Right - Part.Left;
            (long Red, long RedStep) = GetSteps(From.Red, To.Red, Extent, Skipped);
            (long Green, long GreenStep) = GetSteps(From.Green, To.Green, Extent, Skipped);
            (long Blue, long BlueStep) = GetSteps(From.Blue, To.Blue, Extent, Skipped);
            (long Alpha, long AlphaStep) = GetSteps(From.Alpha, To.Alpha, Extent, Skipped);

            uint[] Rented = ArrayPool<uint>.Shared.Rent(Count);
            try
            {
                Span<uint> Pixels = Rented.AsSpan(0, Count);
                foreach (ref uint Pixel in Pixels)
                {
                    Pixel = (uint)(Alpha >> 48 << 24 | Red >> 48 << 16 | Green >> 48 << 8 | Blue >> 48);
                    Red += RedStep;
                    Green += GreenStep;
                    Blue += BlueStep;
                    Alpha += AlphaStep;
                }

                return Win32kHelper.BlitBlockToDcPixels(Instance, Hdc, Part.Left, Part.Top, Part.Right - Part.Left, Part.Bottom - Part.Top, Pixels,
                    Vertical ? 1 : Count, Vertical ? Count : 1, Win32kHelper.SrcCopyRop);
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        // The color has 40 bits behind the point, and NT rounds its step down.
        private static (long Start, long Step) GetSteps(ushort From, ushort To, int Extent, int Skipped)
        {
            (long Step, long Remainder) = Math.DivRem(((long)To - From) << 40, Extent);
            if (Remainder < 0)
                Step--;

            return (((long)From << 40) + Step * Skipped, Step);
        }
    }
}
