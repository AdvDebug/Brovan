using System.Buffers;
using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiPolyPolyDraw : IWinSyscall
    {
        private const uint PolygonType = 1;
        private const uint PolylineType = 2;
        private const uint PolyBezierType = 3;
        private const uint PolylineToType = 4;
        private const uint PolyBezierToType = 5;
        private const uint RegionType = 6;
        private const uint AlternateFill = 1;
        private const uint WindingFill = 2;
        private const int PointSize = 8;
        private const uint MaxFigures = Win32kHelper.MaxGdiBufferBytes / sizeof(uint);
        private const ulong MaxPoints = Win32kHelper.MaxGdiBufferBytes / PointSize;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong PointsPtr = Instance.WinHelper.GetArg(1);
            ulong CountsPtr = Instance.WinHelper.GetArg(2);
            uint FigureCount = (uint)Instance.WinHelper.GetArg(3);
            uint DrawType = (uint)Instance.WinHelper.GetArg(4);

            ulong Hwnd = DrawType == RegionType ? 0 : Instance.WinHelper.GetHwndFromDc(Hdc);
            if (DrawType < PolygonType || DrawType > RegionType || PointsPtr == 0 || CountsPtr == 0 || FigureCount == 0)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (FigureCount > MaxFigures)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            uint[] Rented = Win32kHelper.RentGuiPixels((int)FigureCount, out bool Pooled);
            try
            {
                Span<uint> Counts = Rented.AsSpan(0, (int)FigureCount);
                ulong Result = Instance.ReadMemory(CountsPtr, MemoryMarshal.AsBytes(Counts)) ? Draw(Instance, Hdc, Hwnd, DrawType, PointsPtr, Counts) : 0;
                Instance.SetRawSyscallReturn(Result);
                return NTSTATUS.STATUS_SUCCESS;
            }
            finally
            {
                if (Pooled)
                    ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        private static ulong Draw(BinaryEmulator Instance, ulong Hdc, ulong Hwnd, uint DrawType, ulong PointsPtr, ReadOnlySpan<uint> Counts)
        {
            ulong TotalPoints = 0;
            foreach (uint Count in Counts)
                TotalPoints += Count;

            if (TotalPoints > MaxPoints || !Instance.IsAccessible(PointsPtr, TotalPoints * PointSize, false))
                return 0;

            // A region has no DC. The first argument is its fill mode.
            if (DrawType == RegionType)
                return CreateRegion(Instance, (uint)Hdc, PointsPtr, Counts, TotalPoints);

            // NT draws one figure of these, and no more.
            if (DrawType >= PolyBezierType && Counts.Length != 1)
                return 0;

            foreach (uint Count in Counts)
            {
                bool Fits = DrawType switch
                {
                    PolyBezierType => Count % 3 == 1 && Count > 1,
                    PolylineToType => true,
                    PolyBezierToType => Count % 3 == 0,
                    _ => Count > 1,
                };
                if (!Fits)
                {
                    Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                    return 0;
                }
            }

            if (DrawType > PolylineType || !Win32kHelper.HostDrawsShapes(Instance, Hdc))
                return DrawFigures(Instance, Hdc, DrawType, PointsPtr, Counts, (int)TotalPoints) ? 1UL : 0UL;

            Win32kPenBrush Pen = Win32kHelper.ResolveDcPenBrush(Instance, Hdc, Instance.WinHelper.ReadDcSelectedPen(Hdc), true);
            Win32kPenBrush Brush = DrawType == PolygonType
                ? Win32kHelper.ResolveDcPenBrush(Instance, Hdc, Instance.WinHelper.ReadDcSelectedBrush(Hdc), false)
                : default;

            GdiPrimitiveKind Kind = DrawType == PolygonType ? GdiPrimitiveKind.Polygon : GdiPrimitiveKind.Polyline;

            ulong PointOffset = 0;
            foreach (uint PointCount in Counts)
            {
                ulong FigureBytes = (ulong)PointCount * PointSize;

                GdiPoint[] Points = new GdiPoint[PointCount];
                if (!Instance.ReadMemory(PointsPtr + PointOffset, MemoryMarshal.AsBytes(Points.AsSpan())))
                    break;

                Instance.WinHelper.EnqueueGdiPoly(Hwnd, Hdc, Kind, Points, Pen.ColorRef, Pen.PenWidth, Brush.ColorRef,
                    HasPen: !Pen.IsNull, HasBrush: DrawType == PolygonType && !Brush.IsNull);

                PointOffset += FigureBytes;
            }

            return 1;
        }

        private static bool DrawFigures(BinaryEmulator Instance, ulong Hdc, uint DrawType, ulong PointsPtr, ReadOnlySpan<uint> Counts, int Total)
        {
            bool FromPosition = DrawType is PolylineToType or PolyBezierToType;
            uint[] Rented = Win32kHelper.RentGuiPixels((Total + 1) * 2, out bool Pooled);
            try
            {
                Span<GdiPoint> Points = MemoryMarshal.Cast<uint, GdiPoint>(Rented.AsSpan(0, (Total + 1) * 2));
                if (!Instance.ReadMemory(PointsPtr, MemoryMarshal.AsBytes(Points.Slice(1))))
                    return false;

                if (!FromPosition)
                {
                    Points = Points.Slice(1);
                }
                else
                {
                    Instance.WinHelper.ReadDcCurrentPosition(Hdc, out int X, out int Y);
                    Points[0] = new GdiPoint { X = X, Y = Y };
                }

                GdiPoint End = Points[^1];
                if (!Win32kHelper.DrawFigures(Instance, Hdc, Points, FromPosition ? [(uint)Points.Length] : Counts, DrawType == PolygonType,
                    DrawType is PolyBezierType or PolyBezierToType, FromPosition))
                    return false;

                if (FromPosition)
                    Instance.WinHelper.WriteDcCurrentPosition(Hdc, End.X, End.Y);
                return true;
            }
            finally
            {
                if (Pooled)
                    ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        private static ulong CreateRegion(BinaryEmulator Instance, uint FillMode, ulong PointsPtr, ReadOnlySpan<uint> Counts, ulong TotalPoints)
        {
            if (FillMode != AlternateFill && FillMode != WindingFill)
                return 0;

            if (TotalPoints > RegionPath.MaxPoints)
            {
                Utils.LogError($"[-] win32k: a region of {TotalPoints} points is not made.");
                return 0;
            }

            RegionPath Path = new RegionPath();
            foreach (uint PointCount in Counts)
            {
                if (PointCount < 2)
                {
                    Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                    return 0;
                }

                Span<GdiPoint> Points = MemoryMarshal.Cast<byte, GdiPoint>(Instance.WinHelper.Shared.GetSpan((ulong)PointCount * PointSize)).Slice(0, (int)PointCount);
                if (!Instance.ReadMemory(PointsPtr, MemoryMarshal.AsBytes(Points)))
                    return 0;

                Path.AddFigure(Points);
                PointsPtr += (ulong)PointCount * PointSize;
            }

            return Win32kHelper.CreatePathRegion(Instance, Path, FillMode == WindingFill);
        }
    }
}
