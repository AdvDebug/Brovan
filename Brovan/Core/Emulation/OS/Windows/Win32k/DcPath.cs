using System;
using System.Buffers;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal static partial class Win32kHelper
    {
        internal static void SetLogicalPosition(BinaryEmulator Instance, ulong Hdc, int X, int Y)
        {
            Instance.WinHelper.WriteDcCurrentPosition(Hdc, X, Y);
            if (GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                Dc.PositionTransform = default;
        }

        private static bool HasOpenPath(BinaryEmulator Instance, ulong Hdc)
            => GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && Dc.PathIsOpen;

        private static GdiPath GetOpenPath(Win32kDeviceContext Dc)
        {
            if (!Dc.PathIsOpen)
                return null;

            return Dc.Path = Dc.Path.TakeOwn();
        }

        internal static bool BeginPath(BinaryEmulator Instance, ulong Hdc)
        {
            if (!TryGetPathDc(Instance, Hdc, ERROR_INVALID_HANDLE, out Win32kDeviceContext Dc))
                return false;

            DropPath(Dc);
            Dc.Path = new GdiPath(GetState(Instance).PathBudget);
            Dc.PathIsOpen = true;
            return true;
        }

        internal static bool EndPath(BinaryEmulator Instance, ulong Hdc)
        {
            if (!TryGetPathDc(Instance, Hdc, ERROR_INVALID_HANDLE, out Win32kDeviceContext Dc) || !IsPathReady(Instance, Dc.PathIsOpen))
                return false;

            Dc.PathIsOpen = false;
            return true;
        }

        internal static bool AbortPath(BinaryEmulator Instance, ulong Hdc)
        {
            if (!TryGetPathDc(Instance, Hdc, ERROR_INVALID_HANDLE, out Win32kDeviceContext Dc))
                return false;

            DropPath(Dc);
            return true;
        }

        internal static bool CloseFigure(BinaryEmulator Instance, ulong Hdc)
        {
            if (!TryGetPathDc(Instance, Hdc, ERROR_INVALID_PARAMETER, out Win32kDeviceContext Dc) || !IsPathReady(Instance, Dc.PathIsOpen))
                return false;

            GetOpenPath(Dc).Close();
            return true;
        }

        private static void DropPath(Win32kDeviceContext Dc)
        {
            Dc.Path?.Release();
            Dc.Path = null;
            Dc.PathIsOpen = false;
        }

        private static bool TryGetPathDc(BinaryEmulator Instance, ulong Hdc, uint Error, out Win32kDeviceContext Dc)
        {
            if (GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Dc))
                return true;

            SetLastGdiError(Instance, Error);
            return false;
        }

        private static bool IsPathReady(BinaryEmulator Instance, bool IsReady)
        {
            if (!IsReady)
                SetLastGdiError(Instance, ERROR_CAN_NOT_COMPLETE);
            return IsReady;
        }

        // NT: DC::bInactive.
        private static bool TryGetFinishedPath(BinaryEmulator Instance, ulong Hdc, out Win32kDeviceContext Dc)
        {
            if (!TryGetPathDc(Instance, Hdc, ERROR_INVALID_PARAMETER, out Dc) || !IsPathReady(Instance, Dc.Path != null && !Dc.PathIsOpen))
                return false;
            if (!Dc.Path.IsTooLarge)
                return true;

            Utils.LogError("[-] win32k: a path with too many points is not used.");
            DropPath(Dc);
            SetLastGdiError(Instance, ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }

        // NT: the path is gone after it, also when the drawing failed.
        internal static bool DrawDcPath(BinaryEmulator Instance, ulong Hdc, bool Strokes, bool Fills)
        {
            if (!TryGetFinishedPath(Instance, Hdc, out Win32kDeviceContext Dc))
                return false;

            bool Drawn = DrawPath(Instance, Hdc, Dc.Path, Strokes, Fills);
            DropPath(Dc);
            return Drawn;
        }

        private static bool DrawPath(BinaryEmulator Instance, ulong Hdc, GdiPath Path, bool Strokes, bool Fills)
        {
            if (Path.Count == 0)
                return true;

            ShapePainter Painter = new ShapePainter(Instance, Hdc, Strokes, Fills);
            uint[] Rented = RentGuiPixels(Path.Count * 2, out bool Pooled);
            try
            {
                Span<GdiPoint> Points = MemoryMarshal.Cast<uint, GdiPoint>(Rented.AsSpan(0, Path.Count * 2));
                if (!Painter.TryTakeDevicePoints(Path.Points, Points))
                    return false;

                // NT: vCloseAllFigures comes before a fill, so the pen closes them too.
                ShapeFigures Figures = new ShapeFigures { Points = Points, Counts = Path.CountFigures(), Types = Path.Types, Closed = Fills };
                return Painter.Draw(Painter.Brush.IsNull ? null : FollowAll(Figures, Painter.NewPath()), Painter.FillsWinding, Figures);
            }
            finally
            {
                if (Pooled)
                    ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        private static RegionPath FollowAll(scoped in ShapeFigures Figures, RegionPath Inside)
        {
            int First = 0;
            foreach (uint Count in Figures.Counts)
            {
                Figures.Follow(First, (int)Count, Inside);
                Inside.Close();
                First += (int)Count;
            }

            return Inside;
        }

        private static RegionPath MakePathInside(GdiPath Path)
            => FollowAll(new ShapeFigures { Points = Path.Points, Counts = Path.CountFigures(), Types = Path.Types }, new RegionPath { PointUnit = 1 });

        internal static ulong MakeRegionOfPath(BinaryEmulator Instance, ulong Hdc)
        {
            if (!TryGetFinishedPath(Instance, Hdc, out Win32kDeviceContext Dc))
                return 0;

            ulong Region = Dc.Path.Count == 0 ? 0 : CreatePathRegion(Instance, MakePathInside(Dc.Path), Instance.WinHelper.ReadDcWindingFill(Hdc));
            DropPath(Dc);
            return Region;
        }

        internal static bool SelectClipPath(BinaryEmulator Instance, ulong Hdc, int Mode)
        {
            if (Mode is < RgnAnd or > RgnCopy)
            {
                SetLastGdiError(Instance, ERROR_INVALID_PARAMETER);
                return false;
            }

            if (!TryGetFinishedPath(Instance, Hdc, out Win32kDeviceContext Dc))
                return false;

            RegionPath Inside = Dc.Path.Count == 0 ? null : MakePathInside(Dc.Path);
            DropPath(Dc);
            if (Inside == null)
                return false;

            List<GdiClipRect> Source = GetState(Instance).RegionA;
            if (Inside.TryFill(Instance.WinHelper.ReadDcWindingFill(Hdc), Source))
                return SetDcClip(Instance, Dc, Source, Mode) != RegionError;

            Utils.LogError("[-] win32k: a clip path with too many rows or edges is not selected.");
            return false;
        }

        internal static bool FlattenPath(BinaryEmulator Instance, ulong Hdc)
        {
            if (!TryGetFinishedPath(Instance, Hdc, out Win32kDeviceContext Dc))
                return false;

            ShapeFigures Figures = new ShapeFigures { Points = Dc.Path.Points, Counts = Dc.Path.CountFigures(), Types = Dc.Path.Types };
            GdiPath Flat = new GdiPath(GetState(Instance).PathBudget);
            RegionPath Lines = new RegionPath { Trace = new List<PathSegment>(), PointUnit = 1 };
            int First = 0;
            foreach (uint Count in Figures.Counts)
            {
                Figures.Follow(First, (int)Count, Lines);
                Flat.MoveTo((Figures.Points[First].X, Figures.Points[First].Y));
                foreach (PathSegment Line in Lines.Trace)
                    Flat.LineTo(Line.To);
                First += (int)Count;
                if (Figures.ClosesAt(First - 1))
                    Flat.Close();
                Lines.Trace.Clear();
            }

            return TryReplacePath(Instance, Dc, Flat, true);
        }

        internal static bool WidenPath(BinaryEmulator Instance, ulong Hdc)
        {
            if (!TryGetFinishedPath(Instance, Hdc, out Win32kDeviceContext Dc))
                return false;

            GdiPath Widened = new GdiPath(GetState(Instance).PathBudget);
            ShapePainter Painter = new ShapePainter(Instance, Hdc, Into: Widened);
            return IsPathReady(Instance, Painter.Pen.Extended?.IsGeometric != false)
                && TryReplacePath(Instance, Dc, Widened, Painter.RecordWidened(new ShapeFigures { Points = Dc.Path.Points, Counts = Dc.Path.CountFigures(), Types = Dc.Path.Types }));
        }

        private static bool TryReplacePath(BinaryEmulator Instance, Win32kDeviceContext Dc, GdiPath Path, bool IsMade)
        {
            if (!IsMade || Path.IsTooLarge)
            {
                Path.Release();
                SetLastGdiError(Instance, ERROR_NOT_ENOUGH_MEMORY);
                return false;
            }

            DropPath(Dc);
            Dc.Path = Path;
            return true;
        }

        internal static int GetPath(BinaryEmulator Instance, ulong Hdc, ulong PointsPtr, ulong TypesPtr, int Size)
        {
            const int Failed = -1;
            const int Chunk = 1024;
            if (Size < 0)
            {
                SetLastGdiError(Instance, ERROR_INVALID_PARAMETER);
                return Failed;
            }

            if (!TryGetFinishedPath(Instance, Hdc, out Win32kDeviceContext Dc))
                return Failed;

            GdiPath Path = Dc.Path;
            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            if (!Transform.HasInverse || (Size != 0 && Size < Path.Count))
            {
                SetLastGdiError(Instance, ERROR_INVALID_PARAMETER);
                return Failed;
            }

            if (Size == 0)
                return Path.Count;

            Span<GdiPoint> Logical = stackalloc GdiPoint[Chunk];
            for (int First = 0; First < Path.Count; First += Chunk)
            {
                ReadOnlySpan<GdiPoint> Points = Path.Points.Slice(First, Math.Min(Chunk, Path.Count - First));
                for (int i = 0; i < Points.Length; i++)
                {
                    (int X, int Y) = Transform.FixToLogical(Points[i].X, Points[i].Y);
                    Logical[i] = new GdiPoint { X = X, Y = Y };
                }

                if (!Instance.WriteMemory(PointsPtr + (ulong)First * 8, MemoryMarshal.AsBytes(Logical.Slice(0, Points.Length))))
                    return Failed;
            }

            return Path.Count == 0 || Instance.WriteMemory(TypesPtr, Path.Types) ? Path.Count : Failed;
        }

        internal static bool PolyDraw(BinaryEmulator Instance, ulong Hdc, Span<GdiPoint> Points, ReadOnlySpan<byte> Types)
        {
            if (!TryGetPathDc(Instance, Hdc, ERROR_INVALID_HANDLE, out Win32kDeviceContext Dc))
                return false;
            if (Points.IsEmpty)
                return true;

            GdiPath Own = Dc.PathIsOpen ? null : new GdiPath(GetState(Instance).PathBudget);
            bool Drawn = PolyDraw(Instance, Hdc, Points, Types, Own);
            Own?.Release();
            return Drawn;
        }

        // NT: GrePolyDraw. The figures before a wrong type stay in an open path.
        private static bool PolyDraw(BinaryEmulator Instance, ulong Hdc, Span<GdiPoint> Points, ReadOnlySpan<byte> Types, GdiPath Own)
        {
            ShapePainter Painter = new ShapePainter(Instance, Hdc, Into: Own);
            (int X, int Y) End = (Points[^1].X, Points[^1].Y);
            if (!Painter.TryPlacePosition(out (long X, long Y) Position, out bool HasMoved) || !Painter.TryPlace(Points))
                return false;

            GdiPath Path = Painter.Record;
            Path.ContinueFrom(Position, HasMoved);
            for (int First = 0, Next; First < Types.Length; First = Next)
            {
                byte Type = Types[First];
                Next = First + 1;
                if (Type != GdiPath.MoveType && Type != (GdiPath.LineType | GdiPath.CloseBit))
                {
                    if (Type is not (GdiPath.LineType or GdiPath.CurveType))
                        return FailTypes();
                    while (Next < Types.Length && Types[Next] == Type)
                        Next++;
                    if (Next < Types.Length && Types[Next] == (Type | GdiPath.CloseBit))
                        Next++;
                    if (Type == GdiPath.CurveType && (Next - First) % 3 != 0)
                        return FailTypes();
                }

                Path.Append(Points[First..Next], Types[First..Next]);
            }

            if (Path.IsTooLarge || (Own != null && !DrawPath(Instance, Hdc, Own, Strokes: true, Fills: false)))
                return false;

            Painter.SetPosition((Path.Last.X, Path.Last.Y), End);
            return true;

            bool FailTypes()
            {
                SetLastGdiError(Instance, ERROR_INVALID_PARAMETER);
                return false;
            }
        }

        private static bool AddTextToPath(BinaryEmulator Instance, ulong Hdc, string Text, int[] Dx, int X, int Y, uint Options, uint Align, GdiClipRect? Rect, bool Opaque)
        {
            Win32kState State = GetState(Instance);
            if (!State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) || GetOpenPath(Dc) is not GdiPath Path)
                return false;

            GdiClipRect Box = Rect ?? default;
            if (Rect == null)
                Options &= ~(EtoOpaque | EtoClipped);
            if (Text.Length == 0)
            {
                Span<GdiPoint> Corners = stackalloc GdiPoint[]
                {
                    new GdiPoint { X = Box.Left, Y = Box.Top }, new GdiPoint { X = Box.Right, Y = Box.Top },
                    new GdiPoint { X = Box.Right, Y = Box.Bottom }, new GdiPoint { X = Box.Left, Y = Box.Bottom },
                };
                return (Options & EtoOpaque) == 0 || DrawFigures(Instance, Hdc, Corners, [4], Closed: true, Curves: false, Continues: false);
            }

            Win32kFont Selected = State.Fonts.GetValueOrDefault(Dc.SelectedFont);
            IntPtr Font = ResolveHostFont(Instance, Selected);
            if (Font == IntPtr.Zero || !Instance.WinHelper.TryGetRealizedFonts(out ITextMetricsSupport Host))
                return false;

            DcTransform Transform = GetTextTransform(Instance, Dc, Selected, out DcMapping Mapping);
            if (!TryLayOutText(Instance, Selected, Text, Transform, Mapping, Options, Align, ref Font, ref Dx, ref X, ref Y, out TextLayout Layout, out _))
                return false;

            MoveLayout(Layout, ref X, ref Y, Transform.OriginX, Transform.OriginY);
            if (Layout.Mapping == null)
                Box = ShiftRect(Box, Transform.OriginX, Transform.OriginY);
            Options &= EtoOpaque | EtoClipped | ITextMetricsSupport.EtoGlyphIndex | ITextMetricsSupport.EtoPdy;
            if (!Host.TraceText(Font, Text, Layout, X, Y, Box, Opaque, Options, MemoryBudget.GdiPathPoints, out GdiPoint[] Points, out byte[] Types))
                return false;

            Path.Append(Points, Types);
            return !Path.IsTooLarge;
        }

        internal static bool SetMiterLimit(BinaryEmulator Instance, ulong Hdc, float Limit, out float Before)
        {
            Before = 0;
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            if (Limit < 1)
            {
                SetLastGdiError(Instance, ERROR_INVALID_PARAMETER);
                return false;
            }

            Before = Dc.MiterLimit;
            Dc.MiterLimit = Limit;
            return true;
        }

        internal static bool TryGetMiterLimit(BinaryEmulator Instance, ulong Hdc, out float Limit)
        {
            Limit = 0;
            if (!TryGetPathDc(Instance, Hdc, ERROR_INVALID_PARAMETER, out Win32kDeviceContext Dc))
                return false;

            Limit = Dc.MiterLimit;
            return true;
        }
    }
}
