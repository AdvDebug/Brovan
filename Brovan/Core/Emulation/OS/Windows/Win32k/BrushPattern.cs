using System.Buffers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class BrushPattern
    {
        private const int HatchSize = 8;

        internal static readonly BrushPattern[] Hatches =
        {
            MakeHatch(static (X, Y) => Y == 3),
            MakeHatch(static (X, Y) => X == 4),
            MakeHatch(static (X, Y) => X == Y),
            MakeHatch(static (X, Y) => X + Y == HatchSize - 1),
            MakeHatch(static (X, Y) => X == 4 || Y == 3),
            MakeHatch(static (X, Y) => X == Y || X + Y == HatchSize - 1),
        };

        private readonly int Width;
        private readonly int Height;
        private readonly uint[] Pixels;

        // The pixels are 0 and another value, and the DC gives the two colours.
        internal readonly bool IsMono;
        internal readonly bool IsHatch;

        internal BrushPattern(int Width, int Height, uint[] Pixels, bool IsMono, bool IsHatch = false)
        {
            this.Width = Width;
            this.Height = Height;
            this.Pixels = Pixels;
            this.IsMono = IsMono;
            this.IsHatch = IsHatch;
        }

        private static BrushPattern MakeHatch(Func<int, int, bool> IsLine)
        {
            uint[] Pixels = new uint[HatchSize * HatchSize];
            for (int Index = 0; Index < Pixels.Length; Index++)
                Pixels[Index] = IsLine(Index % HatchSize, Index / HatchSize) ? 1u : 0u;

            return new BrushPattern(HatchSize, HatchSize, Pixels, true, true);
        }

        internal void CopyRow(long X, long Y, uint Zero, uint Other, Span<uint> Row)
        {
            ReadOnlySpan<uint> Line = Pixels.AsSpan(Wrap(Y, Height) * Width, Width);
            int Column = Wrap(X, Width);
            for (int Done = 0; Done < Row.Length; Column = 0)
            {
                int Count = Math.Min(Row.Length - Done, Width - Column);
                Line.Slice(Column, Count).CopyTo(Row.Slice(Done));
                Done += Count;
            }

            if (IsMono)
                BlitRows.SelectZero(Row, Zero, Other);
        }

        private static int Wrap(long Value, int Length)
        {
            int Rest = (int)(Value % Length);
            return Rest < 0 ? Rest + Length : Rest;
        }
    }

    internal static partial class Win32kHelper
    {
        internal const uint BrushStyleHatched = 2;
        internal const uint BrushStylePattern = 3;
        internal const uint BrushStyleDibPattern = 5;

        // NT: the styles 6 and 7 are the colour of the brush, 8 and 9 the text colour, 10 and 11 the background colour. The odd ones
        // dither where the surface has few colours.
        internal const uint FirstTextHatch = 8;
        private const uint FirstGroundHatch = 10;
        private const uint MaxHatchStyle = 11;

        private const uint SourceInvertRop = 0x00660046;
        private const int PatternBandPixels = 1 << 16;

        // Where a pattern lies on a DC, and its two colours there.
        private readonly struct PatternInk
        {
            internal readonly BrushPattern Pattern;
            private readonly uint Zero;
            private readonly uint Other;
            private readonly int OriginX;
            private readonly int OriginY;
            private readonly bool ToMonoTarget;

            internal PatternInk(BinaryEmulator Instance, Win32kDeviceContext Dc, in Win32kPenBrush Brush, bool AsMask)
            {
                Pattern = Brush.Pattern;
                Instance.WinHelper.ReadDcBrushOrigin(Dc.Handle, out OriginX, out OriginY);
                ToMonoTarget = !AsMask && TryGetDcBitmap(Instance, Dc, out Win32kBitmap Target) && IsMonoBitmap(Target);
                if (AsMask)
                {
                    Zero = 0;
                    Other = uint.MaxValue;
                    return;
                }

                Instance.WinHelper.ReadDcTextColors(Dc.Handle, out uint TextColor, out uint BackColor, out _);
                Zero = HostColor.FromColorRef(Pattern.IsHatch ? BackColor : TextColor);
                Other = Pattern.IsHatch ? GetHatchPixel(Instance, Dc, Brush.ColorRef) : HostColor.FromColorRef(BackColor);
            }

            // Device coordinates.
            internal void CopyRow(int X, int Y, Span<uint> Row)
            {
                Pattern.CopyRow((long)X - OriginX, (long)Y - OriginY, Zero, Other, Row);
                if (!ToMonoTarget)
                    return;

                foreach (ref uint Pixel in Row)
                    Pixel = ToMono(Pixel);
            }
        }

        // NT: on a surface of two colours the lines stay apart from the ground when their colours are not equal (bGetRealizedBrush).
        private static uint GetHatchPixel(BinaryEmulator Instance, Win32kDeviceContext Dc, uint ColorRef)
        {
            uint Lines = HostColor.FromColorRef(ColorRef);
            Instance.WinHelper.ReadDcTextColors(Dc.Handle, out _, out uint BackColor, out _);
            uint Ground = HostColor.FromColorRef(BackColor);
            if (Lines == Ground || !TryGetDcBitmap(Instance, Dc, out Win32kBitmap Target) || Target.BitsPerPixel != 1)
                return Lines;

            if (Target.Colors == null)
                return ToMono(Lines) == ToMono(Ground) ? ToMono(Ground) ^ MonoWhite : Lines;

            int Nearest = DibRows.NearestColor(Target.Colors, Ground);
            return DibRows.NearestColor(Target.Colors, Lines) == Nearest ? Target.Colors[1 - Nearest] : Lines;
        }

        // NT: a hatch leaves its ground alone in shapes and regions, and not in PatBlt.
        private static bool KeepsGround(BinaryEmulator Instance, ulong Hdc, in Win32kPenBrush Brush)
        {
            if (Brush.Pattern is not { IsHatch: true })
                return false;

            Instance.WinHelper.ReadDcTextColors(Hdc, out _, out _, out bool Opaque);
            return !Opaque;
        }

        private static uint GetTextHatchColor(BinaryEmulator Instance, ulong Hdc, ulong Style)
        {
            Instance.WinHelper.ReadDcTextColors(Hdc, out uint TextColor, out uint BackColor, out _);
            return Style < FirstGroundHatch ? TextColor : BackColor;
        }

        internal static ulong CreateHatchBrush(BinaryEmulator Instance, uint Style, uint ColorRef)
        {
            return TryMakeHatch(Style, ColorRef, out Win32kPenBrush Brush) ? CreatePenBrush(Instance, Brush) : 0;
        }

        private static bool TryMakeHatch(uint Style, uint ColorRef, out Win32kPenBrush Brush)
        {
            Brush = new Win32kPenBrush { Style = BrushStyleHatched, ColorRef = ColorRef, Hatch = Style };
            if (Style < BrushPattern.Hatches.Length)
                Brush.Pattern = BrushPattern.Hatches[Style];

            return Style <= MaxHatchStyle;
        }

        internal static ulong CreatePatternBrush(BinaryEmulator Instance, ulong Bitmap)
            => TryMakePattern(Instance, Bitmap, out Win32kPenBrush Brush) ? CreatePenBrush(Instance, Brush) : 0;

        private static bool TryMakePattern(BinaryEmulator Instance, ulong Bitmap, out Win32kPenBrush Brush)
        {
            if (!TryGetBitmap(Instance, Bitmap, out Win32kBitmap Source))
            {
                SetObjectError(Instance, ERROR_INVALID_HANDLE);
                Brush = default;
                return false;
            }

            return TryMakePattern(Instance, Source, BrushStylePattern, Bitmap, out Brush);
        }

        internal static bool TryMakePattern(BinaryEmulator Instance, in Win32kBitmap Source, uint Style, ulong Client, out Win32kPenBrush Brush)
        {
            Brush = new Win32kPenBrush { Style = Style, Hatch = Client };
            if (TryCopyPattern(Instance, Source, out Brush.Pattern))
                return true;

            SetObjectError(Instance, ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }

        // NT leaves LastError unchanged on x86.
        internal static void SetObjectError(BinaryEmulator Instance, uint Error)
        {
            if (Instance.WinHelper.PointerSize == 8)
                SetLastGdiError(Instance, Error);
        }

        private static bool TryCopyPattern(BinaryEmulator Instance, in Win32kBitmap Source, out BrushPattern Pattern)
        {
            Pattern = null;
            if (!CanBlitBitmap(Source) || (long)Source.Width * Source.Height > MemoryBudget.BrushPatternBytes / sizeof(uint))
            {
                Utils.LogError($"[-] win32k: no pattern brush of a bitmap with {Source.Width}x{Source.Height} pixels and {Source.BitsPerPixel} bits.");
                return false;
            }

            uint[] Pixels = new uint[Source.Width * Source.Height];
            if (!TryReadBitmapBlock(Instance, Source, 0, 0, Source.Width, Source.Height, Pixels))
                return false;

            Pattern = new BrushPattern(Source.Width, Source.Height, Pixels, IsMonoBitmap(Source));
            return true;
        }

        // What of a box the DC shows, in device coordinates.
        private static bool TryGetVisibleBox(BinaryEmulator Instance, Win32kDeviceContext Dc, in DcTransform Transform, int X, int Y, int Width, int Height,
            out GdiClipRect Box)
        {
            long Left = Math.Min((long)X, (long)X + Width) + Transform.OriginX;
            long Top = Math.Min((long)Y, (long)Y + Height) + Transform.OriginY;
            GetDcDeviceExtent(Instance, Dc, out Box);
            Box.Left = (int)Math.Clamp(Left, Box.Left, Box.Right);
            Box.Top = (int)Math.Clamp(Top, Box.Top, Box.Bottom);
            Box.Right = (int)Math.Clamp(Left + Math.Abs((long)Width), Box.Left, Box.Right);
            Box.Bottom = (int)Math.Clamp(Top + Math.Abs((long)Height), Box.Top, Box.Bottom);
            if (TryGetDcClip(Instance, Dc, out GdiClipRect[] Clip) && Clip != null)
            {
                GdiClipRect Around = new GdiClipRect { Left = Box.Right, Top = Box.Bottom, Right = Box.Left, Bottom = Box.Top };
                foreach (GdiClipRect Rect in Clip)
                {
                    Around.Left = Math.Min(Around.Left, Math.Max(Rect.Left, Box.Left));
                    Around.Top = Math.Min(Around.Top, Math.Max(Rect.Top, Box.Top));
                    Around.Right = Math.Max(Around.Right, Math.Min(Rect.Right, Box.Right));
                    Around.Bottom = Math.Max(Around.Bottom, Math.Min(Rect.Bottom, Box.Bottom));
                }

                Box = Around;
            }

            return Box.Left < Box.Right && Box.Top < Box.Bottom;
        }

        private static bool FillDcPixels(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, uint Rop, in Win32kPenBrush Brush, bool KeepsGround)
        {
            if (Brush.Pattern == null || !RopUsesPattern(Rop))
                return PatBltDcPixels(Instance, Hdc, X, Y, Width, Height, Rop, Brush.ColorRef);

            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            if (!TryGetVisibleBox(Instance, Dc, Transform, X, Y, Width, Height, out GdiClipRect Box))
                return true;

            PatternInk Ink = new PatternInk(Instance, Dc, Brush, KeepsGround);
            uint TiledRop = KeepsGround ? MakeMaskedRop(Rop) : MakeTiledRop(Rop);
            uint LinePixel = KeepsGround ? GetHatchPixel(Instance, Dc, Brush.ColorRef) : 0;
            int Columns = Box.Right - Box.Left;
            int Rows = Math.Clamp(PatternBandPixels / Columns, 1, Box.Bottom - Box.Top);
            for (int Top = Box.Top; Top < Box.Bottom; Top += Rows)
            {
                Rows = Math.Min(Rows, Box.Bottom - Top);
                uint[] Band = RentGuiPixels(Columns * Rows, out bool Pooled);
                for (int Row = 0; Row < Rows; Row++)
                    Ink.CopyRow(Box.Left, Top + Row, Band.AsSpan(Row * Columns, Columns));

                bool Taken = false;
                try
                {
                    if (!BlitPixelsToDc(Instance, Dc, Box.Left - Transform.OriginX, Top - Transform.OriginY, Columns, Rows, Band, Band, Pooled, Columns, Rows, TiledRop,
                            null, KeepsGround, LinePixel, out Taken))
                        return false;
                }
                finally
                {
                    if (!Taken && Pooled)
                        ArrayPool<uint>.Shared.Return(Band);
                }
            }

            return true;
        }

        // The rop of a fill has no source, so the tiles can be the source of a blit.
        private static uint MakeTiledRop(uint Rop)
        {
            uint Tiled = 0;
            for (int Destination = 0; Destination < 2; Destination++)
            {
                Tiled |= 0x11u * RopResult(Rop, 0, 0, Destination) << Destination;
                Tiled |= 0x11u * RopResult(Rop, 1, 0, Destination) << (2 + Destination);
            }

            return Tiled << 16 == (SrcCopyRop & 0x00FF0000) ? SrcCopyRop : Tiled << 16;
        }

        // Where the source is 0 the destination stays.
        private static uint MakeMaskedRop(uint Rop)
        {
            uint Masked = 0;
            for (int Pattern = 0; Pattern < 2; Pattern++)
            {
                for (int Destination = 0; Destination < 2; Destination++)
                {
                    Masked |= (uint)Destination << (4 * Pattern + Destination);
                    Masked |= RopResult(Rop, Pattern, 0, Destination) << (4 * Pattern + 2 + Destination);
                }
            }

            return Masked << 16;
        }

        private static uint RopResult(uint Rop, int Pattern, int Source, int Destination) => (Rop >> (16 + 4 * Pattern + 2 * Source + Destination)) & 1;

        // Each result bit is the destination, the other of it, 0 or 1. So an AND and an exclusive OR do any rop.
        private static bool BlitWithPattern(BinaryEmulator Instance, Win32kDeviceContext Dc, int X, int Y, int Width, int Height, ReadOnlySpan<uint> Source,
            int SourceWidth, int SourceHeight, uint Rop, in Win32kPenBrush Brush, bool Stored)
        {
            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            if (!TryGetVisibleBox(Instance, Dc, Transform, X, Y, Width, Height, out GdiClipRect Box))
                return true;

            bool InMemory = TryGetDcBitmap(Instance, Dc, out Win32kBitmap Target) && CanBlitBitmap(Target);
            bool Converts = InMemory && Target.IsConverted;
            bool ReadsDestination = RopUsesDestination(Rop);
            PatternInk Ink = new PatternInk(Instance, Dc, Brush, false);
            Span<uint> Memo = stackalloc uint[2 * ColorMemoSlots];
            uint Index = (Rop >> 16) & 0xFF;
            int Columns = Box.Right - Box.Left;
            int Rows = Math.Clamp(PatternBandPixels / Columns, 1, Box.Bottom - Box.Top);
            uint[] Rented = ArrayPool<uint>.Shared.Rent(2 * Columns * Rows);
            int[] RentedMap = ArrayPool<int>.Shared.Rent(Columns);
            try
            {
                Span<int> Map = RentedMap.AsSpan(0, Columns);
                BlitRows.FillColumnMap(Map, Box.Left - (X + Transform.OriginX), Width, SourceWidth);
                for (int Top = Box.Top; Top < Box.Bottom; Top += Rows)
                {
                    Rows = Math.Min(Rows, Box.Bottom - Top);
                    int Count = Columns * Rows;
                    Span<uint> Kept = Rented.AsSpan(0, Count);
                    Span<uint> Flipped = Rented.AsSpan(Count, Count);
                    for (int Row = 0; Row < Rows; Row++)
                    {
                        Span<uint> Pixels = Kept.Slice(Row * Columns, Columns);
                        Span<uint> Tiles = Flipped.Slice(Row * Columns, Columns);
                        int SourceRow = BlitRows.SampleAt(Top + Row - (Y + Transform.OriginY), Height, SourceHeight);
                        BlitRows.Gather(Source.Slice(SourceRow * SourceWidth, SourceWidth), Map, Pixels);
                        Ink.CopyRow(Box.Left, Top + Row, Tiles);
                        if (Converts)
                        {
                            if (!Stored)
                                ToStored(Target, Pixels, Pixels, Memo);
                            ToStored(Target, Tiles, Tiles, Memo);
                        }
                    }

                    for (int Pixel = 0; Pixel < Count; Pixel++)
                    {
                        uint OverZero = ApplyRop(Index, Flipped[Pixel], Kept[Pixel], 0);
                        Kept[Pixel] = OverZero ^ ApplyRop(Index, Flipped[Pixel], Kept[Pixel], uint.MaxValue);
                        Flipped[Pixel] = OverZero;
                    }

                    int Left = Box.Left - Transform.OriginX;
                    int Down = Top - Transform.OriginY;
                    bool Drawn = !ReadsDestination ? Blit(Flipped, SrcCopyRop, null)
                        : !InMemory && TryMakeMask(Kept, Flipped) ? Blit(Flipped, SrcCopyRop, PremultipliedSourceOver)
                        : Blit(Kept, SourceAndRop, null) && Blit(Flipped, SourceInvertRop, null);
                    if (!Drawn)
                        return false;

                    bool Blit(ReadOnlySpan<uint> Pixels, uint Rop, uint? Blend)
                        => BlitPixelsToDc(Instance, Dc, Left, Down, Columns, Rows, Pixels, null, false, Columns, Rows, Rop, Blend, Converts, 0, out _);
                }

                return true;
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
                ArrayPool<int>.Shared.Return(RentedMap);
            }
        }

        // A window cannot be read back. It can keep a pixel or take one.
        private static bool TryMakeMask(ReadOnlySpan<uint> Kept, Span<uint> Flipped)
        {
            const uint Colour = 0x00FFFFFF;
            for (int Pixel = 0; Pixel < Kept.Length; Pixel++)
            {
                uint Keeps = Kept[Pixel] & Colour;
                if (Keeps != 0 && (Keeps != Colour || (Flipped[Pixel] & Colour) != 0))
                    return false;
            }

            for (int Pixel = 0; Pixel < Kept.Length; Pixel++)
                Flipped[Pixel] = (Kept[Pixel] & Colour) == 0 ? Flipped[Pixel] | ~Colour : 0;

            return true;
        }

        // NT: _DrawIconEx fills a bitmap of its own, with the brush origin of the target and the colours of a new DC.
        internal static void FillIconGround(BinaryEmulator Instance, ulong Hdc, ulong Handle, int Width, Span<uint> Block)
        {
            uint Black = HostColor.FromColorRef(0);
            uint White = HostColor.FromColorRef(0xFFFFFF);
            Win32kPenBrush Brush = ResolvePenBrush(Instance, Handle, false);
            uint Color = Brush.IsTextHatch ? Brush.Hatch < FirstGroundHatch ? Black : White : HostColor.FromColorRef(Brush.ColorRef);
            if (Brush.Pattern == null)
            {
                Block.Fill(Color);
                return;
            }

            Instance.WinHelper.ReadDcBrushOrigin(Hdc, out int OriginX, out int OriginY);
            for (int Row = 0; Row * Width < Block.Length; Row++)
                Brush.Pattern.CopyRow(-(long)OriginX, Row - (long)OriginY, Brush.Pattern.IsHatch ? White : Black, Brush.Pattern.IsHatch ? Color : White, Block.Slice(Row * Width, Width));
        }

        // The caller returns the array to the shared pool. Null for a brush of one colour.
        internal static uint[] RentPatternBlock(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height)
        {
            Win32kPenBrush Brush = ResolveDcPenBrush(Instance, Hdc, Instance.WinHelper.ReadDcSelectedBrush(Hdc), false);
            if (Brush.Pattern == null || !GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return null;

            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            PatternInk Ink = new PatternInk(Instance, Dc, Brush, false);
            uint[] Block = ArrayPool<uint>.Shared.Rent(Width * Height);
            for (int Row = 0; Row < Height; Row++)
                Ink.CopyRow(X + Transform.OriginX, Y + Row + Transform.OriginY, Block.AsSpan(Row * Width, Width));

            return Block;
        }
    }
}
