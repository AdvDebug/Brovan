using System;
using System.Buffers;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // Straight RGBA, with the opacity of its visuals applied to the alpha.
    internal readonly record struct CompositorRectangle(float Left, float Top, float Right, float Bottom, float Red, float Green, float Blue, float Alpha);

    // The pixels are premultiplied 0xAARRGGBB rows of Width.
    internal sealed class CompositorSurfaceCopy
    {
        internal readonly uint[] Pixels;
        internal readonly int Width;
        internal readonly int Height;

        internal CompositorSurfaceCopy(int Width, int Height)
        {
            this.Width = Width;
            this.Height = Height;
            Pixels = new uint[Width * Height];
        }

        internal ulong Bytes => (ulong)Pixels.Length * 4;
    }

    internal readonly record struct CompositorFrame(uint[] Pixels, bool Pooled)
    {
        internal void Return()
        {
            if (Pooled)
                ArrayPool<uint>.Shared.Return(Pixels);
        }
    }

    // An opaque texture ignores the surface's alpha, as DWM does for a window's own flip content.
    internal readonly record struct CompositorTexture(float Left, float Top, float Right, float Bottom, CompositorSurfaceCopy Surface, int SourceLeft,
        int SourceTop, int SourceRight, int SourceBottom, float Opacity, bool Opaque = false);

    // Holds plain values and surface copies only, so a raster needs nothing that a commit can change.
    internal sealed class CompositorDisplayList
    {
        internal readonly int Width;
        internal readonly int Height;
        internal readonly List<CompositorRectangle> Rectangles = new();
        internal readonly List<CompositorTexture> Textures = new();

        internal readonly List<(bool Texture, int Index)> Order = new();

        internal CompositorDisplayList(int Width, int Height)
        {
            this.Width = Width;
            this.Height = Height;
        }

        internal void Add(in CompositorRectangle Rectangle)
        {
            Order.Add((false, Rectangles.Count));
            Rectangles.Add(Rectangle);
        }

        internal void Add(in CompositorTexture Texture)
        {
            Order.Add((true, Textures.Count));
            Textures.Add(Texture);
        }
    }

    // The renderer takes no lock and touches no guest memory, because it runs on a host task.
    internal static class CompositorRenderer
    {
        private const uint Black = 0xFF000000;

        internal static CompositorFrame Render(CompositorDisplayList List)
        {
            int Count = List.Width * List.Height;
            uint[] Pixels = Win32kHelper.RentGuiPixels(Count, out bool Pooled);
            Pixels.AsSpan(0, Count).Fill(Black);
            foreach ((bool Texture, int Index) in List.Order)
            {
                if (Texture)
                    Draw(Pixels, List.Width, List.Height, List.Textures[Index]);
                else
                    Fill(Pixels, List.Width, List.Height, List.Rectangles[Index]);
            }

            return new CompositorFrame(Pixels, Pooled);
        }

        private static void Fill(uint[] Pixels, int Width, int Height, in CompositorRectangle Rectangle)
        {
            float Alpha = Math.Clamp(Rectangle.Alpha, 0f, 1f);
            if (!(Alpha > 0f))
                return;

            int Left = Edge(Rectangle.Left, Width);
            int Right = Edge(Rectangle.Right, Width);
            int Top = Edge(Rectangle.Top, Height);
            int Bottom = Edge(Rectangle.Bottom, Height);
            if (Left >= Right || Top >= Bottom)
                return;

            uint Red = Channel(Rectangle.Red);
            uint Green = Channel(Rectangle.Green);
            uint Blue = Channel(Rectangle.Blue);
            if (Alpha >= 1f)
            {
                uint Color = Black | Red << 16 | Green << 8 | Blue;
                for (int Row = Top; Row < Bottom; Row++)
                    Pixels.AsSpan(Row * Width + Left, Right - Left).Fill(Color);

                return;
            }

            // DWM's blend of a half opaque sprite fits an alpha that drops its fraction.
            uint Weight = (uint)(Alpha * 255f);
            uint Rest = 255 - Weight;
            Vector128<ushort> Rests = Vector128.Create((ushort)Rest);
            Vector128<ushort> BlueRed = Vector128.Create(Blue * Weight | Red * Weight << 16).AsUInt16();
            Vector128<ushort> GreenOnly = Vector128.Create(Green * Weight).AsUInt16();
            Vector128<ushort> GreenLane = Vector128.Create(0xFFu).AsUInt16();
            for (int Row = Top; Row < Bottom; Row++)
            {
                Span<uint> Line = Pixels.AsSpan(Row * Width + Left, Right - Left);
                int Index = 0;
                if (Vector128.IsHardwareAccelerated)
                {
                    ref uint To = ref MemoryMarshal.GetReference(Line);
                    for (; Index <= Line.Length - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                    {
                        Vector128<uint> Under = Vector128.LoadUnsafe(ref To, (nuint)Index);
                        Vector128<ushort> Low = Div255(BlueRed + LowChannels(Under) * Rests);
                        Vector128<ushort> High = Div255(GreenOnly + (HighChannels(Under) & GreenLane) * Rests);
                        ((Low | High << 8).AsUInt32() | Vector128.Create(Black)).StoreUnsafe(ref To, (nuint)Index);
                    }
                }

                for (; Index < Line.Length; Index++)
                {
                    uint Pixel = Line[Index];
                    uint R = (Red * Weight + (Pixel >> 16 & 0xFF) * Rest + 127) / 255;
                    uint G = (Green * Weight + (Pixel >> 8 & 0xFF) * Rest + 127) / 255;
                    uint B = (Blue * Weight + (Pixel & 0xFF) * Rest + 127) / 255;
                    Line[Index] = Black | R << 16 | G << 8 | B;
                }
            }
        }

        // DWM samples bilinearly from texel centers, so a surface drawn at its own size on whole pixels copies texel for texel.
        private static void Draw(uint[] Pixels, int Width, int Height, in CompositorTexture Texture)
        {
            float Opacity = Math.Clamp(Texture.Opacity, 0f, 1f);
            CompositorSurfaceCopy Surface = Texture.Surface;
            int SourceLeft = Math.Clamp(Texture.SourceLeft, 0, Surface.Width);
            int SourceRight = Math.Clamp(Texture.SourceRight, 0, Surface.Width);
            int SourceTop = Math.Clamp(Texture.SourceTop, 0, Surface.Height);
            int SourceBottom = Math.Clamp(Texture.SourceBottom, 0, Surface.Height);
            float DestinationWidth = Texture.Right - Texture.Left;
            float DestinationHeight = Texture.Bottom - Texture.Top;
            if (!(Opacity > 0f) || SourceLeft >= SourceRight || SourceTop >= SourceBottom || !(DestinationWidth > 0f) || !(DestinationHeight > 0f))
                return;

            int Left = Edge(Texture.Left, Width);
            int Right = Edge(Texture.Right, Width);
            int Top = Edge(Texture.Top, Height);
            int Bottom = Edge(Texture.Bottom, Height);
            int Columns = Right - Left;
            if (Columns <= 0 || Top >= Bottom)
                return;

            float ScaleX = (SourceRight - SourceLeft) / DestinationWidth;
            float ScaleY = (SourceBottom - SourceTop) / DestinationHeight;
            uint Weight = (uint)(Opacity * 255f);
            bool Opaque = Texture.Opaque;
            TexelPair[] Samples = ArrayPool<TexelPair>.Shared.Rent(Columns);
            ulong[] Sums = null;
            uint[] Sampled = null;
            int FirstHeld = -1;
            int SecondHeld = -1;
            try
            {
                bool Run = true;
                for (int Index = 0; Index < Columns; Index++)
                {
                    TexelPair X = Sample(SourceLeft + (Left + Index + 0.5f - Texture.Left) * ScaleX - 0.5f, SourceLeft, SourceRight);
                    Samples[Index] = X;
                    Run &= X.Weight == 0 && X.Near == Samples[0].Near + Index;
                }

                for (int Row = Top; Row < Bottom; Row++)
                {
                    TexelPair Y = Sample(SourceTop + (Row + 0.5f - Texture.Top) * ScaleY - 0.5f, SourceTop, SourceBottom);
                    Span<uint> Line = Pixels.AsSpan(Row * Width + Left, Columns);
                    ReadOnlySpan<uint> Upper = Surface.Pixels.AsSpan(Y.Near * Surface.Width, Surface.Width);
                    if (Run && Y.Weight == 0)
                    {
                        ReadOnlySpan<uint> Texels = Upper.Slice(Samples[0].Near, Columns);
                        if (Opaque)
                        {
                            BlitRows.CopyAsOpaque(Texels, Line);
                        }
                        else
                        {
                            OverRow(Texels, Line, Weight);
                        }

                        continue;
                    }

                    Sums ??= ArrayPool<ulong>.Shared.Rent(Columns * 2);
                    Sampled ??= ArrayPool<uint>.Shared.Rent(Columns);
                    ReadOnlySpan<TexelPair> Across = Samples.AsSpan(0, Columns);
                    int Near = HeldRow(Surface, Across, Sums, ref FirstHeld, ref SecondHeld, Y.Near, Y.Far);
                    int Far = Y.Weight == 0 ? Near : HeldRow(Surface, Across, Sums, ref FirstHeld, ref SecondHeld, Y.Far, Y.Near);
                    Span<uint> Mixed = Opaque ? Line : Sampled.AsSpan(0, Columns);
                    WeighRows(Sums.AsSpan(Near * Columns, Columns), Sums.AsSpan(Far * Columns, Columns), Y.Weight, Mixed);
                    if (Opaque)
                    {
                        BlitRows.CopyAsOpaque(Mixed, Line);
                    }
                    else
                    {
                        OverRow(Mixed, Line, Weight);
                    }
                }
            }
            finally
            {
                ArrayPool<TexelPair>.Shared.Return(Samples);
                if (Sums != null)
                    ArrayPool<ulong>.Shared.Return(Sums);
                if (Sampled != null)
                    ArrayPool<uint>.Shared.Return(Sampled);
            }
        }

        private readonly record struct TexelPair(int Near, int Far, int Weight);

        private static TexelPair Sample(float Position, int First, int End)
        {
            float Floor = MathF.Floor(Position);
            return new TexelPair(Math.Clamp((int)Floor, First, End - 1), Math.Clamp((int)Floor + 1, First, End - 1),
                Math.Clamp((int)((Position - Floor) * 256f + 0.5f), 0, 256));
        }

        private static int HeldRow(CompositorSurfaceCopy Surface, ReadOnlySpan<TexelPair> Across, ulong[] Sums, ref int FirstHeld, ref int SecondHeld,
            int SourceRow, int Keep)
        {
            if (FirstHeld == SourceRow)
                return 0;

            if (SecondHeld == SourceRow)
                return 1;

            int Half = FirstHeld == Keep ? 1 : 0;
            SampleRow(Surface.Pixels.AsSpan(SourceRow * Surface.Width, Surface.Width), Across, Sums.AsSpan(Half * Across.Length, Across.Length));
            if (Half == 0)
                FirstHeld = SourceRow;
            else
                SecondHeld = SourceRow;

            return Half;
        }

        private static void SampleRow(ReadOnlySpan<uint> Texels, ReadOnlySpan<TexelPair> Across, Span<ulong> Sums)
        {
            for (int Index = 0; Index < Sums.Length; Index++)
            {
                TexelPair X = Across[Index];
                Sums[Index] = Spread(Texels[X.Near]) * (ulong)(256 - X.Weight) + Spread(Texels[X.Far]) * (ulong)X.Weight;
            }
        }

        private static ulong Spread(uint Value)
        {
            ulong Wide = (Value | (ulong)Value << 16) & 0x0000FFFF0000FFFF;
            return (Wide | Wide << 8) & 0x00FF00FF00FF00FF;
        }

        // Weighs a sampled row against the one below it and rounds each channel to a byte.
        private static void WeighRows(ReadOnlySpan<ulong> Upper, ReadOnlySpan<ulong> Lower, int Weight, Span<uint> Texels)
        {
            const ulong Pair = 0x0000FFFF0000FFFF;
            const ulong Bytes = 0x000000FF000000FF;
            const ulong Round = 0x0000800000008000;

            uint Near = (uint)(256 - Weight);
            uint Far = (uint)Weight;
            int Count = Texels.Length;
            ref ulong Up = ref MemoryMarshal.GetReference(Upper.Slice(0, Count));
            ref ulong Down = ref MemoryMarshal.GetReference(Lower.Slice(0, Count));
            ref uint To = ref MemoryMarshal.GetReference(Texels);
            int Index = 0;

            if (Vector128.IsHardwareAccelerated && BitConverter.IsLittleEndian)
            {
                Vector128<uint> NearWeight = Vector128.Create(Near);
                Vector128<uint> FarWeight = Vector128.Create(Far);
                Vector128<uint> Half = Vector128.Create(32768u);
                for (; Index <= Count - 2; Index += 2)
                {
                    (Vector128<uint> UpLow, Vector128<uint> UpHigh) = Vector128.Widen(Vector128.LoadUnsafe(ref Up, (nuint)Index).AsUInt16());
                    (Vector128<uint> DownLow, Vector128<uint> DownHigh) = Vector128.Widen(Vector128.LoadUnsafe(ref Down, (nuint)Index).AsUInt16());
                    Vector128<uint> Low = (UpLow * NearWeight + DownLow * FarWeight + Half) >>> 16;
                    Vector128<uint> High = (UpHigh * NearWeight + DownHigh * FarWeight + Half) >>> 16;
                    Vector128<ushort> Words = Vector128.Narrow(Low, High);
                    Unsafe.WriteUnaligned(ref Unsafe.As<uint, byte>(ref Unsafe.Add(ref To, Index)), Vector128.Narrow(Words, Words).AsUInt64().ToScalar());
                }
            }

            for (; Index < Count; Index++)
            {
                ulong Above = Unsafe.Add(ref Up, Index);
                ulong Below = Unsafe.Add(ref Down, Index);
                ulong BlueRed = ((Above & Pair) * Near + (Below & Pair) * Far + Round) >> 16 & Bytes;
                ulong GreenAlpha = ((Above >> 16 & Pair) * Near + (Below >> 16 & Pair) * Far + Round) >> 16 & Bytes;
                Unsafe.Add(ref To, Index) = (uint)BlueRed | (uint)(BlueRed >> 16) | (uint)GreenAlpha << 8 | (uint)(GreenAlpha >> 8);
            }
        }

        private static void OverRow(ReadOnlySpan<uint> Texels, Span<uint> Line, uint Weight)
        {
            int Index = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                ref uint From = ref MemoryMarshal.GetReference(Texels);
                ref uint To = ref MemoryMarshal.GetReference(Line);
                Vector128<ushort> Weights = Vector128.Create((ushort)Weight);
                Vector128<ushort> Full = Vector128.Create((ushort)255);
                Vector128<uint> Opaque = Vector128.Create(Black);
                for (; Index <= Line.Length - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                {
                    Vector128<uint> Texel = Vector128.LoadUnsafe(ref From, (nuint)Index);
                    Vector128<uint> Under = Vector128.LoadUnsafe(ref To, (nuint)Index);
                    if (Weight == 255 && Vector128.GreaterThanOrEqualAll(Texel, Opaque))
                    {
                        Texel.StoreUnsafe(ref To, (nuint)Index);
                        continue;
                    }

                    Vector128<ushort> Low = LowChannels(Texel);
                    Vector128<ushort> High = HighChannels(Texel);
                    if (Weight != 255)
                    {
                        Low = Div255(Low * Weights);
                        High = Div255(High * Weights);
                    }

                    Vector128<uint> Alpha = High.AsUInt32() >>> 16;
                    Vector128<ushort> Rest = Full - (Alpha | Alpha << 16).AsUInt16();
                    Low = Vector128.Min(Low + Div255(LowChannels(Under) * Rest), Full);
                    High = Vector128.Min(High + Div255(HighChannels(Under) * Rest), Full);
                    ((Low | High << 8).AsUInt32() | Opaque).StoreUnsafe(ref To, (nuint)Index);
                }
            }

            for (; Index < Line.Length; Index++)
                Line[Index] = Over(Texels[Index], Line[Index], Weight);
        }

        private static Vector128<ushort> LowChannels(Vector128<uint> Pixels) => Pixels.AsUInt16() & Vector128.Create((ushort)0xFF);

        private static Vector128<ushort> HighChannels(Vector128<uint> Pixels) => (Pixels >>> 8).AsUInt16() & Vector128.Create((ushort)0xFF);

        // (Value + 127) / 255 for a value up to 255 * 255.
        private static Vector128<ushort> Div255(Vector128<ushort> Value)
        {
            Vector128<ushort> Rounded = Value + Vector128.Create((ushort)127);
            return (Rounded + Vector128<ushort>.One + (Rounded >>> 8)) >>> 8;
        }

        private static uint Over(uint Texel, uint Pixel, uint Weight)
        {
            if (Texel >= Black && Weight == 255)
                return Texel;

            if (Texel == 0)
                return Black | Pixel;

            uint Alpha = ((Texel >> 24) * Weight + 127) / 255;
            uint Rest = 255 - Alpha;
            uint R = Math.Min(((Texel >> 16 & 0xFF) * Weight + 127) / 255 + ((Pixel >> 16 & 0xFF) * Rest + 127) / 255, 255);
            uint G = Math.Min(((Texel >> 8 & 0xFF) * Weight + 127) / 255 + ((Pixel >> 8 & 0xFF) * Rest + 127) / 255, 255);
            uint B = Math.Min(((Texel & 0xFF) * Weight + 127) / 255 + ((Pixel & 0xFF) * Rest + 127) / 255, 255);
            return Black | R << 16 | G << 8 | B;
        }

        private static int Edge(float Value, int Limit) => float.IsNaN(Value) ? 0 : (int)Math.Clamp(MathF.Round(Value), 0f, Limit);

        private static uint Channel(float Value) => float.IsNaN(Value) ? 0 : (uint)MathF.Round(Math.Clamp(Value, 0f, 1f) * 255f);
    }
}
