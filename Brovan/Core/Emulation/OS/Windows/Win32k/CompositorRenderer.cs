using System;
using System.Buffers;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // Straight RGBA, with the opacity of its visuals applied to the alpha. A negative scale puts the right edge left of the left one.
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
            ClearUncovered(Pixels, List);
            foreach ((bool Texture, int Index) in List.Order)
            {
                if (Texture)
                    Draw(Pixels, List.Width, List.Height, List.Textures[Index]);
                else
                    Fill(Pixels, List.Width, List.Height, List.Rectangles[Index]);
            }

            return new CompositorFrame(Pixels, Pooled);
        }

        private static void ClearUncovered(uint[] Pixels, CompositorDisplayList List)
        {
            int Width = List.Width;
            int Height = List.Height;
            int Left = 0;
            int Top = 0;
            int Right = 0;
            int Bottom = 0;
            bool Covered = false;
            if (List.Order.Count != 0)
            {
                (bool Texture, int Index) = List.Order[0];
                if (Texture)
                    Covered = List.Textures[Index].Opaque && TryGetExtent(List.Textures[Index], Width, Height, out Left, out Top, out Right, out Bottom);
                else
                    Covered = Math.Clamp(List.Rectangles[Index].Alpha, 0f, 1f) >= 1f &&
                              TryGetExtent(List.Rectangles[Index], Width, Height, out Left, out Top, out Right, out Bottom);
            }

            if (!Covered)
            {
                Pixels.AsSpan(0, Width * Height).Fill(Black);
                return;
            }

            Pixels.AsSpan(0, Top * Width).Fill(Black);
            if (Left > 0 || Right < Width)
            {
                for (int Row = Top; Row < Bottom; Row++)
                {
                    Pixels.AsSpan(Row * Width, Left).Fill(Black);
                    Pixels.AsSpan(Row * Width + Right, Width - Right).Fill(Black);
                }
            }

            Pixels.AsSpan(Bottom * Width, (Height - Bottom) * Width).Fill(Black);
        }

        private static bool TryGetExtent(in CompositorRectangle Rectangle, int Width, int Height, out int Left, out int Top, out int Right, out int Bottom)
        {
            Left = Edge(Math.Min(Rectangle.Left, Rectangle.Right), Width);
            Right = Edge(Math.Max(Rectangle.Left, Rectangle.Right), Width);
            Top = Edge(Math.Min(Rectangle.Top, Rectangle.Bottom), Height);
            Bottom = Edge(Math.Max(Rectangle.Top, Rectangle.Bottom), Height);
            return Math.Clamp(Rectangle.Alpha, 0f, 1f) > 0f && Left < Right && Top < Bottom;
        }

        private static bool TryGetExtent(in CompositorTexture Texture, int Width, int Height, out int Left, out int Top, out int Right, out int Bottom)
        {
            CompositorSurfaceCopy Surface = Texture.Surface;
            Left = Edge(Math.Min(Texture.Left, Texture.Right), Width);
            Right = Edge(Math.Max(Texture.Left, Texture.Right), Width);
            Top = Edge(Math.Min(Texture.Top, Texture.Bottom), Height);
            Bottom = Edge(Math.Max(Texture.Top, Texture.Bottom), Height);
            return Math.Clamp(Texture.Opacity, 0f, 1f) > 0f &&
                   Math.Clamp(Texture.SourceLeft, 0, Surface.Width) < Math.Clamp(Texture.SourceRight, 0, Surface.Width) &&
                   Math.Clamp(Texture.SourceTop, 0, Surface.Height) < Math.Clamp(Texture.SourceBottom, 0, Surface.Height) &&
                   Left < Right && Top < Bottom;
        }

        private static void Fill(uint[] Pixels, int Width, int Height, in CompositorRectangle Rectangle)
        {
            if (!TryGetExtent(Rectangle, Width, Height, out int Left, out int Top, out int Right, out int Bottom))
                return;

            float Alpha = Math.Clamp(Rectangle.Alpha, 0f, 1f);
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
                    for (; Index <= Line.Length - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                    {
                        Vector128<uint> Under = Vector128.Create(Line.Slice(Index));
                        Vector128<ushort> Low = HostColor.Div255(BlueRed + HostColor.LowBytes(Under) * Rests);
                        Vector128<ushort> High = HostColor.Div255(GreenOnly + (HostColor.HighBytes(Under) & GreenLane) * Rests);
                        ((Low | High << 8).AsUInt32() | Vector128.Create(Black)).CopyTo(Line.Slice(Index));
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
            if (!TryGetExtent(Texture, Width, Height, out int Left, out int Top, out int Right, out int Bottom))
                return;

            int Columns = Right - Left;
            float ScaleX = (SourceRight - SourceLeft) / DestinationWidth;
            float ScaleY = (SourceBottom - SourceTop) / DestinationHeight;
            uint Weight = (uint)(Opacity * 255f);
            bool Opaque = Texture.Opaque;
            TexelPair[] Samples = ArrayPool<TexelPair>.Shared.Rent(Columns);
            ulong[] Sums = null;
            uint[] Sampled = null;
            bool SumsPooled = false;
            bool SampledPooled = false;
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

                    if (Sums == null)
                    {
                        SumsPooled = (ulong)Columns * 2 * sizeof(ulong) <= MemoryBudget.PooledIoBytes;
                        Sums = SumsPooled ? ArrayPool<ulong>.Shared.Rent(Columns * 2) : new ulong[Columns * 2];
                    }

                    if (!Opaque)
                        Sampled ??= Win32kHelper.RentGuiPixels(Columns, out SampledPooled);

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
                if (Sums != null && SumsPooled)
                    ArrayPool<ulong>.Shared.Return(Sums);
                if (Sampled != null && SampledPooled)
                    ArrayPool<uint>.Shared.Return(Sampled);
            }
        }

        internal readonly record struct TexelPair(int Near, int Far, int Weight);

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

        internal static void SampleRow(ReadOnlySpan<uint> Texels, ReadOnlySpan<TexelPair> Across, Span<ulong> Sums)
        {
            int Index = 0;
            if (Vector128.IsHardwareAccelerated && BitConverter.IsLittleEndian)
            {
                for (; Index < Sums.Length; Index++)
                {
                    TexelPair X = Across[Index];
                    Vector128<ushort> Near = Vector128.WidenLower(Vector128.CreateScalar(Texels[X.Near]).AsByte());
                    Vector128<ushort> Far = Vector128.WidenLower(Vector128.CreateScalar(Texels[X.Far]).AsByte());
                    Sums[Index] = (Near * Vector128.Create((ushort)(256 - X.Weight)) + Far * Vector128.Create((ushort)X.Weight)).AsUInt64().ToScalar();
                }
            }

            for (; Index < Sums.Length; Index++)
            {
                TexelPair X = Across[Index];
                Sums[Index] = Spread(Texels[X.Near]) * (ulong)(256 - X.Weight) + Spread(Texels[X.Far]) * (ulong)X.Weight;
            }
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static ulong Spread(uint Value)
        {
            ulong Wide = (Value | (ulong)Value << 16) & 0x0000FFFF0000FFFF;
            return (Wide | Wide << 8) & 0x00FF00FF00FF00FF;
        }

        internal static void WeighRows(ReadOnlySpan<ulong> Upper, ReadOnlySpan<ulong> Lower, int Weight, Span<uint> Texels)
        {
            const ulong Pair = 0x0000FFFF0000FFFF;
            const ulong Bytes = 0x000000FF000000FF;
            const ulong Round = 0x0000800000008000;

            uint Near = (uint)(256 - Weight);
            uint Far = (uint)Weight;
            int Count = Texels.Length;
            Upper = Upper.Slice(0, Count);
            Lower = Lower.Slice(0, Count);
            int Index = 0;

            if (Vector128.IsHardwareAccelerated && BitConverter.IsLittleEndian)
            {
                // (256 * High + Low + 32768) >> 16 is (High + (Low >> 8) + 128) >> 8.
                Vector128<ushort> NearWeight = Vector128.Create((ushort)Near);
                Vector128<ushort> FarWeight = Vector128.Create((ushort)Far);
                Vector128<ushort> LowByte = Vector128.Create((ushort)0xFF);
                Vector128<ushort> Half = Vector128.Create((ushort)128);
                for (; Index <= Count - 2; Index += 2)
                {
                    Vector128<ushort> Above = Vector128.Create(Upper.Slice(Index)).AsUInt16();
                    Vector128<ushort> Below = Vector128.Create(Lower.Slice(Index)).AsUInt16();
                    Vector128<ushort> High = (Above >>> 8) * NearWeight + (Below >>> 8) * FarWeight;
                    Vector128<ushort> Low = (Above & LowByte) * NearWeight + (Below & LowByte) * FarWeight;
                    Vector128<ushort> Words = (High + (Low >>> 8) + Half) >>> 8;
                    MemoryMarshal.Write(MemoryMarshal.AsBytes(Texels.Slice(Index, 2)), Vector128.Narrow(Words, Words).AsUInt64().ToScalar());
                }
            }

            for (; Index < Count; Index++)
            {
                ulong Above = Upper[Index];
                ulong Below = Lower[Index];
                ulong BlueRed = ((Above & Pair) * Near + (Below & Pair) * Far + Round) >> 16 & Bytes;
                ulong GreenAlpha = ((Above >> 16 & Pair) * Near + (Below >> 16 & Pair) * Far + Round) >> 16 & Bytes;
                Texels[Index] = (uint)BlueRed | (uint)(BlueRed >> 16) | (uint)GreenAlpha << 8 | (uint)(GreenAlpha >> 8);
            }
        }

        private static void OverRow(ReadOnlySpan<uint> Texels, Span<uint> Line, uint Weight)
        {
            int Index = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<ushort> Weights = Vector128.Create((ushort)Weight);
                Vector128<ushort> Full = Vector128.Create((ushort)255);
                Vector128<uint> Opaque = Vector128.Create(Black);
                for (; Index <= Line.Length - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                {
                    Vector128<uint> Texel = Vector128.Create(Texels.Slice(Index));
                    Vector128<uint> Under = Vector128.Create(Line.Slice(Index));
                    if (Weight == 255 && Vector128.GreaterThanOrEqualAll(Texel, Opaque))
                    {
                        Texel.CopyTo(Line.Slice(Index));
                        continue;
                    }

                    Vector128<ushort> Low = HostColor.LowBytes(Texel);
                    Vector128<ushort> High = HostColor.HighBytes(Texel);
                    if (Weight != 255)
                    {
                        Low = HostColor.Div255(Low * Weights);
                        High = HostColor.Div255(High * Weights);
                    }

                    Vector128<uint> Alpha = High.AsUInt32() >>> 16;
                    Vector128<ushort> Rest = Full - (Alpha | Alpha << 16).AsUInt16();
                    Low = Vector128.Min(Low + HostColor.Div255(HostColor.LowBytes(Under) * Rest), Full);
                    High = Vector128.Min(High + HostColor.Div255(HostColor.HighBytes(Under) * Rest), Full);
                    ((Low | High << 8).AsUInt32() | Opaque).CopyTo(Line.Slice(Index));
                }
            }

            for (; Index < Line.Length; Index++)
                Line[Index] = Over(Texels[Index], Line[Index], Weight);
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
