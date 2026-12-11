using System.Runtime.InteropServices;
using Brovan.Android;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Xunit;

namespace Brovan.Tests
{
    public sealed class AndroidPathTests
    {
        private static readonly int[] Widths = [1, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33, 64, 67, 1919, 1920];

        private static readonly uint[] Colors = [0u, 0xFFFFFFFFu, 0x00FFFFFFu, 0xFF000000u, 0x80000000u, 0x7FFFFFFFu, 1u];

        private static int Coordinate(Random Rng, int Size)
        {
            return Rng.Next(12) switch
            {
                0 => int.MinValue,
                1 => int.MaxValue,
                2 => 0,
                3 => Size,
                4 => -1,
                5 => Size + 1,
                _ => Rng.Next(-6, Size + 7),
            };
        }

        private static GdiClipRect[] RandomClip(Random Rng, int Width, int Height)
        {
            int Kind = Rng.Next(5);
            if (Kind == 0)
                return null;
            if (Kind == 1)
                return [];

            GdiClipRect[] Clip = new GdiClipRect[Rng.Next(1, 4)];
            for (int i = 0; i < Clip.Length; i++)
            {
                Clip[i] = new GdiClipRect
                {
                    Left = Coordinate(Rng, Width),
                    Top = Coordinate(Rng, Height),
                    Right = Coordinate(Rng, Width),
                    Bottom = Coordinate(Rng, Height),
                };
            }

            return Clip;
        }

        private static void FillByPixel(int[] Pixels, int Width, int Height, int Left, int Top, int Right, int Bottom, GdiClipRect[] Clip, int Color)
        {
            if (Left > Right)
                (Left, Right) = (Right, Left);
            if (Top > Bottom)
                (Top, Bottom) = (Bottom, Top);

            for (int y = 0; y < Height; y++)
            {
                for (int x = 0; x < Width; x++)
                {
                    if (x < Left || x >= Right || y < Top || y >= Bottom)
                        continue;

                    bool Inside = Clip == null;
                    for (int i = 0; !Inside && i < Clip.Length; i++)
                        Inside = x >= Clip[i].Left && x < Clip[i].Right && y >= Clip[i].Top && y < Clip[i].Bottom;

                    if (Inside)
                        Pixels[(y * Width) + x] = Color;
                }
            }
        }

        [Theory]
        [InlineData(GdiPrimitiveKind.FillRect, true)]
        [InlineData(GdiPrimitiveKind.FillRect, false)]
        [InlineData(GdiPrimitiveKind.Rectangle, true)]
        public void FillMatchesPixelRule(GdiPrimitiveKind Kind, bool HasBrush)
        {
            Random Rng = new(0x0A11D + (int)Kind + (HasBrush ? 7 : 0));
            for (int Case = 0; Case < 6000; Case++)
            {
                int Width = Widths[Rng.Next(Widths.Length)];
                int Height = Width >= 1919 ? Rng.Next(1, 3) : Rng.Next(1, 12);

                AndroidGdiSurface.WindowBuffer Target = new();
                Target.Resize(Width, Height);
                Assert.Equal(Width, Target.Width);
                Assert.Equal(Height, Target.Height);
                Rng.NextBytes(MemoryMarshal.AsBytes(Target.Pixels.AsSpan()));
                int[] Expected = (int[])Target.Pixels.Clone();

                uint Brush = Rng.Next(2) == 0 ? Colors[Rng.Next(Colors.Length)] : (uint)Rng.NextInt64(0, 0x100000000L);
                uint Pen = (uint)Rng.NextInt64(0, 0x100000000L);
                GdiPrimitive Primitive = new()
                {
                    Kind = Kind,
                    X1 = Coordinate(Rng, Width),
                    Y1 = Coordinate(Rng, Height),
                    X2 = Coordinate(Rng, Width),
                    Y2 = Coordinate(Rng, Height),
                    HasBrush = HasBrush,
                    HasPen = false,
                    Clip = RandomClip(Rng, Width, Height),
                };
                Primitive.Brush.ColorRef = Brush;
                Primitive.Pen.ColorRef = Pen;

                int Color = AndroidGdiSurface.ToPixel(HasBrush ? Brush : Pen);
                FillByPixel(Expected, Width, Height, Primitive.X1, Primitive.Y1, Primitive.X2, Primitive.Y2, Primitive.Clip, Color);

                AndroidGdiSurface.Execute(Target, Primitive);

                Assert.True(Expected.AsSpan().SequenceEqual(Target.Pixels), $"case {Case}: {Width}x{Height}");
                Assert.True(Target.Dirty);
            }
        }

        [Theory]
        [InlineData(false)]
        [InlineData(true)]
        public void ABlitPastAnEmptyClipDrawsNothing(bool Blend)
        {
            AndroidGdiSurface.WindowBuffer Target = new();
            Target.Resize(8, 2);
            int[] Expected = (int[])Target.Pixels.Clone();

            GdiPrimitive Primitive = new()
            {
                Kind = GdiPrimitiveKind.Blit,
                X1 = int.MaxValue - 4,
                Y1 = 0,
                X2 = int.MaxValue,
                Y2 = 1,
                Pixels = [0xFF112233u, 0xFF445566u, 0xFF778899u, 0xFFAABBCCu],
                SourceWidth = 4,
                SourceHeight = 1,
                Blend = Blend,
                BlendFunction = 0x00800000,
                Clip = [new GdiClipRect { Left = int.MinValue, Top = 0, Right = int.MinValue + 1, Bottom = 2 }],
            };

            AndroidGdiSurface.Execute(Target, Primitive);

            Assert.Equal(Expected, Target.Pixels);
        }
    }
}
