using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class CompositorRendererTests
    {
        private const uint Black = 0xFF000000;

        [Fact]
        public void AnOpaqueSurfaceAtItsOwnSizeCopiesTexelForTexel()
        {
            Random Rng = new Random(1);
            CompositorSurfaceCopy Surface = RandomSurface(Rng, 23, 9, 0);
            CompositorDisplayList List = new CompositorDisplayList(40, 20);
            List.Add(new CompositorTexture(5, 3, 28, 12, Surface, 0, 0, 23, 9, 1f, true));

            CompositorFrame Frame = CompositorRenderer.Render(List);
            for (int Row = 0; Row < 20; Row++)
            {
                for (int Column = 0; Column < 40; Column++)
                {
                    bool Inside = Column >= 5 && Column < 28 && Row >= 3 && Row < 12;
                    uint Expected = Inside ? Black | Surface.Pixels[(Row - 3) * 23 + Column - 5] : Black;
                    Assert.Equal(Expected, Frame.Pixels[Row * 40 + Column]);
                }
            }

            Frame.Return();
        }

        [Fact]
        public void AFrameMatchesThePixelByPixelReference()
        {
            Random Rng = new Random(2);
            for (int Round = 0; Round < 3000; Round++)
            {
                int Width = Rng.Next(1, 50);
                int Height = Rng.Next(1, 30);
                CompositorDisplayList List = new CompositorDisplayList(Width, Height);
                uint[] Expected = new uint[Width * Height];
                Expected.AsSpan().Fill(Black);

                int Count = Rng.Next(1, 4);
                for (int Item = 0; Item < Count; Item++)
                {
                    int SurfaceWidth = Rng.Next(1, 40);
                    int SurfaceHeight = Rng.Next(1, 25);
                    CompositorSurfaceCopy Surface = RandomSurface(Rng, SurfaceWidth, SurfaceHeight, Rng.Next(3));
                    int SourceLeft = Rng.Next(3) == 0 ? Rng.Next(-2, SurfaceWidth) : 0;
                    int SourceTop = Rng.Next(3) == 0 ? Rng.Next(-2, SurfaceHeight) : 0;
                    int SourceRight = Rng.Next(3) == 0 ? Rng.Next(SourceLeft, SurfaceWidth + 3) : SurfaceWidth;
                    int SourceBottom = Rng.Next(3) == 0 ? Rng.Next(SourceTop, SurfaceHeight + 3) : SurfaceHeight;
                    float Left = Rng.Next(-10, Width);
                    float Top = Rng.Next(-10, Height);
                    int Placement = Rng.Next(3);
                    if (Placement == 1)
                    {
                        Left += (float)Rng.NextDouble();
                        Top += (float)Rng.NextDouble();
                    }

                    float Right = Left + (SourceRight - SourceLeft);
                    float Bottom = Top + (SourceBottom - SourceTop);
                    if (Placement == 2)
                    {
                        Right = Left + Rng.Next(1, 60) + (float)Rng.NextDouble();
                        Bottom = Top + Rng.Next(1, 40) + (float)Rng.NextDouble();
                    }

                    if (Rng.Next(4) == 0)
                        (Left, Right) = (Right, Left);
                    if (Rng.Next(4) == 0)
                        (Top, Bottom) = (Bottom, Top);

                    float Opacity = Rng.Next(2) == 0 ? 1f : (float)Rng.NextDouble();
                    CompositorTexture Texture = new CompositorTexture(Left, Top, Right, Bottom, Surface, SourceLeft, SourceTop, SourceRight,
                        SourceBottom, Opacity, Rng.Next(2) == 0);
                    List.Add(Texture);
                    Draw(Expected, Width, Height, Texture);
                }

                CompositorFrame Frame = CompositorRenderer.Render(List);
                Assert.True(Expected.AsSpan().SequenceEqual(Frame.Pixels.AsSpan(0, Width * Height)), "round " + Round);
                Frame.Return();
            }
        }

        private static CompositorSurfaceCopy RandomSurface(Random Rng, int Width, int Height, int Kind)
        {
            CompositorSurfaceCopy Surface = new CompositorSurfaceCopy(Width, Height);
            Rng.NextBytes(MemoryMarshal.AsBytes(Surface.Pixels.AsSpan()));
            for (int Index = 0; Index < Surface.Pixels.Length; Index++)
            {
                if (Kind == 1)
                    Surface.Pixels[Index] |= Black;
                else if (Kind == 2 && Rng.Next(2) == 0)
                    Surface.Pixels[Index] = Rng.Next(2) == 0 ? 0 : Surface.Pixels[Index] | Black;
            }

            return Surface;
        }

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
            if (!(Opacity > 0f) || SourceLeft >= SourceRight || SourceTop >= SourceBottom || DestinationWidth == 0f || DestinationHeight == 0f)
                return;

            int Left = Edge(Math.Min(Texture.Left, Texture.Right), Width);
            int Right = Edge(Math.Max(Texture.Left, Texture.Right), Width);
            int Top = Edge(Math.Min(Texture.Top, Texture.Bottom), Height);
            int Bottom = Edge(Math.Max(Texture.Top, Texture.Bottom), Height);
            float ScaleX = (SourceRight - SourceLeft) / DestinationWidth;
            float ScaleY = (SourceBottom - SourceTop) / DestinationHeight;
            uint Weight = (uint)(Opacity * 255f);

            for (int Row = Top; Row < Bottom; Row++)
            {
                (int Near, int Far, int Weight) Y = Sample(SourceTop + (Row + 0.5f - Texture.Top) * ScaleY - 0.5f, SourceTop, SourceBottom);
                for (int Column = Left; Column < Right; Column++)
                {
                    (int Near, int Far, int Weight) X = Sample(SourceLeft + (Column + 0.5f - Texture.Left) * ScaleX - 0.5f, SourceLeft, SourceRight);
                    uint Texel = 0;
                    for (int Shift = 0; Shift < 32; Shift += 8)
                    {
                        int Upper = Channel(Surface, X.Near, Y.Near, Shift) * (256 - X.Weight) + Channel(Surface, X.Far, Y.Near, Shift) * X.Weight;
                        int Lower = Channel(Surface, X.Near, Y.Far, Shift) * (256 - X.Weight) + Channel(Surface, X.Far, Y.Far, Shift) * X.Weight;
                        Texel |= (uint)((Upper * (256 - Y.Weight) + Lower * Y.Weight + 32768) >> 16) << Shift;
                    }

                    ref uint Pixel = ref Pixels[Row * Width + Column];
                    Pixel = Texture.Opaque ? Black | Texel : Over(Texel, Pixel, Weight);
                }
            }
        }

        private static int Channel(CompositorSurfaceCopy Surface, int Column, int Row, int Shift)
            => (int)(Surface.Pixels[Row * Surface.Width + Column] >> Shift & 0xFF);

        private static (int Near, int Far, int Weight) Sample(float Position, int First, int End)
        {
            float Floor = MathF.Floor(Position);
            return (Math.Clamp((int)Floor, First, End - 1), Math.Clamp((int)Floor + 1, First, End - 1),
                Math.Clamp((int)((Position - Floor) * 256f + 0.5f), 0, 256));
        }

        private static uint Over(uint Texel, uint Pixel, uint Weight)
        {
            uint Alpha = ((Texel >> 24) * Weight + 127) / 255;
            uint Rest = 255 - Alpha;
            uint R = Math.Min(((Texel >> 16 & 0xFF) * Weight + 127) / 255 + ((Pixel >> 16 & 0xFF) * Rest + 127) / 255, 255);
            uint G = Math.Min(((Texel >> 8 & 0xFF) * Weight + 127) / 255 + ((Pixel >> 8 & 0xFF) * Rest + 127) / 255, 255);
            uint B = Math.Min(((Texel & 0xFF) * Weight + 127) / 255 + ((Pixel & 0xFF) * Rest + 127) / 255, 255);
            return Black | R << 16 | G << 8 | B;
        }

        private static int Edge(float Value, int Limit) => float.IsNaN(Value) ? 0 : (int)Math.Clamp(MathF.Round(Value), 0f, Limit);
    }
}
