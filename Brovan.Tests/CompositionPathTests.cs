using System;
using System.Buffers;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class CompositionPathTests
    {
        private const uint Black = 0xFF000000;

        [Fact]
        public void AnOpaqueFirstItemLeavesNothingOfTheRentedBuffer()
        {
            Random Rng = new Random(11);
            CompositorSurfaceCopy Surface = RandomSurface(Rng, 23, 9);
            CompositorDisplayList List = new CompositorDisplayList(40, 20);
            List.Add(new CompositorTexture(5, 3, 28, 12, Surface, 0, 0, 23, 9, 0.25f, true));
            List.Add(new CompositorRectangle(30, 15, 36, 18, 1f, 0f, 0f, 1f));

            Dirty(40 * 20, 0x12345678);
            CompositorFrame Frame = CompositorRenderer.Render(List);
            for (int Row = 0; Row < 20; Row++)
            {
                for (int Column = 0; Column < 40; Column++)
                {
                    uint Expected = Black;
                    if (Column >= 5 && Column < 28 && Row >= 3 && Row < 12)
                        Expected = Black | Surface.Pixels[(Row - 3) * 23 + Column - 5];
                    else if (Column >= 30 && Column < 36 && Row >= 15 && Row < 18)
                        Expected = 0xFFFF0000;

                    Assert.Equal(Expected, Frame.Pixels[Row * 40 + Column]);
                }
            }

            Frame.Return();
        }

        [Fact]
        public void AnOpaqueFirstRectangleLeavesNothingOfTheRentedBuffer()
        {
            CompositorDisplayList List = new CompositorDisplayList(31, 17);
            List.Add(new CompositorRectangle(4.4f, 2.6f, 20.5f, 9f, 0f, 1f, 0f, 3f));

            Dirty(31 * 17, 0x00ABCDEF);
            CompositorFrame Frame = CompositorRenderer.Render(List);
            for (int Row = 0; Row < 17; Row++)
            {
                for (int Column = 0; Column < 31; Column++)
                {
                    bool Inside = Column >= 4 && Column < 20 && Row >= 3 && Row < 9;
                    Assert.Equal(Inside ? 0xFF00FF00 : Black, Frame.Pixels[Row * 31 + Column]);
                }
            }

            Frame.Return();
        }

        [Fact]
        public void AFrameIsTheSameAsOverAWholeClear()
        {
            Random Rng = new Random(12);
            int Partial = 0;
            for (int Round = 0; Round < 20000; Round++)
            {
                int Width = Rng.Next(1, 50);
                int Height = Rng.Next(1, 30);
                CompositorDisplayList List = new CompositorDisplayList(Width, Height);
                CompositorDisplayList Cleared = new CompositorDisplayList(Width, Height);
                Cleared.Add(new CompositorRectangle(0, 0, Width, Height, 1f, 1f, 1f, 0f));

                int Count = Rng.Next(0, 5);
                for (int Item = 0; Item < Count; Item++)
                {
                    if (Rng.Next(2) == 0)
                    {
                        CompositorRectangle Rectangle = new CompositorRectangle(Coordinate(Rng, Width), Coordinate(Rng, Height), Coordinate(Rng, Width),
                            Coordinate(Rng, Height), (float)Rng.NextDouble(), (float)Rng.NextDouble(), (float)Rng.NextDouble(), Alpha(Rng));
                        List.Add(Rectangle);
                        Cleared.Add(Rectangle);
                        continue;
                    }

                    int SurfaceWidth = Rng.Next(1, 40);
                    int SurfaceHeight = Rng.Next(1, 25);
                    CompositorSurfaceCopy Surface = RandomSurface(Rng, SurfaceWidth, SurfaceHeight);
                    int SourceLeft = Rng.Next(3) == 0 ? Rng.Next(-2, SurfaceWidth + 1) : 0;
                    int SourceTop = Rng.Next(3) == 0 ? Rng.Next(-2, SurfaceHeight + 1) : 0;
                    int SourceRight = Rng.Next(3) == 0 ? Rng.Next(-2, SurfaceWidth + 3) : SurfaceWidth;
                    int SourceBottom = Rng.Next(3) == 0 ? Rng.Next(-2, SurfaceHeight + 3) : SurfaceHeight;
                    float Left = 0;
                    float Top = 0;
                    float Right = Width;
                    float Bottom = Height;
                    switch (Rng.Next(4))
                    {
                        case 1:
                            Left = Rng.Next(-10, Width);
                            Top = Rng.Next(-10, Height);
                            Right = Left + (SourceRight - SourceLeft);
                            Bottom = Top + (SourceBottom - SourceTop);
                            break;

                        case 2:
                            Right = SurfaceWidth;
                            Bottom = SurfaceHeight;
                            break;

                        case 3:
                            Left = Coordinate(Rng, Width);
                            Top = Coordinate(Rng, Height);
                            Right = Coordinate(Rng, Width);
                            Bottom = Coordinate(Rng, Height);
                            break;
                    }

                    CompositorTexture Texture = new CompositorTexture(Left, Top, Right, Bottom, Surface, SourceLeft, SourceTop, SourceRight, SourceBottom,
                        Alpha(Rng), Rng.Next(3) != 0);
                    List.Add(Texture);
                    Cleared.Add(Texture);
                }

                Dirty(Width * Height, (uint)Rng.Next() | 1);
                CompositorFrame Frame = CompositorRenderer.Render(List);
                uint[] Actual = Frame.Pixels.AsSpan(0, Width * Height).ToArray();
                Frame.Return();

                Dirty(Width * Height, (uint)Rng.Next() | 1);
                CompositorFrame Whole = CompositorRenderer.Render(Cleared);
                Assert.True(Actual.AsSpan().SequenceEqual(Whole.Pixels.AsSpan(0, Width * Height)), $"round {Round}");
                Whole.Return();

                if (Count != 0 && Actual.AsSpan().IndexOfAnyExcept(Black) >= 0)
                    Partial++;
            }

            Assert.True(Partial > 2000);
        }

        [Fact]
        public void WeighedRowsRoundEachChannelOfTheirSums()
        {
            Random Rng = new Random(13);
            for (int Round = 0; Round < 40000; Round++)
            {
                int Count = Round < 300 ? Round % 12 : Rng.Next(0, 70);
                int Weight = Round < 3000 ? Round % 257 : Rng.Next(257);
                ulong[] Upper = new ulong[Count + Rng.Next(3)];
                ulong[] Lower = new ulong[Count + Rng.Next(3)];
                for (int Index = 0; Index < Upper.Length; Index++)
                    Upper[Index] = Sums(Rng);

                for (int Index = 0; Index < Lower.Length; Index++)
                    Lower[Index] = Sums(Rng);

                uint[] Actual = new uint[Count + 2];
                Actual.AsSpan().Fill(0xDEADBEEF);
                CompositorRenderer.WeighRows(Upper, Lower, Weight, Actual.AsSpan(1, Count));

                Assert.Equal(0xDEADBEEF, Actual[0]);
                Assert.Equal(0xDEADBEEF, Actual[Count + 1]);
                for (int Index = 0; Index < Count; Index++)
                {
                    uint Expected = 0;
                    for (int Channel = 0; Channel < 4; Channel++)
                    {
                        ulong Above = Upper[Index] >> (Channel * 16) & 0xFFFF;
                        ulong Below = Lower[Index] >> (Channel * 16) & 0xFFFF;
                        Expected |= (uint)((Above * (ulong)(256 - Weight) + Below * (ulong)Weight + 32768) >> 16) << (Channel * 8);
                    }

                    Assert.Equal(Expected, Actual[Index + 1]);
                }
            }
        }

        [Fact]
        public void ASampledRowHoldsEachChannelWeighedAcross()
        {
            Random Rng = new Random(14);
            for (int Round = 0; Round < 40000; Round++)
            {
                int Width = Rng.Next(1, 40);
                int Count = Round < 200 ? Round % 10 : Rng.Next(0, 60);
                uint[] Texels = new uint[Width];
                for (int Index = 0; Index < Width; Index++)
                    Texels[Index] = Rng.Next(5) == 0 ? (Rng.Next(2) == 0 ? 0u : 0xFFFFFFFF) : (uint)Rng.Next() ^ (uint)Rng.Next() << 1;

                CompositorRenderer.TexelPair[] Across = new CompositorRenderer.TexelPair[Count + Rng.Next(2)];
                for (int Index = 0; Index < Across.Length; Index++)
                    Across[Index] = new CompositorRenderer.TexelPair(Rng.Next(Width), Rng.Next(Width), Rng.Next(4) == 0 ? Rng.Next(2) * 256 : Rng.Next(257));

                ulong[] Actual = new ulong[Count + 2];
                Actual.AsSpan().Fill(0xDEADBEEFDEADBEEF);
                CompositorRenderer.SampleRow(Texels, Across, Actual.AsSpan(1, Count));

                Assert.Equal(0xDEADBEEFDEADBEEF, Actual[0]);
                Assert.Equal(0xDEADBEEFDEADBEEF, Actual[Count + 1]);
                for (int Index = 0; Index < Count; Index++)
                {
                    CompositorRenderer.TexelPair X = Across[Index];
                    ulong Expected = 0;
                    for (int Channel = 0; Channel < 4; Channel++)
                    {
                        ulong Near = Texels[X.Near] >> (Channel * 8) & 0xFF;
                        ulong Far = Texels[X.Far] >> (Channel * 8) & 0xFF;
                        Expected |= (Near * (ulong)(256 - X.Weight) + Far * (ulong)X.Weight) << (Channel * 16);
                    }

                    Assert.Equal(Expected, Actual[Index + 1]);
                }
            }
        }

        private static ulong Sums(Random Rng)
        {
            ulong Value = 0;
            for (int Channel = 0; Channel < 4; Channel++)
            {
                int Weight = Rng.Next(4) == 0 ? Rng.Next(2) * 256 : Rng.Next(257);
                int Near = Rng.Next(4) == 0 ? Rng.Next(2) * 255 : Rng.Next(256);
                int Far = Rng.Next(4) == 0 ? Rng.Next(2) * 255 : Rng.Next(256);
                Value |= (ulong)(Near * (256 - Weight) + Far * Weight) << (Channel * 16);
            }

            return Value;
        }

        // The next rent of this size on this thread gets these pixels back.
        private static void Dirty(int Count, uint Value)
        {
            uint[] Pixels = Win32kHelper.RentGuiPixels(Count, out bool Pooled);
            Pixels.AsSpan().Fill(Value);
            if (Pooled)
                ArrayPool<uint>.Shared.Return(Pixels);
        }

        private static float Coordinate(Random Rng, int Limit)
        {
            switch (Rng.Next(8))
            {
                case 0:
                    return float.NaN;

                case 1:
                    return Rng.Next(-5, Limit + 5) + (float)Rng.NextDouble();

                case 2:
                    return Rng.Next(2) == 0 ? 0 : Limit;

                default:
                    return Rng.Next(-5, Limit + 5);
            }
        }

        private static float Alpha(Random Rng)
        {
            switch (Rng.Next(6))
            {
                case 0:
                    return 0f;

                case 1:
                    return float.NaN;

                case 2:
                    return 1.5f;

                case 3:
                    return (float)Rng.NextDouble();

                default:
                    return 1f;
            }
        }

        private static CompositorSurfaceCopy RandomSurface(Random Rng, int Width, int Height)
        {
            CompositorSurfaceCopy Surface = new CompositorSurfaceCopy(Width, Height);
            for (int Index = 0; Index < Surface.Pixels.Length; Index++)
                Surface.Pixels[Index] = (uint)Rng.Next() ^ (uint)Rng.Next() << 1;

            return Surface;
        }
    }
}
