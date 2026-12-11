using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class GdiShapeTests
    {
        private static readonly int[] Lengths = [0, 1, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 33, 64, 67];

        private static uint[] RandomPixels(Random Rng, int Count)
        {
            uint[] Pixels = new uint[Count];
            Rng.NextBytes(MemoryMarshal.AsBytes(Pixels.AsSpan()));
            return Pixels;
        }

        private static uint[] RandomMask(Random Rng, int Count)
        {
            uint[] Mask = new uint[Count];
            int Kind = Rng.Next(4);
            for (int i = 0; i < Count; i++)
            {
                bool Set = Kind == 0 ? false : Kind == 1 ? true : Kind == 2 ? Rng.Next(2) == 0 : (i / 5 & 1) == 0;
                Mask[i] = Set ? (Rng.Next(2) == 0 ? 0x00FFFFFFu : (uint)Rng.Next(1, int.MaxValue)) : 0;
            }

            return Mask;
        }

        [Fact]
        public void AMaskedRopOverARowMatchesTheRopOfEachPixel()
        {
            Random Rng = new Random(11);
            for (uint Foreground = 0; Foreground < 256; Foreground++)
            {
                foreach (int Count in Lengths)
                {
                    uint Background = Rng.Next(4) == 0 ? 0xAAu : (uint)Rng.Next(256);
                    uint Pattern = (uint)Rng.NextInt64(0, 1L << 32);
                    uint[] Source = RandomPixels(Rng, Count);
                    uint[] Stored = RandomPixels(Rng, Count);
                    uint[] Mask = RandomMask(Rng, Count);

                    uint[] Row = (uint[])Source.Clone();
                    ShapeRows.ApplyMaskedRop(Foreground, Background, Pattern, Mask, Stored, Row);
                    uint[] OverBlack = (uint[])Source.Clone();
                    ShapeRows.ApplyMaskedRopOverBlack(Foreground, Background, Pattern, Mask, OverBlack);

                    for (int i = 0; i < Count; i++)
                    {
                        uint Index = Mask[i] != 0 ? Foreground : Background;
                        Assert.Equal(Win32kHelper.ApplyRop(Index, Pattern, Source[i], Stored[i]), Row[i]);

                        uint Expected = Index == 0xAA ? 0 : (Win32kHelper.ApplyRop(Index, Pattern, Source[i], 0) & 0x00FFFFFF) | 0xFF000000;
                        Assert.Equal(Expected, OverBlack[i]);
                    }
                }
            }
        }

        [Fact]
        public void ARopOverBlackMatchesTheRopOfEachPixelInPlace()
        {
            Random Rng = new Random(15);
            for (uint Index = 0; Index < 256; Index++)
            {
                foreach (int Count in Lengths)
                {
                    uint Pattern = (uint)Rng.NextInt64(0, 1L << 32);
                    uint[] Source = RandomPixels(Rng, Count);

                    uint[] Row = new uint[Count];
                    BlitRows.ApplyRopOverBlack(Index, Pattern, Source, Row);
                    uint[] InPlace = (uint[])Source.Clone();
                    BlitRows.ApplyRopOverBlack(Index, Pattern, InPlace, InPlace);

                    for (int i = 0; i < Count; i++)
                    {
                        Assert.Equal(Win32kHelper.ApplyRop(Index, Pattern, Source[i], 0), Row[i]);
                        Assert.Equal(Row[i], InPlace[i]);
                    }
                }
            }
        }

        [Fact]
        public void PremultipliedPixelsMatchTheDivisionOfEachChannel()
        {
            uint[] All = new uint[256 * 256 + 3];
            for (int i = 0; i < All.Length; i++)
            {
                uint Alpha = (uint)(i >> 8) & 0xFF;
                uint Value = (uint)i & 0xFF;
                All[i] = (Alpha << 24) | (Value << 16) | ((255 - Value) << 8) | ((Value * 7 + (uint)i / 3) & 0xFF);
            }

            Random Rng = new Random(14);
            foreach (uint[] Pixels in new[] { All, RandomPixels(Rng, 0), RandomPixels(Rng, 1), RandomPixels(Rng, 3), RandomPixels(Rng, 5), RandomPixels(Rng, 4099) })
            {
                uint[] Row = (uint[])Pixels.Clone();
                ShapeRows.Premultiply(Row);
                for (int i = 0; i < Pixels.Length; i++)
                {
                    uint Pixel = Pixels[i];
                    uint A = Pixel >> 24;
                    uint Expected = (A << 24) | (((Pixel >> 16) & 0xFF) * A / 255 << 16) | (((Pixel >> 8) & 0xFF) * A / 255 << 8) | ((Pixel & 0xFF) * A / 255);
                    Assert.Equal(Expected, Row[i]);
                }
            }
        }

        [Fact]
        public void SwappingTwoRowsMovesEveryPixel()
        {
            Random Rng = new Random(12);
            foreach (int Count in Lengths)
            {
                uint[] Upper = RandomPixels(Rng, Count);
                uint[] Lower = RandomPixels(Rng, Count);
                uint[] First = (uint[])Upper.Clone();
                uint[] Second = (uint[])Lower.Clone();

                ShapeRows.Swap(First, Second);

                Assert.Equal(Lower, First);
                Assert.Equal(Upper, Second);
            }

            Assert.Throws<ArgumentException>(() => ShapeRows.Swap(new uint[3], new uint[4]));
        }

        [Fact]
        public void ARowPackedToOneBitMatchesTheBitOfEachPixel()
        {
            Random Rng = new Random(13);
            for (int Round = 0; Round < 40; Round++)
            {
                foreach (int Count in Lengths)
                {
                    for (int BitOffset = 0; BitOffset < 8; BitOffset++)
                    {
                        uint[] Source = RandomPixels(Rng, Count);
                        for (int i = 0; i < Count; i++)
                        {
                            if (Rng.Next(3) != 0)
                            {
                                int Sum = 382 + Rng.Next(-2, 3);
                                int Red = Rng.Next(Math.Max(0, Sum - 510), Math.Min(255, Sum) + 1);
                                int Green = Rng.Next(Math.Max(0, Sum - Red - 255), Math.Min(255, Sum - Red) + 1);
                                Source[i] = (Source[i] & 0xFF000000) | (uint)(Red << 16 | Green << 8 | (Sum - Red - Green));
                            }
                        }

                        int Bytes = (BitOffset + Count + 7) >> 3;
                        byte[] Line = new byte[Bytes + 1];
                        Rng.NextBytes(Line);
                        byte[] Expected = (byte[])Line.Clone();
                        for (int i = 0; i < Count; i++)
                        {
                            int Bit = BitOffset + i;
                            uint Pixel = Source[i];
                            bool White = (Pixel & 0xFF) + ((Pixel >> 8) & 0xFF) + ((Pixel >> 16) & 0xFF) > 382;
                            byte Mask = (byte)(0x80 >> (Bit & 7));
                            if (White)
                                Expected[Bit >> 3] |= Mask;
                            else
                                Expected[Bit >> 3] &= (byte)~Mask;
                        }

                        ShapeRows.PackMono(Source, BitOffset, Line.AsSpan(0, Bytes));
                        Assert.Equal(Expected, Line);
                    }
                }
            }

            Assert.Throws<ArgumentException>(() => ShapeRows.PackMono(new uint[9], 0, new byte[1]));
            Assert.Throws<ArgumentException>(() => ShapeRows.PackMono(new uint[1], 8, new byte[4]));
        }
    }
}
