using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class GdiRowTests
    {
        private static uint[] RandomPixels(Random Rng, int Count)
        {
            uint[] Pixels = new uint[Count];
            Rng.NextBytes(MemoryMarshal.AsBytes(Pixels.AsSpan()));
            return Pixels;
        }

        [Fact]
        public void ARopOverARowMatchesTheRopOfEachPixel()
        {
            Random Rng = new Random(1);
            for (uint Index = 0; Index < 256; Index++)
            {
                int Count = Rng.Next(0, 40);
                uint Pattern = (uint)Rng.NextInt64(0, 1L << 32);
                uint[] Source = RandomPixels(Rng, Count);
                uint[] Stored = RandomPixels(Rng, Count);

                uint[] Row = (uint[])Stored.Clone();
                BlitRows.ApplyRop(Index, Pattern, Source, Row);
                uint[] OverBlack = new uint[Count];
                BlitRows.ApplyRopOverBlack(Index, Pattern, Source, OverBlack);

                for (int Column = 0; Column < Count; Column++)
                {
                    Assert.Equal(Win32kHelper.ApplyRop(Index, Pattern, Source[Column], Stored[Column]), Row[Column]);
                    Assert.Equal(Win32kHelper.ApplyRop(Index, Pattern, Source[Column], 0), OverBlack[Column]);
                }
            }
        }

        [Fact]
        public void APacked24BitRowWidensToItsPixels()
        {
            Random Rng = new Random(2);
            for (int Count = 0; Count < 70; Count++)
            {
                byte[] Packed = new byte[Count * 3];
                Rng.NextBytes(Packed);
                uint[] Row = new uint[Count];
                DibRows.Widen24(Packed, Row);

                for (int Column = 0; Column < Count; Column++)
                    Assert.Equal((uint)(Packed[Column * 3] | Packed[Column * 3 + 1] << 8 | Packed[Column * 3 + 2] << 16), Row[Column]);
            }
        }

        [Fact]
        public void A24BitRowWidensFromTheEndOfItsOwnPixels()
        {
            Random Rng = new(11);
            for (int Count = 0; Count < 70; Count++)
            {
                byte[] Packed = new byte[Count * 3];
                Rng.NextBytes(Packed);
                uint[] Row = new uint[Count];
                Span<byte> Bytes = MemoryMarshal.AsBytes(Row.AsSpan());
                Packed.CopyTo(Bytes.Slice(Count));
                DibRows.Widen24(Bytes.Slice(Count), Row);
                for (int Index = 0; Index < Count; Index++)
                    Assert.Equal((uint)(Packed[Index * 3] | Packed[Index * 3 + 1] << 8 | Packed[Index * 3 + 2] << 16), Row[Index]);
            }
        }

        [Fact]
        public void ARowPacksToThreeBytesAPixel()
        {
            Random Rng = new(12);
            for (int Count = 0; Count < 70; Count++)
            {
                uint[] Row = new uint[Count];
                Rng.NextBytes(MemoryMarshal.AsBytes(Row.AsSpan()));
                byte[] Packed = new byte[Count * 3 + 2];
                Packed[^1] = 0xA5;
                Packed[^2] = 0x5A;
                DibRows.Narrow24(Row, Packed.AsSpan(0, Count * 3));
                for (int Index = 0; Index < Count; Index++)
                {
                    Assert.Equal((byte)Row[Index], Packed[Index * 3]);
                    Assert.Equal((byte)(Row[Index] >> 8), Packed[Index * 3 + 1]);
                    Assert.Equal((byte)(Row[Index] >> 16), Packed[Index * 3 + 2]);
                }

                Assert.Equal(0x5A, Packed[^2]);
                Assert.Equal(0xA5, Packed[^1]);
            }
        }

        [Theory]
        [InlineData(2, 0xF800u, 0x07E0u, 0x001Fu)]
        [InlineData(2, 0x7C00u, 0x03E0u, 0x001Fu)]
        [InlineData(2, 0x0F00u, 0x00F0u, 0x000Fu)]
        [InlineData(2, 0x8000u, 0x4000u, 0x0001u)]
        [InlineData(4, 0x000000FFu, 0x0000FF00u, 0x00FF0000u)]
        [InlineData(4, 0x3FF00000u, 0x000FFC00u, 0x000003FFu)]
        [InlineData(4, 0x00FF00F0u, 0x0F000F00u, 0u)]
        public void AMaskedRowWidensChannelByChannel(int BytesPerPixel, uint RedMask, uint GreenMask, uint BlueMask)
        {
            Random Rng = new Random(3);
            for (int Count = 0; Count < 40; Count++)
            {
                byte[] Line = new byte[Count * BytesPerPixel];
                Rng.NextBytes(Line);
                uint[] Row = new uint[Count];
                DibRows.WidenMasked(Line, BytesPerPixel, Row, RedMask, GreenMask, BlueMask);

                for (int Column = 0; Column < Count; Column++)
                {
                    uint Raw = BytesPerPixel == 4
                        ? BinaryPrimitives.ReadUInt32LittleEndian(Line.AsSpan(Column * 4, 4))
                        : BinaryPrimitives.ReadUInt16LittleEndian(Line.AsSpan(Column * 2, 2));
                    uint Expected = DibRows.ExpandMaskedChannel(Raw, RedMask) << 16 | DibRows.ExpandMaskedChannel(Raw, GreenMask) << 8
                        | DibRows.ExpandMaskedChannel(Raw, BlueMask);
                    Assert.Equal(Expected, Row[Column]);
                }
            }
        }

        [Theory]
        [InlineData(1)]
        [InlineData(4)]
        [InlineData(8)]
        public void AnIndexedRowWidensThroughItsColorTable(int Bpp)
        {
            Random Rng = new Random(4);
            uint[] Colors = RandomPixels(Rng, 256);
            for (int Round = 0; Round < 200; Round++)
            {
                int First = Rng.Next(0, 9);
                int Count = Rng.Next(0, 40);
                byte[] Stored = new byte[((First + Count) * Bpp + 7) / 8 + 1];
                Rng.NextBytes(Stored);
                int FirstByte = First * Bpp >> 3;
                uint[] Row = new uint[Count];
                DibRows.WidenIndexed(Stored.AsSpan(FirstByte), First * Bpp & 7, Bpp, Row, Colors);

                for (int Column = 0; Column < Count; Column++)
                {
                    int Bit = (First + Column) * Bpp;
                    int Index = Stored[Bit >> 3] >> (8 - Bpp - (Bit & 7)) & ((1 << Bpp) - 1);
                    Assert.Equal(Colors[Index], Row[Column]);
                }
            }
        }

        [Fact]
        public void AZeroPixelTakesOneColourAndAnyOtherTheSecond()
        {
            Random Rng = new(14);
            for (int Count = 0; Count < 40; Count++)
            {
                uint[] Source = RandomPixels(Rng, Count);
                for (int Index = 0; Index < Count; Index += 2)
                    Source[Index] = 0;

                uint[] Row = (uint[])Source.Clone();
                BlitRows.SelectZero(Row, 0x00123456, 0x00ABCDEF);
                for (int Index = 0; Index < Count; Index++)
                    Assert.Equal(Source[Index] == 0 ? 0x00123456u : 0x00ABCDEFu, Row[Index]);
            }
        }

        [Fact]
        public void APixelOfTheKeyColourBecomesTheMatchAndAnyOtherZero()
        {
            Random Rng = new(15);
            for (int Count = 0; Count < 40; Count++)
            {
                uint[] Source = RandomPixels(Rng, Count);
                for (int Index = 0; Index < Count; Index += 2)
                    Source[Index] = 0x00C0FFEE | (uint)Rng.Next(256) << 24;

                uint[] Row = (uint[])Source.Clone();
                BlitRows.SelectKey(Row, 0x00C0FFEE, 0x00FFFFFF);
                for (int Index = 0; Index < Count; Index++)
                    Assert.Equal((Source[Index] & 0x00FFFFFF) == 0x00C0FFEE ? 0x00FFFFFFu : 0u, Row[Index]);
            }
        }

        [Fact]
        public void AMaskRopResolvesAsItDoesAPixelAtATime()
        {
            Random Rng = new(16);
            int Resolved = 0;
            for (uint Index = 0; Index < 256; Index++)
            {
                for (int Round = 0; Round < 24; Round++)
                {
                    uint Pattern = Round % 3 == 0 ? 0u : Round % 3 == 1 ? 0xFFFFFFFFu : (uint)Rng.Next() << 1;
                    uint[] Source = RandomPixels(Rng, Rng.Next(0, 40));
                    if (Round % 2 == 0)
                    {
                        for (int At = 0; At < Source.Length; At++)
                            Source[At] = (Source[At] & 1) != 0 ? 0x00FFFFFFu : 0u;
                    }

                    bool Expected = true;
                    uint[] Wanted = (uint[])Source.Clone();
                    for (int At = 0; At < Source.Length; At++)
                    {
                        uint OverBlack = Win32kHelper.ApplyRop(Index, Pattern, Source[At], 0) & 0x00FFFFFF;
                        uint OverWhite = Win32kHelper.ApplyRop(Index, Pattern, Source[At], 0x00FFFFFF) & 0x00FFFFFF;
                        if (OverBlack != OverWhite && (OverBlack != 0 || OverWhite != 0x00FFFFFF))
                            Expected = false;
                        Wanted[At] = OverBlack == OverWhite ? OverBlack | 0xFF000000 : 0;
                    }

                    uint[] Row = (uint[])Source.Clone();
                    Assert.Equal(Expected, BlitRows.TryResolveMask(Index, Pattern, Row));
                    Assert.Equal(Expected ? Wanted : Source, Row);
                    if (Expected)
                        Resolved++;
                }
            }

            Assert.True(Resolved > 1000);
        }

        [Fact]
        public void AStretchedRowTakesTheColumnsOfItsMap()
        {
            Random Rng = new Random(5);
            for (int Round = 0; Round < 200; Round++)
            {
                int SourceWidth = Rng.Next(1, 50);
                int Width = Rng.Next(1, 90);
                int First = Rng.Next(0, Width);
                int Count = Rng.Next(0, Width - First + 1);
                uint[] Source = RandomPixels(Rng, SourceWidth);
                int[] Map = new int[Count];
                uint[] Row = new uint[Count];
                BlitRows.FillColumnMap(Map, First, Width, SourceWidth);
                BlitRows.Gather(Source, Map, Row);

                for (int Column = 0; Column < Count; Column++)
                    Assert.Equal(Source[(int)Math.Floor((First + Column + 0.5) * SourceWidth / Width)], Row[Column]);
            }
        }

        // Rows and columns recorded from Windows by tests/gui/stretch_map.
        [Theory]
        [InlineData(5, 13, (int)StretchJoin.None, false, new uint[] { 1, 3, 6, 9, 11 })]
        [InlineData(5, 13, (int)StretchJoin.And, false, new uint[] { 0, 2, 4, 0, 10 })]
        [InlineData(5, 13, (int)StretchJoin.Or, false, new uint[] { 1, 3, 7, 15, 11 })]
        [InlineData(9, 8, (int)StretchJoin.None, true, new uint[] { 0, 1, 2, 3, 4, 5, 6, 7, 7 })]
        [InlineData(1, 2, (int)StretchJoin.None, true, new uint[] { 0 })]
        public void AStretchTakesThePixelsWindowsTakes(int Width, int SourceWidth, int Join, bool Near, uint[] Wanted)
        {
            uint[] Source = new uint[SourceWidth];
            for (int Column = 0; Column < SourceWidth; Column++)
                Source[Column] = (uint)Column;

            uint[] Row = new uint[Width];
            BlitRows.Stretch(Source, new() { Right = SourceWidth, Bottom = 1 }, SourceWidth, 1, Width, 1, new() { Right = Width, Bottom = 1 }, Near, (StretchJoin)Join, Row);
            Assert.Equal(Wanted, Row);
        }

        [Fact]
        public void AStretchDrawsOnlyWhereTheSourceHasPixels()
        {
            Random Rng = new Random(9);
            for (int Round = 0; Round < 500; Round++)
            {
                int SourceWidth = Rng.Next(1, 40);
                int Width = Rng.Next(1, 60);
                int Left = Rng.Next(0, SourceWidth);
                int Right = Rng.Next(Left + 1, SourceWidth + 1);
                GdiClipRect Drawn = BlitRows.StretchedPart(new() { Left = Left, Right = Right, Bottom = 1 }, Width, 1, SourceWidth, 1, false);
                for (int Column = 0; Column < Width; Column++)
                {
                    int From = BlitRows.SampleAt(Column, Width, SourceWidth);
                    Assert.Equal(From >= Left && From < Right, Column >= Drawn.Left && Column < Drawn.Right);
                }
            }
        }

        [Theory]
        [InlineData(0x00000000u)]
        [InlineData(0x00010000u)]
        [InlineData(0x007F0000u)]
        [InlineData(0x00800000u)]
        [InlineData(0x00FE0000u)]
        [InlineData(0x00FF0000u)]
        [InlineData(0x01000000u)]
        [InlineData(0x01010000u)]
        [InlineData(0x01800000u)]
        [InlineData(0x01FE0000u)]
        [InlineData(0x01FF0000u)]
        public void ABlendOverARowMatchesTheBlendOfEachPixel(uint Function)
        {
            Random Rng = new Random(7);
            for (int Round = 0; Round < 400; Round++)
            {
                int Count = Rng.Next(0, 40);
                uint[] Source = RandomPixels(Rng, Count);
                uint[] Stored = RandomPixels(Rng, Count);
                for (int Column = 0; Column < Count; Column++)
                {
                    int Kind = Rng.Next(6);
                    if (Kind == 0) Source[Column] |= 0xFF000000;
                    if (Kind == 1) Source[Column] &= 0x00FFFFFF;
                    if (Kind == 2) Source[Column] = 0xFFFFFFFF;
                    if (Kind == 3) Stored[Column] = 0xFFFFFFFF;
                }

                uint[] Row = new uint[Count];
                HostColor.BlendRow(Function, Source, Stored, Row);
                uint[] InPlace = (uint[])Stored.Clone();
                HostColor.BlendRow(Function, Source, InPlace, InPlace);

                for (int Column = 0; Column < Count; Column++)
                {
                    Assert.Equal(HostColor.Blend(Function, Source[Column], Stored[Column]), Row[Column]);
                    Assert.Equal(Row[Column], InPlace[Column]);
                }
            }
        }

        [Theory]
        [InlineData(false, 0u, 0xFF000000u)]
        [InlineData(false, 0u, 0u)]
        [InlineData(true, 0x00FF00FFu, 0xFF000000u)]
        [InlineData(true, 0x00000000u, 0u)]
        [InlineData(true, 0xFF123456u, 0xFF000000u)]
        public void ALayeredRowClearsItsKeyColourAndTakesTheOpaqueBits(bool Keyed, uint Key, uint Opaque)
        {
            Random Rng = new(13);
            for (int Count = 0; Count < 40; Count++)
            {
                uint[] Source = new uint[Count];
                Rng.NextBytes(MemoryMarshal.AsBytes(Source.AsSpan()));
                for (int Index = 0; Index < Count; Index += 3)
                    Source[Index] = (Key & 0x00FFFFFF) | (uint)Rng.Next(256) << 24;

                uint[] Row = new uint[Count];
                LayeredPixels.ApplyRow(Source, Row, Keyed, Key, Opaque);
                for (int Index = 0; Index < Count; Index++)
                    Assert.Equal(Keyed && (Source[Index] & 0x00FFFFFF) == Key ? 0 : Source[Index] | Opaque, Row[Index]);
            }
        }

        [Fact]
        public void AnOpaqueCopyKeepsTheColorAndSetsTheAlpha()
        {
            Random Rng = new Random(6);
            for (int Count = 0; Count < 40; Count++)
            {
                uint[] Source = RandomPixels(Rng, Count);
                uint[] Row = new uint[Count];
                int[] Swapped = new int[Count];
                BlitRows.CopyAsOpaque(Source, Row);
                BlitRows.CopyAsOpaqueAbgr(Source, Swapped);

                for (int Column = 0; Column < Count; Column++)
                {
                    uint Pixel = Source[Column];
                    Assert.Equal(0xFF000000u | Pixel, Row[Column]);
                    Assert.Equal(0xFF000000u | (Pixel & 0x0000FF00u) | (Pixel & 0x00FF0000u) >> 16 | (Pixel & 0x000000FFu) << 16, unchecked((uint)Swapped[Column]));
                }
            }
        }
    }
}
