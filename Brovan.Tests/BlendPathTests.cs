using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class BlendPathTests
    {
        private static readonly int[] Lengths = { 0, 1, 3, 4, 5, 7, 8, 9, 15, 16, 17, 1919, 1920 };

        private static void AssertWidens(ReadOnlySpan<byte> Line, int BytesPerPixel, int Count, uint RedMask, uint GreenMask, uint BlueMask)
        {
            uint[] Row = new uint[Count + 1];
            Row[Count] = 0xDEADBEEF;
            DibRows.WidenMasked(Line, BytesPerPixel, Row.AsSpan(0, Count), RedMask, GreenMask, BlueMask);
            Assert.Equal(0xDEADBEEF, Row[Count]);

            for (int Column = 0; Column < Count; Column++)
            {
                uint Raw = BytesPerPixel == 4
                    ? BinaryPrimitives.ReadUInt32LittleEndian(Line.Slice(Column * 4, 4))
                    : BinaryPrimitives.ReadUInt16LittleEndian(Line.Slice(Column * 2, 2));
                uint Expected = DibRows.ExpandMaskedChannel(Raw, RedMask) << 16 | DibRows.ExpandMaskedChannel(Raw, GreenMask) << 8
                    | DibRows.ExpandMaskedChannel(Raw, BlueMask);
                if (Expected != Row[Column])
                    Assert.Fail($"Pixel {Column} of {Count}, {BytesPerPixel} bytes, raw {Raw:X8}, masks {RedMask:X8} {GreenMask:X8} {BlueMask:X8}: {Row[Column]:X8} for {Expected:X8}");
            }
        }

        [Fact]
        public void EveryNarrowChannelAtEveryPlaceWidensAsItsPixelRule()
        {
            ushort[] Every = new ushort[65536];
            for (int Value = 0; Value < Every.Length; Value++)
                Every[Value] = (ushort)Value;

            Random Rng = new Random(11);
            uint[] Wide = new uint[1024];
            for (int Bits = 1; Bits <= 32; Bits++)
            {
                for (int Shift = 0; Shift < 32; Shift += Bits <= 12 ? 1 : 5)
                {
                    uint Mask = (uint)(((1UL << Bits) - 1) << Shift);
                    uint Other = (uint)(((1UL << (Bits % 8 + 1)) - 1) << ((Shift + 11) % 32));
                    AssertWidens(MemoryMarshal.AsBytes(Every.AsSpan()), 2, Every.Length, Mask, Other, Mask >> 3);

                    for (int Index = 0; Index < Wide.Length; Index++)
                        Wide[Index] = Index < 512 ? (uint)(Index & 0xFF) << Shift | ((uint)Rng.Next() << 1 ^ (uint)Rng.Next()) & ~Mask
                            : (uint)Rng.Next() << 1 ^ (uint)Rng.Next();

                    AssertWidens(MemoryMarshal.AsBytes(Wide.AsSpan()), 4, Wide.Length, Mask, Other, Mask >> 3);
                    AssertWidens(MemoryMarshal.AsBytes(Wide.AsSpan()), 4, Wide.Length, Other, Mask >> 3, Mask);
                }
            }
        }

        [Theory]
        [InlineData(2, 0xF800u, 0x07E0u, 0x001Fu)]
        [InlineData(2, 0x7C00u, 0x03E0u, 0x001Fu)]
        [InlineData(2, 0x001Fu, 0x07E0u, 0xF800u)]
        [InlineData(2, 0x0F00u, 0x00F0u, 0x000Fu)]
        [InlineData(2, 0x8000u, 0u, 0x0001u)]
        [InlineData(2, 0x0001F800u, 0x00FF0000u, 0x001Fu)]
        [InlineData(2, 0xFFFFu, 0x0180u, 0x0505u)]
        [InlineData(4, 0x000000FFu, 0x0000FF00u, 0x00FF0000u)]
        [InlineData(4, 0xFF000000u, 0x00FF0000u, 0x0000FF00u)]
        [InlineData(4, 0x0000FF00u, 0u, 0xFF000000u)]
        [InlineData(4, 0x000000FFu, 0x000000FFu, 0x000000FFu)]
        [InlineData(4, 0x0000F800u, 0x000007E0u, 0x0000001Fu)]
        [InlineData(4, 0x00FF0000u, 0x0000FF00u, 0x0000007Fu)]
        [InlineData(4, 0x80000000u, 0x7F000000u, 0x00000001u)]
        [InlineData(4, 0x3FF00000u, 0x000FFC00u, 0x000003FFu)]
        [InlineData(4, 0xFFFFFFFFu, 0xFFFF0000u, 0x0001FF00u)]
        [InlineData(2, 0xFFFFu, 0x0001FF80u, 0x03FFu)]
        [InlineData(4, 0x00FF00F0u, 0x0F000F00u, 0u)]
        public void AMaskedRowOfAnyLengthWidensAsItsPixelRule(int BytesPerPixel, uint RedMask, uint GreenMask, uint BlueMask)
        {
            Random Rng = new Random(5);
            foreach (int Count in Lengths)
            {
                for (int Kind = 0; Kind < 4; Kind++)
                {
                    byte[] Bytes = new byte[Count * BytesPerPixel + 3];
                    Span<byte> Line = Bytes.AsSpan(3);
                    if (Kind == 1)
                        Line.Fill(0xFF);
                    else if (Kind >= 2)
                        Rng.NextBytes(Line);

                    AssertWidens(Line, BytesPerPixel, Count, RedMask, GreenMask, BlueMask);
                }
            }
        }

        [Fact]
        public void TheVectorPathLeavesWhatItCannotWidenToTheTables()
        {
            byte[] Line = new byte[40 * 4];
            uint[] Row = new uint[40];

            Assert.Equal(0, MaskedRows.Widen(Line, 4, Row, 0x00FF00F0, 0x0000FF00, 0x000000FF));
            Assert.Equal(0, MaskedRows.Widen(Line, 2, Row, 0xF800, 0x0660, 0x001F));
            Assert.Equal(0, MaskedRows.Widen(Line.AsSpan(0, 8), 4, Row, 0xFF0000, 0xFF00, 0xFF));

            for (int Count = 0; Count <= 40; Count++)
            {
                int Narrow = MaskedRows.Widen(Line, 2, Row.AsSpan(0, Count), 0xF800, 0x07E0, 0x001F);
                int Wide = MaskedRows.Widen(Line, 4, Row.AsSpan(0, Count), 0xF800, 0x07E0, 0x001F);
                int Swapped = MaskedRows.Widen(Line, 4, Row.AsSpan(0, Count), 0xFF, 0xFF00, 0xFF0000);
                Assert.True(Narrow == 0 || Narrow == Count - Count % 8);
                Assert.True(Wide == 0 || Wide == Count - Count % 4);
                Assert.True(Swapped == 0 || Swapped == Count - Count % 4);
            }
        }
    }
}
