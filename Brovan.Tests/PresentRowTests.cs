using System;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class PresentRowTests
    {
        [Theory]
        [InlineData(DxgkComposition.ScalingNone, 1920, 1080, 7680, 7680 * 1080, 0, 0, 1920, 1080, true, 1920, 1080)]
        [InlineData(DxgkComposition.ScalingNone, 1920, 1080, 7744, 7744 * 1080, 0, 0, 1600, 900, true, 1600, 900)]
        [InlineData(DxgkComposition.ScalingNone, 1920, 1080, 7680, 7680 * 1080, 0, 0, 1921, 1080, false, 0, 0)]
        [InlineData(DxgkComposition.ScalingNone, 1920, 1080, 7680, 7680 * 1080, 8, 0, 1600, 900, false, 0, 0)]
        [InlineData(DxgkComposition.ScalingNone, 1920, 1080, 7744, 7744 * 1079 + 7680, 0, 0, 1920, 1080, false, 0, 0)]
        [InlineData(DxgkComposition.ScalingNone, 1920, 1080, 7744, 7744 * 1079 + 7680, 0, 0, 1920, 1079, true, 1920, 1079)]
        [InlineData(DxgkComposition.ScalingNone, 640, 480, 2560, 2560 * 480, 0, 0, 0, 0, true, 640, 480)]
        [InlineData(0u, 640, 480, 2560, 2560 * 480, 0, 0, 1280, 960, true, 640, 480)]
        [InlineData(0u, 640, 480, 2560, 2560 * 479, 0, 0, 1280, 960, false, 0, 0)]
        [InlineData(0u, 640, 480, 0x80000000u, 0xFFFFFFFFFFFFFFFFUL, 0, 0, 1280, 960, false, 0, 0)]
        public void AFrameNamesOnlyRowsItCanReadWhole(uint Scaling, int Width, int Height, uint Pitch, ulong Size, int SourceLeft, int SourceTop,
            int ClientWidth, int ClientHeight, bool Placed, int Columns, int Rows)
        {
            Assert.Equal(Placed, DxgkComposition.TryPlaceRows(Scaling, Width, Height, Pitch, Size, SourceLeft, SourceTop, ClientWidth, ClientHeight,
                out int PlacedColumns, out int PlacedRows));
            if (Placed)
            {
                Assert.Equal(Columns, PlacedColumns);
                Assert.Equal(Rows, PlacedRows);
            }
        }

        [Fact]
        public void RedAndBlueSwapAtEveryRowLength()
        {
            Random Rng = new Random(29);
            for (int Length = 0; Length <= 67; Length++)
            {
                uint[] Source = new uint[Length];
                uint[] Target = new uint[Length + 2];
                for (int Index = 0; Index < Length; Index++)
                    Source[Index] = (uint)Rng.NextInt64(0, 1L << 32);

                Target[0] = 0xA5A5A5A5;
                Target[Length + 1] = 0x5A5A5A5A;
                BlitRows.CopySwappingRedBlue(Source, Target.AsSpan(1, Length));

                Assert.Equal(0xA5A5A5A5, Target[0]);
                Assert.Equal(0x5A5A5A5Au, Target[Length + 1]);
                for (int Index = 0; Index < Length; Index++)
                {
                    uint Pixel = Source[Index];
                    Assert.Equal((Pixel & 0xFF00FF00) | ((Pixel & 0xFF) << 16) | ((Pixel >> 16) & 0xFF), Target[Index + 1]);
                }
            }
        }
    }
}
