using System;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class PresentRowTests
    {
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
                DxgkComposition.CopySwappingRedBlue(Source, Target.AsSpan(1, Length));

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
