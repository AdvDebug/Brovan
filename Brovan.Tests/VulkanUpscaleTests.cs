using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Settings;
using Xunit;

namespace Brovan.Tests
{
    public sealed class VulkanUpscaleTests
    {
        [Theory]
        [InlineData(1280, 0.85f, 1089)]
        [InlineData(720, 0.85f, 613)]
        [InlineData(941, 0.85f, 799)]
        [InlineData(721, 0.999f, 719)]
        [InlineData(2, 0.25f, 1)]
        public void CentreFallsOnAPixelInsideTheSurface(uint pixels, float scale, uint expected)
        {
            uint scaled = BrovVulkWsi.SpatialAxis(pixels, scale);
            Assert.Equal(expected, scaled);
            Assert.True(scaled < pixels && scaled % 2 == 1);
        }

        [Theory]
        [InlineData(UpscaleFilter.Auto, 0.85f, false, UpscaleFilter.Edge)]
        [InlineData(UpscaleFilter.Auto, 0.85f, true, UpscaleFilter.Auto)]
        [InlineData(UpscaleFilter.Fsr, 0.5f, true, UpscaleFilter.Fsr)]
        [InlineData(UpscaleFilter.Fsr, 0.49f, false, UpscaleFilter.Bilinear)]
        [InlineData(UpscaleFilter.Bilinear, 0.75f, true, UpscaleFilter.Bilinear)]
        [InlineData(UpscaleFilter.Fsr, 1f, false, UpscaleFilter.Auto)]
        public void FilterRespectsHostAndScale(UpscaleFilter requested, float scale, bool android, UpscaleFilter expected)
        {
            Assert.Equal(expected, BrovVulkUpscale.ResolveFilter(requested, scale, android));
        }

        [Fact]
        public void ReleasingAnAcquiredImageDoesNotProvePresentationFinished()
        {
            BrovVulkUpscale chain = new((IntPtr)1, 0, 9, 9, 12, 12)
            {
                Frames = new BrovVulkUpscale.Frame[2]
            };
            chain.Acquire(0);
            chain.Release(0, (IntPtr)2);
            chain.Acquire(1);
            chain.Release(1, (IntPtr)3);
            chain.Acquire(0);
            chain.Release(0, IntPtr.Zero);
            Assert.False(chain.Frames[0].Acquired);
            Assert.False(chain.Idle((IntPtr)3));
            Assert.True(chain.Idle((IntPtr)2));
        }
    }
}
