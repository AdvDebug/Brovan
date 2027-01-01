using System;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    // The mode is process state, and other tests send window places through it.
    [CollectionDefinition("Guest display", DisableParallelization = true)]
    public sealed class GuestDisplayCollection
    {
    }

    [Collection("Guest display")]
    public sealed class GuestDisplayTests : IDisposable
    {
        public void Dispose() => GuestDisplay.SetMode(1, 1, 1, 1);

        private static void SetScale(int width, int height, float scale)
            => GuestDisplay.SetMode(GuestDisplay.ScaleSide(width, scale), GuestDisplay.ScaleSide(height, scale), width, height);

        [Theory]
        [InlineData(1920, 1080)]
        [InlineData(1920, 1200)]
        [InlineData(1366, 768)]
        [InlineData(2560, 1600)]
        [InlineData(3440, 1440)]
        public void GuestValuesComeBackAsTheyWere(int width, int height)
        {
            for (int percent = 25; percent <= 100; percent++)
            {
                SetScale(width, height, percent / 100f);
                for (int value = -600; value <= 4096; value++)
                {
                    Assert.Equal(value, GuestDisplay.ToGuestX(GuestDisplay.ToHostX(value)));
                    Assert.Equal(value, GuestDisplay.ToGuestY(GuestDisplay.ToHostY(value)));
                }

                Assert.Equal(width, GuestDisplay.ToHostX(GuestDisplay.ToGuestX(width)));
                Assert.Equal(height, GuestDisplay.ToHostY(GuestDisplay.ToGuestY(height)));
            }
        }

        [Fact]
        public void AWindowWithItsOwnFrameKeepsItsSizes()
        {
            SetScale(1920, 1200, 0.77f);
            for (int size = 50; size < 900; size++)
            {
                TopLevelFrame guest = new TopLevelFrame
                {
                    ClientX = size / 3 + 9, ClientY = size / 7 + 31, ClientWidth = size, ClientHeight = size + 13,
                    GuestInsetLeft = 9, GuestInsetTop = 31, GuestInsetRight = size % 3, GuestInsetBottom = size % 5,
                };
                TopLevelFrame host = GuestDisplay.ToHost(guest);
                Assert.Equal(guest.ContentX, GuestDisplay.ToGuestX(host.ContentX));
                Assert.Equal(guest.ContentY, GuestDisplay.ToGuestY(host.ContentY));
                Assert.Equal(guest.ContentWidth, GuestDisplay.ToGuestX(host.ContentWidth));
                Assert.Equal(guest.ContentHeight, GuestDisplay.ToGuestY(host.ContentHeight));
                Assert.Equal(guest.ClientWidth, GuestDisplay.ToGuestX(host.ClientWidth));
                Assert.Equal(guest.ClientHeight, GuestDisplay.ToGuestY(host.ClientHeight));
            }
        }

        [Theory]
        [InlineData(0.75f)]
        [InlineData(0.5f)]
        public void AWindowHiddenFarAwayStaysOffTheScreen(float scale)
        {
            SetScale(1920, 1200, scale);
            TopLevelFrame host = GuestDisplay.ToHost(new TopLevelFrame { ClientX = -32000, ClientY = -32000, ClientWidth = 640, ClientHeight = 480 });
            Assert.Equal((short.MinValue, short.MinValue), ((short)host.ContentX, (short)host.ContentY));
        }

        [Fact]
        public void AWindowStaysWhereTheUserPutIt()
        {
            SetScale(1920, 1200, 0.75f);
            (int x, int y, int width, int height) = (GuestDisplay.ToHostX(GuestDisplay.ToGuestX(101)), 40, GuestDisplay.ToHostX(GuestDisplay.ToGuestX(1001)), 800);
            Assert.NotEqual(1001, width);
            GuestDisplay.KeepPlace(ref x, ref y, ref width, ref height, 101, 200, 1001, 800);
            Assert.Equal((101, 40, 1001, 800), (x, y, width, height));
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void APartOfAPictureLooksLikeTheSamePartOfTheWhole(bool smooth)
        {
            const int Width = 61, Height = 47, TargetWidth = 83, TargetHeight = 64;
            uint[] source = new uint[Width * Height];
            new Random(7).NextBytes(System.Runtime.InteropServices.MemoryMarshal.AsBytes(source.AsSpan()));
            uint[] whole = new uint[TargetWidth * TargetHeight];
            BlitRows.Enlarge(source, Width, Height, whole, TargetWidth, TargetWidth, TargetHeight,
                new GdiClipRect { Right = TargetWidth, Bottom = TargetHeight }, smooth);

            uint[] changed = (uint[])source.Clone();
            uint[] expected = new uint[whole.Length];
            GdiClipRect dirty = new GdiClipRect { Left = 20, Top = 11, Right = 33, Bottom = 30 };
            for (int y = dirty.Top; y < dirty.Bottom; y++)
                changed.AsSpan(y * Width + dirty.Left, dirty.Right - dirty.Left).Fill(0xFF102030);
            BlitRows.Enlarge(changed, Width, Height, expected, TargetWidth, TargetWidth, TargetHeight,
                new GdiClipRect { Right = TargetWidth, Bottom = TargetHeight }, smooth);

            GdiClipRect part = GuestDisplay.ReachedPart(dirty, Width, Height, TargetWidth, TargetHeight);
            BlitRows.Enlarge(changed, Width, Height, whole.AsSpan(part.Top * TargetWidth + part.Left), TargetWidth, TargetWidth, TargetHeight, part, smooth);
            Assert.Equal(expected, whole);
        }
    }
}
