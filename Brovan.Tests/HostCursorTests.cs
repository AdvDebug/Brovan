using System;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Xunit;

namespace Brovan.Tests
{
    public class HostCursorTests
    {
        private const int Side = 4;
        private const uint Back = 0x203040;

        private static uint[] Draw(uint[] Pixels)
        {
            IntPtr Cursor = WindowsWinManager.CreateCursor(new HostCursor(Pixels, Side, Side, 1, 2));
            Assert.NotEqual(IntPtr.Zero, Cursor);
            IntPtr Memory = CreateCompatibleDC(IntPtr.Zero);
            BitmapInfoHeader Header = new() { Size = 40, Width = Side, Height = -Side, Planes = 1, BitCount = 32 };
            IntPtr Bitmap = CreateDIBSection(Memory, ref Header, 0, out IntPtr Bits, IntPtr.Zero, 0);
            IntPtr Old = SelectObject(Memory, Bitmap);
            try
            {
                int[] Data = new int[Side * Side];
                Array.Fill(Data, (int)Back);
                Marshal.Copy(Data, 0, Bits, Data.Length);
                Assert.True(DrawIconEx(Memory, 0, 0, Cursor, Side, Side, 0, IntPtr.Zero, 3));
                GdiFlush();
                Marshal.Copy(Bits, Data, 0, Data.Length);
                return Array.ConvertAll(Data, Pixel => (uint)Pixel & 0xFFFFFF);
            }
            finally
            {
                SelectObject(Memory, Old);
                DeleteObject(Bitmap);
                DeleteDC(Memory);
                DestroyCursor(Cursor);
            }
        }

        private static uint[] Rows(params uint[] Colors)
        {
            uint[] Pixels = new uint[Side * Side];
            for (int i = 0; i < Pixels.Length; i++)
                Pixels[i] = Colors[i / Side];
            return Pixels;
        }

        [Fact]
        public void PixelsOfACursorAreClearInvertedOrOpaque()
        {
            if (!OperatingSystem.IsWindows())
                return;

            Assert.Equal(Rows(Back, Back ^ 0xFFFFFF, 0xFFFFFF, 0x102030), Draw(Rows(0, 0xFFFFFF, 0xFFFFFFFF, 0xFF102030)));
        }

        [Fact]
        public void AlphaOfACursorBlends()
        {
            if (!OperatingSystem.IsWindows())
                return;

            uint[] Drawn = Draw(Rows(0, 0xFF000000, 0x80FFFFFF, 0xFFFF0000));
            Assert.Equal(Back, Drawn[0]);
            Assert.Equal(0u, Drawn[Side]);
            Assert.InRange(Drawn[2 * Side] >> 16, 0x8Eu, 0x92u);
            Assert.Equal(0xFF0000u, Drawn[3 * Side]);
        }

        [Fact]
        public void AHotspotStaysInTheImage()
        {
            HostCursor Cursor = new(new uint[Side * Side], Side, Side, 9, -3);
            Assert.Equal((Side - 1, 0), (Cursor.HotspotX, Cursor.HotspotY));
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct BitmapInfoHeader
        {
            public int Size;
            public int Width;
            public int Height;
            public short Planes;
            public short BitCount;
            public int Compression;
            public int SizeImage;
            public int XPelsPerMeter;
            public int YPelsPerMeter;
            public int ClrUsed;
            public int ClrImportant;
        }

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateCompatibleDC(IntPtr Hdc);

        [DllImport("gdi32.dll")]
        private static extern IntPtr CreateDIBSection(IntPtr Hdc, ref BitmapInfoHeader Info, uint Usage, out IntPtr Bits, IntPtr Section, uint Offset);

        [DllImport("gdi32.dll")]
        private static extern IntPtr SelectObject(IntPtr Hdc, IntPtr Object);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteObject(IntPtr Object);

        [DllImport("gdi32.dll")]
        private static extern bool DeleteDC(IntPtr Hdc);

        [DllImport("gdi32.dll")]
        private static extern bool GdiFlush();

        [DllImport("user32.dll")]
        private static extern bool DrawIconEx(IntPtr Hdc, int X, int Y, IntPtr Icon, int Width, int Height, uint Step, IntPtr Brush, uint Flags);

        [DllImport("user32.dll")]
        private static extern bool DestroyCursor(IntPtr Cursor);
    }
}
