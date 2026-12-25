using System;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    public enum HostCursorShape
    {
        Arrow,
        IBeam,
        Wait,
        Cross,
        UpArrow,
        SizeNwse,
        SizeNesw,
        SizeWe,
        SizeNs,
        SizeAll,
        No,
        AppStarting,
        Help,
        Pen,
        Hand,
        Image,
    }

    public sealed class HostCursor
    {
        public const int MaxSide = 256;

        private static readonly HostCursor[] Known = CreateKnown();

        public HostCursorShape Shape { get; }

        public int Width { get; }

        public int Height { get; }

        public int HotspotX { get; }

        public int HotspotY { get; }

        // 0xAARRGGBB, not premultiplied. A pixel with a color and no alpha inverts the screen, and then the others are opaque or clear.
        public uint[] Pixels { get; }

        private HostCursor(HostCursorShape Shape)
        {
            this.Shape = Shape;
        }

        public HostCursor(uint[] Pixels, int Width, int Height, int HotspotX, int HotspotY)
        {
            ArgumentOutOfRangeException.ThrowIfNotEqual(Pixels.Length, Width * Height);
            Shape = HostCursorShape.Image;
            this.Pixels = Pixels;
            this.Width = Width;
            this.Height = Height;
            this.HotspotX = Math.Clamp(HotspotX, 0, Width - 1);
            this.HotspotY = Math.Clamp(HotspotY, 0, Height - 1);
        }

        public static HostCursor Get(HostCursorShape Shape) => Known[(int)Shape];

        private static HostCursor[] CreateKnown()
        {
            HostCursor[] Cursors = new HostCursor[(int)HostCursorShape.Image];
            for (int i = 0; i < Cursors.Length; i++)
                Cursors[i] = new HostCursor((HostCursorShape)i);
            return Cursors;
        }
    }
}
