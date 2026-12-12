using System;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal sealed class FrameBadge
    {
        private const int Bars = 60;
        private const int GlyphWidth = 5;
        private const int GlyphHeight = 7;
        private const int Pad = 6;
        private const int GraphHeight = 16;
        private const int BarWidth = 2;

        private const uint Background = 0x8C000000;
        private const uint RateColor = 0xFFFFFFFF;
        private const uint TimeColor = 0xFFCFCFCF;
        private const uint BarColor = 0xFF7FD18B;
        private const uint SlowBarColor = 0xFFF0A35A;

        private const string GlyphChars = "0123456789.FPSms";
        private static readonly byte[] Glyphs =
        {
            0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E,
            0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E,
            0x0E, 0x11, 0x01, 0x02, 0x04, 0x08, 0x1F,
            0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E,
            0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02,
            0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E,
            0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E,
            0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08,
            0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E,
            0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C,
            0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10,
            0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10,
            0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E,
            0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11,
            0x00, 0x00, 0x0E, 0x10, 0x0E, 0x01, 0x1E,
        };

        private readonly uint[] _gaps = new uint[Bars];
        private uint[] _pixels = Array.Empty<uint>();
        private int _scale;

        public int Width { get; private set; }

        public int Height { get; private set; }

        public ReadOnlySpan<uint> Pixels => _pixels.AsSpan(0, Width * Height);

        public void Render(FrameStats stats, int scale)
        {
            Resize(Math.Clamp(scale, 1, 4));
            _pixels.AsSpan(0, Width * Height).Fill(Background);

            int count = stats.Snapshot(_gaps, out FrameSummary summary);
            int fps = (int)MathF.Round(Math.Clamp(summary.FramesPerSecond, 0, 99999));
            float frameMs = Math.Clamp(summary.FrameTimeMs, 0, 9999);

            Span<char> text = stackalloc char[16];
            int x = Pad;
            fps.TryFormat(text, out int written);
            x = DrawText(text[..written], x, RateColor);
            x = DrawText(" FPS  ", x, RateColor);
            frameMs.TryFormat(text, out written, "0.0", System.Globalization.CultureInfo.InvariantCulture);
            x = DrawText(text[..written], x, TimeColor);
            DrawText(" ms", x, TimeColor);

            float mean = summary.FrameTimeMs * 1000f;
            float scaleY = mean > 0 ? GraphHeight / (2 * mean) : 0;
            int bottom = Pad + GlyphHeight + 4 + GraphHeight;
            for (int k = 0; k < count; k++)
            {
                int height = (int)Math.Clamp(_gaps[k] * scaleY, 1, GraphHeight);
                int left = Pad + (Bars - count + k) * BarWidth;
                FillRect(left, bottom - height, BarWidth - 1, height, _gaps[k] > summary.SlowGapUs ? SlowBarColor : BarColor);
            }
        }

        private void Resize(int scale)
        {
            if (scale == _scale)
                return;

            _scale = scale;
            Width = (Pad * 2 + Bars * BarWidth) * scale;
            Height = (Pad * 2 + GlyphHeight + 4 + GraphHeight) * scale;
            _pixels = new uint[Width * Height];
        }

        private int DrawText(ReadOnlySpan<char> text, int x, uint color)
        {
            foreach (char c in text)
            {
                int glyph = GlyphChars.IndexOf(c);
                if (glyph >= 0)
                {
                    for (int row = 0; row < GlyphHeight; row++)
                    {
                        byte bits = Glyphs[glyph * GlyphHeight + row];
                        for (int column = 0; column < GlyphWidth; column++)
                        {
                            if ((bits & (0x10 >> column)) != 0)
                                FillRect(x + column, Pad + row, 1, 1, color);
                        }
                    }
                }

                x += GlyphWidth + 1;
            }

            return x;
        }

        private void FillRect(int x, int y, int width, int height, uint color)
        {
            int s = _scale;
            int left = Math.Max(x * s, 0);
            int right = Math.Min((x + width) * s, Width);
            int bottom = Math.Min((y + height) * s, Height);
            if (left >= right)
                return;

            for (int row = Math.Max(y * s, 0); row < bottom; row++)
                _pixels.AsSpan(row * Width + left, right - left).Fill(color);
        }
    }
}
