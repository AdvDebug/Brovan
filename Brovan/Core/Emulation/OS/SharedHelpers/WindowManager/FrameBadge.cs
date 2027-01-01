using System;
using System.Globalization;
using System.IO.Compression;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal sealed class FrameBadge
    {
        private const string Letters = "0123456789.FPSms ";
        private const int Cell = 8;
        private const int Line = 17;
        private const int GlyphBytes = Cell * Line * 16;
        private const uint Background = 0xDC121212;
        private const uint White = 0xFFF6F6F6;
        private const uint Divider = 0xF08C8C8C;

        private readonly uint[] _gaps = new uint[80];
        private uint[] _pixels = Array.Empty<uint>();
        private int _scale;
        private static readonly byte[] Glyphs = LoadGlyphs();

        public int Width { get; private set; }
        public int Height { get; private set; }
        public ReadOnlySpan<uint> Pixels => _pixels.AsSpan(0, Width * Height);

        private static byte[] LoadGlyphs()
        {
            using var stream = typeof(FrameBadge).Assembly.GetManifestResourceStream("FrameBadge.gz");
            using var data = new GZipStream(stream, CompressionMode.Decompress);
            byte[] glyphs = new byte[Letters.Length * GlyphBytes];
            data.ReadExactly(glyphs);
            return glyphs;
        }

        public void Render(FrameStats stats, int scale)
        {
            int count = stats.Snapshot(_gaps, out FrameSummary summary);
            int rate = (int)MathF.Round(Math.Clamp(summary.FramesPerSecond, 0, 99999));
            int column = 8 * Cell + 7;
            if (rate >= 1000)
                column += 3 * Cell;
            int graph = column + 16;
            _scale = Math.Clamp(scale, 1, 4);
            Width = (graph + _gaps.Length + 8) * _scale;
            Height = (2 * Line + 8) * _scale;
            if (_pixels.Length < Width * Height)
                _pixels = new uint[Width * Height];
            _pixels.AsSpan(0, Width * Height).Fill(Background);

            Draw("FPS", 7, 4);
            Span<char> text = stackalloc char[12];
            rate.TryFormat(text, out int length);
            Draw(text[..length], column - length * Cell, 4);
            for (int y = 5 * _scale; y < Height - 5 * _scale; y++)
                _pixels.AsSpan(y * Width + (column + 7) * _scale, _scale).Fill(Divider);

            Math.Clamp(summary.FrameTimeMs, 0, 9999).TryFormat(text, out length, "0.0", CultureInfo.InvariantCulture);
            " ms".CopyTo(text[length..]);
            Draw(text[..(length + 3)], graph + (_gaps.Length - (length + 3) * Cell) / 2, Height / _scale - 4 - Line);
            Graph(graph, count, summary.FrameTimeMs);
        }

        private void Graph(int left, int count, float mean)
        {
            if (count == 0 || mean <= 0)
                return;
            int last = -1;
            int height = Height / _scale - Line - 13;
            for (int x = 0; x < _gaps.Length * _scale; x++)
            {
                int index = x * count / (_gaps.Length * _scale);
                float ratio = _gaps[index] / (1000 * mean);
                int y = (int)((6 + height * Math.Clamp(1.15f - ratio * 0.4f, 0, 1)) * _scale);
                if (last < 0)
                    last = y;
                for (int row = Math.Min(last, y); row < Math.Max(last, y) + _scale; row++)
                    _pixels[row * Width + left * _scale + x] = White;
                last = y;
            }
        }

        private void Draw(ReadOnlySpan<char> text, int x, int y)
        {
            foreach (char ch in text)
            {
                int offset = Letters.IndexOf(ch) * GlyphBytes;
                for (int row = 0; row < Line * _scale; row++)
                {
                    int at = (y * _scale + row) * Width + x * _scale;
                    for (int col = 0; col < Cell * _scale; col++)
                    {
                        int sum = 0, samples = 0;
                        for (int v = row * 4 / _scale; v < (row + 1) * 4 / _scale; v++)
                            for (int u = col * 4 / _scale; u < (col + 1) * 4 / _scale; u++)
                            {
                                sum += Glyphs[offset + v * Cell * 4 + u];
                                samples++;
                            }
                        uint coverage = (uint)(sum / samples);
                        uint shade = 18 + coverage * 228 / 255;
                        uint alpha = 220 + coverage * 35 / 255;
                        _pixels[at + col] = (alpha << 24) | (shade * 0x010101);
                    }
                }
                x += Cell;
            }
        }
    }
}
