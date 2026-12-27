using System;
using System.Buffers;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Settings;

namespace Brovan.Android
{
    internal sealed class AndroidGdiSurface
    {
        private const int DefaultBackground = unchecked((int)0xFFFFFFFF);

        private const uint EtoClipped = ITextMetricsSupport.EtoClipped;

        private const int MaximumWindows = 32;

        private static readonly GdiClipRect[] Unclipped =
        {
            new GdiClipRect { Left = int.MinValue, Top = int.MinValue, Right = int.MaxValue, Bottom = int.MaxValue },
        };

        internal sealed class WindowBuffer
        {
            public int[] Pixels = Array.Empty<int>();
            public int Width;
            public int Height;
            public bool Dirty;
            public long LastUsed;
            public int ClipLeft;
            public int ClipTop;
            public int ClipRight;
            public int ClipBottom;

            public bool Resize(int width, int height, int background = DefaultBackground)
            {
                width = Math.Max(width, 1);
                height = Math.Max(height, 1);
                if (!Win32kHelper.IsBlitExtentValid(width, height))
                {
                    width = 0;
                    height = 0;
                }

                if (width == Width && height == Height)
                    return false;

                int count = width * height;
                int[] pixels = count > Pixels.Length || count < Pixels.Length / 2 ? new int[count] : Pixels;
                Keep(pixels, width, height, background);

                Pixels = pixels;
                Width = width;
                Height = height;
                Dirty = true;
                return true;
            }

            // NT: a window keeps its pixels when its size changes, and only the new part is erased.
            private void Keep(int[] pixels, int width, int height, int background)
            {
                int keptWidth = Math.Min(width, Width);
                int keptHeight = Math.Min(height, Height);
                bool lastRowFirst = width > Width;

                for (int i = 0; i < keptHeight; i++)
                {
                    int row = lastRowFirst ? keptHeight - 1 - i : i;
                    Array.Copy(Pixels, row * Width, pixels, row * width, keptWidth);
                    pixels.AsSpan((row * width) + keptWidth, width - keptWidth).Fill(background);
                }

                pixels.AsSpan(keptHeight * width, (height - keptHeight) * width).Fill(background);
            }
        }

        private readonly object _sync = new();
        private readonly Dictionary<ulong, WindowBuffer> _windows = new();

        private ulong _lastDrawn;
        private long _accessCounter;

        public void Execute(in GdiPrimitive primitive)
        {
            lock (_sync)
            {
                WindowBuffer target = Resolve(primitive.Hwnd);
                if (target == null)
                    return;

                Execute(target, primitive);
                _lastDrawn = primitive.Hwnd;
            }
        }

        public static void Execute(WindowBuffer target, in GdiPrimitive primitive)
        {
            if (primitive.Kind == GdiPrimitiveKind.Copy)
            {
                CopyWithin(target, primitive);
            }
            else
            {
                foreach (GdiClipRect rect in primitive.Clip ?? Unclipped)
                {
                    SetClip(target, rect.Left, rect.Top, rect.Right, rect.Bottom);
                    Draw(target, primitive);
                }
            }

            target.Dirty = true;
        }

        public void DrawText(ulong hwnd, string text, int x, int y, int rectLeft, int rectTop, int rectRight, int rectBottom, uint options, GdiClipRect[] clip)
        {
            if (string.IsNullOrEmpty(text))
                return;

            lock (_sync)
            {
                WindowBuffer target = Resolve(hwnd);
                if (target != null && DrawText(target, text, x, y, rectLeft, rectTop, rectRight, rectBottom, options, clip))
                    _lastDrawn = hwnd;
            }
        }

        public static bool DrawText(WindowBuffer target, string text, int x, int y, int rectLeft, int rectTop, int rectRight, int rectBottom, uint options, GdiClipRect[] clip)
        {
            if (string.IsNullOrEmpty(text) || !AndroidText.Rasterize(text, out AndroidTextBitmap bitmap))
                return false;

            int left = 0;
            int top = 0;
            int right = target.Width;
            int bottom = target.Height;

            if ((options & EtoClipped) != 0 && rectRight > rectLeft && rectBottom > rectTop)
            {
                left = Math.Max(left, rectLeft);
                top = Math.Max(top, rectTop);
                right = Math.Min(right, rectRight);
                bottom = Math.Min(bottom, rectBottom);
            }

            // TA_TOP: the reference point is the top of the cell, not the baseline.
            foreach (GdiClipRect rect in clip ?? Unclipped)
            {
                Blend(target, bitmap, x - bitmap.Padding, y - bitmap.Padding, Math.Max(left, rect.Left), Math.Max(top, rect.Top),
                    Math.Min(right, rect.Right), Math.Min(bottom, rect.Bottom));
            }

            target.Dirty = true;
            return true;
        }

        public void Flush()
        {
            lock (_sync)
            {
                IntPtr window = AndroidHost.NativeWindow;
                if (window == IntPtr.Zero)
                    return;

                ulong selected = AndroidGuestWindows.Selected;
                if (selected == 0)
                    selected = _lastDrawn;

                if (!_windows.TryGetValue(selected, out WindowBuffer target) || !target.Dirty)
                    return;

                Post(window, target);
                target.Dirty = false;
            }
        }

        public void Invalidate()
        {
            lock (_sync)
            {
                foreach (WindowBuffer buffer in _windows.Values)
                    buffer.Dirty = true;
            }
        }

        private WindowBuffer Resolve(ulong hwnd)
        {
            if (!_windows.TryGetValue(hwnd, out WindowBuffer buffer))
            {
                if (_windows.Count >= MaximumWindows)
                    Evict();

                buffer = new WindowBuffer();
                _windows[hwnd] = buffer;
            }

            buffer.LastUsed = ++_accessCounter;

            int width = AndroidHost.Width;
            int height = AndroidHost.Height;
            if (width <= 0 || height <= 0)
                return null;

            buffer.Resize(width, height);
            return buffer;
        }

        private void Evict()
        {
            ulong selected = AndroidGuestWindows.Selected;
            ulong victim = 0;
            long oldest = long.MaxValue;

            foreach (KeyValuePair<ulong, WindowBuffer> entry in _windows)
            {
                if (entry.Key == _lastDrawn || entry.Key == selected)
                    continue;

                if (entry.Value.LastUsed < oldest)
                {
                    oldest = entry.Value.LastUsed;
                    victim = entry.Key;
                }
            }

            if (oldest != long.MaxValue)
                _windows.Remove(victim);
        }

        private static void SetClip(WindowBuffer target, int left, int top, int right, int bottom)
        {
            target.ClipLeft = Math.Max(left, 0);
            target.ClipTop = Math.Max(top, 0);
            target.ClipRight = Math.Min(right, target.Width);
            target.ClipBottom = Math.Min(bottom, target.Height);
        }

        private static void Draw(WindowBuffer target, in GdiPrimitive primitive)
        {
            int fill = ToPixel(primitive.Brush.ColorRef);
            int stroke = ToPixel(primitive.Pen.ColorRef);
            int thickness = Math.Max(1, primitive.Pen.Width);

            switch (primitive.Kind)
            {
                case GdiPrimitiveKind.Line:
                    if (primitive.HasPen)
                        DrawLine(target, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, stroke, thickness);
                    break;

                case GdiPrimitiveKind.FillRect:
                    FillRectangle(target, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, primitive.HasBrush ? fill : stroke);
                    break;

                case GdiPrimitiveKind.Rectangle:
                case GdiPrimitiveKind.RoundRect:
                    if (primitive.HasBrush)
                        FillRectangle(target, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, fill);
                    if (primitive.HasPen)
                        StrokeRectangle(target, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, stroke, thickness);
                    break;

                case GdiPrimitiveKind.Ellipse:
                    DrawEllipse(target, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, primitive.HasBrush, fill, primitive.HasPen, stroke);
                    break;

                case GdiPrimitiveKind.Polygon:
                case GdiPrimitiveKind.Polyline:
                    DrawPolyline(target, primitive.Points, primitive.Kind == GdiPrimitiveKind.Polygon, primitive.HasPen ? stroke : fill, thickness);
                    break;

                case GdiPrimitiveKind.Blit:
                    DrawBlit(target, primitive);
                    break;
            }
        }

        private static void DrawBlit(WindowBuffer target, in GdiPrimitive primitive)
        {
            uint[] pixels = primitive.Pixels;
            bool rows = primitive.Rows != IntPtr.Zero;
            int sourceWidth = primitive.SourceWidth;
            int sourceHeight = primitive.SourceHeight;
            if (sourceWidth <= 0 || sourceHeight <= 0)
                return;

            if (!rows && (pixels == null || pixels.Length < sourceWidth * sourceHeight))
                return;

            int left = primitive.X1;
            int top = primitive.Y1;
            int right = primitive.X2;
            int bottom = primitive.Y2;
            Normalize(ref left, ref right);
            Normalize(ref top, ref bottom);

            int width = right - left;
            int height = bottom - top;
            if (width <= 0 || height <= 0)
                return;

            int clippedLeft = Math.Max(left, target.ClipLeft);
            int clippedTop = Math.Max(top, target.ClipTop);
            int clippedRight = Math.Min(right, target.ClipRight);
            int clippedBottom = Math.Min(bottom, target.ClipBottom);

            // The difference can wrap when the clip is empty.
            if (clippedLeft >= clippedRight || clippedTop >= clippedBottom)
                return;

            int span = clippedRight - clippedLeft;
            bool unscaled = sourceWidth == width;
            bool blend = primitive.Blend;
            bool pooled = (ulong)span * sizeof(uint) <= MemoryBudget.PooledIoBytes;
            uint[] gathered = unscaled ? null : pooled ? ArrayPool<uint>.Shared.Rent(span) : new uint[span];
            uint[] under = !blend ? null : pooled ? ArrayPool<uint>.Shared.Rent(span) : new uint[span];
            int[] map = unscaled ? null : pooled ? ArrayPool<int>.Shared.Rent(span) : new int[span];
            try
            {
                if (!unscaled)
                    BlitRows.FillColumnMap(map.AsSpan(0, span), clippedLeft - left, width, sourceWidth);

                for (int y = clippedTop; y < clippedBottom; y++)
                {
                    int sourceRow = BlitRows.SampleAt(y - top, height, sourceHeight);
                    ReadOnlySpan<uint> sourceLine = rows ? BlitRows.RowAt(primitive, sourceRow) : pixels.AsSpan(sourceRow * sourceWidth, sourceWidth);
                    ReadOnlySpan<uint> line;
                    if (unscaled)
                    {
                        line = sourceLine.Slice(clippedLeft - left, span);
                    }
                    else
                    {
                        BlitRows.Gather(sourceLine, map.AsSpan(0, span), gathered.AsSpan(0, span));
                        line = gathered.AsSpan(0, span);
                    }

                    Span<int> targetLine = target.Pixels.AsSpan(y * target.Width + clippedLeft, span);
                    if (!blend)
                    {
                        // The Android surface stores red first.
                        if (primitive.RowsRedFirst)
                            BlitRows.CopyAsOpaque(line, MemoryMarshal.Cast<int, uint>(targetLine));
                        else
                            BlitRows.CopyAsOpaqueAbgr(line, targetLine);
                        continue;
                    }

                    // No color channel of a blend reads the alpha under it.
                    Span<uint> below = under.AsSpan(0, span);
                    BlitRows.CopyAsOpaqueAbgr(MemoryMarshal.Cast<int, uint>(targetLine), MemoryMarshal.Cast<uint, int>(below));
                    HostColor.BlendRow(primitive.BlendFunction, line, below, below);
                    BlitRows.CopyAsOpaqueAbgr(below, targetLine);
                }
            }
            finally
            {
                if (pooled)
                {
                    if (gathered != null)
                        ArrayPool<uint>.Shared.Return(gathered);
                    if (under != null)
                        ArrayPool<uint>.Shared.Return(under);
                    if (map != null)
                        ArrayPool<int>.Shared.Return(map);
                }
            }
        }

        // The buffer holds 0xAABBGGRR and a DIB pixel is 0xAARRGGBB.
        private static uint SwapRedBlue(uint pixel)
            => (pixel & 0xFF00FF00u) | ((pixel & 0x00FF0000u) >> 16) | ((pixel & 0x000000FFu) << 16);

        // The source is read whole before any write, so an overlap reads no copied pixels.
        private static void CopyWithin(WindowBuffer target, in GdiPrimitive primitive)
        {
            int dx = primitive.X1 - primitive.SourceX;
            int dy = primitive.Y1 - primitive.SourceY;
            int left = Math.Max(Math.Max(primitive.X1, 0), dx);
            int top = Math.Max(Math.Max(primitive.Y1, 0), dy);
            int right = Math.Min(Math.Min(primitive.X2, target.Width), target.Width + dx);
            int bottom = Math.Min(Math.Min(primitive.Y2, target.Height), target.Height + dy);
            if (left >= right || top >= bottom)
                return;

            int width = right - left;
            int height = bottom - top;
            int count = width * height;
            bool pooled = (ulong)count * sizeof(int) <= MemoryBudget.PooledIoBytes;
            int[] saved = pooled ? ArrayPool<int>.Shared.Rent(count) : new int[count];
            try
            {
                for (int y = 0; y < height; y++)
                    Array.Copy(target.Pixels, (top + y - dy) * target.Width + left - dx, saved, y * width, width);

                foreach (GdiClipRect rect in primitive.Clip ?? Unclipped)
                {
                    int clipLeft = Math.Max(left, rect.Left);
                    int clipTop = Math.Max(top, rect.Top);
                    int clipRight = Math.Min(right, rect.Right);
                    int clipBottom = Math.Min(bottom, rect.Bottom);

                    for (int y = clipTop; y < clipBottom && clipLeft < clipRight; y++)
                        Array.Copy(saved, (y - top) * width + clipLeft - left, target.Pixels, y * target.Width + clipLeft, clipRight - clipLeft);
                }
            }
            finally
            {
                if (pooled)
                    ArrayPool<int>.Shared.Return(saved);
            }
        }

        private static void Post(IntPtr window, WindowBuffer source) => Post(window, source.Pixels, source.Width, source.Height, false, 0, false);

        // A premultiplied source is 0xAARRGGBB and the window takes RGBA bytes, so red and blue swap.
        public static unsafe void Post(IntPtr window, int[] source, int width, int height, bool keyed, int key, bool premultiplied)
        {
            AndroidNative.NativeWindowSetBuffersGeometry(window, width, height, AndroidNative.WindowFormatRgba8888);

            AndroidNative.NativeWindowBuffer buffer;
            if (AndroidNative.NativeWindowLock(window, &buffer, IntPtr.Zero) != 0)
                return;

            try
            {
                int rows = Math.Min(buffer.Height, height);
                int columns = Math.Min(buffer.Width, width);
                int* destination = (int*)buffer.Bits;

                fixed (int* pixels = source)
                {
                    for (int y = 0; y < rows; y++)
                    {
                        int* sourceRow = pixels + (y * width);
                        int* destinationRow = destination + (y * buffer.Stride);
                        if (premultiplied)
                        {
                            for (int x = 0; x < columns; x++)
                            {
                                int pixel = sourceRow[x];
                                destinationRow[x] = (pixel & unchecked((int)0xFF00FF00)) | ((pixel >> 16) & 0xFF) | ((pixel & 0xFF) << 16);
                            }
                        }
                        else if (keyed)
                        {
                            for (int x = 0; x < columns; x++)
                                destinationRow[x] = sourceRow[x] == key ? 0 : sourceRow[x];
                        }
                        else
                        {
                            new ReadOnlySpan<int>(sourceRow, columns).CopyTo(new Span<int>(destinationRow, columns));
                        }
                    }
                }
            }
            finally
            {
                AndroidNative.NativeWindowUnlockAndPost(window);
            }
        }

        private static void Blend(WindowBuffer target, in AndroidTextBitmap bitmap, int left, int top, int clipLeft, int clipTop, int clipRight, int clipBottom)
        {
            int firstRow = Math.Max(0, Math.Max(clipTop, 0) - top);
            int lastRow = Math.Min(bitmap.Height, Math.Min(clipBottom, target.Height) - top);
            int firstColumn = Math.Max(0, Math.Max(clipLeft, 0) - left);
            int lastColumn = Math.Min(bitmap.Width, Math.Min(clipRight, target.Width) - left);

            for (int row = firstRow; row < lastRow; row++)
            {
                int source = row * bitmap.Width;
                int destination = ((top + row) * target.Width) + left;

                for (int column = firstColumn; column < lastColumn; column++)
                {
                    int coverage = bitmap.Coverage[source + column];
                    if (coverage == 0)
                        continue;

                    if (coverage == 0xFF)
                    {
                        target.Pixels[destination + column] = unchecked((int)0xFF000000);
                        continue;
                    }

                    int pixel = target.Pixels[destination + column];
                    int remaining = 255 - coverage;
                    int red = ((pixel & 0xFF) * remaining) / 255;
                    int green = (((pixel >> 8) & 0xFF) * remaining) / 255;
                    int blue = (((pixel >> 16) & 0xFF) * remaining) / 255;

                    target.Pixels[destination + column] = unchecked((int)0xFF000000) | (blue << 16) | (green << 8) | red;
                }
            }
        }

        internal static int ToPixel(uint colorRef)
        {
            return unchecked((int)(0xFF000000u | (colorRef & 0x00FFFFFFu)));
        }

        private static void SetPixel(WindowBuffer target, int x, int y, int color)
        {
            if (x < target.ClipLeft || x >= target.ClipRight || y < target.ClipTop || y >= target.ClipBottom)
                return;

            target.Pixels[(y * target.Width) + x] = color;
        }

        private static void FillRectangle(WindowBuffer target, int left, int top, int right, int bottom, int color)
        {
            Normalize(ref left, ref right);
            Normalize(ref top, ref bottom);

            left = Math.Max(left, target.ClipLeft);
            top = Math.Max(top, target.ClipTop);
            right = Math.Min(right, target.ClipRight);
            bottom = Math.Min(bottom, target.ClipBottom);

            // The difference can wrap when the clip is empty.
            if (left >= right)
                return;

            int span = right - left;
            for (int y = top; y < bottom; y++)
                target.Pixels.AsSpan((y * target.Width) + left, span).Fill(color);
        }

        private static void StrokeRectangle(WindowBuffer target, int left, int top, int right, int bottom, int color, int thickness)
        {
            Normalize(ref left, ref right);
            Normalize(ref top, ref bottom);

            for (int i = 0; i < thickness; i++)
            {
                DrawLine(target, left, top + i, right, top + i, color, 1);
                DrawLine(target, left, bottom - 1 - i, right, bottom - 1 - i, color, 1);
                DrawLine(target, left + i, top, left + i, bottom, color, 1);
                DrawLine(target, right - 1 - i, top, right - 1 - i, bottom, color, 1);
            }
        }

        private static void DrawLine(WindowBuffer target, int x0, int y0, int x1, int y1, int color, int thickness)
        {
            int dx = Math.Abs(x1 - x0);
            int dy = -Math.Abs(y1 - y0);
            int stepX = x0 < x1 ? 1 : -1;
            int stepY = y0 < y1 ? 1 : -1;
            int error = dx + dy;
            int radius = thickness / 2;

            while (true)
            {
                if (thickness <= 1)
                {
                    SetPixel(target, x0, y0, color);
                }
                else
                {
                    for (int oy = -radius; oy <= radius; oy++)
                        for (int ox = -radius; ox <= radius; ox++)
                            SetPixel(target, x0 + ox, y0 + oy, color);
                }

                if (x0 == x1 && y0 == y1)
                    return;

                int doubled = error * 2;
                if (doubled >= dy)
                {
                    if (x0 == x1)
                        return;
                    error += dy;
                    x0 += stepX;
                }

                if (doubled <= dx)
                {
                    if (y0 == y1)
                        return;
                    error += dx;
                    y0 += stepY;
                }
            }
        }

        private static void DrawEllipse(WindowBuffer target, int left, int top, int right, int bottom, bool hasBrush, int fill, bool hasPen, int stroke)
        {
            Normalize(ref left, ref right);
            Normalize(ref top, ref bottom);

            int radiusX = (right - left) / 2;
            int radiusY = (bottom - top) / 2;
            if (radiusX <= 0 || radiusY <= 0)
                return;

            int centerX = left + radiusX;
            int centerY = top + radiusY;
            long squaredX = (long)radiusX * radiusX;
            long squaredY = (long)radiusY * radiusY;

            for (int y = -radiusY; y <= radiusY; y++)
            {
                long span = squaredX - ((squaredX * y * y) / squaredY);
                if (span < 0)
                    continue;

                int half = (int)Math.Sqrt(span);

                if (hasBrush)
                {
                    for (int x = -half; x <= half; x++)
                        SetPixel(target, centerX + x, centerY + y, fill);
                }

                if (hasPen)
                {
                    SetPixel(target, centerX - half, centerY + y, stroke);
                    SetPixel(target, centerX + half, centerY + y, stroke);
                }
            }
        }

        private static void DrawPolyline(WindowBuffer target, GdiPoint[] points, bool close, int color, int thickness)
        {
            if (points == null || points.Length < 2)
                return;

            for (int i = 1; i < points.Length; i++)
                DrawLine(target, points[i - 1].X, points[i - 1].Y, points[i].X, points[i].Y, color, thickness);

            if (close)
                DrawLine(target, points[^1].X, points[^1].Y, points[0].X, points[0].Y, color, thickness);
        }

        private static void Normalize(ref int low, ref int high)
        {
            if (low > high)
                (low, high) = (high, low);
        }
    }
}
