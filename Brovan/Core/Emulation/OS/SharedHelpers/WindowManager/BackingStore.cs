using System;
using System.Collections.Generic;
using System.Text;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    // A host window whose pixels a BackingStore keeps. GUI thread only.
    internal interface IBackingStoreTarget
    {
        BackingStore Store { get; set; }

        // The window shows pixels of the guest that no store has.
        bool HasUnstoredPixels { get; set; }

        bool TryGetStoreSize(out int width, out int height);

        // Keeps the pixels both sizes share. While a store exists, the window's draws go to it.
        bool TryResizeStore(int width, int height);

        void ReleaseStore();

        void CopyToWindow(in GdiClipRect rect);
    }

    // The stores of one display connection and the bytes they hold. GUI thread only.
    internal sealed class BackingStorePool
    {
        private static readonly bool Disabled = Environment.GetEnvironmentVariable("BROVAN_NO_BACKING_STORE") == "1";

        private const int StatsInterval = 16;

        private readonly List<BackingStore> _dirty = new();
        private readonly Func<IBackingStoreTarget, bool> _freeRoom;
        private readonly PeriodicStats _stats;
        private long _reservedBytes;
        private long _served;
        private long _passed;
        private long _refusals;
        private long _releasedForRoom;
        private long _nativeFailures;

        // FreeRoom releases one store other than the one named, or returns false.
        public BackingStorePool(Func<IBackingStoreTarget, bool> freeRoom)
        {
            _freeRoom = freeRoom;
            _stats = new PeriodicStats("BROVAN_BACKING_STORE_STATS", "Backing store stats:", Describe, StatsInterval);
        }

        internal static bool Available => !Disabled;

        public bool Enabled => !Disabled;

        // Set when a reserve did not fit, cleared when bytes come back or a window is shown or resized.
        public bool Refusing { get; private set; }

        public static long BytesFor(int width, int height) => (long)width * height * sizeof(uint);

        public bool TryReserve(long bytes, IBackingStoreTarget keep)
        {
            while (bytes > 0 && _reservedBytes + bytes > (long)MemoryBudget.BackingStoreBytes)
            {
                if (!_freeRoom(keep))
                {
                    // Nothing else draws a scaled window right, so one of ordinary size may go past the budget.
                    if (GuestDisplay.Scaled && bytes <= BytesFor(HostDisplayMetrics.ScreenWidth, HostDisplayMetrics.ScreenHeight)
                        && _reservedBytes + bytes <= (long)MemoryBudget.ScaledStoreBytes)
                    {
                        break;
                    }

                    Refuse();
                    return false;
                }

                _releasedForRoom++;
            }

            _reservedBytes += bytes;
            return true;
        }

        public void Return(long bytes)
        {
            _reservedBytes -= bytes;
            Refusing = false;
        }

        private void Refuse()
        {
            Refusing = true;
            _refusals++;
            Tick();
        }

        public void RefuseNative()
        {
            Refusing = true;
            _nativeFailures++;
            Tick();
        }

        public void AllowRetry() => Refusing = false;

        internal void CountServe(bool served)
        {
            if (served)
                _served++;
            else
                _passed++;

            Tick();
        }

        internal void MarkDirty(BackingStore store)
        {
            if (store.Queued)
                return;

            store.Queued = true;
            _dirty.Add(store);
        }

        public bool Flush()
        {
            if (_dirty.Count == 0)
                return false;

            foreach (BackingStore store in _dirty)
            {
                store.Queued = false;
                store.FlushDirty();
            }

            _dirty.Clear();
            return true;
        }

        public void ReportStats()
        {
            if (_stats.Enabled)
                _stats.Report();
        }

        private void Tick()
        {
            if (_stats.Enabled)
                _stats.Tick();
        }

        private void Describe(StringBuilder sb)
        {
            sb.Append(" served=").Append(_served)
                .Append(" passed=").Append(_passed)
                .Append(" refused=").Append(_refusals)
                .Append(" releasedForRoom=").Append(_releasedForRoom)
                .Append(" nativeFailures=").Append(_nativeFailures)
                .Append(" reservedMB=").Append(_reservedBytes >> 20);
        }
    }

    // The pixels of one host window and the part of them the guest drew. GUI thread only.
    internal sealed class BackingStore
    {
        private const int MaxDirtyRects = 8;

        private readonly BackingStorePool _pool;
        private readonly IBackingStoreTarget _target;

        // Only shrinks when in doubt, so a pixel it names is always the one the window should show.
        private readonly List<GdiClipRect> _valid = new();
        private readonly List<GdiClipRect> _dirty = new();
        private readonly List<GdiClipRect> _pieces = new();
        private readonly List<GdiClipRect> _moved = new();
        private long _bytes;
        private bool _held;

        internal bool Queued;

        private BackingStore(BackingStorePool pool, IBackingStoreTarget target, int width, int height, long bytes)
        {
            _pool = pool;
            _target = target;
            Width = width;
            Height = height;
            _bytes = bytes;
        }

        public int Width { get; private set; }

        public int Height { get; private set; }

        public bool Released { get; private set; }

        private GdiClipRect Bounds => new GdiClipRect { Left = 0, Top = 0, Right = Width, Bottom = Height };

        public static BackingStore TryCreate(BackingStorePool pool, IBackingStoreTarget target, int width, int height, bool held)
        {
            long bytes = BackingStorePool.BytesFor(width, height);
            if (!pool.TryReserve(bytes, target))
                return null;

            if (!target.TryResizeStore(width, height))
            {
                pool.Return(bytes);
                pool.RefuseNative();
                return null;
            }

            BackingStore store = new(pool, target, width, height, bytes) { _held = held };

            // The class background is right where the guest has not drawn yet.
            if (!held && !target.HasUnstoredPixels)
                store._valid.Add(store.Bounds);

            target.Store = store;
            return store;
        }

        public void Release()
        {
            if (Released)
                return;

            Released = true;
            _pool.Return(_bytes);
            _bytes = 0;
            _valid.Clear();
            _dirty.Clear();
            _target.ReleaseStore();
            _target.HasUnstoredPixels = true;
            if (_target.Store == this)
                _target.Store = null;
        }

        public void Resize(int width, int height)
        {
            if (Released || width <= 0 || height <= 0 || (width == Width && height == Height))
                return;

            long bytes = BackingStorePool.BytesFor(width, height);
            if (!_pool.TryReserve(bytes - _bytes, _target))
            {
                Release();
                return;
            }

            _bytes = bytes;
            if (!_target.TryResizeStore(width, height))
            {
                Release();
                _pool.RefuseNative();
                return;
            }

            Width = width;
            Height = height;
            Win32kHelper.IntersectClip(_valid, Bounds);
            Win32kHelper.IntersectClip(_dirty, Bounds);
        }

        public void Invalidate() => _valid.Clear();

        public void BeginHold() => _held = true;

        // The swapchain covered the window, so every pixel the store has goes back.
        public void EndHold()
        {
            _held = false;
            ShowAgain();
        }

        public void ShowAgain()
        {
            foreach (GdiClipRect rect in _valid)
                AddDirty(rect);

            if (_dirty.Count != 0)
                _pool.MarkDirty(this);
        }

        // False hands the repaint to the guest.
        public bool TryServe(in GdiClipRect rect)
        {
            if (Released)
                return false;

            if (Win32kHelper.IsEmpty(rect) || _held)
            {
                _pool.CountServe(true);
                return true;
            }

            _pieces.Clear();
            _pieces.Add(rect);
            for (int i = 0; i < _valid.Count && _pieces.Count != 0; i++)
                Win32kHelper.SubtractRect(_pieces, _valid[i]);

            bool covered = _pieces.Count == 0;

            _pool.CountServe(covered);
            if (covered)
                _target.CopyToWindow(rect);

            return covered;
        }

        public void Record(in GdiPrimitive primitive)
        {
            GdiClipRect bounds;
            bool covers = false;
            switch (primitive.Kind)
            {
                case GdiPrimitiveKind.FillRect:
                    bounds = Normalize(primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, 0);
                    covers = !Win32kHelper.RopUsesDestination(primitive.Rop);
                    break;

                case GdiPrimitiveKind.Blit:
                    bounds = Normalize(primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, 0);
                    covers = !primitive.Blend && (primitive.Pixels != null || primitive.Rows != IntPtr.Zero) && !Win32kHelper.RopUsesDestination(primitive.Rop);
                    break;

                case GdiPrimitiveKind.Copy:
                    if (primitive.X2 > primitive.X1 && primitive.Y2 > primitive.Y1)
                    {
                        AddCopy(new GdiClipRect { Left = primitive.X1, Top = primitive.Y1, Right = primitive.X2, Bottom = primitive.Y2 },
                            primitive.SourceX, primitive.SourceY, primitive.Clip);
                    }

                    return;

                case GdiPrimitiveKind.Polygon:
                case GdiPrimitiveKind.Polyline:
                    if (primitive.Points == null || primitive.Points.Length == 0)
                        return;

                    bounds = PointBounds(primitive.Points, PenReach(primitive));
                    break;

                default:
                    bounds = Normalize(primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, PenReach(primitive));
                    break;
            }

            AddDrawn(bounds, primitive.Clip, covers);
        }

        public void RecordText(ITextMetricsSupport metrics, IntPtr font, string text, int x, int y, in GdiClipRect rect, uint options,
            GdiClipRect[] clip)
        {
            GdiClipRect box = Normalize(rect.Left, rect.Top, rect.Right, rect.Bottom, 0);
            if ((options & ITextMetricsSupport.EtoOpaque) != 0)
                AddDrawn(box, clip, true);

            GdiClipRect bounds;
            if ((options & ITextMetricsSupport.EtoClipped) != 0)
            {
                bounds = box;
            }
            else if ((options & ITextMetricsSupport.EtoGlyphIndex) == 0 && metrics != null
                && metrics.MeasureText(font, text ?? string.Empty, out int width, out int height))
            {
                // Overhang and descenders reach past the measured box.
                bounds = Normalize(x, y, (int)Math.Clamp((long)x + width, int.MinValue, int.MaxValue),
                    (int)Math.Clamp((long)y + height, int.MinValue, int.MaxValue), Math.Max(height, 1));
            }
            else
            {
                bounds = new GdiClipRect { Left = int.MinValue, Top = int.MinValue, Right = int.MaxValue, Bottom = int.MaxValue };
            }

            AddDrawn(bounds, clip, false);
        }

        public void RecordText(in GdiClipRect touched, in GdiClipRect rect, uint options, GdiClipRect[] clip)
        {
            GdiClipRect box = Normalize(rect.Left, rect.Top, rect.Right, rect.Bottom, 0);
            if ((options & ITextMetricsSupport.EtoOpaque) != 0)
                AddDrawn(box, clip, true);

            AddDrawn((options & ITextMetricsSupport.EtoClipped) != 0 ? Win32kHelper.Intersect(touched, box) : touched, clip, false);
        }

        // Covers is true only when every pixel inside the bounds and the clip is written without reading the window.
        private void AddDrawn(in GdiClipRect bounds, GdiClipRect[] clip, bool covers)
        {
            GdiClipRect area = Win32kHelper.Intersect(bounds, Bounds);
            if (Win32kHelper.IsEmpty(area))
                return;

            if (clip == null)
            {
                AddDrawnPiece(area, covers);
            }
            else
            {
                for (int i = 0; i < clip.Length; i++)
                    AddDrawnPiece(Win32kHelper.Intersect(area, clip[i]), covers);
            }

            if (_dirty.Count != 0)
                _pool.MarkDirty(this);
        }

        // NT: BitBlt reads the source as it was before the copy.
        private void AddCopy(in GdiClipRect destination, int sourceX, int sourceY, GdiClipRect[] clip)
        {
            GdiClipRect area = Win32kHelper.Intersect(destination, Bounds);
            if (Win32kHelper.IsEmpty(area))
                return;

            long shiftX = (long)destination.Left - sourceX;
            long shiftY = (long)destination.Top - sourceY;
            int clipCount = clip?.Length ?? 1;

            _moved.Clear();
            if (Math.Abs(shiftX) < Width && Math.Abs(shiftY) < Height)
            {
                for (int i = 0; i < _valid.Count; i++)
                {
                    GdiClipRect source = Offset(_valid[i], (int)shiftX, (int)shiftY);
                    for (int c = 0; c < clipCount; c++)
                    {
                        GdiClipRect piece = Win32kHelper.Intersect(source, clip == null ? area : Win32kHelper.Intersect(area, clip[c]));
                        if (!Win32kHelper.IsEmpty(piece))
                            _moved.Add(piece);
                    }
                }
            }

            for (int c = 0; c < clipCount; c++)
            {
                GdiClipRect written = clip == null ? area : Win32kHelper.Intersect(area, clip[c]);
                if (Win32kHelper.IsEmpty(written))
                    continue;

                Win32kHelper.SubtractRect(_valid, written);
                AddDirty(written);
            }

            foreach (GdiClipRect piece in _moved)
                AddValid(piece);

            if (_dirty.Count != 0)
                _pool.MarkDirty(this);
        }

        internal void FlushDirty()
        {
            if (Released || _held)
                return;

            foreach (GdiClipRect rect in _dirty)
                _target.CopyToWindow(rect);

            _dirty.Clear();
        }

        private void AddDrawnPiece(in GdiClipRect piece, bool covers)
        {
            if (Win32kHelper.IsEmpty(piece))
                return;

            AddDirty(piece);
            if (covers)
                AddValid(piece);
        }

        // At the cap the smallest rectangle goes, which keeps the region inside what was drawn.
        private void AddValid(in GdiClipRect rect)
        {
            _pieces.Clear();
            _pieces.Add(rect);
            for (int i = 0; i < _valid.Count && _pieces.Count != 0; i++)
                Win32kHelper.SubtractRect(_pieces, _valid[i]);

            _valid.AddRange(_pieces);
            while (_valid.Count > Win32kHelper.MaxUpdateRects)
                _valid.RemoveAt(IndexOfSmallest(_valid));
        }

        // Dirty may grow past what was drawn. It only costs a larger copy.
        private void AddDirty(in GdiClipRect rect)
        {
            _pieces.Clear();
            _pieces.Add(rect);
            for (int i = 0; i < _dirty.Count && _pieces.Count != 0; i++)
                Win32kHelper.SubtractRect(_pieces, _dirty[i]);

            _dirty.AddRange(_pieces);
            if (_dirty.Count <= MaxDirtyRects)
                return;

            Win32kHelper.GetRegionBounds(_dirty, out GdiClipRect union);
            _dirty.Clear();
            _dirty.Add(union);
        }

        private static int IndexOfSmallest(List<GdiClipRect> rects)
        {
            int index = 0;
            long smallest = long.MaxValue;
            for (int i = 0; i < rects.Count; i++)
            {
                GdiClipRect rect = rects[i];
                long area = (long)(rect.Right - rect.Left) * (rect.Bottom - rect.Top);
                if (area < smallest)
                {
                    smallest = area;
                    index = i;
                }
            }

            return index;
        }

        private static int PenReach(in GdiPrimitive primitive) => primitive.HasPen ? Math.Clamp(primitive.Pen.Width, 1, 4096) + 1 : 1;

        private static GdiClipRect Normalize(int x1, int y1, int x2, int y2, int reach)
        {
            return new GdiClipRect
            {
                Left = (int)Math.Max((long)Math.Min(x1, x2) - reach, int.MinValue),
                Top = (int)Math.Max((long)Math.Min(y1, y2) - reach, int.MinValue),
                Right = (int)Math.Min((long)Math.Max(x1, x2) + reach, int.MaxValue),
                Bottom = (int)Math.Min((long)Math.Max(y1, y2) + reach, int.MaxValue),
            };
        }

        private static GdiClipRect PointBounds(GdiPoint[] points, int reach)
        {
            int left = points[0].X, top = points[0].Y, right = left, bottom = top;
            for (int i = 1; i < points.Length; i++)
            {
                left = Math.Min(left, points[i].X);
                top = Math.Min(top, points[i].Y);
                right = Math.Max(right, points[i].X);
                bottom = Math.Max(bottom, points[i].Y);
            }

            return Normalize(left, top, right, bottom, reach);
        }

        private static GdiClipRect Offset(in GdiClipRect rect, int x, int y)
        {
            return new GdiClipRect { Left = rect.Left + x, Top = rect.Top + y, Right = rect.Right + x, Bottom = rect.Bottom + y };
        }
    }
}
