using System.Runtime.InteropServices;
using Brovan.Android;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    // To host rounds up and to guest rounds down, so a guest value always comes back as it was.
    internal static class GuestDisplay
    {
        internal const string RunFact = "render-scale";
        private const string RecordName = "display-mode.bin";
        private const int RecordSize = 4 * sizeof(int);

        private static float _scale = 1f;
        private static bool _begun;
        private static int _width = 1;
        private static int _height = 1;
        private static int _hostWidth = 1;
        private static int _hostHeight = 1;
        private static volatile bool _scaled;

        internal static bool Scaled => _scaled;

        internal static float Configure(float scale)
        {
            _scale = scale;
            if (!GuiThreadManager.ServesTopLevels(true))
                Refuse("no-windows");
            else if (!BackingStorePool.Available)
                Refuse("no-stores");
            return _scale;
        }

        // Counts until the first read of the host screen.
        internal static void Refuse(string reason)
        {
            if (_scale >= 1f || _begun)
                return;

            _scale = 1f;
            Utils.LogError($"[GuestDisplay] The program renders at full size: {reason}");
            DiagnosticLog.Note(RunFact, reason);
        }

        // The processes of a session share window places, so the first one picks the mode for all.
        internal static void Begin(int hostWidth, int hostHeight)
        {
            if (_begun || AndroidHost.IsActive)
                return;

            _begun = true;
            int[] mode = _scale < 1f
                ? [ScaleSide(hostWidth, _scale), ScaleSide(hostHeight, _scale), hostWidth, hostHeight]
                : [hostWidth, hostHeight, hostWidth, hostHeight];

            byte[] record = GuestSession.TryReadRecord(RecordName, RecordSize);
            if (record == null)
            {
                GuestSession.KeepRecord(RecordName, MemoryMarshal.AsBytes<int>(mode).ToArray());
                record = GuestSession.TryReadRecord(RecordName, RecordSize);
            }

            if (record?.Length == RecordSize)
                mode = MemoryMarshal.Cast<byte, int>(record).ToArray();

            SetMode(mode[0], mode[1], mode[2], mode[3]);
        }

        internal static int ScaleSide(int side, float scale) => Math.Max((int)MathF.Round(side * scale) & ~1, 2);

        internal static void SetMode(int width, int height, int hostWidth, int hostHeight)
        {
            if (width <= 0 || height <= 0 || width > hostWidth || height > hostHeight)
                (width, height, hostWidth, hostHeight) = (1, 1, 1, 1);

            (_width, _height, _hostWidth, _hostHeight) = (width, height, hostWidth, hostHeight);
            _scaled = width != hostWidth || height != hostHeight;
        }

        private static int Floor(long value, int divisor)
            => (int)Math.Clamp(value >= 0 ? value / divisor : -((divisor - 1 - value) / divisor), int.MinValue, int.MaxValue);

        internal static int ToGuestX(int x) => Floor((long)x * _width, _hostWidth);

        internal static int ToGuestY(int y) => Floor((long)y * _height, _hostHeight);

        internal static int ToHostX(int x) => -Floor(-(long)x * _hostWidth, _width);

        internal static int ToHostY(int y) => -Floor(-(long)y * _hostHeight, _height);

        // A point of a window is rounded on the screen, or a pointer that a program puts back to one place drifts.
        internal static int ToHostX(int hostCorner, int x) => ToHostX(ToGuestX(hostCorner) + x);

        internal static int ToHostY(int hostCorner, int y) => ToHostY(ToGuestY(hostCorner) + y);

        // A monitor keeps its size in millimetres at any mode.
        internal static uint ToGuestDpi(uint dpi) => (uint)Math.Max(ToGuestX((int)dpi), 1);

        internal static GdiClipRect ToHost(in GdiClipRect rect) => new GdiClipRect
        {
            Left = ToHostX(rect.Left),
            Top = ToHostY(rect.Top),
            Right = ToHostX(rect.Right),
            Bottom = ToHostY(rect.Bottom),
        };


        internal static GdiClipRect[] ToHost(GdiClipRect[] rects, int x, int y)
        {
            if (rects == null)
                return null;

            GdiClipRect[] host = new GdiClipRect[rects.Length];
            for (int i = 0; i < host.Length; i++)
            {
                host[i] = ToHost(new GdiClipRect
                {
                    Left = rects[i].Left + x,
                    Top = rects[i].Top + y,
                    Right = rects[i].Right + x,
                    Bottom = rects[i].Bottom + y,
                });
            }

            return host;
        }

        // The corner and the size are rounded apart, because the host reports them apart. The content rect is exact, and the insets take
        // what the rounding leaves.
        internal static TopLevelFrame ToHost(in TopLevelFrame guest)
        {
            if (!_scaled)
                return guest;

            TopLevelFrame host = guest;
            host.GuestInsetLeft = ToHostX(guest.GuestInsetLeft);
            host.GuestInsetTop = ToHostY(guest.GuestInsetTop);

            // Programs hide a window at -32000, and a host place has 16 bits.
            host.ClientX = Math.Clamp(ToHostX(guest.ContentX), short.MinValue, short.MaxValue) + host.GuestInsetLeft;
            host.ClientY = Math.Clamp(ToHostY(guest.ContentY), short.MinValue, short.MaxValue) + host.GuestInsetTop;
            host.ClientWidth = ToHostX(guest.ClientWidth);
            host.ClientHeight = ToHostY(guest.ClientHeight);
            host.GuestInsetRight = ToHostX(guest.ContentWidth) - host.GuestInsetLeft - host.ClientWidth;
            host.GuestInsetBottom = ToHostY(guest.ContentHeight) - host.GuestInsetTop - host.ClientHeight;

            if (guest.ChildSurfaces != null)
            {
                host.ChildSurfaces = new ChildSurfacePlace[guest.ChildSurfaces.Length];
                for (int i = 0; i < host.ChildSurfaces.Length; i++)
                    host.ChildSurfaces[i] = ToHost(guest.ChildSurfaces[i]);
            }

            return host;
        }

        private static ChildSurfacePlace ToHost(in ChildSurfacePlace guest)
        {
            ChildSurfacePlace host = guest;
            host.X = ToHostX(guest.X);
            host.Y = ToHostY(guest.Y);
            host.Width = ToHostX(guest.Width);
            host.Height = ToHostY(guest.Height);
            host.Visible = ToHost(guest.Visible, 0, 0);

            // An edge on the edge of the child stays on it.
            for (int i = 0; i < (guest.Visible?.Length ?? 0); i++)
            {
                if (guest.Visible[i].Right == guest.X + guest.Width)
                    host.Visible[i].Right = host.X + host.Width;
                if (guest.Visible[i].Bottom == guest.Y + guest.Height)
                    host.Visible[i].Bottom = host.Y + host.Height;
            }

            return host;
        }

        // A user can put a window between two places of the guest. It stays there until the guest asks for another one.
        internal static void KeepPlace(ref int x, ref int y, ref int width, ref int height, int hostX, int hostY, int hostWidth, int hostHeight)
        {
            if (ToGuestX(x) == ToGuestX(hostX))
                x = hostX;
            if (ToGuestY(y) == ToGuestY(hostY))
                y = hostY;
            if (ToGuestX(width) == ToGuestX(hostWidth))
                width = hostWidth;
            if (ToGuestY(height) == ToGuestY(hostHeight))
                height = hostHeight;
        }

        // A smooth stretch reads one more pixel.
        internal static GdiClipRect ReachedPart(in GdiClipRect part, int width, int height, int targetWidth, int targetHeight) => new GdiClipRect
        {
            Left = Math.Clamp(Floor((long)(part.Left - 1) * targetWidth, width), 0, targetWidth),
            Top = Math.Clamp(Floor((long)(part.Top - 1) * targetHeight, height), 0, targetHeight),
            Right = Math.Clamp(-Floor(-(long)(part.Right + 1) * targetWidth, width), 0, targetWidth),
            Bottom = Math.Clamp(-Floor(-(long)(part.Bottom + 1) * targetHeight, height), 0, targetHeight),
        };
    }
}
