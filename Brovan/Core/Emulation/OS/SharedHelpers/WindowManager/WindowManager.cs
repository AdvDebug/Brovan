using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Runtime.Intrinsics;
using System.Threading;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal static class HostEventQueue
    {
        private const uint WM_CLOSE = 0x0010;
        private const uint WM_SIZE = 0x0005;
        private const uint WM_MOVE = 0x0003;
        private const uint WM_MOUSEMOVE = 0x0200;
        private const uint WM_MOUSEHWHEEL = 0x020E;
        private const int InitialCapacity = 256;

        // Window is 0 on a single surface backend. A pointer position is relative to the origin. A screen pointer
        // carries a guest screen point and no window, and the guest finds the window under it.
        internal struct HostEvent
        {
            public uint Message;
            public ulong WParam;
            public ulong LParam;
            public ulong Window;
            public bool HasOrigin;
            public int OriginX;
            public int OriginY;
            public bool ScreenPoint;
            public long Tick;

            // The host holds the pointer for Window while a button is down, and the point is beyond it.
            public bool Outside;

            // The place revision of the guest request whose outcome this geometry is, or 0 when the host or the user made it.
            public uint Answers;

            // Input that a program sends, with its own time and extra information.
            public bool Injected;
            public bool NeverMerges;
            public uint Time;
            public ulong ExtraInfo;
        }

        // The guest request the calling host thread applies now.
        [ThreadStatic] private static (ulong Window, uint Revision) _answering;

        internal static void BeginAnswer(ulong window, uint revision) => _answering = (window, revision);

        internal static void EndAnswer() => _answering = default;

        private static readonly object InputSync = new();
        private static HostEvent[] _input = new HostEvent[InitialCapacity];
        private static int _head;
        private static int _count;
        private static readonly List<ulong> _repaintWindows = new();
        private static readonly Dictionary<ulong, int> _pendingGeometry = new();

        // Pointer travel reported by the host input device instead of a pointer position. Motion derived from
        // positions cannot survive a warp: the host reports where the pointer ended up, not how it got there.
        internal const uint RawMouseMotion = 0x10000001;

        internal const uint PointerLeft = 0x10000002;

        // A button went down over no window of the guest, and the host may leave the focus where it is.
        internal const uint PressElsewhere = 0x10000003;

        internal static bool RawMouseAvailable;

        // NT makes no raw input before a program registers for it (RawInputRequestedForMouse).
        internal static volatile bool RawMouseWanted;

        private static int _pendingRepaint;
        private static int _closeRequested;
        private static long _unansweredClose;
        private static int _pendingDpi;

        // Filled by the GUI thread and moved into guest queues only by DrainHostEvents.
        internal static WakeSignal WakeSignal;

        // Read with no lock by the scheduler pass. A stale false costs one pass, since every producer bumps.
        internal static bool HasPending
        {
            get
            {
                return Volatile.Read(ref _count) != 0 || Volatile.Read(ref _pendingRepaint) != 0 || Volatile.Read(ref _pendingDpi) != 0
                    || _repaintWindows.Count != 0 || !_tray.IsEmpty;
            }
        }

        // Apart from the input, because a program with nothing but an icon shows no window, and input waits for one.
        private const int MaxTrayEvents = 256;
        private static readonly ConcurrentQueue<HostTrayEvent> _tray = new();
        private static uint _trayMoveIcon;

        internal static void EnqueueTray(in HostTrayEvent Event)
        {
            if (_tray.Count >= MaxTrayEvents || (Event.Message == WM_MOUSEMOVE && Interlocked.Exchange(ref _trayMoveIcon, Event.IconId) == Event.IconId))
                return;

            _tray.Enqueue(Event with { X = GuestDisplay.ToGuestX(Event.X), Y = GuestDisplay.ToGuestY(Event.Y) });
            Signal();
        }

        internal static bool TryTakeTray(out HostTrayEvent Event)
        {
            if (!_tray.TryDequeue(out Event))
                return false;

            if (Event.Message == WM_MOUSEMOVE)
                Interlocked.CompareExchange(ref _trayMoveIcon, 0, Event.IconId);
            return true;
        }

        private static void Signal()
        {
            WakeSignal?.BumpForTick();
        }

        public static void RequestClose()
        {
            if (Interlocked.Exchange(ref _closeRequested, 1) != 0)
                Brovan.Core.Helpers.Utils.Exit(0, Brovan.Core.Helpers.RunEndKind.Closed, "Closed a second time before the program answered.");

            Enqueue(WM_CLOSE, 0, 0);
        }

        // A second close of a window whose guest never took the first one means the guest stopped pumping messages.
        public static void RequestClose(ulong window)
        {
            if (window == 0)
            {
                RequestClose();
                return;
            }

            if ((ulong)Interlocked.Exchange(ref _unansweredClose, (long)window) == window)
                Brovan.Core.Helpers.Utils.Exit(0, Brovan.Core.Helpers.RunEndKind.Closed, "Closed a second time while the program stopped answering.");

            Enqueue(WM_CLOSE, 0, 0, window);
        }

        public static void AnswerClose(ulong window)
        {
            Interlocked.CompareExchange(ref _unansweredClose, 0, (long)window);
        }

        public static void Reset()
        {
            Interlocked.Exchange(ref _closeRequested, 0);
            Interlocked.Exchange(ref _unansweredClose, 0);
            Interlocked.Exchange(ref _pendingRepaint, 0);
            Interlocked.Exchange(ref _pendingDpi, 0);

            lock (InputSync)
            {
                _head = 0;
                _count = 0;
                _repaintWindows.Clear();
                _pendingGeometry.Clear();
            }
        }

        public static bool GeometryPending => IsGeometryPending(0, 0, 0);

        // An answer to an older request than the given ones does not count.
        public static bool IsGeometryPending(ulong window, uint moveRevision, uint sizeRevision)
        {
            lock (InputSync)
            {
                if (!_pendingGeometry.ContainsKey(window))
                    return false;

                for (int i = 0; i < _count; i++)
                {
                    ref HostEvent queued = ref _input[(_head + i) & (_input.Length - 1)];
                    if ((queued.Message == WM_SIZE || queued.Message == WM_MOVE) && queued.Window == window
                        && (queued.Answers == 0 || queued.Answers >= (queued.Message == WM_SIZE ? sizeRevision : moveRevision)))
                    {
                        return true;
                    }
                }

                return false;
            }
        }

        public static void MarkDpiChanged(uint dpi)
        {
            Interlocked.Exchange(ref _pendingDpi, (int)dpi);
            Signal();
        }

        public static uint ConsumeDpiChange()
        {
            return (uint)Interlocked.Exchange(ref _pendingDpi, 0);
        }

        public static void MarkRepaint()
        {
            Interlocked.Exchange(ref _pendingRepaint, 1);
            Signal();
        }

        public static void MarkRepaint(ulong window)
        {
            if (window == 0)
            {
                MarkRepaint();
                return;
            }

            lock (InputSync)
            {
                if (!_repaintWindows.Contains(window))
                    _repaintWindows.Add(window);
            }

            Signal();
        }

        public static bool ConsumeRepaint()
        {
            return Interlocked.Exchange(ref _pendingRepaint, 0) != 0;
        }

        public static bool TryTakeRepaint(out ulong window)
        {
            lock (InputSync)
            {
                int Last = _repaintWindows.Count - 1;
                if (Last < 0)
                {
                    window = 0;
                    return false;
                }

                window = _repaintWindows[Last];
                _repaintWindows.RemoveAt(Last);
                return true;
            }
        }

        public static void EnqueueRawMouseMotion(int deltaX, int deltaY)
        {
            if (!RawMouseWanted || deltaX == 0 && deltaY == 0)
                return;

            lock (InputSync)
            {
                ref HostEvent queued = ref FindMergeable(RawMouseMotion, 0);
                if (!Unsafe.IsNullRef(ref queued))
                {
                    queued.WParam = unchecked((ulong)(long)(unchecked((int)(uint)queued.WParam) + deltaX));
                    queued.LParam = unchecked((ulong)(long)(unchecked((int)(uint)queued.LParam) + deltaY));
                    Signal();
                    return;
                }

                if (_count == _input.Length)
                    Grow();

                _input[(_head + _count) & (_input.Length - 1)] = new HostEvent
                {
                    Message = RawMouseMotion,
                    WParam = unchecked((ulong)(long)deltaX),
                    LParam = unchecked((ulong)(long)deltaY)
                };
                _count++;
            }

            Signal();
        }

        public static ulong MakeLParam(int low, int high)
        {
            return (ulong)(uint)(((high & 0xFFFF) << 16) | (low & 0xFFFF));
        }

        public static void Enqueue(uint message, ulong wParam, ulong lParam)
        {
            Enqueue(message, wParam, lParam, 0);
        }

        public static void Enqueue(uint message, ulong wParam, ulong lParam, ulong window)
        {
            bool geometry = message == WM_SIZE || message == WM_MOVE;
            if (GuestDisplay.Scaled && (geometry || message is >= WM_MOUSEMOVE and <= WM_MOUSEHWHEEL))
                lParam = MakeLParam(GuestDisplay.ToGuestX((short)lParam), GuestDisplay.ToGuestY((short)(lParam >> 16)));

            Enqueue(new HostEvent
            {
                Message = message,
                WParam = wParam,
                LParam = lParam,
                Window = window,
                Answers = geometry && window != 0 && window == _answering.Window ? _answering.Revision : 0,
            });
        }

        // The point on the screen is what gets rounded, as it is when the guest asks for the cursor.
        public static void EnqueuePointer(uint message, ulong wParam, ulong lParam, ulong window, int originX, int originY, bool outside = false)
        {
            if (GuestDisplay.Scaled)
            {
                int screenX = GuestDisplay.ToGuestX(originX + (short)lParam);
                int screenY = GuestDisplay.ToGuestY(originY + (short)(lParam >> 16));
                originX = GuestDisplay.ToGuestX(originX);
                originY = GuestDisplay.ToGuestY(originY);
                lParam = MakeLParam(screenX - originX, screenY - originY);
            }

            Enqueue(new HostEvent
            {
                Message = message,
                WParam = wParam,
                LParam = lParam,
                Window = window,
                HasOrigin = true,
                OriginX = originX,
                OriginY = originY,
                Outside = outside
            });
        }

        public static void EnqueueScreenPointer(uint message, ulong wParam, int screenX, int screenY)
        {
            Enqueue(new HostEvent
            {
                Message = message,
                WParam = wParam,
                LParam = MakeLParam(screenX, screenY),
                HasOrigin = true,
                ScreenPoint = true,
            });
        }

        // A mouse reports its travel and its position in turn, so the one ends no run of the other.
        private static ref HostEvent FindMergeable(uint message, ulong window)
        {
            for (int i = _count - 1; i >= 0; i--)
            {
                ref HostEvent queued = ref _input[(_head + i) & (_input.Length - 1)];
                if (queued.Message == message && queued.Window == window)
                    return ref queued;

                if (queued.Message != RawMouseMotion && (message != RawMouseMotion || queued.Message != WM_MOUSEMOVE))
                    break;
            }

            return ref Unsafe.NullRef<HostEvent>();
        }

        private static void Enqueue(in HostEvent hostEvent)
        {
            uint message = hostEvent.Message;

            lock (InputSync)
            {
                if (message == WM_MOUSEMOVE || message == WM_SIZE || message == WM_MOVE)
                {
                    ref HostEvent queued = ref FindMergeable(message, hostEvent.Window);
                    if (!Unsafe.IsNullRef(ref queued))
                    {
                        queued = hostEvent;
                        queued.Tick = Environment.TickCount64;
                        Signal();
                        return;
                    }
                }

                if (_count == _input.Length)
                    Grow();

                ref HostEvent added = ref _input[(_head + _count) & (_input.Length - 1)];
                added = hostEvent;
                added.Tick = Environment.TickCount64;
                _count++;

                if (message == WM_SIZE || message == WM_MOVE)
                    _pendingGeometry[hostEvent.Window] = _pendingGeometry.GetValueOrDefault(hostEvent.Window) + 1;
            }

            Signal();
        }

        public static bool TryDequeue(out HostEvent hostEvent)
        {
            lock (InputSync)
            {
                if (_count == 0)
                {
                    hostEvent = default;
                    return false;
                }

                hostEvent = _input[_head];

                _head = (_head + 1) & (_input.Length - 1);
                _count--;

                uint message = hostEvent.Message;
                if ((message == WM_SIZE || message == WM_MOVE) && _pendingGeometry.TryGetValue(hostEvent.Window, out int Pending))
                {
                    if (Pending <= 1)
                        _pendingGeometry.Remove(hostEvent.Window);
                    else
                        _pendingGeometry[hostEvent.Window] = Pending - 1;
                }

                return true;
            }
        }

        private static void Grow()
        {
            HostEvent[] grown = new HostEvent[_input.Length * 2];
            int mask = _input.Length - 1;
            for (int i = 0; i < _count; i++)
                grown[i] = _input[(_head + i) & mask];

            _input = grown;
            _head = 0;
        }
    }

    public enum LinuxDisplayBackend
    {
        None,
        X11,
        Wayland
    }

    public enum WindowState
    {
        Normal,
        Minimized,
        Maximized,
        Fullscreen
    }

    public enum DpiAwareness
    {
        Unaware,
        System,
        PerMonitor
    }

    internal static class HostDisplayMetrics
    {
        internal const uint DefaultDpi = 96;

        private const int MonitorDefaultToPrimary = 0x0001;
        private const int MonitorDefaultToNearest = 0x0002;
        private const int MdtEffectiveDpi = 0;
        private const int MdtAngularDpi = 1;
        private const int MdtRawDpi = 2;
        private const int SmCxScreen = 0;
        private const int SmCyScreen = 1;
        private const int FallbackScreenWidth = 1920;
        private const int FallbackScreenHeight = 1080;
        private const int MonitorInfoSize = 40;
        private const int MonitorInfoAreaOffset = 4;
        private const int MonitorInfoWorkOffset = 20;
        private const uint MinimumDpi = 48;
        private const uint MaximumDpi = 480;

        private static readonly object Sync = new();
        private static readonly IntPtr PerMonitorAwareV2 = new(-4);
        private static readonly IntPtr SystemAware = new(-2);
        private static readonly IntPtr Unaware = new(-1);

        private static uint _systemDpi;
        private static uint _rawDpi;
        private static uint _angularDpi;
        private static int _screenWidth;
        private static int _screenHeight;
        private static int _workLeft;
        private static int _workTop;
        private static int _workRight;
        private static int _workBottom;
        private static IntPtr _pointerDisplay;

        public static bool VirtualizesUnawareWindows => GeneralHelper.IsWindows;

        /// <summary>
        /// Adopts the DPI awareness the host window was created with. Awareness is per thread on Windows, and a
        /// thread that leaves it at the process default reads window rectangles back DPI-virtualized - so a host
        /// API that reports the window's own size (a Vulkan surface's currentExtent, for one) would answer with
        /// scaled pixels that no longer match the window the guest asked for. Returns the previous context to
        /// hand back to <see cref="LeaveWindowDpiContext"/>.
        /// </summary>
        public static IntPtr EnterWindowDpiContext(DpiAwareness Awareness)
        {
            if (!GeneralHelper.IsWindows)
                return IntPtr.Zero;

            IntPtr Context = Awareness switch
            {
                DpiAwareness.PerMonitor => PerMonitorAwareV2,
                DpiAwareness.System => SystemAware,
                _ => Unaware,
            };

            try
            {
                return NativeWinImports.SetThreadDpiAwarenessContext(Context);
            }
            catch
            {
                return IntPtr.Zero;
            }
        }

        public static void LeaveWindowDpiContext(IntPtr Previous)
        {
            if (!GeneralHelper.IsWindows || Previous == IntPtr.Zero)
                return;

            try
            {
                NativeWinImports.SetThreadDpiAwarenessContext(Previous);
            }
            catch
            {
            }
        }

        public static uint SystemDpi => Read(ref _systemDpi);

        public static uint RawDpi => Read(ref _rawDpi);

        // 96 where the host does not know it, as NT answers.
        public static uint AngularDpi => Read(ref _angularDpi);

        public static int ScreenWidth => Read(ref _screenWidth);

        public static int ScreenHeight => Read(ref _screenHeight);

        // Pixels of the guest display.
        public static void GetWorkArea(out int left, out int top, out int right, out int bottom)
        {
            Ensure();
            lock (Sync)
            {
                left = _workLeft;
                top = _workTop;
                right = _workRight;
                bottom = _workBottom;
            }
        }

        // Pixels of the guest display. False on a touch-only host.
        public static bool TryGetCursorPosition(out int x, out int y)
        {
            bool found = TryGetHostCursorPosition(out x, out y);
            x = GuestDisplay.ToGuestX(x);
            y = GuestDisplay.ToGuestY(y);
            return found;
        }

        private static unsafe bool TryGetHostCursorPosition(out int x, out int y)
        {
            x = 0;
            y = 0;

            if (Brovan.Android.AndroidHost.IsActive)
                return false;

            if (OperatingSystem.IsLinux())
                return TryQueryX11Pointer(out x, out y);

            if (!GeneralHelper.IsWindows)
                return false;

            // GetPhysicalCursorPos is DPI virtualized too. Only a per-monitor aware thread gets physical pixels.
            int* point = stackalloc int[2];
            IntPtr previous = EnterWindowDpiContext(DpiAwareness.PerMonitor);
            try
            {
                if (!NativeWinImports.GetPhysicalCursorPos(point))
                    return false;
            }
            catch (EntryPointNotFoundException)
            {
                return false;
            }
            finally
            {
                LeaveWindowDpiContext(previous);
            }

            x = point[0];
            y = point[1];
            return true;
        }

        // Own connection. Xlib state is not shared with the GUI thread.
        private static bool TryQueryX11Pointer(out int x, out int y)
        {
            x = 0;
            y = 0;

            lock (Sync)
            {
                try
                {
                    if (_pointerDisplay == IntPtr.Zero)
                        _pointerDisplay = X11.OpenDisplay();

                    if (_pointerDisplay == IntPtr.Zero)
                        return false;

                    IntPtr root = X11.XRootWindow(_pointerDisplay, X11.XDefaultScreen(_pointerDisplay));
                    return X11.XQueryPointer(_pointerDisplay, root, out _, out _, out x, out y, out _, out _, out _) != 0;
                }
                catch (DllNotFoundException)
                {
                    return false;
                }
                catch (EntryPointNotFoundException)
                {
                    return false;
                }
            }
        }

        public static void Invalidate()
        {
            lock (Sync)
                _systemDpi = 0;
        }

        // Invalidate can run on the GUI thread between the two steps, so both are under the lock.
        private static T Read<T>(ref T value)
        {
            lock (Sync)
            {
                Ensure();
                return value;
            }
        }

        private static void Ensure()
        {
            lock (Sync)
            {
                if (_systemDpi != 0)
                    return;

                ReadHost();
                GuestDisplay.Begin(_screenWidth, _screenHeight);
                if (!GuestDisplay.Scaled)
                    return;

                _screenWidth = GuestDisplay.ToGuestX(_screenWidth);
                _screenHeight = GuestDisplay.ToGuestY(_screenHeight);
                _workLeft = GuestDisplay.ToGuestX(_workLeft);
                _workTop = GuestDisplay.ToGuestY(_workTop);
                _workRight = GuestDisplay.ToGuestX(_workRight);
                _workBottom = GuestDisplay.ToGuestY(_workBottom);
                _rawDpi = GuestDisplay.ToGuestDpi(_rawDpi);
                _angularDpi = GuestDisplay.ToGuestDpi(_angularDpi);
            }
        }

        private static void ReadHost()
        {
            lock (Sync)
            {
                _systemDpi = DefaultDpi;
                _rawDpi = DefaultDpi;
                _angularDpi = DefaultDpi;
                _screenWidth = FallbackScreenWidth;
                _screenHeight = FallbackScreenHeight;
                SetWorkAreaToScreen();

                if (Brovan.Android.AndroidHost.IsActive)
                {
                    EnsureFromAndroidSurface();
                    SetWorkAreaToScreen();
                    return;
                }

                if (OperatingSystem.IsLinux())
                {
                    EnsureFromX11();
                    return;
                }

                if (!GeneralHelper.IsWindows)
                    return;

                IntPtr previous = IntPtr.Zero;
                try
                {
                    previous = NativeWinImports.SetThreadDpiAwarenessContext(PerMonitorAwareV2);

                    IntPtr monitor = NativeWinImports.MonitorFromWindow(IntPtr.Zero, MonitorDefaultToPrimary);
                    if (monitor != IntPtr.Zero)
                    {
                        if (NativeWinImports.GetDpiForMonitor(monitor, MdtEffectiveDpi, out uint effectiveDpi, out _) == 0 && effectiveDpi != 0)
                            _systemDpi = effectiveDpi;

                        if (NativeWinImports.GetDpiForMonitor(monitor, MdtRawDpi, out uint rawDpi, out _) == 0 && rawDpi != 0)
                            _rawDpi = rawDpi;
                        else
                            _rawDpi = _systemDpi;

                        if (NativeWinImports.GetDpiForMonitor(monitor, MdtAngularDpi, out uint angularDpi, out _) == 0 && angularDpi != 0)
                            _angularDpi = angularDpi;
                    }

                    int width = NativeWinImports.GetSystemMetrics(SmCxScreen);
                    int height = NativeWinImports.GetSystemMetrics(SmCyScreen);
                    if (width > 0 && height > 0)
                    {
                        _screenWidth = width;
                        _screenHeight = height;
                    }

                    SetWorkAreaToScreen();
                    if (monitor != IntPtr.Zero)
                        ReadMonitorWorkArea(monitor);
                }
                catch
                {
                }
                finally
                {
                    if (previous != IntPtr.Zero)
                    {
                        try
                        {
                            NativeWinImports.SetThreadDpiAwarenessContext(previous);
                        }
                        catch
                        {
                        }
                    }
                }
            }
        }

        private static void SetWorkAreaToScreen()
        {
            _workLeft = 0;
            _workTop = 0;
            _workRight = _screenWidth;
            _workBottom = _screenHeight;
        }

        private static void ReadMonitorWorkArea(IntPtr monitor)
        {
            if (!TryReadMonitorInfo(monitor, out _, out GdiClipRect work) || work.Right <= work.Left || work.Bottom <= work.Top)
                return;

            _workLeft = work.Left;
            _workTop = work.Top;
            _workRight = work.Right;
            _workBottom = work.Bottom;
        }

        internal static bool TryGetMonitorAreas(IntPtr window, out GdiClipRect area, out GdiClipRect work)
            => TryReadMonitorInfo(NativeWinImports.MonitorFromWindow(window, MonitorDefaultToNearest), out area, out work);

        private static unsafe bool TryReadMonitorInfo(IntPtr monitor, out GdiClipRect area, out GdiClipRect work)
        {
            Span<byte> info = stackalloc byte[MonitorInfoSize];
            info.Clear();
            BinaryPrimitives.WriteInt32LittleEndian(info, MonitorInfoSize);

            bool read;
            fixed (byte* buffer = info)
                read = NativeWinImports.GetMonitorInfoW(monitor, buffer);

            area = ReadMonitorRect(info.Slice(MonitorInfoAreaOffset));
            work = ReadMonitorRect(info.Slice(MonitorInfoWorkOffset));
            return read;
        }

        private static GdiClipRect ReadMonitorRect(ReadOnlySpan<byte> rect) => new GdiClipRect
        {
            Left = BinaryPrimitives.ReadInt32LittleEndian(rect),
            Top = BinaryPrimitives.ReadInt32LittleEndian(rect.Slice(4)),
            Right = BinaryPrimitives.ReadInt32LittleEndian(rect.Slice(8)),
            Bottom = BinaryPrimitives.ReadInt32LittleEndian(rect.Slice(12)),
        };

        private static void EnsureFromAndroidSurface()
        {
            int width = Brovan.Android.AndroidHost.Width;
            int height = Brovan.Android.AndroidHost.Height;
            if (width > 0 && height > 0)
            {
                _screenWidth = width;
                _screenHeight = height;
            }

            uint density = (uint)Brovan.Android.AndroidHost.DensityDpi;
            if (density >= MinimumDpi && density <= MaximumDpi)
            {
                _systemDpi = density;
                _rawDpi = density;
            }
        }

        private static void EnsureFromX11()
        {
            IntPtr display = IntPtr.Zero;
            try
            {
                display = X11.OpenDisplay();
                if (display == IntPtr.Zero)
                    return;

                if (!HasX11Render(display))
                    GuestDisplay.Refuse("no-xrender");

                int screen = X11.XDefaultScreen(display);
                int width = X11.XDisplayWidth(display, screen);
                int height = X11.XDisplayHeight(display, screen);
                if (width > 0 && height > 0)
                {
                    _screenWidth = width;
                    _screenHeight = height;
                }

                SetWorkAreaToScreen();
                ReadX11WorkArea(display, screen);

                if (TryReadXftDpi(X11.XResourceManagerString(display), out uint dpi))
                {
                    _systemDpi = dpi;
                    _rawDpi = dpi;
                }
            }
            catch (DllNotFoundException)
            {
            }
            catch (EntryPointNotFoundException)
            {
            }
            finally
            {
                if (display != IntPtr.Zero)
                    X11.XCloseDisplay(display);
            }
        }

        private static bool HasX11Render(IntPtr display)
        {
            try
            {
                return X11.XRenderQueryExtension(display, out _, out _) != 0;
            }
            catch (Exception Error) when (Error is DllNotFoundException or EntryPointNotFoundException)
            {
                return false;
            }
        }

        // _NET_WORKAREA holds x, y, width and height for each desktop.
        private static void ReadX11WorkArea(IntPtr display, int screen)
        {
            IntPtr atom = X11.XInternAtom(display, "_NET_WORKAREA", 1);
            if (atom == IntPtr.Zero)
                return;

            if (X11.XGetWindowProperty(display, X11.XRootWindow(display, screen), atom, 0, 4, 0, IntPtr.Zero, out _, out int format, out ulong count, out _, out IntPtr data) != 0 || data == IntPtr.Zero)
                return;

            try
            {
                // A format of 32 means an array of long, not of int32, on LP64.
                if (format != 32 || count < 4)
                    return;

                int x = (int)Marshal.ReadIntPtr(data, 0);
                int y = (int)Marshal.ReadIntPtr(data, IntPtr.Size);
                int width = (int)Marshal.ReadIntPtr(data, IntPtr.Size * 2);
                int height = (int)Marshal.ReadIntPtr(data, IntPtr.Size * 3);
                if (width <= 0 || height <= 0)
                    return;

                _workLeft = x;
                _workTop = y;
                _workRight = x + width;
                _workBottom = y + height;
            }
            finally
            {
                X11.XFree(data);
            }
        }

        private static bool TryReadXftDpi(IntPtr resourceString, out uint dpi)
        {
            dpi = 0;
            if (resourceString == IntPtr.Zero)
                return false;

            string resources = Marshal.PtrToStringUTF8(resourceString);
            if (string.IsNullOrEmpty(resources))
                return false;

            foreach (string line in resources.Split('\n'))
            {
                int separator = line.IndexOf(':');
                if (separator < 0 || !line.AsSpan(0, separator).TrimEnd().SequenceEqual("Xft.dpi"))
                    continue;

                if (!uint.TryParse(line.AsSpan(separator + 1).Trim(), out uint parsed))
                    return false;

                if (parsed < MinimumDpi || parsed > MaximumDpi)
                    return false;

                dpi = parsed;
                return true;
            }

            return false;
        }
    }

    public sealed record WindowOptions
    {
        public string Title { get; init; } = string.Empty;
        public string AppId { get; init; } = string.Empty;
        public int Width { get; init; } = 800;
        public int Height { get; init; } = 600;
        public int X { get; init; } = 0;
        public int Y { get; init; } = 0;
        public bool Visible { get; init; } = true;
        public bool Resizable { get; init; } = true;
        public bool Decorated { get; init; } = true;
        public bool Center { get; init; } = false;
        public WindowState State { get; init; } = WindowState.Normal;
        public DpiAwareness DpiAwareness { get; init; } = DpiAwareness.Unaware;
    }

    public struct WindowData
    {
        public string Title;
        public string Class;
        public int Width;
        public int Height;
        public int X;
        public int Y;
        public bool Show;
        public bool Resizable;
        public bool Decorated;
        public bool Center;
        public WindowState State;
    }

    public interface ITextRenderSupport
    {
        void RenderText(IntPtr windowHandle, ulong hwnd, IntPtr font, string text, int x, int y, int rectLeft, int rectTop, int rectRight, int rectBottom, uint options,
            uint textColor, uint backColor, bool opaque, GdiClipRect[] clip);

        // Called on a backend with realized font facts only.
        void RenderText(IntPtr windowHandle, IntPtr font, string text, TextLayout layout, int x, int y, in GdiClipRect rect, uint options,
            uint textColor, uint backColor, bool opaque, GdiClipRect[] clip)
        {
        }
    }

    public enum GdiPrimitiveKind
    {
        Line,
        FillRect,
        Rectangle,
        Ellipse,
        RoundRect,
        Polygon,
        Polyline,
        Blit,
        Copy
    }

    public struct GdiPenDescriptor
    {
        public uint ColorRef;
        public int Width;
    }

    public struct GdiBrushDescriptor
    {
        public uint ColorRef;
    }

    public struct GdiPoint
    {
        public int X;
        public int Y;
    }

    public struct GdiClipRect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    public struct GdiPrimitive
    {
        public ulong Hwnd;

        public GdiPrimitiveKind Kind;
        public int X1;
        public int Y1;
        public int X2;
        public int Y2;
        public uint Rop;
        public int RoundedWidth;
        public int RoundedHeight;
        public GdiPoint[] Points;
        public GdiPenDescriptor Pen;
        public GdiBrushDescriptor Brush;
        public bool HasPen;
        public bool HasBrush;

        // Blit only. Top-down 32 bit rows, stretched onto the destination rectangle.
        public uint[] Pixels;
        public bool PixelsPooled;
        public int SourceWidth;
        public int SourceHeight;

        // Blit only, in place of Pixels. Top-down 32 bit rows RowPitch bytes apart, each readable for RowPitch bytes
        // until the frame is consumed. Red is the low byte of a pixel when RowsRedFirst is set, blue otherwise.
        public IntPtr Rows;
        public int RowPitch;
        public bool RowsRedFirst;

        // Blit only. Composites the pixels onto the window with this BLENDFUNCTION instead of copying them.
        public bool Blend;
        public uint BlendFunction;

        // Blit only. A frame drawn as DWM would draw it.
        public bool Presented;

        // Copy only. Read from the same surface as it was before the copy.
        public int SourceX;
        public int SourceY;

        // Null draws anywhere, empty draws nothing. Shared and never changed once built.
        public GdiClipRect[] Clip;
    }

    public interface IGdiRenderSupport
    {
        void ExecuteGdiPrimitive(IntPtr windowHandle, GdiPrimitive primitive);

        // False gives the blit's Rows to ExecuteGdiPrimitive as Pixels the GUI thread copied.
        bool DrawsRows(in GdiPrimitive primitive) => false;
    }

    public interface IKeyboardTranslateSupport
    {
        // A negative character count marks a dead key.
        int TranslateKey(uint virtualKey, uint scanCode, ReadOnlySpan<byte> keyState, Span<char> output);
    }

    public struct TextMetricsData
    {
        public int Height;
        public int Ascent;
        public int Descent;
        public int InternalLeading;
        public int ExternalLeading;
        public int AveCharWidth;
        public int MaxCharWidth;
        public int Weight;
        public int Overhang;
        public int DigitizedAspectX;
        public int DigitizedAspectY;
        public ushort FirstChar;
        public ushort LastChar;
        public ushort DefaultChar;
        public ushort BreakChar;
        public byte Italic;
        public byte Underlined;
        public byte StruckOut;
        public byte PitchAndFamily;
        public byte CharSet;
    }

    public readonly record struct FontDescription(
        int Height,
        int Width,
        int Weight,
        bool Italic,
        bool Underline,
        bool StrikeOut,
        byte CharSet,
        byte PitchAndFamily,
        string FaceName,
        byte OutPrecision,
        byte Quality,
        int Escapement = 0,
        int Orientation = 0);

    // x' = x * M11 + y * M21 + Dx and y' = x * M12 + y * M22 + Dy, as in an XFORM.
    public readonly record struct WorldTransform(float M11, float M12, float M21, float M22, float Dx, float Dy)
    {
        public static WorldTransform Identity => new WorldTransform(1, 0, 0, 1, 0, 0);

        public bool IsShift => M11 == 1 && M12 == 0 && M21 == 0 && M22 == 1;

        // This one first and then the next.
        public WorldTransform Then(in WorldTransform Next) => new WorldTransform(
            M11 * Next.M11 + M12 * Next.M21,
            M11 * Next.M12 + M12 * Next.M22,
            M21 * Next.M11 + M22 * Next.M21,
            M21 * Next.M12 + M22 * Next.M22,
            Dx * Next.M11 + Dy * Next.M21 + Next.Dx,
            Dx * Next.M12 + Dy * Next.M22 + Next.Dy);
    }

    // The numbers of a DC from which GDI makes its transform.
    public readonly record struct DcMapping(bool Advanced, int WindowX, int WindowY, int WindowCx, int WindowCy,
        int ViewportX, int ViewportY, int ViewportCx, int ViewportCy, WorldTransform World)
    {
        // What decides how a font looks.
        public DcMapping Linear => new DcMapping(Advanced, 0, 0, WindowCx, WindowCy, 0, 0, ViewportCx, ViewportCy, World with { Dx = 0, Dy = 0 });
    }

    // What the string and its position do not say. Plain text has none.
    public sealed class TextLayout
    {
        // One advance for each character, or a pair of them with EtoPdy. Null when the font gives the advances.
        public int[] Dx;

        // The TA_* bits of the position.
        public uint Align;

        // All that the text can touch, in pixels.
        public GdiClipRect Box;

        // The pixels that a turned rectangle leaves of the text. Null without one.
        public GdiClipRect[] CutTo;

        // With a mapping the position is logical and the shift moves its device pixels. Without one the position is a pixel.
        public DcMapping? Mapping;
        public int ShiftX;
        public int ShiftY;
    }

    public sealed class FontFamilyData
    {
        public string FaceName;
        public string FullName;
        public string Style;
        public byte CharSet;
        public byte PitchAndFamily;
        public int Weight;
        public bool Italic;

        // RASTER_FONTTYPE, DEVICE_FONTTYPE, TRUETYPE_FONTTYPE.
        public uint FontType;

        public TextMetricsData Metrics;
        public uint NtmFlags;
        public uint SizeEm;
        public uint CellHeight;
        public uint AvgWidth;
    }

    public static class HostColor
    {
        // A COLORREF is 0x00BBGGRR, a 32 bit DIB pixel is 0x00RRGGBB.
        public static uint FromColorRef(uint colorRef)
            => ((colorRef & 0x000000FF) << 16) | (colorRef & 0x0000FF00) | ((colorRef & 0x00FF0000) >> 16);

        public const uint AlphaFormatSourceAlpha = 1;

        // Composites one 0xAARRGGBB pixel with a BLENDFUNCTION, as AlphaBlend does.
        public static uint Blend(uint function, uint source, uint destination)
        {
            uint constant = (function >> 16) & 0xFF;
            uint alpha = source >> 24;
            bool sourceAlpha = (function >> 24 & AlphaFormatSourceAlpha) != 0;

            // NT vAlphaPerPixelAndConst: with a constant below 255 a transparent pixel draws nothing, and an opaque one is a constant blend.
            if (sourceAlpha && constant != 255 && alpha == 0)
                return destination;

            if (!sourceAlpha || (constant != 255 && alpha == 255))
            {
                uint result = 0;
                for (int shift = 0; shift < 32; shift += 8)
                    result |= Div255((source >> shift & 0xFF) * constant + (destination >> shift & 0xFF) * (255 - constant)) << shift;
                return result;
            }

            uint scaled = constant == 255 ? source : Scale(source, constant);

            // NT adds whole pixels, so unpremultiplied input can carry between channels.
            return scaled + Scale(destination, 255 - (scaled >> 24));
        }

        private static uint Scale(uint pixel, uint factor)
        {
            uint result = 0;
            for (int shift = 0; shift < 32; shift += 8)
                result |= Div255((pixel >> shift & 0xFF) * factor) << shift;
            return result;
        }

        // The result can be the source or the destination row.
        public static void BlendRow(uint function, ReadOnlySpan<uint> source, ReadOnlySpan<uint> destination, Span<uint> result)
        {
            int count = result.Length;
            if (source.Length < count || destination.Length < count)
                throw new ArgumentException("A blended row is shorter than its result.", nameof(result));

            int column = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                uint constant = (function >> 16) & 0xFF;
                bool sourceAlpha = (function >> 24 & AlphaFormatSourceAlpha) != 0;
                Vector128<ushort> weight = Vector128.Create((ushort)constant);
                Vector128<ushort> rest = Vector128.Create((ushort)(255 - constant));
                Vector128<uint> full = Vector128.Create(255u);
                for (; column <= count - Vector128<uint>.Count; column += Vector128<uint>.Count)
                {
                    Vector128<uint> pixels = Vector128.Create(source.Slice(column, Vector128<uint>.Count));
                    Vector128<uint> below = Vector128.Create(destination.Slice(column, Vector128<uint>.Count));
                    Vector128<uint> blended = default;
                    if (!sourceAlpha || constant != 255)
                    {
                        Vector128<ushort> low = Div255(LowBytes(pixels) * weight + LowBytes(below) * rest);
                        Vector128<ushort> high = Div255(HighBytes(pixels) * weight + HighBytes(below) * rest);
                        blended = (low | high << 8).AsUInt32();
                    }

                    if (sourceAlpha)
                    {
                        Vector128<uint> alpha = pixels >>> 24;
                        Vector128<uint> scaled = constant == 255 ? pixels : Scale(pixels, weight);
                        Vector128<uint> left = full - (scaled >>> 24);
                        Vector128<uint> mixed = scaled + Scale(below, (left | left << 16).AsUInt16());
                        blended = constant == 255 ? mixed
                            : Vector128.ConditionalSelect(Vector128.Equals(alpha, full), blended,
                                Vector128.ConditionalSelect(Vector128.Equals(alpha, Vector128<uint>.Zero), below, mixed));
                    }

                    blended.CopyTo(result.Slice(column, Vector128<uint>.Count));
                }
            }

            for (; column < count; column++)
                result[column] = Blend(function, source[column], destination[column]);
        }

        internal static Vector128<ushort> LowBytes(Vector128<uint> pixels) => pixels.AsUInt16() & Vector128.Create((ushort)0xFF);

        internal static Vector128<ushort> HighBytes(Vector128<uint> pixels) => (pixels >>> 8).AsUInt16() & Vector128.Create((ushort)0xFF);

        private static Vector128<uint> Scale(Vector128<uint> pixels, Vector128<ushort> factor)
            => (Div255(LowBytes(pixels) * factor) | Div255(HighBytes(pixels) * factor) << 8).AsUInt32();

        // (value + 127) / 255 for a value up to 255 * 255.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        internal static Vector128<ushort> Div255(Vector128<ushort> value)
        {
            Vector128<ushort> rounded = value + Vector128.Create((ushort)127);
            return (rounded + Vector128<ushort>.One + (rounded >>> 8)) >>> 8;
        }

        private static uint Div255(uint value) => (value + 127) / 255;
    }

    public interface ITextMetricsSupport
    {
        // A zero font is the host's own default.
        bool MeasureText(IntPtr font, string text, out int width, out int height);

        bool GetTextMetrics(IntPtr font, out TextMetricsData metrics);

        // The buffer is top-down 32 bit, the colours are COLORREF. The caller has already clipped and filled the rectangle.
        bool RasterizeText(IntPtr font, string text, Span<uint> pixels, int width, int height,
            int x, int y, uint textColor, uint backColor, bool opaque, uint options);

        // A backend without per-font objects still returns a non-zero token, because zero means failure.
        IntPtr CreateFont(in FontDescription description);

        void DeleteFont(IntPtr font);

        // A font that measures and draws as this one does in a DC with the mapping. Zero without realized font facts.
        IntPtr CreateScaledFont(IntPtr font, in DcMapping mapping) => IntPtr.Zero;

        // No face name asks for every face, a face name for that family's styles.
        IReadOnlyList<FontFamilyData> EnumerateFontFamilies(string faceName, byte charSet);

        // True when the members below give GDI's answer for every font, so a failure is final. They never get a zero font.
        bool HasRealizedFontFacts => false;

        bool RasterizeText(IntPtr font, string text, TextLayout layout, Span<uint> pixels, int width, int height,
            int x, int y, uint textColor, uint backColor, bool opaque, uint options) => false;

        // The path that a text makes, in 1/16 pixels and with the types of GetPath. The rectangle has the units of the position.
        bool TraceText(IntPtr font, string text, TextLayout layout, int x, int y, in GdiClipRect rect, bool opaque, uint options, int maxPoints,
            out GdiPoint[] points, out byte[] types)
        {
            points = null;
            types = null;
            return false;
        }

        uint GetFontData(IntPtr font, uint table, uint offset, Span<byte> buffer) => NoFontData;

        string GetRealizedFace(IntPtr font) => null;

        // Fills a FONT_REALIZATION_INFO or FONT_REALIZATION_INFO2 whose first field gives its size, as win32k does.
        bool GetRealizationInfo(IntPtr font, Span<byte> info) => false;

        // The GCP_* and FLI_* bits win32k gives for the font, before gdi32 adds its own for the DC's charset.
        bool GetFontLanguageInfo(IntPtr font, out uint info)
        {
            info = 0;
            return false;
        }

        bool GetOutlineTextMetrics(IntPtr font, out OutlineTextMetricsData metrics)
        {
            metrics = null;
            return false;
        }

        // An empty codes span means the run from first. Values are ints or float bits, as the flags say.
        bool GetCharWidths(IntPtr font, uint first, ReadOnlySpan<ushort> codes, CharWidthFlags flags, Span<uint> widths) => false;

        // An empty codes span means the run from first. A, B and C are ints or float bits, as the flags say.
        bool GetCharAbcWidths(IntPtr font, uint first, ReadOnlySpan<ushort> codes, AbcWidthFlags flags, Span<uint> abc) => false;

        uint GetGlyphOutline(IntPtr font, ushort code, uint format, in Mat2Data matrix, bool ignoreRotation,
            out GlyphMetricsData metrics, Span<byte> buffer)
        {
            metrics = default;
            return NoFontData;
        }

        uint GetGlyphIndices(IntPtr font, bool countGlyphs, ReadOnlySpan<ushort> text, Span<ushort> indices, uint mode,
            bool subset) => NoFontData;

        uint GetKerningPairs(IntPtr font, Span<KerningPairData> pairs) => 0;

        // Returns the GLYPHSET size and writes the set only when the span holds it.
        uint GetUnicodeRanges(IntPtr font, Span<byte> glyphSet) => 0;

        public const uint NoFontData = 0xFFFFFFFF;
        public const uint EtoOpaque = 0x0002;
        public const uint EtoClipped = 0x0004;
        public const uint EtoGlyphIndex = 0x0010;
        public const uint EtoPdy = 0x2000;
    }

    [Flags]
    public enum CharWidthFlags : uint
    {
        None = 0,
        Overhang = 0x1,
        Integer = 0x2,
        GlyphIndices = 0x8,
    }

    [Flags]
    public enum AbcWidthFlags : uint
    {
        None = 0,
        Integer = 0x1,
        GlyphIndices = 0x2,
    }

    // The host's OUTLINETEXTMETRICW. Head is the part x86 and x64 share, and Diff is TMDIFF.
    // NameOffsets index Names, with uint.MaxValue for a missing name.
    public sealed class OutlineTextMetricsData
    {
        public const int HeadSize = 200;

        public byte[] Image;
        public int NamesStart;
        public uint[] NameOffsets;
        public ulong Diff;

        public ReadOnlySpan<byte> Head => Image.AsSpan(0, HeadSize);
        public ReadOnlySpan<byte> Names => Image.AsSpan(NamesStart);
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct GlyphMetricsData
    {
        public uint BlackBoxX;
        public uint BlackBoxY;
        public int OriginX;
        public int OriginY;
        public short CellIncX;
        public short CellIncY;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct Mat2Data
    {
        public uint M11;
        public uint M12;
        public uint M21;
        public uint M22;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct KerningPairData
    {
        public ushort First;
        public ushort Second;
        public int Amount;
    }

    public interface IDisplayConnection : IDisposable
    {
        IWindow CreateWindow(WindowOptions options);

        void PumpEvents();

        /// <summary>
        /// Blocks the calling thread until the host has an event to dispatch, <see cref="Wake"/> is called,
        /// or the timeout elapses. Polling the backend on a fixed interval instead would floor input latency
        /// at the poll period, so the wait has to be armed on both the host event source and the wake object.
        /// </summary>
        void WaitForEvents(int timeoutMilliseconds);

        void Wake();

        // A host can keep the GUI thread in a loop of its own, below PumpEvents, while the user moves a window or holds a menu open.
        void ServeHostLoops(Func<bool> passLeavesWork)
        {
        }

        // The pointer over every window. Null hides it.
        void SetCursor(HostCursor cursor)
        {
        }

        bool IsConnected { get; }

        IntPtr NativeHandle { get; }
    }

    public interface IWindow : IDisposable
    {
        string Title { get; set; }

        int Width { get; set; }

        int Height { get; set; }

        bool Visible { get; set; }

        WindowState State { get; set; }

        bool Resizable { get; }

        bool Decorated { get; set; }

        void Present();

        void WarpCursor(int clientX, int clientY);

        void SetCursorClip(bool enabled, int clientLeft, int clientTop, int clientRight, int clientBottom);

        IntPtr NativeHandle { get; }

        void Show();

        void Hide();

        void Close();
    }

    // Surface coordinates. Depth counts the parents. Visible is what the windows around leave of it, and null while WM_SETREDRAW holds the window back.
    public struct ChildSurfacePlace
    {
        public ulong Window;
        public int X;
        public int Y;
        public int Width;
        public int Height;
        public int Depth;
        public GdiClipRect[] Visible;

        public readonly bool HasBoundsOf(in ChildSurfacePlace other) => X == other.X && Y == other.Y && Width == other.Width && Height == other.Height;

        public readonly bool Matches(in ChildSurfacePlace other)
        {
            return Window == other.Window && HasBoundsOf(other) && Depth == other.Depth && (Visible == null) == (other.Visible == null)
                && MemoryMarshal.AsBytes<GdiClipRect>(Visible).SequenceEqual(MemoryMarshal.AsBytes<GdiClipRect>(other.Visible));
        }
    }

    // In guest pixels up to EnqueueTopLevel and in host pixels after it, apart from the shape. Both are pixels of its DPI awareness.
    public struct TopLevelFrame
    {
        public ulong Window;
        public ulong Owner;
        public string Title;
        public int ClientX;
        public int ClientY;
        public int ClientWidth;
        public int ClientHeight;
        public int GuestInsetLeft;
        public int GuestInsetTop;
        public int GuestInsetRight;
        public int GuestInsetBottom;
        public uint Style;

        // The style without what GetHostStyle does to it.
        public uint GuestStyle;
        public uint ExStyle;
        public bool Visible;
        public bool Enabled;
        public WindowState State;
        public DpiAwareness DpiAwareness;

        public readonly int ContentX => ClientX - GuestInsetLeft;
        public readonly int ContentY => ClientY - GuestInsetTop;
        public readonly int ContentWidth => ClientWidth + GuestInsetLeft + GuestInsetRight;
        public readonly int ContentHeight => ClientHeight + GuestInsetTop + GuestInsetBottom;

        public bool LayeredByAttributes;
        public uint LayeredFlags;
        public uint LayeredColorKey;
        public byte LayeredAlpha;

        // WinWindow.Shape, and where the corner of the guest window is from the content rect.
        public GdiClipRect[] Shape;
        public int ShapeX;
        public int ShapeY;

        // Of the children whose swapchain presents to this host window, null without one.
        public ChildSurfacePlace[] ChildSurfaces;

        public bool HostGeometryStale;

        public uint PlaceRevision;
        public uint StateRevision;
        public uint MoveRevision;
        public uint SizeRevision;

        // A shape is never changed in place.
        public bool HasShapeOf(in TopLevelFrame other) => ReferenceEquals(Shape, other.Shape) && ShapeX == other.ShapeX && ShapeY == other.ShapeY;

        public readonly bool TryGetPlace(ulong window, out ChildSurfacePlace place)
        {
            foreach (ref readonly ChildSurfacePlace candidate in ChildSurfaces.AsSpan())
            {
                if (candidate.Window == window)
                {
                    place = candidate;
                    return true;
                }
            }

            place = default;
            return false;
        }

        private readonly bool HasPlacesOf(in TopLevelFrame other)
        {
            if ((ChildSurfaces?.Length ?? 0) != (other.ChildSurfaces?.Length ?? 0))
                return false;

            for (int i = 0; i < (ChildSurfaces?.Length ?? 0); i++)
            {
                if (!ChildSurfaces[i].Matches(other.ChildSurfaces[i]))
                    return false;
            }

            return true;
        }

        public bool Matches(in TopLevelFrame other)
        {
            return PlaceRevision == other.PlaceRevision
                && StateRevision == other.StateRevision
                && HasShapeOf(other)
                && HasPlacesOf(other)
                && Owner == other.Owner
                && ClientX == other.ClientX
                && ClientY == other.ClientY
                && ClientWidth == other.ClientWidth
                && ClientHeight == other.ClientHeight
                && GuestInsetLeft == other.GuestInsetLeft
                && GuestInsetTop == other.GuestInsetTop
                && GuestInsetRight == other.GuestInsetRight
                && GuestInsetBottom == other.GuestInsetBottom
                && Style == other.Style
                && GuestStyle == other.GuestStyle
                && ExStyle == other.ExStyle
                && Visible == other.Visible
                && Enabled == other.Enabled
                && State == other.State
                && DpiAwareness == other.DpiAwareness
                && LayeredByAttributes == other.LayeredByAttributes
                && LayeredFlags == other.LayeredFlags
                && LayeredColorKey == other.LayeredColorKey
                && LayeredAlpha == other.LayeredAlpha
                && string.Equals(Title, other.Title, StringComparison.Ordinal);
        }
    }

    /// <summary>
    /// Pixels is the dirty block as premultiplied top-down 32 bit rows, or null when only position or blend changes.
    /// </summary>
    public sealed class LayeredUpdate
    {
        public int X;
        public int Y;
        public int Width;
        public int Height;
        public uint[] Pixels;
        public bool PixelsPooled;
        public int DirtyLeft;
        public int DirtyTop;
        public int DirtyWidth;
        public int DirtyHeight;
        public uint ColorKey;
        public byte ConstantAlpha;
        public byte AlphaFormat;
        public uint Flags;
    }

    public static class LayeredPixels
    {
        public const uint ColorKey = 1;
        public const uint Alpha = 2;
        private const byte SourceAlpha = 1;

        // The target holds premultiplied 0xAARRGGBB. The host applies the constant alpha to the whole window.
        public static void Apply(LayeredUpdate update, Span<uint> target)
        {
            if (update.Pixels == null || update.Width <= 0 || update.Height <= 0 || (long)update.Width * update.Height > target.Length
                || update.DirtyWidth <= 0 || update.DirtyHeight <= 0 || (long)update.DirtyWidth * update.DirtyHeight > update.Pixels.Length)
            {
                return;
            }

            int left = Math.Max(update.DirtyLeft, 0);
            int top = Math.Max(update.DirtyTop, 0);
            int right = (int)Math.Min((long)update.DirtyLeft + update.DirtyWidth, update.Width);
            int bottom = (int)Math.Min((long)update.DirtyTop + update.DirtyHeight, update.Height);
            if (right <= left)
                return;

            bool keyed = (update.Flags & ColorKey) != 0;
            uint keyRgb = HostColor.FromColorRef(update.ColorKey);
            uint opaque = (update.Flags & Alpha) != 0 && update.AlphaFormat == SourceAlpha ? 0 : 0xFF000000;

            for (int row = top; row < bottom; row++)
            {
                ReadOnlySpan<uint> source = update.Pixels.AsSpan((row - update.DirtyTop) * update.DirtyWidth + left - update.DirtyLeft, right - left);
                Span<uint> destination = target.Slice(row * update.Width + left, right - left);
                ApplyRow(source, destination, keyed, keyRgb, opaque);
            }
        }

        internal static void ApplyRow(ReadOnlySpan<uint> source, Span<uint> destination, bool keyed, uint keyRgb, uint opaque)
        {
            if (!keyed && opaque == 0)
            {
                source.CopyTo(destination);
                return;
            }

            int i = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> key = Vector128.Create(keyRgb);
                Vector128<uint> colour = Vector128.Create(0x00FFFFFFu);
                Vector128<uint> bits = Vector128.Create(opaque);
                for (; i <= source.Length - Vector128<uint>.Count; i += Vector128<uint>.Count)
                {
                    Vector128<uint> pixels = Vector128.Create(source.Slice(i, Vector128<uint>.Count));
                    Vector128<uint> result = pixels | bits;
                    if (keyed)
                        result = Vector128.AndNot(result, Vector128.Equals(pixels & colour, key));

                    result.CopyTo(destination.Slice(i, Vector128<uint>.Count));
                }
            }

            for (; i < source.Length; i++)
            {
                uint pixel = source[i];
                destination[i] = keyed && (pixel & 0x00FFFFFF) == keyRgb ? 0 : pixel | opaque;
            }
        }
    }

    public interface ITopLevelWindow : IWindow
    {
        // What the window was made with. Its bounds and points are in the pixels this awareness sees.
        DpiAwareness DpiAwareness => DpiAwareness.Unaware;

        void SetFrame(uint style, uint guestStyle, uint exStyle);

        // Command is an SC_MOVE or SC_SIZE with its detail in the low bits.
        void BeginFrameDrag(uint command);

        void SetOwner(ITopLevelWindow owner);

        void SetClientBounds(int x, int y, int width, int height);

        void SetEnabled(bool enabled);

        // Rectangles from x and y of the content rect. Null for the whole window.
        void SetShape(GdiClipRect[] rects, int x, int y);

        void SetShown(bool shown);

        bool IsForeground { get; }

        // Insists when the program may take the foreground from another process.
        void Activate(bool insists);

        void SetLayeredAttributes(uint colorKey, byte alpha, uint flags);

        void UpdateLayered(LayeredUpdate update);

        // A swapchain can take NativeHandle from now on. The pixels of the window stay visible until its first picture.
        void ReservePresentation();

        // The window keeps its own pixels off NativeHandle until EndPresentation.
        void BeginPresentation();

        void EndPresentation();

        bool TryCreateClientSurface(int x, int y, int width, int height, out IPresentationSurface surface);

        // Premultiplied BGRA at x and y of the content rect, above any presentation surface.
        void ShowOverlay(int x, int y, ReadOnlySpan<uint> pixels, int width, int height);

        void HideOverlay();
    }

    // A swapchain presents to NativeHandle. The surface takes no input, so its parent gets the mouse and keeps the focus.
    public interface IPresentationSurface : IDisposable
    {
        IntPtr NativeHandle { get; }

        void SetBounds(int x, int y, int width, int height);

        // Null is the whole surface, and no rectangle hides it.
        void SetRegion(GdiClipRect[] rects, int x, int y);

        void Raise();
    }

    public interface ITopLevelWindowHost
    {
        bool TopLevelsAvailable { get; }

        bool SupportsLayered { get; }

        bool SupportsClientSurfaces { get; }

        bool SupportsOverlay { get; }

        void UseTopLevels();

        bool TryCreateTopLevel(in TopLevelFrame frame, ITopLevelWindow owner, out ITopLevelWindow window);

        void Restack(ReadOnlySpan<ITopLevelWindow> topToBottom);
    }

    public static class WindowManagerFactory
    {
        public static IDisplayConnection Create(FrameStats frames)
        {
            Func<IDisplayConnection> factory;

            if (Brovan.Android.AndroidHost.IsActive)
                factory = () => new Brovan.Android.AndroidWinManager();
            else if (GeneralHelper.IsWindows)
                factory = () => new WindowsWinManager();
            else if (OperatingSystem.IsLinux())
                factory = () => new LinuxWinManager();
            else
                throw new PlatformNotSupportedException("No supported window backend is available for this platform.");

            return new GuiThreadManager(factory, frames);
        }
    }
}
