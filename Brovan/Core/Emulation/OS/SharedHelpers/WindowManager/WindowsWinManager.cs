using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading;
using Brovan.Core.Settings;
using Brovan.Core.Emulation.OS.Windows.Win32k;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal sealed class WindowsWinManager : IDisplayConnection, ITextRenderSupport, ITextMetricsSupport, IGdiRenderSupport, IKeyboardTranslateSupport, ITopLevelWindowHost
    {
        private static readonly ConcurrentDictionary<IntPtr, WindowsWindow> Windows = new();

        private static readonly WindowProcDelegate WindowProcHandler = WindowProc;
        private static readonly IntPtr WindowProcPointer = Marshal.GetFunctionPointerForDelegate(WindowProcHandler);
        private static readonly WindowProcDelegate SurfaceProcHandler = SurfaceProc;
        private static readonly IntPtr SurfaceProcPointer = Marshal.GetFunctionPointerForDelegate(SurfaceProcHandler);

        private static readonly object MetricsLock = new();
        private static IntPtr _metricsDc = IntPtr.Zero;
        private static DibSurface _raster;

        // GUI thread only.
        private static DibSurface _stretched;
        private static IntPtr _metricsFont = IntPtr.Zero;
        private static IntPtr _metricsPreviousFont = IntPtr.Zero;

        private static IntPtr _stockNullPen;
        private static IntPtr _stockNullBrush;
        private static IntPtr _stockWhiteBrush;
        private static readonly IntPtr StockDcPen = GetStockObject(STOCK_OBJECT_DC_PEN);
        private static readonly IntPtr StockDcBrush = GetStockObject(STOCK_OBJECT_DC_BRUSH);

        private static IntPtr StockNullPen
        {
            get
            {
                if (_stockNullPen == IntPtr.Zero)
                    _stockNullPen = GetStockObject(STOCK_OBJECT_NULL_PEN);

                return _stockNullPen;
            }
        }

        private static IntPtr StockNullBrush
        {
            get
            {
                if (_stockNullBrush == IntPtr.Zero)
                    _stockNullBrush = GetStockObject(STOCK_OBJECT_NULL_BRUSH);

                return _stockNullBrush;
            }
        }

        private static IntPtr StockWhiteBrush
        {
            get
            {
                if (_stockWhiteBrush == IntPtr.Zero)
                    _stockWhiteBrush = GetStockObject(STOCK_OBJECT_WHITE_BRUSH);

                return _stockWhiteBrush;
            }
        }

        private readonly IntPtr _instanceHandle;
        private readonly uint _threadId;
        private readonly string _className;
        private readonly string _surfaceClassName;

        /// <summary>
        /// Never disposed: a guest thread can submit work while the GUI thread is tearing the display down, and
        /// the SafeHandle behind this is what keeps that racing <see cref="Wake"/> off a recycled handle value.
        /// </summary>
        private readonly AutoResetEvent _wakeEvent = new(false);

        private bool _disposed;
        private bool _rawMouseFollowsFocus;

        private Func<bool> _hostLoopPass;

        // Read by the threads that wake the GUI thread.
        private IntPtr _loopWindow;

        private readonly Timer _hostLoopRetry;

        // GUI thread only. Non-zero while the host applies a guest request, so its events are not echoed back.
        private int _applyingGuestState;

        // GUI thread only. Set when host activation leaves Brovan, so the next activation is not an echo.
        private bool _hostFocusLost;

        private readonly ref struct GuestApplyScope
        {
            private readonly WindowsWinManager _manager;

            public GuestApplyScope(WindowsWinManager manager)
            {
                _manager = manager;
                manager._applyingGuestState++;
            }

            public void Dispose() => _manager._applyingGuestState--;
        }

        private const int GWL_STYLE = -16;
        private const int GWL_EXSTYLE = -20;
        private const int GWLP_HWNDPARENT = -8;

        private const uint WM_DESTROY = 0x0002;
        private const uint WM_NCHITTEST = 0x0084;
        private const int HTTRANSPARENT = -1;
        private const uint WM_CLOSE = 0x0010;
        private const uint WM_ERASEBKGND = 0x0014;
        private const uint WM_WINDOWPOSCHANGING = 0x0046;
        private const uint WM_SIZE = 0x0005;
        private const uint WM_MOVE = 0x0003;
        private const uint SIZE_MINIMIZED = 1;
        private const uint SIZE_MAXIMIZED = 2;
        private const uint SIZE_MAXSHOW = 3;
        private const uint SIZE_MAXHIDE = 4;
        private const uint WM_PAINT = 0x000F;
        private const uint WM_SHOWWINDOW = 0x0018;
        private const uint WM_SETTEXT = 0x000C;
        private const uint WM_GETTEXT = 0x000D;
        private const uint WM_GETTEXTLENGTH = 0x000E;

        private const uint WM_KEYDOWN = 0x0100;
        private const uint WM_KEYUP = 0x0101;
        private const uint WM_SYSKEYDOWN = 0x0104;
        private const uint WM_SYSKEYUP = 0x0105;
        private const uint WM_SYSCOMMAND = 0x0112;
        private const uint WM_CONTEXTMENU = 0x007B;
        private const uint WM_NCLBUTTONDOWN = 0x00A1;
        private const uint WM_NCRBUTTONDOWN = 0x00A4;
        private const uint WM_HOSTLOOPWAKE = 0x8000;
        private const int HostLoopRetryMilliseconds = 10;
        private const uint SC_KEYMENU = 0xF100;
        private const int SM_SWAPBUTTON = 23;
        private const int VK_LBUTTON = 0x01;
        private const int VK_RBUTTON = 0x02;
        private const uint WM_MOUSEMOVE = 0x0200;
        private const uint WM_SETCURSOR = 0x0020;
        private const uint WM_INPUT = 0x00FF;
        private const uint WM_SETFOCUS = 0x0007;
        private const uint WM_KILLFOCUS = 0x0008;
        private const uint WM_ACTIVATE = 0x0006;
        private const uint WM_MOUSEACTIVATE = 0x0021;
        private const uint WM_GETMINMAXINFO = 0x0024;
        private const int MA_NOACTIVATE = 3;
        private const uint WA_INACTIVE = 0;
        private const uint RID_INPUT = 0x10000003;
        private const uint RIM_TYPEMOUSE = 0;
        private const ushort MOUSE_MOVE_ABSOLUTE = 0x0001;
        private const ushort HidUsagePageGeneric = 0x01;
        private const ushort HidUsageMouse = 0x02;
        private const int HTCLIENT = 1;
        private const int HTCAPTION = 2;
        private const int HTSYSMENU = 3;
        private const uint MK_RBUTTON = 0x0002;
        private const uint WM_LBUTTONDOWN = 0x0201;
        private const uint WM_LBUTTONUP = 0x0202;
        private const uint WM_RBUTTONDOWN = 0x0204;
        private const uint WM_RBUTTONUP = 0x0205;
        private const uint WM_MBUTTONDOWN = 0x0207;
        private const uint WM_MBUTTONUP = 0x0208;
        private const uint WM_MOUSEWHEEL = 0x020A;
        private const uint WM_XBUTTONDOWN = 0x020B;
        private const uint WM_XBUTTONUP = 0x020C;
        private const uint WM_MOUSEHWHEEL = 0x020E;
        private const uint WM_MOUSELEAVE = 0x02A3;
        private const uint TME_LEAVE = 0x00000002;

        private const uint WS_OVERLAPPEDWINDOW = 0x00CF0000;
        private const uint WS_POPUP = 0x80000000;
        private const uint WS_CHILD = 0x40000000;
        private const uint WS_VISIBLE = 0x10000000;
        private const uint WS_CAPTION = 0x00C00000;
        private const uint WS_THICKFRAME = 0x00040000;
        private const uint WS_MINIMIZEBOX = 0x00020000;
        private const uint WS_MAXIMIZEBOX = 0x00010000;
        private const uint WS_SYSMENU = 0x00080000;
        private const uint WS_MINIMIZE = 0x20000000;
        private const uint WS_MAXIMIZE = 0x01000000;
        private const uint WS_DISABLED = 0x08000000;
        private const uint WS_CLIPSIBLINGS = 0x04000000;
        private const uint WS_CLIPCHILDREN = 0x02000000;

        private const uint WS_EX_DLGMODALFRAME = 0x00000001;
        private const uint WS_EX_TOPMOST = 0x00000008;
        private const uint WS_EX_TRANSPARENT = 0x00000020;
        private const uint WS_EX_TOOLWINDOW = 0x00000080;
        private const uint WS_EX_WINDOWEDGE = 0x00000100;
        private const uint WS_EX_CLIENTEDGE = 0x00000200;
        private const uint WS_EX_STATICEDGE = 0x00020000;
        private const uint WS_EX_APPWINDOW = 0x00040000;
        private const uint WS_EX_LAYERED = 0x00080000;
        private const uint WS_EX_NOACTIVATE = 0x08000000;
        private const uint WS_EX_NOPARENTNOTIFY = 0x00000004;

        private const uint GuestFrameStyles = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
        private const uint GuestFrameExStyles = WS_EX_DLGMODALFRAME | WS_EX_TOPMOST | WS_EX_TRANSPARENT | WS_EX_TOOLWINDOW
            | WS_EX_WINDOWEDGE | WS_EX_CLIENTEDGE | WS_EX_STATICEDGE | WS_EX_APPWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE;
        private const uint HostWindowState = WS_VISIBLE | WS_MINIMIZE | WS_MAXIMIZE | WS_DISABLED;

        private const int SW_HIDE = 0;
        private const int SW_SHOWNORMAL = 1;
        private const int SW_SHOWNOACTIVATE = 4;
        private const int SW_SHOW = 5;
        private const int SW_MINIMIZE = 6;
        private const int SW_SHOWMINNOACTIVE = 7;
        private const int SW_SHOWNA = 8;
        private const int SW_MAXIMIZE = 3;
        private const int SW_RESTORE = 9;
        private const uint WPF_RESTORETOMAXIMIZED = 0x0002;

        private static readonly IntPtr HWND_TOPMOST = new(-1);
        private static readonly IntPtr HWND_NOTOPMOST = new(-2);

        private const uint ULW_COLORKEY = 0x00000001;
        private const uint ULW_ALPHA = 0x00000002;
        private const uint ULW_OPAQUE = 0x00000004;
        private const byte AC_SRC_OVER = 0x00;
        private const byte AC_SRC_ALPHA = 0x01;

        private const uint PM_REMOVE = 0x0001;

        private const int StackPointLimit = 128;
        private const int StackClipLimit = 256;

        private const uint QS_ALLINPUT = 0x04FF;
        private const uint MWMO_INPUTAVAILABLE = 0x0004;
        private const uint INFINITE = 0xFFFFFFFF;

        private const uint CS_OWNDC = 0x0020;

        private const uint SWP_NOSIZE = 0x0001;
        private const uint SWP_NOMOVE = 0x0002;
        private const uint SWP_NOZORDER = 0x0004;
        private const uint SWP_NOACTIVATE = 0x0010;
        private const uint SWP_FRAMECHANGED = 0x0020;
        private const uint SWP_NOOWNERZORDER = 0x0200;
        private const uint SWP_STATECHANGED = 0x8000;

        private const uint WM_DPICHANGED = 0x02E0;

        public WindowsWinManager()
        {
            if (!GeneralHelper.IsWindows)
                throw new PlatformNotSupportedException("Windows window manager needs to be used on a Windows system.");

            _instanceHandle = GetModuleHandleW(null);
            _threadId = GetCurrentThreadId();
            _hostLoopRetry = new Timer(static manager => ((WindowsWinManager)manager).WakeHostLoop(), this, Timeout.Infinite, Timeout.Infinite);
            _className = $"BrovanWindow_{Guid.NewGuid():N}";
            _surfaceClassName = $"BrovanSurface_{Guid.NewGuid():N}";
            RegisterWindowClass();
        }

        public bool IsConnected => !_disposed;

        public IntPtr NativeHandle => IntPtr.Zero;

        public IWindow CreateWindow(WindowOptions options)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(WindowsWinManager));

            options = Normalize(options ?? new WindowOptions());
            HostDisplayMetrics.EnterWindowDpiContext(options.DpiAwareness);

            uint style = options.Decorated ? WS_OVERLAPPEDWINDOW : WS_POPUP;
            if (options.Visible)
                style |= WS_VISIBLE;

            if (!options.Resizable)
                style &= ~(WS_THICKFRAME | WS_MAXIMIZEBOX | WS_MINIMIZEBOX);

            int requestedClientWidth = Math.Max(options.Width, 1);
            int requestedClientHeight = Math.Max(options.Height, 1);
            ResolveOuterFromClient(style, 0, requestedClientWidth, requestedClientHeight, FrameDpi(options.DpiAwareness, IntPtr.Zero), out int outerWidth, out int outerHeight);

            IntPtr hwnd = CreateWindowExW(
                0,
                _className,
                string.IsNullOrWhiteSpace(options.Title) ? string.Empty : options.Title,
                style,
                options.X,
                options.Y,
                outerWidth,
                outerHeight,
                IntPtr.Zero,
                IntPtr.Zero,
                _instanceHandle,
                IntPtr.Zero);

            if (hwnd == IntPtr.Zero)
                throw new InvalidOperationException("CreateWindowExW failed.");

            WindowsWindow window = new(this, hwnd, options);
            Windows[hwnd] = window;

            ApplyBrovanAccent(hwnd);
            RegisterRawMouse(hwnd);
            ApplyInitialState(window, options);
            return window;
        }

        public bool TopLevelsAvailable => true;

        public bool SupportsLayered => true;

        public bool SupportsClientSurfaces => true;

        public bool SupportsOverlay => true;

        public void UseTopLevels()
        {
        }

        public bool TryCreateTopLevel(in TopLevelFrame frame, ITopLevelWindow owner, out ITopLevelWindow created)
        {
            created = null;
            if (_disposed)
                return false;

            HostDisplayMetrics.EnterWindowDpiContext(frame.DpiAwareness);

            uint style = HostStyle(frame.Style);
            uint exStyle = HostExStyle(frame.Style, frame.ExStyle);
            RECT outer = ClientToOuter(style, exStyle, frame.ContentX, frame.ContentY, frame.ContentWidth, frame.ContentHeight, FrameDpi(frame.DpiAwareness, IntPtr.Zero));

            IntPtr hwnd = CreateWindowExW(
                unchecked((int)exStyle),
                _className,
                WindowsWindow.FormatTitle(frame.Title),
                style,
                outer.Left,
                outer.Top,
                outer.Right - outer.Left,
                outer.Bottom - outer.Top,
                owner?.NativeHandle ?? IntPtr.Zero,
                IntPtr.Zero,
                _instanceHandle,
                IntPtr.Zero);

            if (hwnd == IntPtr.Zero)
                return false;

            WindowsWindow window = new(this, hwnd, frame, style, exStyle);
            Windows[hwnd] = window;

            ApplyBrovanAccent(hwnd);

            // A null target makes raw input follow the keyboard focus.
            if (!_rawMouseFollowsFocus)
            {
                RegisterRawMouse(IntPtr.Zero);
                _rawMouseFollowsFocus = true;
            }

            if (!frame.Enabled)
                EnableWindow(hwnd, false);

            window.SetClientBounds(frame.ContentX, frame.ContentY, frame.ContentWidth, frame.ContentHeight);
            created = window;
            return true;
        }

        // A window inserted behind a topmost window becomes topmost, so each band is restacked on its own.
        public void Restack(ReadOnlySpan<ITopLevelWindow> topToBottom)
        {
            using (new GuestApplyScope(this))
            {
                bool aboveTopmost = topToBottom.Length != 0 && IsTopmostHostWindow(topToBottom[0].NativeHandle);
                for (int i = 1; i < topToBottom.Length; i++)
                {
                    IntPtr window = topToBottom[i].NativeHandle;
                    bool topmost = IsTopmostHostWindow(window);
                    if (topmost == aboveTopmost)
                        SetWindowPos(window, topToBottom[i - 1].NativeHandle, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER);

                    aboveTopmost = topmost;
                }
            }
        }

        private static bool IsTopmostHostWindow(IntPtr hwnd)
        {
            return (unchecked((uint)GetWindowLongPtrW(hwnd, GWL_EXSTYLE).ToInt64()) & WS_EX_TOPMOST) != 0;
        }

        // NT never activates a WS_CHILD window, also when its parent is the desktop. The host gives a caption to a
        // window that has neither WS_CHILD nor WS_POPUP.
        private static bool IsDesktopChild(uint guestStyle) => (guestStyle & (WS_CHILD | WS_POPUP)) == WS_CHILD;

        private static uint HostStyle(uint guestStyle)
        {
            uint style = (guestStyle & GuestFrameStyles) | WS_CLIPSIBLINGS | WS_CLIPCHILDREN;
            return IsDesktopChild(guestStyle) ? style | WS_POPUP : style;
        }

        private static uint HostExStyle(uint guestStyle, uint guestExStyle)
        {
            uint exStyle = guestExStyle & GuestFrameExStyles;
            return IsDesktopChild(guestStyle) ? exStyle | WS_EX_NOACTIVATE : exStyle;
        }

        private static RECT ClientToOuter(uint style, uint exStyle, int x, int y, int width, int height, uint dpi)
        {
            RECT rect = new RECT { Left = x, Top = y, Right = x + Math.Max(width, 0), Bottom = y + Math.Max(height, 0) };
            AdjustFrameRect(ref rect, style, exStyle, dpi);
            return rect;
        }

        private bool IsHostWindow(IntPtr hwnd) => hwnd != IntPtr.Zero && Windows.ContainsKey(hwnd);

        public void PumpEvents()
        {
            if (_disposed)
                return;

            while (PeekMessageW(out MSG msg, IntPtr.Zero, 0, 0, PM_REMOVE))
            {
                if (msg.message == 0x0012)
                {
                    _disposed = true;
                    break;
                }

                TranslateMessage(ref msg);
                DispatchMessageW(ref msg);
            }
        }

        public void WaitForEvents(int timeoutMilliseconds)
        {
            if (_disposed)
            {
                _wakeEvent.WaitOne(timeoutMilliseconds < 0 ? Timeout.Infinite : timeoutMilliseconds);
                return;
            }

            IntPtr wakeHandle = _wakeEvent.SafeWaitHandle.DangerousGetHandle();
            uint timeout = timeoutMilliseconds < 0 ? INFINITE : (uint)timeoutMilliseconds;
            MsgWaitForMultipleObjectsEx(1, ref wakeHandle, timeout, QS_ALLINPUT, MWMO_INPUTAVAILABLE);
        }

        public void Wake()
        {
            WakeHostLoop();
            _wakeEvent.Set();
        }

        // NT: every loop of DefWindowProc takes sent messages. The ones for a press on the caption or its buttons take nothing else,
        // no timer either.
        private void WakeHostLoop()
        {
            IntPtr loopWindow = Volatile.Read(ref _loopWindow);
            if (loopWindow != IntPtr.Zero)
                SendNotifyMessageW(loopWindow, WM_HOSTLOOPWAKE, IntPtr.Zero, IntPtr.Zero);
        }

        public void ServeHostLoops(Func<bool> passLeavesWork) => _hostLoopPass = passLeavesWork;

        private IntPtr RunHostLoop(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
        {
            IntPtr outer = _loopWindow;
            Volatile.Write(ref _loopWindow, hwnd);
            ServeHostLoop();
            try
            {
                return DefWindowProcW(hwnd, msg, wParam, lParam);
            }
            finally
            {
                Volatile.Write(ref _loopWindow, outer);
            }
        }

        private void ServeHostLoop()
        {
            if (_loopWindow == IntPtr.Zero || _hostLoopPass == null)
                return;

            IntPtr previous = HostDisplayMetrics.EnterWindowDpiContext(DpiAwareness.PerMonitor);
            try
            {
                if (_hostLoopPass())
                    _hostLoopRetry.Change(HostLoopRetryMilliseconds, Timeout.Infinite);
            }
            finally
            {
                HostDisplayMetrics.LeaveWindowDpiContext(previous);
            }
        }

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;
            _hostLoopRetry.Dispose();

            foreach (KeyValuePair<IntPtr, WindowsWindow> entry in Windows)
            {
                if (Windows.TryRemove(entry.Key, out WindowsWindow window))
                    window.Dispose();
            }

            ReleaseOwnedCursor();
        }

        private void RegisterWindowClass()
        {
            WNDCLASSEXW wndClass = new()
            {
                cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),

                style = CS_OWNDC,
                lpfnWndProc = WindowProcPointer,
                cbClsExtra = 0,
                cbWndExtra = 0,
                hInstance = _instanceHandle,
                hIcon = IntPtr.Zero,
                hCursor = IntPtr.Zero,
                hbrBackground = (IntPtr)6,
                lpszMenuName = null,
                lpszClassName = _className,
                hIconSm = IntPtr.Zero,
            };

            if (RegisterClassExW(ref wndClass) == 0)
                throw new InvalidOperationException("RegisterClassExW failed.");

            WNDCLASSEXW surfaceClass = new()
            {
                cbSize = (uint)Marshal.SizeOf<WNDCLASSEXW>(),
                lpfnWndProc = SurfaceProcPointer,
                hInstance = _instanceHandle,
                lpszClassName = _surfaceClassName,
            };

            if (RegisterClassExW(ref surfaceClass) == 0)
                throw new InvalidOperationException("RegisterClassExW failed.");
        }

        private static IntPtr SurfaceProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam) =>
            msg == WM_NCHITTEST ? HTTRANSPARENT : DefWindowProcW(hwnd, msg, wParam, lParam);

        private IntPtr CreateSurfaceWindow(IntPtr parent, DpiAwareness awareness, int x, int y, int width, int height)
        {
            if (_disposed)
                return IntPtr.Zero;

            HostDisplayMetrics.EnterWindowDpiContext(awareness);
            return CreateWindowExW(unchecked((int)WS_EX_NOPARENTNOTIFY), _surfaceClassName, null, WS_CHILD | WS_CLIPSIBLINGS,
                x, y, Math.Max(width, 0), Math.Max(height, 0), parent, IntPtr.Zero, _instanceHandle, IntPtr.Zero);
        }

        private IntPtr CreateOverlayWindow(IntPtr owner, DpiAwareness awareness)
        {
            if (_disposed)
                return IntPtr.Zero;

            HostDisplayMetrics.EnterWindowDpiContext(awareness);
            return CreateWindowExW(unchecked((int)(WS_EX_LAYERED | WS_EX_TRANSPARENT | WS_EX_NOACTIVATE | WS_EX_TOOLWINDOW)),
                _surfaceClassName, null, WS_POPUP, 0, 0, 0, 0, owner, IntPtr.Zero, _instanceHandle, IntPtr.Zero);
        }

        private static WindowOptions Normalize(WindowOptions options)
        {
            options ??= new WindowOptions();
            if (options.Width <= 0)
                options = options with { Width = 800 };

            if (options.Height <= 0)
                options = options with { Height = 600 };

            return options;
        }

        private const int DWMWA_BORDER_COLOR = 34;
        private const uint BrovanAccentColor = 0x00FFA050;

        private static void ApplyBrovanAccent(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero)
                return;

            uint color = BrovanAccentColor;
            DwmSetWindowAttribute(hwnd, DWMWA_BORDER_COLOR, ref color, sizeof(uint));
        }

        /// <summary>
        /// Asks the host for mouse travel straight off the device, so a guest in relative mode gets motion that a
        /// pointer position cannot carry: motion past the edge of the screen, and motion a warp did not cause.
        /// </summary>
        private static void RegisterRawMouse(IntPtr hwnd)
        {
            RAWINPUTDEVICE device = new()
            {
                usUsagePage = HidUsagePageGeneric,
                usUsage = HidUsageMouse,
                dwFlags = 0,
                hwndTarget = hwnd,
            };

            if (RegisterRawInputDevices(ref device, 1, (uint)Marshal.SizeOf<RAWINPUTDEVICE>()))
                HostEventQueue.RawMouseAvailable = true;
        }

        private static unsafe void ForwardRawInput(IntPtr rawInput)
        {
            if (!HostEventQueue.RawMouseWanted)
                return;

            int headerSize = 8 + 2 * IntPtr.Size;
            byte* buffer = stackalloc byte[128];
            uint size = 128;

            if (GetRawInputData(rawInput, RID_INPUT, (IntPtr)buffer, ref size, (uint)headerSize) == uint.MaxValue)
                return;

            if (*(uint *)buffer != RIM_TYPEMOUSE)
                return;

            byte* mouse = buffer + headerSize;
            if ((*(ushort *)mouse & MOUSE_MOVE_ABSOLUTE) != 0)
                return;

            HostEventQueue.EnqueueRawMouseMotion(*(int *)(mouse + 12), *(int *)(mouse + 16));
        }

        private static void ApplyInitialState(WindowsWindow window, WindowOptions options)
        {
            if (options.Center)
            {
                CenterWindow(window);
            }

            window.State = options.State;

            if (!options.Visible)
                window.Hide();
        }

        private static void CenterWindow(WindowsWindow window)
        {
            RECT rect;
            if (!GetWindowRect(window.NativeHandle, out rect))
                return;

            int width = rect.Right - rect.Left;
            int height = rect.Bottom - rect.Top;
            int screenWidth = GetSystemMetrics(0);
            int screenHeight = GetSystemMetrics(1);

            int x = Math.Max((screenWidth - width) / 2, 0);
            int y = Math.Max((screenHeight - height) / 2, 0);

            SetWindowPos(window.NativeHandle, IntPtr.Zero, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
        }

        private static IntPtr WindowProc(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam)
        {
            if (Windows.TryGetValue(hwnd, out WindowsWindow? window))
                return window.HandleMessage(msg, wParam, lParam);

            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }

        internal static bool CloseWindowHandle(IntPtr hwnd)
        {
            if (hwnd == IntPtr.Zero)
                return false;

            if (!Windows.TryRemove(hwnd, out _))
                return false;

            return DestroyWindowNative(hwnd);
        }

        internal void RemoveWindow(IntPtr hwnd)
        {
            Windows.TryRemove(hwnd, out _);
        }

        internal void UpdateWindowText(IntPtr hwnd, string text)
        {
            SetWindowTextW(hwnd, text ?? string.Empty);
        }

        internal void UpdateWindowSize(IntPtr hwnd, uint style, DpiAwareness awareness, int width, int height)
        {
            RECT rect;
            if (!GetWindowRect(hwnd, out rect))
                return;

            ResolveOuterFromClient(style, 0, Math.Max(width, 1), Math.Max(height, 1), FrameDpi(awareness, hwnd), out int outerWidth, out int outerHeight);

            if (rect.Right - rect.Left == outerWidth && rect.Bottom - rect.Top == outerHeight)
                return;

            SetWindowPos(hwnd, IntPtr.Zero, rect.Left, rect.Top, outerWidth, outerHeight, SWP_NOZORDER | SWP_NOACTIVATE);
        }

        private static uint FrameDpi(DpiAwareness awareness, IntPtr hwnd)
        {
            if (awareness == DpiAwareness.Unaware)
                return 0;

            if (hwnd != IntPtr.Zero)
            {
                uint windowDpi = GetDpiForWindow(hwnd);
                if (windowDpi != 0)
                    return windowDpi;
            }

            return HostDisplayMetrics.SystemDpi;
        }

        private static void ResolveOuterFromClient(uint style, uint exStyle, int clientWidth, int clientHeight, uint dpi, out int outerWidth, out int outerHeight)
        {
            RECT rect = new RECT { Left = 0, Top = 0, Right = clientWidth, Bottom = clientHeight };
            if (AdjustFrameRect(ref rect, style, exStyle, dpi))
            {
                outerWidth = Math.Max(rect.Right - rect.Left, 1);
                outerHeight = Math.Max(rect.Bottom - rect.Top, 1);
                return;
            }

            outerWidth = Math.Max(clientWidth, 1);
            outerHeight = Math.Max(clientHeight, 1);
        }

        private static bool AdjustFrameRect(ref RECT rect, uint style, uint exStyle, uint dpi)
        {
            if (dpi != 0)
            {
                try
                {
                    if (AdjustWindowRectExForDpi(ref rect, style, false, exStyle, dpi))
                        return true;
                }
                catch (EntryPointNotFoundException)
                {
                }
            }

            return AdjustWindowRectEx(ref rect, style, false, exStyle);
        }

        internal void UpdateWindowVisibility(IntPtr hwnd, bool visible)
        {
            ShowWindow(hwnd, visible ? SW_SHOW : SW_HIDE);
        }

        internal void UpdateWindowState(IntPtr hwnd, WindowState state)
        {
            switch (state)
            {
                case WindowState.Minimized:
                    ShowWindow(hwnd, SW_MINIMIZE);
                    break;
                case WindowState.Maximized:
                    ShowWindow(hwnd, SW_MAXIMIZE);
                    break;
                case WindowState.Fullscreen:
                    ShowWindow(hwnd, SW_MAXIMIZE);
                    break;
                default:
                    ShowWindow(hwnd, SW_RESTORE);
                    break;
            }
        }

        internal uint ApplyDecorations(IntPtr hwnd, uint currentStyle, bool decorated, bool resizable)
        {
            uint style = currentStyle;

            if (decorated)
                style |= WS_OVERLAPPEDWINDOW;
            else
                style &= ~(WS_CAPTION | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU);

            if (resizable)
                style |= WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX;
            else
                style &= ~(WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX);

            if (style == currentStyle)
                return style;

            SetWindowLongPtrW(hwnd, GWL_STYLE, (IntPtr)style);
            SetWindowPos(hwnd, IntPtr.Zero, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
            return style;
        }

        public void RenderText(IntPtr windowHandle, ulong hwnd, IntPtr font, string text, int x, int y, int rectLeft, int rectTop, int rectRight, int rectBottom, uint options,
            uint textColor, uint backColor, bool opaque, GdiClipRect[] clip)
        {
            if (!Windows.TryGetValue(windowHandle, out WindowsWindow? window))
                return;

            IntPtr hdc = window.EnsureTextDeviceContext();
            if (hdc == IntPtr.Zero)
                return;

            window.ApplyClip(hdc, clip);
            int previousText = SetTextColor(hdc, unchecked((int)(textColor & 0x00FFFFFF)));
            int previousBack = SetBkColor(hdc, unchecked((int)(backColor & 0x00FFFFFF)));
            int previousMode = SetBkMode(hdc, opaque ? OPAQUE : TRANSPARENT);

            IntPtr previous = font != IntPtr.Zero ? SelectObject(hdc, font) : IntPtr.Zero;
            RECT rect = new RECT { Left = rectLeft, Top = rectTop, Right = rectRight, Bottom = rectBottom };
            ExtTextOutW(hdc, x, y, options, ref rect, text ?? string.Empty, (uint)(text?.Length ?? 0), IntPtr.Zero);
            SetTextColor(hdc, previousText);
            SetBkColor(hdc, previousBack);
            SetBkMode(hdc, previousMode);

            if (previous != IntPtr.Zero)
                SelectObject(hdc, previous);
        }

        public void RenderText(IntPtr windowHandle, IntPtr font, string text, TextLayout layout, int x, int y, in GdiClipRect rect, uint options,
            uint textColor, uint backColor, bool opaque, GdiClipRect[] clip)
        {
            if (!Windows.TryGetValue(windowHandle, out WindowsWindow? window))
                return;

            IntPtr hdc = window.EnsureTextDeviceContext();
            if (hdc == IntPtr.Zero)
                return;

            window.ApplyClip(hdc, clip);
            DrawText(hdc, font, text, layout, x, y, new RECT { Left = rect.Left, Top = rect.Top, Right = rect.Right, Bottom = rect.Bottom },
                textColor, backColor, opaque, options);
        }

        private static unsafe bool DrawText(IntPtr hdc, IntPtr font, string text, TextLayout layout, int x, int y, RECT rect,
            uint textColor, uint backColor, bool opaque, uint options)
        {
            text ??= string.Empty;
            int saved = SaveDC(hdc);
            if (saved == 0)
                return false;

            SetTextColor(hdc, unchecked((int)(textColor & 0x00FFFFFF)));
            SetBkColor(hdc, unchecked((int)(backColor & 0x00FFFFFF)));

            // The rectangle is in pixels, so it is done with before the mapping.
            if (layout.Mapping is DcMapping mapping)
            {
                if ((options & ITextMetricsSupport.EtoOpaque) != 0)
                    ExtTextOutW(hdc, 0, 0, ITextMetricsSupport.EtoOpaque, ref rect, string.Empty, 0, IntPtr.Zero);
                if ((options & ITextMetricsSupport.EtoClipped) != 0)
                    IntersectClipRect(hdc, rect.Left, rect.Top, rect.Right, rect.Bottom);

                options &= ~(ITextMetricsSupport.EtoOpaque | ITextMetricsSupport.EtoClipped);
                ApplyMapping(hdc, mapping, layout.ShiftX, layout.ShiftY);
            }

            bool drawn = font == IntPtr.Zero || SelectObject(hdc, UnscaledFont(font)) != IntPtr.Zero;
            SetBkMode(hdc, opaque ? OPAQUE : TRANSPARENT);
            SetTextAlign(hdc, layout.Align);
            fixed (int* advances = layout.Dx)
                drawn = drawn && ExtTextOutW(hdc, x, y, options, ref rect, text, (uint)text.Length, (IntPtr)advances);

            RestoreDC(hdc, saved);
            return drawn;
        }

        public unsafe void ExecuteGdiPrimitive(IntPtr windowHandle, GdiPrimitive primitive)
        {
            if (!Windows.TryGetValue(windowHandle, out WindowsWindow? window))
                return;

            IntPtr hdc = window.EnsureDeviceContext();
            if (hdc == IntPtr.Zero)
                return;

            window.ApplyClip(hdc, primitive.Clip);

            // Windows limits a process to 10000 GDI objects, so colors go through DC_PEN and DC_BRUSH.
            int penColor = unchecked((int)primitive.Pen.ColorRef);
            IntPtr widePen = primitive.HasPen && primitive.Pen.Width > 1 ? CreatePen(PS_SOLID, primitive.Pen.Width, penColor) : IntPtr.Zero;
            if (widePen != IntPtr.Zero)
                window.SelectPen(widePen);
            else if (primitive.HasPen)
                window.SelectPenColor(penColor);
            else
                window.SelectPen(StockNullPen);

            // Blits have no guest brush, so pattern ROPs use white.
            if (primitive.HasBrush)
                window.SelectBrushColor(unchecked((int)primitive.Brush.ColorRef));
            else
                window.SelectBrush(primitive.Kind == GdiPrimitiveKind.Blit ? StockWhiteBrush : StockNullBrush);

            switch (primitive.Kind)
            {
                case GdiPrimitiveKind.Line:
                    MoveToEx(hdc, primitive.X1, primitive.Y1, IntPtr.Zero);
                    LineTo(hdc, primitive.X2, primitive.Y2);
                    break;

                case GdiPrimitiveKind.FillRect:
                    PatBlt(hdc, primitive.X1, primitive.Y1, primitive.X2 - primitive.X1, primitive.Y2 - primitive.Y1, primitive.Rop);
                    break;

                case GdiPrimitiveKind.Rectangle:
                    Rectangle(hdc, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2);
                    break;

                case GdiPrimitiveKind.Ellipse:
                    Ellipse(hdc, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2);
                    break;

                case GdiPrimitiveKind.RoundRect:
                    RoundRect(hdc, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2, primitive.RoundedWidth, primitive.RoundedHeight);
                    break;

                case GdiPrimitiveKind.Polygon:
                case GdiPrimitiveKind.Polyline:
                    DrawPoly(hdc, primitive);
                    break;

                case GdiPrimitiveKind.Blit:
                    DrawBlit(hdc, primitive);
                    break;

                // BitBlt handles an overlapping copy.
                case GdiPrimitiveKind.Copy:
                    BitBlt(hdc, primitive.X1, primitive.Y1, primitive.X2 - primitive.X1, primitive.Y2 - primitive.Y1,
                        hdc, primitive.SourceX, primitive.SourceY, SRCCOPY);
                    break;
            }

            if (widePen != IntPtr.Zero)
            {
                window.SelectPen(StockNullPen);
                DeleteObject(widePen);
            }
        }

        // StretchDIBits reads rows a whole number of pixels apart.
        public bool DrawsRows(in GdiPrimitive primitive)
            => !primitive.RowsRedFirst && !primitive.Blend && primitive.RowPitch % sizeof(uint) == 0;

        private static unsafe void DrawBlit(IntPtr hdc, in GdiPrimitive primitive)
        {
            if (primitive.SourceWidth <= 0 || primitive.SourceHeight <= 0)
                return;

            if (primitive.Rows != IntPtr.Zero)
            {
                StretchRows(hdc, primitive, (uint*)primitive.Rows, primitive.RowPitch / sizeof(uint));
                return;
            }

            uint[] pixels = primitive.Pixels;
            if (pixels == null || pixels.Length < primitive.SourceWidth * primitive.SourceHeight)
                return;

            if (primitive.Blend)
            {
                DrawBlend(hdc, primitive);
                return;
            }

            fixed (uint* bits = pixels)
                StretchRows(hdc, primitive, bits, primitive.SourceWidth);
        }

        private static unsafe void StretchRows(IntPtr hdc, in GdiPrimitive primitive, uint* bits, int rowPixels)
        {
            BITMAPINFOHEADER header = new BITMAPINFOHEADER
            {
                biSize = (uint)sizeof(BITMAPINFOHEADER),
                biWidth = rowPixels,
                // A negative height makes the rows read top-down.
                biHeight = -primitive.SourceHeight,
                biPlanes = 1,
                biBitCount = 32,
                biCompression = 0,
            };

            int destWidth = primitive.X2 - primitive.X1;
            int destHeight = primitive.Y2 - primitive.Y1;

            // BLACKONWHITE, the DC default, ANDs the dropped rows and draws dark lines in a shrunk frame.
            int previousMode = 0;
            if (primitive.Presented && (destWidth != primitive.SourceWidth || destHeight != primitive.SourceHeight))
                previousMode = SetStretchBltMode(hdc, StretchColorOnColor);

            StretchDIBits(hdc, primitive.X1, primitive.Y1, destWidth, destHeight,
                0, 0, primitive.SourceWidth, primitive.SourceHeight, bits, ref header, 0, primitive.Rop);

            if (previousMode != 0)
                SetStretchBltMode(hdc, previousMode);
        }

        // GUI thread only.
        private static DibSurface _blendSource;

        private static unsafe void DrawBlend(IntPtr hdc, in GdiPrimitive primitive)
        {
            if (!_blendSource.EnsureRoom(primitive.SourceWidth, primitive.SourceHeight))
                return;

            CopyRows(primitive.Pixels, primitive.SourceWidth, _blendSource.Pixels, _blendSource.Width, primitive.SourceWidth, primitive.SourceHeight);
            GdiAlphaBlend(hdc, primitive.X1, primitive.Y1, primitive.X2 - primitive.X1, primitive.Y2 - primitive.Y1,
                _blendSource.Dc, 0, 0, primitive.SourceWidth, primitive.SourceHeight, primitive.BlendFunction);
        }

        private static void CopyRows(ReadOnlySpan<uint> source, int sourcePitch, Span<uint> target, int targetPitch, int width, int height)
        {
            for (int row = 0; row < height; row++)
                source.Slice(row * sourcePitch, width).CopyTo(target.Slice(row * targetPitch, width));
        }

        private static unsafe void DrawPoly(IntPtr hdc, in GdiPrimitive primitive)
        {
            GdiPoint[] points = primitive.Points;
            if (points == null || points.Length == 0)
                return;

            POINT[] rented = points.Length > StackPointLimit ? ArrayPool<POINT>.Shared.Rent(points.Length) : null;
            Span<POINT> native = rented != null ? rented.AsSpan(0, points.Length) : stackalloc POINT[points.Length];

            for (int i = 0; i < points.Length; i++)
            {
                native[i].X = points[i].X;
                native[i].Y = points[i].Y;
            }

            fixed (POINT* buffer = native)
            {
                if (primitive.Kind == GdiPrimitiveKind.Polygon)
                    Polygon(hdc, buffer, points.Length);
                else
                    Polyline(hdc, buffer, points.Length);
            }

            if (rented != null)
                ArrayPool<POINT>.Shared.Return(rented);
        }

        public unsafe int TranslateKey(uint virtualKey, uint scanCode, ReadOnlySpan<byte> keyState, Span<char> output)
        {
            fixed (byte* state = keyState)
            fixed (char* buffer = output)
                return ToUnicodeEx(virtualKey, scanCode, state, buffer, output.Length, ToUnicodeKeepKeyboardState, GetKeyboardLayout(_threadId));
        }

        public bool MeasureText(IntPtr font, string text, out int width, out int height)
        {
            width = 0;
            height = 0;

            text ??= string.Empty;

            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero || !GetTextExtentPoint32W(selected.Dc, text, text.Length, out SIZE size))
                return false;

            width = size.cx;
            height = text.Length == 0 && GetTextMetricsW(selected.Dc, out TEXTMETRICW empty) ? empty.tmHeight : size.cy;
            return true;
        }

        public IntPtr CreateFont(in FontDescription description)
        {
            LOGFONTW logFont = new LOGFONTW
            {
                lfHeight = description.Height,
                lfWidth = description.Width,
                lfEscapement = description.Escapement,
                lfOrientation = description.Orientation,
                lfWeight = description.Weight,
                lfItalic = description.Italic ? (byte)1 : (byte)0,
                lfUnderline = description.Underline ? (byte)1 : (byte)0,
                lfStrikeOut = description.StrikeOut ? (byte)1 : (byte)0,
                lfCharSet = description.CharSet,
                lfOutPrecision = description.OutPrecision,
                lfPitchAndFamily = description.PitchAndFamily,
                lfQuality = description.Quality,
                lfFaceName = description.FaceName ?? string.Empty,
            };

            return CreateFontIndirectW(ref logFont);
        }

        public void DeleteFont(IntPtr font)
        {
            if (font == IntPtr.Zero)
                return;

            lock (MetricsLock)
            {
                if (ScaledFonts.Remove(font))
                    return;
            }

            DeleteObject(font);
        }

        // A scaled font is a number of its own that shares the HFONT, because GDI takes the scale from the DC. An HFONT has 32 bits.
        private const long FirstScaledFont = 1L << 40;
        private static readonly Dictionary<IntPtr, (IntPtr Font, DcMapping Mapping)> ScaledFonts = new();
        private static long _nextScaledFont = FirstScaledFont;

        public IntPtr CreateScaledFont(IntPtr font, in DcMapping mapping)
        {
            lock (MetricsLock)
            {
                IntPtr scaled = (IntPtr)_nextScaledFont++;
                ScaledFonts[scaled] = (font, mapping);
                return scaled;
            }
        }

        private static IntPtr UnscaledFont(IntPtr font)
        {
            if ((long)font < FirstScaledFont)
                return font;

            lock (MetricsLock)
                return ScaledFonts.TryGetValue(font, out (IntPtr Font, DcMapping Mapping) scaled) ? scaled.Font : IntPtr.Zero;
        }

        private static void ApplyMapping(IntPtr hdc, in DcMapping mapping, int shiftX, int shiftY)
        {
            if (mapping.Advanced)
                SetGraphicsMode(hdc, GM_ADVANCED);

            if (mapping.WindowCx != 1 || mapping.WindowCy != 1 || mapping.ViewportCx != 1 || mapping.ViewportCy != 1)
            {
                SetMapMode(hdc, MM_ANISOTROPIC);
                SetWindowExtEx(hdc, mapping.WindowCx, mapping.WindowCy, IntPtr.Zero);
                SetViewportExtEx(hdc, mapping.ViewportCx, mapping.ViewportCy, IntPtr.Zero);
            }

            SetWindowOrgEx(hdc, mapping.WindowX, mapping.WindowY, IntPtr.Zero);
            SetViewportOrgEx(hdc, unchecked(mapping.ViewportX + shiftX), unchecked(mapping.ViewportY + shiftY), IntPtr.Zero);
            if (mapping.Advanced)
            {
                WorldTransform world = mapping.World;
                SetWorldTransform(hdc, ref world);
            }
        }

        public IReadOnlyList<FontFamilyData> EnumerateFontFamilies(string faceName, byte charSet)
        {
            List<FontFamilyData> faces = new List<FontFamilyData>();

            lock (MetricsLock)
            {
                IntPtr hdc = EnsureMetricsDc();
                if (hdc == IntPtr.Zero)
                    return faces;

                LOGFONTW query = new LOGFONTW
                {
                    lfCharSet = charSet,
                    lfFaceName = faceName ?? string.Empty,
                };

                EnumFontFamiliesExW(hdc, ref query, (logFont, textMetric, fontType, _) =>
                {
                    ENUMLOGFONTEXW enumerated = Marshal.PtrToStructure<ENUMLOGFONTEXW>(logFont);
                    NEWTEXTMETRICW metrics = Marshal.PtrToStructure<NEWTEXTMETRICW>(textMetric);

                    faces.Add(new FontFamilyData
                    {
                        FaceName = enumerated.elfLogFont.lfFaceName,
                        FullName = enumerated.elfFullName,
                        Style = enumerated.elfStyle,
                        CharSet = enumerated.elfLogFont.lfCharSet,
                        PitchAndFamily = enumerated.elfLogFont.lfPitchAndFamily,
                        Weight = enumerated.elfLogFont.lfWeight,
                        Italic = enumerated.elfLogFont.lfItalic != 0,
                        FontType = fontType,
                        Metrics = ToMetricsData(metrics),
                        NtmFlags = metrics.ntmFlags,
                        SizeEm = metrics.ntmSizeEM,
                        CellHeight = metrics.ntmCellHeight,
                        AvgWidth = metrics.ntmAvgWidth,
                    });

                    return 1;
                }, IntPtr.Zero, 0);
            }

            return faces;
        }

        private static TextMetricsData ToMetricsData(in NEWTEXTMETRICW native)
        {
            return new TextMetricsData
            {
                Height = native.tmHeight,
                Ascent = native.tmAscent,
                Descent = native.tmDescent,
                InternalLeading = native.tmInternalLeading,
                ExternalLeading = native.tmExternalLeading,
                AveCharWidth = native.tmAveCharWidth,
                MaxCharWidth = native.tmMaxCharWidth,
                Weight = native.tmWeight,
                Overhang = native.tmOverhang,
                DigitizedAspectX = native.tmDigitizedAspectX,
                DigitizedAspectY = native.tmDigitizedAspectY,
                FirstChar = native.tmFirstChar,
                LastChar = native.tmLastChar,
                DefaultChar = native.tmDefaultChar,
                BreakChar = native.tmBreakChar,
                Italic = native.tmItalic,
                Underlined = native.tmUnderlined,
                StruckOut = native.tmStruckOut,
                PitchAndFamily = native.tmPitchAndFamily,
                CharSet = native.tmCharSet,
            };
        }

        public bool GetTextMetrics(IntPtr font, out TextMetricsData metrics)
        {
            metrics = default;

            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero || !GetTextMetricsW(selected.Dc, out TEXTMETRICW native))
                return false;

            metrics.Height = native.tmHeight;
            metrics.Ascent = native.tmAscent;
            metrics.Descent = native.tmDescent;
            metrics.InternalLeading = native.tmInternalLeading;
            metrics.ExternalLeading = native.tmExternalLeading;
            metrics.AveCharWidth = native.tmAveCharWidth;
            metrics.MaxCharWidth = native.tmMaxCharWidth;
            metrics.Weight = native.tmWeight;
            metrics.Overhang = native.tmOverhang;
            metrics.DigitizedAspectX = native.tmDigitizedAspectX;
            metrics.DigitizedAspectY = native.tmDigitizedAspectY;
            metrics.FirstChar = native.tmFirstChar;
            metrics.LastChar = native.tmLastChar;
            metrics.DefaultChar = native.tmDefaultChar;
            metrics.BreakChar = native.tmBreakChar;
            metrics.Italic = native.tmItalic;
            metrics.Underlined = native.tmUnderlined;
            metrics.StruckOut = native.tmStruckOut;
            metrics.PitchAndFamily = native.tmPitchAndFamily;
            metrics.CharSet = native.tmCharSet;
            return true;
        }

        public unsafe uint GetFontData(IntPtr font, uint table, uint offset, Span<byte> buffer)
        {
            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return ITextMetricsSupport.NoFontData;

            fixed (byte* data = buffer)
                return GetFontData(selected.Dc, table, offset, buffer.IsEmpty ? null : data, (uint)buffer.Length);
        }

        public unsafe string GetRealizedFace(IntPtr font)
        {
            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return null;

            char* face = stackalloc char[FaceNameChars + 1];
            face[FaceNameChars] = '\0';
            return GetTextFaceW(selected.Dc, FaceNameChars, face) > 0 ? new string(face) : null;
        }

        public bool HasRealizedFontFacts => true;

        public unsafe bool GetRealizationInfo(IntPtr font, Span<byte> info)
        {
            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return false;

            fixed (byte* data = info)
                return NtGdiGetRealizationInfo(selected.Dc, data) != 0;
        }

        public unsafe bool GetFontLanguageInfo(IntPtr font, out uint info)
        {
            info = 0;
            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return false;

            uint value;
            if (NtGdiGetDCDword(selected.Dc, FontLanguageInfoIndex, &value) == 0)
                return false;

            info = value;
            return true;
        }

        public unsafe bool GetOutlineTextMetrics(IntPtr font, out OutlineTextMetricsData metrics)
        {
            metrics = null;
            int fixedSize = OutlineTextMetricsData.HeadSize + 4 * IntPtr.Size;

            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return false;

            ulong diff = 0;
            uint size = NtGdiGetOutlineTextMetricsInternalW(selected.Dc, 0, null, &diff);
            if (size < fixedSize || size > MaxOutlineTextMetricsBytes)
                return false;

            byte[] image = new byte[size];
            fixed (byte* data = image)
            {
                if (NtGdiGetOutlineTextMetricsInternalW(selected.Dc, size, data, &diff) != size)
                    return false;
            }

            uint[] offsets = new uint[4];
            for (int i = 0; i < offsets.Length; i++)
            {
                ulong offset = IntPtr.Size == 8
                    ? BinaryPrimitives.ReadUInt64LittleEndian(image.AsSpan(OutlineTextMetricsData.HeadSize + i * 8))
                    : BinaryPrimitives.ReadUInt32LittleEndian(image.AsSpan(OutlineTextMetricsData.HeadSize + i * 4));
                offsets[i] = offset >= (ulong)fixedSize && offset < size ? (uint)(offset - (ulong)fixedSize) : uint.MaxValue;
            }

            metrics = new OutlineTextMetricsData
            {
                Image = image,
                NamesStart = fixedSize,
                NameOffsets = offsets,
                Diff = diff,
            };
            return true;
        }

        public unsafe bool GetCharWidths(IntPtr font, uint first, ReadOnlySpan<ushort> codes, CharWidthFlags flags, Span<uint> widths)
        {
            if (widths.IsEmpty || (!codes.IsEmpty && codes.Length != widths.Length))
                return false;

            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return false;

            fixed (ushort* chars = codes)
            fixed (uint* output = widths)
                return NtGdiGetCharWidthW(selected.Dc, first, (uint)widths.Length, codes.IsEmpty ? null : chars, (uint)flags, output) != 0;
        }

        public unsafe bool GetCharAbcWidths(IntPtr font, uint first, ReadOnlySpan<ushort> codes, AbcWidthFlags flags, Span<uint> abc)
        {
            int count = abc.Length / 3;
            if (count == 0 || abc.Length != count * 3 || (!codes.IsEmpty && codes.Length != count))
                return false;

            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return false;

            fixed (ushort* chars = codes)
            fixed (uint* output = abc)
                return NtGdiGetCharABCWidthsW(selected.Dc, first, (uint)count, codes.IsEmpty ? null : chars, (uint)flags, output) != 0;
        }

        public unsafe uint GetGlyphOutline(IntPtr font, ushort code, uint format, in Mat2Data matrix, bool ignoreRotation,
            out GlyphMetricsData metrics, Span<byte> buffer)
        {
            metrics = default;

            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return ITextMetricsSupport.NoFontData;

            GlyphMetricsData written;
            Mat2Data transform = matrix;
            uint result;
            fixed (byte* data = buffer)
                result = NtGdiGetGlyphOutline(selected.Dc, code, format, &written, (uint)buffer.Length, buffer.IsEmpty ? null : data,
                    &transform, ignoreRotation ? 1 : 0);

            if (result != ITextMetricsSupport.NoFontData)
                metrics = written;

            return result;
        }

        public unsafe uint GetGlyphIndices(IntPtr font, bool countGlyphs, ReadOnlySpan<ushort> text, Span<ushort> indices, uint mode,
            bool subset)
        {
            if (!countGlyphs && text.Length != indices.Length)
                return ITextMetricsSupport.NoFontData;

            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return ITextMetricsSupport.NoFontData;

            if (countGlyphs)
                return NtGdiGetGlyphIndicesWInternal(selected.Dc, null, 0, null, 0, subset ? 1 : 0);

            // NT counts the font's glyphs when every argument is zero, so an empty run still passes buffers.
            ushort none = 0;
            ushort unused = 0;
            fixed (ushort* source = text)
            fixed (ushort* target = indices)
                return NtGdiGetGlyphIndicesWInternal(selected.Dc, text.IsEmpty ? &none : source, text.Length,
                    indices.IsEmpty ? &unused : target, mode, subset ? 1 : 0);
        }

        public unsafe uint GetKerningPairs(IntPtr font, Span<KerningPairData> pairs)
        {
            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return 0;

            fixed (KerningPairData* output = pairs)
                return NtGdiGetKerningPairs(selected.Dc, (uint)pairs.Length, pairs.IsEmpty ? null : output);
        }

        public unsafe uint GetUnicodeRanges(IntPtr font, Span<byte> glyphSet)
        {
            using MetricsFont selected = new MetricsFont(font);
            if (selected.Dc == IntPtr.Zero)
                return 0;

            uint size = NtGdiGetFontUnicodeRanges(selected.Dc, null);
            if (size == 0 || (uint)glyphSet.Length < size)
                return size;

            fixed (byte* output = glyphSet)
                return NtGdiGetFontUnicodeRanges(selected.Dc, output) == size ? size : 0;
        }

        private ref struct MetricsFont
        {
            public readonly IntPtr Dc;
            private readonly IntPtr _previous;
            private readonly int _saved;

            public MetricsFont(IntPtr font)
            {
                Monitor.Enter(MetricsLock);
                Dc = EnsureMetricsDc();
                if ((long)font >= FirstScaledFont && Dc != IntPtr.Zero)
                {
                    _saved = SaveDC(Dc);
                    if (ScaledFonts.TryGetValue(font, out (IntPtr Font, DcMapping Mapping) scaled) && _saved != 0)
                    {
                        ApplyMapping(Dc, scaled.Mapping, 0, 0);
                        font = scaled.Font;
                    }
                }

                _previous = Dc != IntPtr.Zero && font != IntPtr.Zero ? SelectObject(Dc, font) : IntPtr.Zero;

                // A font that does not select would answer for the one already in the DC.
                if (font != IntPtr.Zero && _previous == IntPtr.Zero)
                    Dc = IntPtr.Zero;
            }

            public void Dispose()
            {
                if (_previous != IntPtr.Zero)
                    SelectObject(Dc, _previous);

                if (_saved != 0)
                    RestoreDC(EnsureMetricsDc(), _saved);

                Monitor.Exit(MetricsLock);
            }
        }

        public unsafe bool RasterizeText(IntPtr font, string text, Span<uint> pixels, int width, int height,
            int x, int y, uint textColor, uint backColor, bool opaque, uint options)
        {
            int Count = width * height;
            if (width <= 0 || height <= 0 || pixels.Length < Count)
                return false;

            lock (MetricsLock)
            {
                if (!_raster.EnsureRoom(width, height))
                    return false;

                IntPtr hdc = _raster.Dc;
                CopyRows(pixels, width, _raster.Pixels, _raster.Width, width, height);

                IntPtr previousFont = font != IntPtr.Zero ? SelectObject(hdc, font) : IntPtr.Zero;
                SetTextColor(hdc, unchecked((int)(textColor & 0x00FFFFFF)));
                SetBkColor(hdc, unchecked((int)(backColor & 0x00FFFFFF)));
                SetBkMode(hdc, opaque ? OPAQUE : TRANSPARENT);

                RECT rect = new RECT { Left = 0, Top = 0, Right = width, Bottom = height };
                uint draw = (opaque ? ITextMetricsSupport.EtoOpaque : 0u) | (options & ITextMetricsSupport.EtoGlyphIndex);
                bool drawn = ExtTextOutW(hdc, x, y, draw, ref rect,
                    text ?? string.Empty, (uint)(text?.Length ?? 0), IntPtr.Zero);

                // The DIB bits are only current once the batch is flushed.
                GdiFlush();

                if (previousFont != IntPtr.Zero)
                    SelectObject(hdc, previousFont);

                if (!drawn)
                    return false;

                CopyRows(_raster.Pixels, _raster.Width, pixels, width, width, height);
            }

            return true;
        }

        public bool RasterizeText(IntPtr font, string text, TextLayout layout, Span<uint> pixels, int width, int height,
            int x, int y, uint textColor, uint backColor, bool opaque, uint options)
        {
            if (width <= 0 || height <= 0 || pixels.Length < width * height)
                return false;

            lock (MetricsLock)
            {
                if (!_raster.EnsureRoom(width, height))
                    return false;

                CopyRows(pixels, width, _raster.Pixels, _raster.Width, width, height);
                bool drawn = DrawText(_raster.Dc, font, text, layout, x, y, default, textColor, backColor, opaque,
                    options & (ITextMetricsSupport.EtoGlyphIndex | ITextMetricsSupport.EtoPdy));

                // The DIB bits are only current once the batch is flushed.
                GdiFlush();
                if (!drawn)
                    return false;

                CopyRows(_raster.Pixels, _raster.Width, pixels, width, width, height);
            }

            return true;
        }

        public unsafe bool TraceText(IntPtr font, string text, TextLayout layout, int x, int y, in GdiClipRect rect, bool opaque, uint options, int maxPoints,
            out GdiPoint[] points, out byte[] types)
        {
            points = null;
            types = null;
            using MetricsFont selected = new MetricsFont(font);
            IntPtr hdc = selected.Dc;
            int saved = hdc == IntPtr.Zero ? 0 : SaveDC(hdc);
            if (saved == 0)
                return false;

            if (layout.Mapping is DcMapping mapping)
                ApplyMapping(hdc, mapping, layout.ShiftX, layout.ShiftY);
            RECT box = new RECT { Left = rect.Left, Top = rect.Top, Right = rect.Right, Bottom = rect.Bottom };
            SetBkMode(hdc, opaque ? OPAQUE : TRANSPARENT);
            SetTextAlign(hdc, layout.Align);
            bool traced = BeginPath(hdc);
            fixed (int* advances = layout.Dx)
                traced = traced && ExtTextOutW(hdc, x, y, options, ref box, text, (uint)text.Length, (IntPtr)advances) && EndPath(hdc);

            // GetPath gives whole logical units, so a unit becomes 1/16 of a pixel first.
            WorldTransform fine = new WorldTransform(1 / 16f, 0, 0, 1 / 16f, 0, 0);
            SetGraphicsMode(hdc, GM_ADVANCED);
            SetMapMode(hdc, MM_TEXT);
            SetWindowOrgEx(hdc, 0, 0, IntPtr.Zero);
            SetViewportOrgEx(hdc, 0, 0, IntPtr.Zero);
            SetWorldTransform(hdc, ref fine);
            int count = traced ? GetPath(hdc, null, null, 0) : -1;
            if (count >= 0 && count <= maxPoints)
            {
                points = new GdiPoint[count];
                types = new byte[count];
                fixed (GdiPoint* target = points)
                fixed (byte* kinds = types)
                    traced = count == 0 || GetPath(hdc, target, kinds, count) == count;
            }
            else
            {
                traced = false;
            }

            RestoreDC(hdc, saved);
            return traced;
        }

        // Use in place through the owner's field. A copy shares the owner's GDI objects.
        private struct DibSurface
        {
            private IntPtr _bitmap;
            private IntPtr _previousBitmap;

            public IntPtr Dc { get; private set; }

            public IntPtr Bits { get; private set; }

            public int Width { get; private set; }

            public int Height { get; private set; }

            public readonly unsafe Span<uint> Pixels => new Span<uint>((void*)Bits, Width * Height);

            public readonly bool Matches(int width, int height) => Dc != IntPtr.Zero && Width == width && Height == height;

            // The host maps a section for each new surface.
            public bool EnsureRoom(int width, int height)
            {
                static bool IsKept(long width, long height) => width * height * sizeof(uint) <= MemoryBudget.ScratchSurfaceBytes;

                if (Dc != IntPtr.Zero && width <= Width && height <= Height && IsKept(Width, Height))
                    return true;

                long wide = ((long)width + 255) & ~255L;
                long high = ((long)height + 31) & ~31L;
                if (IsKept(Math.Max(wide, Width), Math.Max(high, Height)))
                    (wide, high) = (Math.Max(wide, Width), Math.Max(high, Height));

                return IsKept(wide, high) ? Ensure((int)wide, (int)high) : Ensure(width, height);
            }

            public unsafe bool Ensure(int width, int height)
            {
                if (Matches(width, height))
                    return true;

                Release();

                IntPtr screenDc = GetDC(IntPtr.Zero);
                if (screenDc == IntPtr.Zero)
                    return false;

                IntPtr memoryDc = CreateCompatibleDC(screenDc);
                ReleaseDC(IntPtr.Zero, screenDc);
                if (memoryDc == IntPtr.Zero)
                    return false;

                BITMAPINFOHEADER header = default;
                header.biSize = (uint)sizeof(BITMAPINFOHEADER);
                header.biWidth = width;
                header.biHeight = -height;
                header.biPlanes = 1;
                header.biBitCount = 32;
                header.biCompression = BI_RGB;

                IntPtr dib = CreateDIBSection(memoryDc, ref header, DIB_RGB_COLORS, out IntPtr bits, IntPtr.Zero, 0);
                if (dib == IntPtr.Zero || bits == IntPtr.Zero)
                {
                    if (dib != IntPtr.Zero)
                        DeleteObject(dib);
                    DeleteDC(memoryDc);
                    return false;
                }

                _previousBitmap = SelectObject(memoryDc, dib);
                _bitmap = dib;
                Dc = memoryDc;
                Bits = bits;
                Width = width;
                Height = height;
                return true;
            }

            public void Release()
            {
                if (Dc == IntPtr.Zero)
                    return;

                if (_previousBitmap != IntPtr.Zero)
                    SelectObject(Dc, _previousBitmap);

                if (_bitmap != IntPtr.Zero)
                    DeleteObject(_bitmap);

                DeleteDC(Dc);
                this = default;
            }
        }

        private static IntPtr EnsureMetricsDc()
        {
            if (_metricsDc != IntPtr.Zero)
                return _metricsDc;

            IntPtr screenDc = GetDC(IntPtr.Zero);
            if (screenDc == IntPtr.Zero)
                return IntPtr.Zero;

            IntPtr memoryDc = CreateCompatibleDC(screenDc);
            ReleaseDC(IntPtr.Zero, screenDc);
            if (memoryDc == IntPtr.Zero)
                return IntPtr.Zero;

            IntPtr font = GetStockObject(STOCK_OBJECT_DEFAULT_GUI_FONT);
            if (font != IntPtr.Zero)
                _metricsPreviousFont = SelectObject(memoryDc, font);

            _metricsFont = font;
            _metricsDc = memoryDc;
            return _metricsDc;
        }

        // In the order of HostCursorShape.
        private static ReadOnlySpan<ushort> CursorNames => [32512, 32513, 32514, 32515, 32516, 32642, 32643, 32644, 32645, 32646, 32648, 32650, 32651, 32631, 32649];

        private IntPtr _cursor = LoadCursorW(IntPtr.Zero, 32512);
        private IntPtr _ownedCursor;

        public void SetCursor(HostCursor cursor)
        {
            IntPtr owned = cursor?.Shape == HostCursorShape.Image ? CreateCursor(cursor) : IntPtr.Zero;
            _cursor = cursor == null ? IntPtr.Zero : owned != IntPtr.Zero ? owned
                : LoadCursorW(IntPtr.Zero, cursor.Shape == HostCursorShape.Image ? CursorNames[0] : CursorNames[(int)cursor.Shape]);
            SetCursor(_cursor);
            ReleaseOwnedCursor();
            _ownedCursor = owned;
        }

        // Windows keeps the image of a cursor that it shows, so the next one is set before this.
        private void ReleaseOwnedCursor()
        {
            if (_ownedCursor != IntPtr.Zero)
                DestroyCursor(_ownedCursor);
            _ownedCursor = IntPtr.Zero;
        }

        internal static unsafe IntPtr CreateCursor(HostCursor cursor)
        {
            // Rows of a bitmap of one bit are whole words.
            int stride = (cursor.Width + 15) / 16 * 2;
            byte[] mask = new byte[stride * cursor.Height];
            uint[] colors = new uint[cursor.Pixels.Length];

            // Windows blends a cursor that has any alpha, and such a one inverts nothing.
            bool inverts = Array.Exists(cursor.Pixels, static pixel => pixel is > 0 and <= 0xFFFFFF);
            for (int i = 0; i < colors.Length; i++)
            {
                uint pixel = cursor.Pixels[i];
                if (pixel >> 24 == 0)
                    mask[i / cursor.Width * stride + i % cursor.Width / 8] |= (byte)(0x80 >> (i % cursor.Width & 7));
                colors[i] = inverts ? pixel & 0xFFFFFF : pixel;
            }

            fixed (byte* maskBits = mask)
            fixed (uint* colorBits = colors)
            {
                ICONINFO info = new()
                {
                    xHotspot = cursor.HotspotX,
                    yHotspot = cursor.HotspotY,
                    hbmMask = CreateBitmap(cursor.Width, cursor.Height, 1, 1, (IntPtr)maskBits),
                    hbmColor = CreateBitmap(cursor.Width, cursor.Height, 1, 32, (IntPtr)colorBits),
                };
                IntPtr created = info.hbmMask != IntPtr.Zero && info.hbmColor != IntPtr.Zero ? CreateIconIndirect(ref info) : IntPtr.Zero;
                if (info.hbmMask != IntPtr.Zero)
                    DeleteObject(info.hbmMask);
                if (info.hbmColor != IntPtr.Zero)
                    DeleteObject(info.hbmColor);
                return created;
            }
        }

        private sealed class WindowsWindow : ITopLevelWindow, IBackingStoreTarget
        {
            private static readonly GdiClipRect[] UnknownClip = new GdiClipRect[1];

            private readonly WindowsWinManager _manager;
            private readonly IntPtr _hwnd;
            private readonly ulong _guestWindow;
            private bool _disposed;
            private string _title;
            private int _width;
            private int _height;
            private bool _visible;
            private WindowState _state;
            private bool _decorated;
            private readonly bool _resizable;
            private uint _style;
            private uint _exStyle;
            private bool _desktopChild;
            private bool _cursorClipped;
            private RECT _cursorClip;

            private IntPtr _hdc;
            private IntPtr _drawDc;
            private DibSurface _store;
            private GdiClipRect[] _clip;
            private IntPtr _selectedPen;
            private IntPtr _selectedBrush;
            private int? _penColor;
            private int? _brushColor;
            private bool _textStateApplied;

            private bool _activated;
            private bool _layeredByUpdate;
            private bool _layeredByAttributes;
            private int _boundsX;
            private int _boundsY;
            private int _boundsWidth;
            private int _boundsHeight;

            private DibSurface _layered;
            private DibSurface _layeredStretched;
            private bool _colorKeyed;

            private IntPtr _overlay;
            private DibSurface _overlayPixels;
            private int _overlayX;
            private int _overlayY;

            internal WindowsWindow(WindowsWinManager manager, IntPtr hwnd, WindowOptions options)
            {
                _manager = manager;
                _hwnd = hwnd;
                _title = string.Concat(options.Title, " - Brovan") ?? string.Empty;
                _width = Math.Max(options.Width, 1);
                _height = Math.Max(options.Height, 1);
                _visible = options.Visible;
                _state = options.State;
                DpiAwareness = options.DpiAwareness;
                _decorated = options.Decorated;
                _resizable = options.Resizable;

                _style = unchecked((uint)GetWindowLongPtrW(hwnd, GWL_STYLE).ToInt64());
                _style = _manager.ApplyDecorations(_hwnd, _style, _decorated, _resizable);
            }

            internal WindowsWindow(WindowsWinManager manager, IntPtr hwnd, in TopLevelFrame frame, uint style, uint exStyle)
            {
                _manager = manager;
                _hwnd = hwnd;
                _guestWindow = frame.Window;
                DpiAwareness = frame.DpiAwareness;
                _title = FormatTitle(frame.Title);
                _width = Math.Max(frame.ContentWidth, 0);
                _height = Math.Max(frame.ContentHeight, 0);
                _state = WindowState.Normal;
                _decorated = (style & WS_CAPTION) == WS_CAPTION;
                _resizable = (style & WS_THICKFRAME) != 0;
                _style = style;
                _exStyle = exStyle;
                _desktopChild = IsDesktopChild(frame.Style);
                _keepsTaskbar = KeepsTaskbar(style, frame.GuestStyle);
                _boundsX = frame.ContentX;
                _boundsY = frame.ContentY;
                _boundsWidth = _width;
                _boundsHeight = _height;
            }

            internal static string FormatTitle(string title)
            {
                return string.IsNullOrEmpty(title) ? "Brovan" : string.Concat(title, " - Brovan");
            }

            private bool IsTopLevel => _guestWindow != 0;

            private bool EchoesGuest => IsTopLevel && _manager._applyingGuestState != 0;

            public BackingStore Store { get; set; }

            public bool HasUnstoredPixels { get; set; }

            public DpiAwareness DpiAwareness { get; }

            private IntPtr EnsureWindowDc()
            {
                if (_hdc == IntPtr.Zero && !_disposed)
                    _hdc = GetDC(_hwnd);

                return _hdc;
            }

            // The selection and clip caches belong to one DC.
            internal IntPtr EnsureDeviceContext()
            {
                EnterDpiAwareness();
                IntPtr target = _store.Dc != IntPtr.Zero ? _store.Dc : EnsureWindowDc();
                if (target != _drawDc)
                {
                    _drawDc = target;
                    _clip = UnknownClip;
                    _selectedPen = IntPtr.Zero;
                    _selectedBrush = IntPtr.Zero;
                    _penColor = null;
                    _brushColor = null;
                    _textStateApplied = false;
                }

                return target;
            }

            public bool TryGetStoreSize(out int width, out int height)
            {
                width = height = 0;
                EnterDpiAwareness();
                if (_disposed || IsIconic(_hwnd) || !GetClientRect(_hwnd, out RECT client))
                    return false;

                width = GuestDisplay.ToGuestX(client.Right - client.Left);
                height = GuestDisplay.ToGuestY(client.Bottom - client.Top);
                return true;
            }

            // New pixels get the class background, as the host erase would draw them.
            public bool TryResizeStore(int width, int height)
            {
                if (_disposed)
                    return false;

                DibSurface next = default;
                if (!next.Ensure(width, height))
                    return false;

                IntPtr previousBrush = SelectObject(next.Dc, GetSysColorBrush(COLOR_WINDOW));
                PatBlt(next.Dc, 0, 0, width, height, PATCOPY);
                SelectObject(next.Dc, previousBrush);

                if (_store.Dc != IntPtr.Zero)
                {
                    BitBlt(next.Dc, 0, 0, Math.Min(_store.Width, width), Math.Min(_store.Height, height), _store.Dc, 0, 0, SRCCOPY);
                    _store.Release();
                }
                else if (_hdc != IntPtr.Zero)
                {
                    SelectClipRgn(_hdc, IntPtr.Zero);
                }

                _store = next;
                _drawDc = IntPtr.Zero;
                return true;
            }

            public void ReleaseStore()
            {
                _store.Release();
                _drawDc = IntPtr.Zero;
            }

            public void CopyToWindow(in GdiClipRect rect)
            {
                EnterDpiAwareness();
                IntPtr hdc = EnsureWindowDc();
                if (hdc == IntPtr.Zero || _store.Dc == IntPtr.Zero)
                    return;

                if (GuestDisplay.Scaled)
                    CopyStretched(hdc, rect);
                else
                    BitBlt(hdc, rect.Left, rect.Top, rect.Right - rect.Left, rect.Bottom - rect.Top, _store.Dc, rect.Left, rect.Top, SRCCOPY);
            }

            private void CopyStretched(IntPtr hdc, in GdiClipRect rect)
            {
                if (!GetClientRect(_hwnd, out RECT client))
                    return;

                GdiClipRect part = GuestDisplay.ReachedPart(rect, _store.Width, _store.Height, client.Right, client.Bottom);
                int width = part.Right - part.Left;
                if (width <= 0)
                    return;

                // The largest block that EnsureRoom keeps.
                int rows = (int)Math.Max(MemoryBudget.ScratchSurfaceBytes / sizeof(uint) / ((width + 255) & ~255) & ~31, 1);
                for (int top = part.Top; top < part.Bottom; top += rows)
                {
                    GdiClipRect band = new GdiClipRect { Left = part.Left, Top = top, Right = part.Right, Bottom = Math.Min(top + rows, part.Bottom) };
                    if (!_stretched.EnsureRoom(width, band.Bottom - top))
                        return;

                    // The DIB bits are only current once the batch is flushed, and the last band is still in it.
                    GdiFlush();
                    BlitRows.Enlarge(_store.Pixels, _store.Width, _store.Height, _stretched.Pixels, _stretched.Width, client.Right, client.Bottom, band, !_colorKeyed);
                    BitBlt(hdc, band.Left, top, width, band.Bottom - top, _stretched.Dc, 0, 0, SRCCOPY);
                }
            }

            private void ServePaint()
            {
                IntPtr hdc = BeginPaint(_hwnd, out PAINTSTRUCT paint);
                GdiClipRect painted = new GdiClipRect
                {
                    Left = paint.rcPaint.Left,
                    Top = paint.rcPaint.Top,
                    Right = paint.rcPaint.Right,
                    Bottom = paint.rcPaint.Bottom,
                };

                if (GuestDisplay.Scaled && GetClientRect(_hwnd, out RECT client) && client.Right > 0 && client.Bottom > 0)
                    painted = GuestDisplay.ReachedPart(painted, client.Right, client.Bottom, Store.Width, Store.Height);

                bool served = Store.TryServe(painted);

                if (hdc != IntPtr.Zero)
                    EndPaint(_hwnd, ref paint);

                if (!served)
                    HostEventQueue.MarkRepaint(_guestWindow);
            }

            internal IntPtr EnsureTextDeviceContext()
            {
                IntPtr hdc = EnsureDeviceContext();
                if (hdc == IntPtr.Zero || _textStateApplied)
                    return hdc;

                IntPtr font = GetStockObject(STOCK_OBJECT_DEFAULT_GUI_FONT);
                if (font != IntPtr.Zero)
                    SelectObject(hdc, font);

                SetTextColor(hdc, 0x00000000);
                SetBkMode(hdc, TRANSPARENT);
                _textStateApplied = true;
                return hdc;
            }

            internal void ApplyClip(IntPtr hdc, GdiClipRect[] clip)
            {
                if (ReferenceEquals(clip, _clip))
                    return;

                _clip = clip;
                if (clip == null)
                {
                    SelectClipRgn(hdc, IntPtr.Zero);
                    return;
                }

                IntPtr region = CreateRegion(clip, 0, 0);
                if (region == IntPtr.Zero)
                    return;

                SelectClipRgn(hdc, region);
                DeleteObject(region);
            }

            // x and y move the rectangles, which end where no window goes on.
            private static unsafe IntPtr CreateRegion(GdiClipRect[] rects, int x, int y)
            {
                RGNDATAHEADER header = new RGNDATAHEADER
                {
                    Size = (uint)sizeof(RGNDATAHEADER),
                    Type = RDH_RECTANGLES,
                    Count = (uint)rects.Length,
                    RegionSize = (uint)(rects.Length * sizeof(GdiClipRect)),
                };

                int bytes = sizeof(RGNDATAHEADER) + (int)header.RegionSize;
                byte[] rented = rects.Length > StackClipLimit ? ArrayPool<byte>.Shared.Rent(bytes) : null;
                Span<byte> data = rented != null ? rented.AsSpan(0, bytes) : stackalloc byte[bytes];
                try
                {
                    Span<GdiClipRect> parts = MemoryMarshal.Cast<byte, GdiClipRect>(data.Slice(sizeof(RGNDATAHEADER)));
                    for (int i = 0; i < rects.Length; i++)
                    {
                        GdiClipRect part = new GdiClipRect { Left = Limit(rects[i].Left, x), Top = Limit(rects[i].Top, y), Right = Limit(rects[i].Right, x), Bottom = Limit(rects[i].Bottom, y) };
                        parts[i] = part;
                        header.Bound = i == 0
                            ? new RECT { Left = part.Left, Top = part.Top, Right = part.Right, Bottom = part.Bottom }
                            : new RECT
                            {
                                Left = Math.Min(header.Bound.Left, part.Left),
                                Top = Math.Min(header.Bound.Top, part.Top),
                                Right = Math.Max(header.Bound.Right, part.Right),
                                Bottom = Math.Max(header.Bound.Bottom, part.Bottom),
                            };
                    }

                    MemoryMarshal.Write(data, in header);
                    fixed (byte* buffer = data)
                        return ExtCreateRegion(IntPtr.Zero, (uint)bytes, buffer);
                }
                finally
                {
                    if (rented != null)
                        ArrayPool<byte>.Shared.Return(rented);
                }
            }

            private static int Limit(int value, int by) => (int)Math.Clamp((long)value + by, short.MinValue, short.MaxValue);

            internal void SelectPen(IntPtr pen)
            {
                if (pen == IntPtr.Zero || pen == _selectedPen)
                    return;

                SelectObject(_drawDc, pen);
                _selectedPen = pen;
            }

            internal void SelectBrush(IntPtr brush)
            {
                if (brush == IntPtr.Zero || brush == _selectedBrush)
                    return;

                SelectObject(_drawDc, brush);
                _selectedBrush = brush;
            }

            internal void SelectPenColor(int color)
            {
                SelectPen(StockDcPen);
                if (_penColor == color)
                    return;

                SetDCPenColor(_drawDc, color);
                _penColor = color;
            }

            internal void SelectBrushColor(int color)
            {
                SelectBrush(StockDcBrush);
                if (_brushColor == color)
                    return;

                SetDCBrushColor(_drawDc, color);
                _brushColor = color;
            }

            public string Title
            {
                get => _title;
                set
                {
                    Enter();
                    _title = IsTopLevel ? FormatTitle(value) : string.Concat(value, " - Brovan");
                    _manager.UpdateWindowText(_hwnd, _title);
                }
            }

            public int Width
            {
                get => _width;
                set
                {
                    Enter();
                    _width = Math.Max(value, 1);
                    _manager.UpdateWindowSize(_hwnd, _style, DpiAwareness, _width, _height);
                }
            }

            public int Height
            {
                get => _height;
                set
                {
                    Enter();
                    _height = Math.Max(value, 1);
                    _manager.UpdateWindowSize(_hwnd, _style, DpiAwareness, _width, _height);
                }
            }

            public bool Visible
            {
                get => _visible;
                set
                {
                    Enter();
                    _visible = value;
                    _manager.UpdateWindowVisibility(_hwnd, _visible);
                    if (_visible)
                        _manager.UpdateWindowState(_hwnd, _state);
                }
            }

            public WindowState State
            {
                get => _state;
                set
                {
                    Enter();
                    _state = value;

                    if (IsTopLevel)
                    {
                        if (_visible)
                            ShowInState();

                        return;
                    }

                    if (_visible)
                        _manager.UpdateWindowState(_hwnd, _state);
                }
            }

            public bool Resizable => _resizable;

            public bool Decorated
            {
                get => _decorated;
                set
                {
                    Enter();
                    _decorated = value;
                    _style = _manager.ApplyDecorations(_hwnd, _style, _decorated, _resizable);
                }
            }

            // NT: CheckFullScreen maximizes a window with a caption and a maximize box to the work area, and any other to
            // the screen. The host knows no caption of a window that draws its own frame.
            private static bool KeepsTaskbar(uint hostStyle, uint guestStyle)
                => (hostStyle & WS_CAPTION) != WS_CAPTION && (guestStyle & (WS_CAPTION | WS_MAXIMIZEBOX)) == (WS_CAPTION | WS_MAXIMIZEBOX);

            public void SetFrame(uint style, uint guestStyle, uint exStyle)
            {
                Enter();

                uint current = unchecked((uint)GetWindowLongPtrW(_hwnd, GWL_STYLE).ToInt64());
                uint hostStyle = HostStyle(style) | (current & HostWindowState);
                uint hostExStyle = HostExStyle(style, exStyle);
                bool topmostChanged = ((hostExStyle ^ _exStyle) & WS_EX_TOPMOST) != 0;

                using (new GuestApplyScope(_manager))
                {
                    SetWindowLongPtrW(_hwnd, GWL_STYLE, (IntPtr)hostStyle);
                    SetWindowLongPtrW(_hwnd, GWL_EXSTYLE, (IntPtr)hostExStyle);

                    // WS_EX_TOPMOST changes only through SetWindowPos.
                    if (topmostChanged)
                    {
                        SetWindowPos(_hwnd, (hostExStyle & WS_EX_TOPMOST) != 0 ? HWND_TOPMOST : HWND_NOTOPMOST, 0, 0, 0, 0,
                            SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE | SWP_NOOWNERZORDER);
                    }

                    SetWindowPos(_hwnd, IntPtr.Zero, 0, 0, 0, 0,
                        SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER | SWP_FRAMECHANGED);
                }

                _style = hostStyle & ~HostWindowState;
                _exStyle = hostExStyle;
                _desktopChild = IsDesktopChild(style);
                _keepsTaskbar = KeepsTaskbar(hostStyle, guestStyle);
                _decorated = (_style & WS_CAPTION) == WS_CAPTION;

                if ((hostExStyle & WS_EX_LAYERED) == 0)
                    ForgetLayeredMode();
            }

            private void ForgetLayeredMode()
            {
                _layeredByUpdate = false;
                _layeredByAttributes = false;
                _colorKeyed = false;
                _layered.Release();
                _layeredStretched.Release();
            }

            public void SetOwner(ITopLevelWindow owner)
            {
                Enter();
                SetWindowLongPtrW(_hwnd, GWLP_HWNDPARENT, owner?.NativeHandle ?? IntPtr.Zero);
            }

            public void SetClientBounds(int x, int y, int width, int height)
            {
                Enter();
                GuestDisplay.KeepPlace(ref x, ref y, ref width, ref height, _boundsX, _boundsY, _boundsWidth, _boundsHeight);

                _boundsX = x;
                _boundsY = y;
                _boundsWidth = width;
                _boundsHeight = height;

                // The host picks its own maximized rectangle for a window without a caption, so the guest's is applied.
                if (_state == WindowState.Normal || (_state == WindowState.Maximized && IsZoomed(_hwnd)))
                    ApplyBounds();
            }

            // AdjustWindowRectEx adds a padded border a fixed frame does not draw. Measure the live frame.
            private void ApplyBounds()
            {
                RECT outer;
                if (TryGetFrameInsets(out int left, out int top, out int right, out int bottom))
                {
                    outer = new RECT
                    {
                        Left = _boundsX - left,
                        Top = _boundsY - top,
                        Right = _boundsX + Math.Max(_boundsWidth, 0) + right,
                        Bottom = _boundsY + Math.Max(_boundsHeight, 0) + bottom,
                    };
                }
                else
                {
                    outer = ClientToOuter(_style, _exStyle, _boundsX, _boundsY, _boundsWidth, _boundsHeight, FrameDpi(DpiAwareness, _hwnd));
                }

                using (new GuestApplyScope(_manager))
                {
                    SetWindowPos(_hwnd, IntPtr.Zero, outer.Left, outer.Top, outer.Right - outer.Left, outer.Bottom - outer.Top,
                        SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER);
                }

                ReportGeometry(_boundsX, _boundsY, _boundsWidth, _boundsHeight);
            }

            public void SetEnabled(bool enabled)
            {
                Enter();
                EnableWindow(_hwnd, enabled);
            }

            private GdiClipRect[] _shape;
            private int _shapeX;
            private int _shapeY;

            // The frame that the host region was made for, null while it is still to be made.
            private (int Left, int Top)? _shapeFrame;

            public void SetShape(GdiClipRect[] rects, int x, int y)
            {
                Enter();
                _shape = rects;
                _shapeX = x;
                _shapeY = y;
                _shapeFrame = null;
                if (rects == null)
                    GiveRegion(IntPtr.Zero);
                else if (!IsIconic(_hwnd))
                    ApplyShape(FrameCorner());
            }

            // The host owns the region of a window from here on.
            private void GiveRegion(IntPtr region)
            {
                using (new GuestApplyScope(_manager))
                {
                    if (SetWindowRgn(_hwnd, region, _visible) == 0 && region != IntPtr.Zero)
                        DeleteObject(region);
                }
            }

            private (int Left, int Top) FrameCorner()
            {
                POINT origin = new POINT { X = 0, Y = 0 };
                return ClientToScreen(_hwnd, ref origin) && GetWindowRect(_hwnd, out RECT window) ? (origin.X - window.Left, origin.Y - window.Top) : default;
            }

            // The region counts from the corner of the host window, whose frame can differ from the guest's.
            private void ApplyShape((int Left, int Top) frame)
            {
                _shapeFrame = frame;
                IntPtr region = CreateRegion(_shape, _shapeX + frame.Left, _shapeY + frame.Top);
                if (region != IntPtr.Zero)
                    GiveRegion(region);
                else
                    Brovan.Core.Helpers.Utils.LogError($"[WindowsWinManager] The host made no region of {_shape.Length} rectangles, so the window keeps its old shape.");
            }

            public void SetShown(bool shown)
            {
                Enter();

                if (_visible == shown)
                    return;

                _visible = shown;
                ShowInState();
            }

            // Foreground lock. Only the first activation, or a program that may do so, takes the foreground from another process.
            public void Activate(bool insists)
            {
                Enter();

                if (!_visible)
                    return;

                IntPtr foreground = GetForegroundWindow();
                bool foreign = IsForeign(foreground);
                if (_activated && foreign && !insists)
                    return;

                _activated = true;

                // NT lets the process that sent the last input take the foreground, also when that input does nothing.
                if (foreign && insists)
                    SendEmptyInput();

                using (new GuestApplyScope(_manager))
                    SetForegroundWindow(_hwnd);

                // It also lets a thread do so while it is attached to the thread that has the foreground.
                foreground = GetForegroundWindow();
                if (insists && IsForeign(foreground) && !IsHungAppWindow(foreground))
                    ActivateAttached(GetWindowThreadProcessId(foreground, IntPtr.Zero));

                // Without this the guest would wait for the loss of a foreground that it never had.
                if (IsForeign(GetForegroundWindow()))
                    ReportHostFocusLost();
            }

            private static unsafe void SendEmptyInput()
            {
                // INPUT, a mouse input with no flags.
                byte* input = stackalloc byte[40];
                new Span<byte>(input, 40).Clear();
                SendInput(1, input, IntPtr.Size == 8 ? 40 : 28);
            }

            private void ActivateAttached(uint holder)
            {
                if (holder == 0 || !AttachThreadInput(_manager._threadId, holder, true))
                    return;

                using (new GuestApplyScope(_manager))
                    SetForegroundWindow(_hwnd);
                AttachThreadInput(_manager._threadId, holder, false);
            }

            public bool IsForeground => _hwnd != IntPtr.Zero && GetForegroundWindow() == _hwnd;

            private bool IsForeign(IntPtr foreground) => foreground != IntPtr.Zero && !_manager.IsHostWindow(foreground);

            public void SetLayeredAttributes(uint colorKey, byte alpha, uint flags)
            {
                Enter();

                if ((_exStyle & WS_EX_LAYERED) == 0)
                    return;

                if (_layeredByUpdate)
                    ForgetLayeredMode();

                SetLayeredWindowAttributes(_hwnd, colorKey, alpha, flags);
                _layeredByAttributes = true;

                // The pixels that show were stretched the other way.
                bool keyed = (flags & LayeredPixels.ColorKey) != 0;
                if (GuestDisplay.Scaled && keyed != _colorKeyed)
                    Store?.ShowAgain();
                _colorKeyed = keyed;
            }

            public unsafe void UpdateLayered(LayeredUpdate update)
            {
                Enter();

                if ((_exStyle & WS_EX_LAYERED) == 0 || update.Width <= 0 || update.Height <= 0)
                    return;

                // NT: UpdateLayeredWindow fails after SetLayeredWindowAttributes until the style is cleared and set again.
                if (_layeredByAttributes)
                {
                    using (new GuestApplyScope(_manager))
                    {
                        SetWindowLongPtrW(_hwnd, GWL_EXSTYLE, (IntPtr)(_exStyle & ~WS_EX_LAYERED));
                        SetWindowLongPtrW(_hwnd, GWL_EXSTYLE, (IntPtr)_exStyle);
                    }

                    ForgetLayeredMode();
                }

                _layeredByUpdate = true;

                if (update.Pixels != null && _layered.Ensure(update.Width, update.Height))
                {
                    int left = Math.Max(update.DirtyLeft, 0);
                    int top = Math.Max(update.DirtyTop, 0);
                    int right = Math.Min(update.DirtyLeft + update.DirtyWidth, update.Width);
                    int bottom = Math.Min(update.DirtyTop + update.DirtyHeight, update.Height);

                    if (right > left && bottom > top && update.Pixels.Length >= update.DirtyWidth * update.DirtyHeight)
                    {
                        uint* surface = (uint*)_layered.Bits;
                        for (int row = top; row < bottom; row++)
                        {
                            ReadOnlySpan<uint> source = update.Pixels.AsSpan((row - update.DirtyTop) * update.DirtyWidth + (left - update.DirtyLeft), right - left);
                            source.CopyTo(new Span<uint>(surface + (long)row * _layered.Width + left, right - left));
                        }
                    }
                }

                bool haveSurface = _layered.Matches(update.Width, update.Height);
                DibSurface shown = _layered;
                POINT destination = new POINT { X = GuestDisplay.ToHostX(update.X), Y = GuestDisplay.ToHostY(update.Y) };
                SIZE size = new SIZE { cx = GuestDisplay.ToHostX(update.Width), cy = GuestDisplay.ToHostY(update.Height) };
                if (GuestDisplay.Scaled && haveSurface)
                {
                    GdiClipRect dirty = new GdiClipRect { Left = 0, Top = 0, Right = update.Width, Bottom = update.Height };
                    if (_layeredStretched.Matches(size.cx, size.cy))
                    {
                        dirty = update.Pixels == null ? default : new GdiClipRect
                        {
                            Left = update.DirtyLeft,
                            Top = update.DirtyTop,
                            Right = update.DirtyLeft + update.DirtyWidth,
                            Bottom = update.DirtyTop + update.DirtyHeight,
                        };
                    }

                    haveSurface = _layeredStretched.Ensure(size.cx, size.cy);
                    if (haveSurface && dirty.Right > dirty.Left && dirty.Bottom > dirty.Top)
                    {
                        GdiClipRect part = GuestDisplay.ReachedPart(dirty, update.Width, update.Height, size.cx, size.cy);
                        BlitRows.Enlarge(_layered.Pixels, update.Width, update.Height,
                            _layeredStretched.Pixels.Slice(part.Top * size.cx + part.Left), size.cx, size.cx, size.cy, part, (update.Flags & ULW_COLORKEY) == 0);
                    }

                    shown = _layeredStretched;
                }

                POINT source0 = new POINT { X = 0, Y = 0 };
                BLENDFUNCTION blend = new BLENDFUNCTION
                {
                    BlendOp = AC_SRC_OVER,
                    BlendFlags = 0,
                    SourceConstantAlpha = update.ConstantAlpha,
                    AlphaFormat = update.AlphaFormat,
                };

                using (new GuestApplyScope(_manager))
                {
                    // NT: with no source DC, UpdateLayeredWindow fails a size or source point.
                    if (!haveSurface)
                    {
                        SetWindowPos(_hwnd, IntPtr.Zero, destination.X, destination.Y, size.cx, size.cy,
                            SWP_NOZORDER | SWP_NOACTIVATE | SWP_NOOWNERZORDER);
                    }

                    UpdateLayeredWindow(_hwnd, IntPtr.Zero, haveSurface ? &destination : null, haveSurface ? &size : null,
                        haveSurface ? shown.Dc : IntPtr.Zero, haveSurface ? &source0 : null, update.ColorKey, &blend,
                        update.Flags & (ULW_COLORKEY | ULW_ALPHA | ULW_OPAQUE));
                }
            }

            private void ShowInState()
            {
                int command;
                if (!_visible)
                    command = SW_HIDE;
                else if (_state == WindowState.Minimized)
                    command = SW_SHOWMINNOACTIVE;
                else if (_state == WindowState.Maximized || _state == WindowState.Fullscreen)
                    command = SW_MAXIMIZE;
                else if (IsIconic(_hwnd) || IsZoomed(_hwnd))
                    command = SW_SHOWNOACTIVATE;
                else
                    command = SW_SHOWNA;

                using (new GuestApplyScope(_manager))
                {
                    if (_visible && _state == WindowState.Normal && IsIconic(_hwnd))
                        ForgetMaximized();

                    ShowWindow(_hwnd, command);
                }

                PlaceOverlay();
                if (!_visible)
                    return;

                if (_state == WindowState.Normal)
                    ApplyBounds();
                else
                    ReportGeometry(int.MinValue, int.MinValue, -1, -1);
            }

            // A window that was minimized while it was maximized goes back to maximized, unless its placement says otherwise.
            private void ForgetMaximized()
            {
                WINDOWPLACEMENT placement = new WINDOWPLACEMENT { Length = (uint)Marshal.SizeOf<WINDOWPLACEMENT>() };
                if (!GetWindowPlacement(_hwnd, ref placement) || (placement.Flags & WPF_RESTORETOMAXIMIZED) == 0)
                    return;

                placement.Flags = 0;
                placement.ShowCommand = SW_SHOWMINNOACTIVE;
                SetWindowPlacement(_hwnd, ref placement);
            }

            private uint SizeType => IsZoomed(_hwnd) ? SIZE_MAXIMIZED : 0u;

            private bool IsRestored => !IsIconic(_hwnd) && !IsZoomed(_hwnd);

            private void ReportGeometry(int x, int y, int width, int height)
            {
                if (IsIconic(_hwnd))
                {
                    HostEventQueue.Enqueue(WM_SIZE, SIZE_MINIMIZED, 0, _guestWindow);
                    return;
                }

                if (!GetClientRect(_hwnd, out RECT client))
                    return;

                POINT origin = new POINT { X = 0, Y = 0 };
                if (!ClientToScreen(_hwnd, ref origin))
                    return;

                if (origin.X != x || origin.Y != y)
                    HostEventQueue.Enqueue(WM_MOVE, SizeType, HostEventQueue.MakeLParam(origin.X, origin.Y), _guestWindow);

                int clientWidth = client.Right - client.Left;
                int clientHeight = client.Bottom - client.Top;
                if (clientWidth != width || clientHeight != height)
                {
                    HostEventQueue.Enqueue(WM_SIZE, SizeType, HostEventQueue.MakeLParam(clientWidth, clientHeight), _guestWindow);
                }
            }

            private bool TryGetFrameInsets(out int left, out int top, out int right, out int bottom)
            {
                left = top = right = bottom = 0;

                if (IsIconic(_hwnd) || IsZoomed(_hwnd) || !GetWindowRect(_hwnd, out RECT window) || !GetClientRect(_hwnd, out RECT client))
                    return false;

                POINT origin = new POINT { X = 0, Y = 0 };
                if (!ClientToScreen(_hwnd, ref origin))
                    return false;

                left = origin.X - window.Left;
                top = origin.Y - window.Top;
                right = window.Right - (origin.X + client.Right);
                bottom = window.Bottom - (origin.Y + client.Bottom);
                return left >= 0 && top >= 0 && right >= 0 && bottom >= 0;
            }

            // Posted, so that the modal loop runs from the message pump as it does for a host frame.
            public void BeginFrameDrag(uint command)
            {
                Enter();
                bool Held = GetAsyncKeyState(GetSystemMetrics(SM_SWAPBUTTON) != 0 ? VK_RBUTTON : VK_LBUTTON) < 0;
                if ((Held || IsByKeyboard(command)) && GetCursorPos(out POINT Point))
                    _frameDrag = PostMessageW(_hwnd, WM_SYSCOMMAND, new IntPtr(command), PackPoint(Point));
            }

            // The command of a system menu names no edge and no caption.
            private static bool IsByKeyboard(uint command) => (command & 0xF) == 0;

            private static IntPtr PackPoint(in POINT Point) => new IntPtr((Point.Y << 16) | (Point.X & 0xFFFF));

            private bool _frameDrag;
            private bool _keepsTaskbar;

            private bool _followsPointer;

            // The request ends with the WM_MOUSELEAVE it asks for.
            private void FollowPointer()
            {
                if (_followsPointer)
                    return;

                TRACKMOUSEEVENT track = new TRACKMOUSEEVENT { Size = (uint)Marshal.SizeOf<TRACKMOUSEEVENT>(), Flags = TME_LEAVE, Window = _hwnd };
                _followsPointer = TrackMouseEvent(ref track);
            }

            // The guest may capture the mouse for a press that this window took, and only the host window can hear of a release
            // beyond its edge.
            private void HoldPointer(uint message, uint keys)
            {
                const uint AnyButton = 0x0001 | 0x0002 | 0x0010 | 0x0020 | 0x0040;

                if (message is WM_LBUTTONDOWN or WM_RBUTTONDOWN or WM_MBUTTONDOWN or WM_XBUTTONDOWN)
                    SetCapture(_hwnd);
                else if (message != WM_MOUSEMOVE && (keys & AnyButton) == 0 && GetCapture() == _hwnd)
                    ReleaseCapture();
            }

            private void ReportPointer(uint message, uint keys, IntPtr point)
            {
                HoldPointer(message, keys);
                POINT origin = new POINT { X = 0, Y = 0 };
                if (ClientToScreen(_hwnd, ref origin))
                    HostEventQueue.EnqueuePointer(message, keys, unchecked((ulong)(long)point), _guestWindow, origin.X, origin.Y, IsOutside(point));
                else
                    HostEventQueue.Enqueue(message, keys, unchecked((ulong)(long)point), _guestWindow);
            }

            private bool IsOutside(IntPtr point)
            {
                int x = unchecked((short)(long)point);
                int y = unchecked((short)((long)point >> 16));
                return GetClientRect(_hwnd, out RECT client) && (x < 0 || y < 0 || x >= client.Right || y >= client.Bottom);
            }

            // The maximized position counts from the corner of the monitor.
            private unsafe void LimitToWorkArea(IntPtr minMaxInfo)
            {
                if (!HostDisplayMetrics.TryGetMonitorAreas(_hwnd, out GdiClipRect monitor, out GdiClipRect work))
                    return;

                POINT* points = (POINT*)minMaxInfo;
                points[1] = new POINT { X = work.Right - work.Left, Y = work.Bottom - work.Top };
                points[2] = new POINT { X = work.Left - monitor.Left, Y = work.Top - monitor.Top };
            }

            // The guest applied the limits of its own window already, and the host's stop at the size of the screen.
            private static unsafe void AllowGuestSize(IntPtr minMaxInfo)
            {
                POINT* points = (POINT*)minMaxInfo;
                points[4] = new POINT { X = Math.Max(points[4].X, short.MaxValue), Y = Math.Max(points[4].Y, short.MaxValue) };
            }

            // NT: xxxInitSendValidateMinMaxInfoEx adds what the monitor has more than the primary one to a maximized size that
            // covers the primary one, so the size it was given can end up past the work area.
            private unsafe void KeepInWorkArea(IntPtr windowPos)
            {
                WINDOWPOS* position = (WINDOWPOS*)windowPos;
                if ((position->Flags & (SWP_STATECHANGED | SWP_NOSIZE)) != SWP_STATECHANGED || !IsZoomed(_hwnd)
                    || !HostDisplayMetrics.TryGetMonitorAreas(_hwnd, out _, out GdiClipRect work))
                {
                    return;
                }

                position->Width = Math.Min(position->Width, work.Right - work.Left);
                position->Height = Math.Min(position->Height, work.Bottom - work.Top);
            }

            // The loop takes the button release, and the guest saw the press.
            private IntPtr RunFrameDrag(IntPtr command, IntPtr point)
            {
                _frameDrag = false;
                ReleaseCapture();
                IntPtr Result = _manager.RunHostLoop(_hwnd, WM_SYSCOMMAND, command, point);
                POINT Origin = new POINT { X = 0, Y = 0 };
                if (!IsByKeyboard(unchecked((uint)(long)command)) && GetCursorPos(out POINT End) && ClientToScreen(_hwnd, ref Origin))
                    HostEventQueue.EnqueuePointer(WM_LBUTTONUP, 0, HostEventQueue.MakeLParam(End.X - Origin.X, End.Y - Origin.Y), _guestWindow, Origin.X, Origin.Y);
                return Result;
            }

            public void WarpCursor(int clientX, int clientY)
            {
                Enter();

                POINT Corner = new POINT { X = 0, Y = 0 };
                if (ClientToScreen(_hwnd, ref Corner))
                {
                    SetCursorPos(GuestDisplay.ToHostX(Corner.X, clientX), GuestDisplay.ToHostY(Corner.Y, clientY));
                }
            }

            // The host clip is global, so only the window that holds it sets or releases it.
            public void SetCursorClip(bool enabled, int clientLeft, int clientTop, int clientRight, int clientBottom)
            {
                Enter();

                if (!enabled)
                {
                    ReleaseCursorClip();
                    _cursorClipped = false;
                    return;
                }

                _cursorClipped = true;
                _cursorClip = new RECT { Left = clientLeft, Top = clientTop, Right = clientRight, Bottom = clientBottom };
                ApplyCursorClip();
            }

            // NT drops the clip on deactivation, so it is applied again on activate, move and resize.
            private void ApplyCursorClip()
            {
                if (!_cursorClipped)
                    return;

                if (!GetClientRect(_hwnd, out RECT Client))
                    return;

                POINT Corner = new POINT { X = 0, Y = 0 };
                if (!ClientToScreen(_hwnd, ref Corner))
                    return;

                RECT Screen = new RECT
                {
                    Left = Math.Max(GuestDisplay.ToHostX(Corner.X, Math.Max(_cursorClip.Left, 0)), Corner.X),
                    Top = Math.Max(GuestDisplay.ToHostY(Corner.Y, Math.Max(_cursorClip.Top, 0)), Corner.Y),
                    Right = Math.Min(GuestDisplay.ToHostX(Corner.X, Math.Min(_cursorClip.Right, Client.Right)), Corner.X + Client.Right),
                    Bottom = Math.Min(GuestDisplay.ToHostY(Corner.Y, Math.Min(_cursorClip.Bottom, Client.Bottom)), Corner.Y + Client.Bottom),
                };
                if (Screen.Right > Screen.Left && Screen.Bottom > Screen.Top)
                    ClipCursor(ref Screen);
            }

            private void ReleaseCursorClip()
            {
                if (_cursorClipped)
                    ClipCursor(IntPtr.Zero);
            }

            public void Present()
            {
                Enter();

                _style = _manager.ApplyDecorations(_hwnd, _style, _decorated, _resizable);
                _manager.UpdateWindowText(_hwnd, _title);
                _manager.UpdateWindowSize(_hwnd, _style, DpiAwareness, _width, _height);

                if (_visible)
                {
                    _manager.UpdateWindowVisibility(_hwnd, true);
                    _manager.UpdateWindowState(_hwnd, _state);
                }
                else
                {
                    _manager.UpdateWindowVisibility(_hwnd, false);
                }
            }

            public IntPtr NativeHandle => _hwnd;

            public void ReservePresentation()
            {
            }

            public void BeginPresentation()
            {
            }

            public void EndPresentation()
            {
            }

            public bool TryCreateClientSurface(int x, int y, int width, int height, out IPresentationSurface surface)
            {
                surface = null;
                if (_disposed)
                    return false;

                IntPtr child = _manager.CreateSurfaceWindow(_hwnd, DpiAwareness, x, y, width, height);
                if (child == IntPtr.Zero)
                    return false;

                surface = new ClientSurface(this, child);
                return true;
            }

            public unsafe void ShowOverlay(int x, int y, ReadOnlySpan<uint> pixels, int width, int height)
            {
                if (_disposed || width <= 0 || height <= 0 || pixels.Length < width * height)
                    return;

                if (_overlay == IntPtr.Zero)
                {
                    _overlay = _manager.CreateOverlayWindow(_hwnd, DpiAwareness);
                    if (_overlay == IntPtr.Zero)
                        return;
                }

                if (!_overlayPixels.Ensure(width, height))
                    return;

                pixels[..(width * height)].CopyTo(new Span<uint>((void*)_overlayPixels.Bits, width * height));
                _overlayX = x;
                _overlayY = y;
                EnterDpiAwareness();
                PlaceOverlay();
            }

            public void HideOverlay()
            {
                if (_overlay != IntPtr.Zero)
                {
                    DestroyWindowNative(_overlay);
                    _overlay = IntPtr.Zero;
                }

                _overlayPixels.Release();
            }

            private unsafe void PlaceOverlay()
            {
                if (_overlay == IntPtr.Zero || _overlayPixels.Dc == IntPtr.Zero)
                    return;

                POINT destination = new POINT { X = _overlayX, Y = _overlayY };
                if (!_visible || IsIconic(_hwnd) || !ClientToScreen(_hwnd, ref destination))
                {
                    ShowWindow(_overlay, SW_HIDE);
                    return;
                }

                SIZE size = new SIZE { cx = _overlayPixels.Width, cy = _overlayPixels.Height };
                POINT source = new POINT { X = 0, Y = 0 };
                BLENDFUNCTION blend = new BLENDFUNCTION
                {
                    BlendOp = AC_SRC_OVER,
                    SourceConstantAlpha = 0xFF,
                    AlphaFormat = AC_SRC_ALPHA,
                };

                UpdateLayeredWindow(_overlay, IntPtr.Zero, &destination, &size, _overlayPixels.Dc, &source, 0, &blend, ULW_ALPHA);
                ShowWindow(_overlay, SW_SHOWNA);
            }

            private sealed class ClientSurface : IPresentationSurface
            {
                private readonly WindowsWindow _parent;
                private IntPtr _hwnd;
                private bool _cut;

                internal ClientSurface(WindowsWindow parent, IntPtr hwnd)
                {
                    _parent = parent;
                    _hwnd = hwnd;
                }

                public IntPtr NativeHandle => _hwnd;

                public void SetBounds(int x, int y, int width, int height)
                {
                    if (_hwnd == IntPtr.Zero)
                        return;

                    _parent.EnterDpiAwareness();
                    SetWindowPos(_hwnd, IntPtr.Zero, x, y, Math.Max(width, 0), Math.Max(height, 0), SWP_NOZORDER | SWP_NOACTIVATE);
                }

                public void SetRegion(GdiClipRect[] rects, int x, int y)
                {
                    if (_hwnd == IntPtr.Zero)
                        return;

                    _parent.EnterDpiAwareness();
                    if (rects is { Length: 0 })
                    {
                        ShowWindow(_hwnd, SW_HIDE);
                        return;
                    }

                    // A window with a region goes through the composition of the host, so a whole one has none.
                    if (rects != null || _cut)
                    {
                        IntPtr region = rects == null ? IntPtr.Zero : CreateRegion(rects, x, y);
                        if (SetWindowRgn(_hwnd, region, true) == 0 && region != IntPtr.Zero)
                            DeleteObject(region);

                        _cut = rects != null;
                    }

                    ShowWindow(_hwnd, SW_SHOWNA);
                }

                public void Raise()
                {
                    if (_hwnd != IntPtr.Zero)
                        SetWindowPos(_hwnd, IntPtr.Zero, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
                }

                public void Dispose()
                {
                    if (_hwnd == IntPtr.Zero)
                        return;

                    DestroyWindowNative(_hwnd);
                    _hwnd = IntPtr.Zero;
                }
            }

            public void Show() => Visible = true;

            public void Hide() => Visible = false;

            public void Close() => Dispose();

            public void Dispose()
            {
                if (_disposed)
                    return;

                ReleaseCursorClip();
                ReleaseStore();
                HideOverlay();
                _layered.Release();
                _layeredStretched.Release();
                _cursorClipped = false;
                _disposed = true;
                _hdc = IntPtr.Zero;
                _drawDc = IntPtr.Zero;
                _clip = null;
                _selectedPen = IntPtr.Zero;
                _selectedBrush = IntPtr.Zero;
                _textStateApplied = false;

                // The window leaves the table before DestroyWindow deactivates it, so the loss is read afterwards.
                bool foreground = IsTopLevel && GetForegroundWindow() == _hwnd;
                CloseWindowHandle(_hwnd);

                if (foreground && !_manager.IsHostWindow(GetForegroundWindow()))
                    ReportHostFocusLost();
            }

            private void ReportHostFocusLost()
            {
                HostEventQueue.Enqueue(WM_KILLFOCUS, 0, 0, _guestWindow);
                _manager._hostFocusLost = true;
            }

            internal IntPtr HandleMessage(uint msg, IntPtr wParam, IntPtr lParam)
            {
                switch (msg)
                {
                    case WM_MOUSEMOVE:
                    case WM_LBUTTONDOWN:
                    case WM_LBUTTONUP:
                    case WM_RBUTTONDOWN:
                    case WM_RBUTTONUP:
                    case WM_MBUTTONDOWN:
                    case WM_MBUTTONUP:
                    case WM_XBUTTONDOWN:
                    case WM_XBUTTONUP:
                        FollowPointer();
                        ReportPointer(msg, unchecked((uint)(long)wParam), lParam);
                        break;

                    case WM_MOUSELEAVE:
                        _followsPointer = false;
                        HostEventQueue.Enqueue(HostEventQueue.PointerLeft, 0, 0, _guestWindow);
                        break;

                    case WM_MOUSEWHEEL:
                    case WM_MOUSEHWHEEL:
                    case WM_KEYDOWN:
                    case WM_KEYUP:
                    case WM_SYSKEYDOWN:
                    case WM_SYSKEYUP:
                        HostEventQueue.Enqueue(msg, unchecked((ulong)(long)wParam), unchecked((ulong)(long)lParam), _guestWindow);
                        break;

                    case WM_INPUT:
                        ForwardRawInput(lParam);
                        break;

                    case WM_WINDOWPOSCHANGING when _keepsTaskbar:
                        KeepInWorkArea(lParam);
                        break;

                    case WM_GETMINMAXINFO when _keepsTaskbar || EchoesGuest:
                        if (EchoesGuest)
                            AllowGuestSize(lParam);
                        if (_keepsTaskbar)
                            LimitToWorkArea(lParam);
                        return IntPtr.Zero;

                    case WM_ACTIVATE:
                        if ((unchecked((uint)(long)wParam) & 0xFFFF) == WA_INACTIVE)
                        {
                            ReleaseCursorClip();

                            // Activation that leaves Brovan is never an echo, even while a guest request runs.
                            if (!(IsTopLevel && _manager.IsHostWindow(lParam)))
                                ReportHostFocusLost();
                        }
                        else
                        {
                            ApplyCursorClip();

                            // After a real loss, the guest has to hear that the host took it back.
                            if (!EchoesGuest || _manager._hostFocusLost)
                                HostEventQueue.Enqueue(WM_SETFOCUS, 0, 0, _guestWindow);

                            _manager._hostFocusLost = false;
                        }

                        break;

                    // The window class carries no cursor, so the shape the pointer keeps on the way in is the one
                    // it holds until this answers.
                    case WM_SETCURSOR:
                        if ((unchecked((uint)(long)lParam) & 0xFFFF) == HTCLIENT)
                        {
                            SetCursor(_manager._cursor);
                            return new IntPtr(1);
                        }

                        break;

                    // WS_EX_NOACTIVATE alone still lets a click activate the window while the application has the
                    // foreground.
                    case WM_MOUSEACTIVATE:
                        if (_desktopChild)
                            return new IntPtr(MA_NOACTIVATE);

                        break;

                    // The guest opens the menus of its windows itself, the system menu too.
                    case WM_SYSCOMMAND:
                        if (_frameDrag)
                            return RunFrameDrag(wParam, lParam);

                        if ((unchecked((uint)(long)wParam) & 0xFFF0) == SC_KEYMENU)
                            return IntPtr.Zero;

                        return _manager.RunHostLoop(_hwnd, msg, wParam, lParam);

                    case WM_NCLBUTTONDOWN when unchecked((int)(long)wParam) == HTSYSMENU:
                        HostEventQueue.Enqueue(WM_SYSCOMMAND, SC_KEYMENU, ' ', _guestWindow);
                        return IntPtr.Zero;

                    case WM_NCRBUTTONDOWN when unchecked((int)(long)wParam) is HTCAPTION or HTSYSMENU:
                        POINT corner = new POINT { X = 0, Y = 0 };
                        if (ClientToScreen(_hwnd, ref corner))
                            ReportPointer(WM_RBUTTONDOWN, MK_RBUTTON, PackPoint(new POINT { X = (short)(long)lParam - corner.X, Y = (short)((long)lParam >> 16) - corner.Y }));
                        return IntPtr.Zero;

                    case WM_CONTEXTMENU:
                        return IntPtr.Zero;

                    case WM_NCLBUTTONDOWN:
                        return _manager.RunHostLoop(_hwnd, msg, wParam, lParam);

                    case WM_HOSTLOOPWAKE:
                        _manager.ServeHostLoop();
                        return IntPtr.Zero;

                    // With a store, the guest repaints the client from its own WM_SIZE.
                    case WM_SIZE:
                        TrackHostResize(unchecked((uint)(long)wParam), unchecked((ulong)(long)lParam));
                        if (_shape != null && !IsIconic(_hwnd) && FrameCorner() != _shapeFrame)
                            ApplyShape(FrameCorner());
                        ApplyCursorClip();
                        PlaceOverlay();
                        if (!EchoesGuest && !_layeredByUpdate && Store == null)
                            HostEventQueue.MarkRepaint(_guestWindow);
                        break;

                    case WM_MOVE:
                        ApplyCursorClip();
                        PlaceOverlay();
                        if (!EchoesGuest)
                        {
                            if (IsRestored)
                                (_boundsX, _boundsY) = ((short)(long)lParam, (short)((long)lParam >> 16));

                            HostEventQueue.Enqueue(WM_MOVE, SizeType, unchecked((ulong)(long)lParam), _guestWindow);
                        }
                        break;

                    case WM_PAINT when Store != null:
                        ServePaint();
                        return IntPtr.Zero;

                    case WM_ERASEBKGND when Store != null:
                        return new IntPtr(1);

                    // No WM_PAINT for an UpdateLayeredWindow surface. The host keeps it.
                    case WM_PAINT:
                    case WM_SHOWWINDOW:
                        if (!_layeredByUpdate && Store == null && HasUnstoredPixels)
                            HostEventQueue.MarkRepaint(_guestWindow);
                        break;

                    case WM_DPICHANGED:
                        Store?.Invalidate();
                        HostDisplayMetrics.Invalidate();
                        HostEventQueue.MarkDpiChanged(unchecked((uint)(long)wParam) & 0xFFFF);
                        HostEventQueue.MarkRepaint(_guestWindow);
                        return IntPtr.Zero;

                    case WM_CLOSE:
                        HostEventQueue.RequestClose(_guestWindow);
                        return IntPtr.Zero;

                    case WM_DESTROY:
                        _manager.RemoveWindow(_hwnd);
                        if (!IsTopLevel && Windows.IsEmpty)
                            PostQuitMessage(0);

                        return IntPtr.Zero;
                }

                return DefWindowProcW(_hwnd, msg, wParam, lParam);
            }

            private void TrackHostResize(uint sizeType, ulong lParam)
            {
                if (sizeType == SIZE_MAXHIDE || sizeType == SIZE_MAXSHOW)
                    return;

                int width = (int)(lParam & 0xFFFF);
                int height = (int)((lParam >> 16) & 0xFFFF);
                bool iconic = sizeType == SIZE_MINIMIZED || IsIconic(_hwnd);

                _state = iconic ? WindowState.Minimized
                    : sizeType == SIZE_MAXIMIZED ? WindowState.Maximized
                    : WindowState.Normal;

                if (!iconic && width > 0 && height > 0)
                {
                    _width = width;
                    _height = height;
                    Store?.Resize(GuestDisplay.ToGuestX(width), GuestDisplay.ToGuestY(height));
                }

                if (EchoesGuest)
                    return;

                if (IsRestored)
                    (_boundsWidth, _boundsHeight) = (width, height);

                HostEventQueue.Enqueue(WM_SIZE, sizeType, lParam, _guestWindow);
            }

            // The GUI thread is left in the DPI awareness of the window it handled last, and what it asks the host about a window is in
            // the pixels of that awareness. So each member enters its own first. A window procedure is in it already.
            private void Enter()
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(WindowsWindow));

                EnterDpiAwareness();
            }

            private void EnterDpiAwareness() => HostDisplayMetrics.EnterWindowDpiContext(DpiAwareness);
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct WNDCLASSEXW
        {
            public uint cbSize;
            public uint style;
            public IntPtr lpfnWndProc;
            public int cbClsExtra;
            public int cbWndExtra;
            public IntPtr hInstance;
            public IntPtr hIcon;
            public IntPtr hCursor;
            public IntPtr hbrBackground;
            [MarshalAs(UnmanagedType.LPWStr)] public string? lpszMenuName;
            [MarshalAs(UnmanagedType.LPWStr)] public string? lpszClassName;
            public IntPtr hIconSm;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct MSG
        {
            public IntPtr hwnd;
            public uint message;
            public IntPtr wParam;
            public IntPtr lParam;
            public uint time;
            public POINT pt;
            public uint lPrivate;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct POINT
        {
            public int X;
            public int Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct TRACKMOUSEEVENT
        {
            public uint Size;
            public uint Flags;
            public IntPtr Window;
            public uint HoverTime;
        }

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TrackMouseEvent(ref TRACKMOUSEEVENT lpEventTrack);

        [DllImport("user32.dll")]
        private static extern int SetWindowRgn(IntPtr hWnd, IntPtr hRgn, [MarshalAs(UnmanagedType.Bool)] bool bRedraw);

        [DllImport("user32.dll")]
        private static extern IntPtr SetCapture(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern IntPtr GetCapture();

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ReleaseCapture();

        [StructLayout(LayoutKind.Sequential)]
        private struct WINDOWPOS
        {
            public IntPtr Window;
            public IntPtr InsertAfter;
            public int X;
            public int Y;
            public int Width;
            public int Height;
            public uint Flags;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct WINDOWPLACEMENT
        {
            public uint Length;
            public uint Flags;
            public int ShowCommand;
            public POINT MinimizedPosition;
            public POINT MaximizedPosition;
            public RECT NormalPosition;
        }

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetWindowPlacement(IntPtr hWnd, ref WINDOWPLACEMENT lpwndpl);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetWindowPlacement(IntPtr hWnd, ref WINDOWPLACEMENT lpwndpl);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ClientToScreen(IntPtr hWnd, ref POINT lpPoint);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetCursorPos(int X, int Y);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetCursorPos(out POINT lpPoint);

        [DllImport("user32.dll")]
        private static extern short GetAsyncKeyState(int vKey);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SendNotifyMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PostMessageW(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ClipCursor(ref RECT lpRect);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ClipCursor(IntPtr lpRect);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetClientRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr SetCursor(IntPtr hCursor);

        [StructLayout(LayoutKind.Sequential)]
        private struct ICONINFO
        {
            public int fIcon;
            public int xHotspot;
            public int yHotspot;
            public IntPtr hbmMask;
            public IntPtr hbmColor;
        }

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr CreateIconIndirect(ref ICONINFO iconInfo);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyCursor(IntPtr hCursor);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern IntPtr CreateBitmap(int width, int height, uint planes, uint bitsPerPixel, IntPtr bits);

        [StructLayout(LayoutKind.Sequential)]
        private struct RAWINPUTDEVICE
        {
            public ushort usUsagePage;
            public ushort usUsage;
            public uint dwFlags;
            public IntPtr hwndTarget;
        }

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool RegisterRawInputDevices(ref RAWINPUTDEVICE pRawInputDevices, uint uiNumDevices, uint cbSize);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint GetRawInputData(IntPtr hRawInput, uint uiCommand, IntPtr pData, ref uint pcbSize, uint cbSizeHeader);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr LoadCursorW(IntPtr hInstance, IntPtr lpCursorName);

        [StructLayout(LayoutKind.Sequential)]
        private struct RECT
        {
            public int Left;
            public int Top;
            public int Right;
            public int Bottom;
        }

        [UnmanagedFunctionPointer(CallingConvention.Winapi)]
        private delegate IntPtr WindowProcDelegate(IntPtr hwnd, uint msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern ushort RegisterClassExW(ref WNDCLASSEXW lpwcx);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateWindowExW(
            int dwExStyle,
            string lpClassName,
            string lpWindowName,
            uint dwStyle,
            int X,
            int Y,
            int nWidth,
            int nHeight,
            IntPtr hWndParent,
            IntPtr hMenu,
            IntPtr hInstance,
            IntPtr lpParam);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetWindowTextW(IntPtr hWnd, string lpString);

        [DllImport("user32.dll", EntryPoint = "DestroyWindow", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyWindowNative(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetWindowPos(IntPtr hWnd, IntPtr hWndInsertAfter, int X, int Y, int cx, int cy, uint uFlags);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        [DllImport("user32.dll")]
        private static extern IntPtr GetForegroundWindow();

        [DllImport("user32.dll")]
        private static extern uint GetWindowThreadProcessId(IntPtr hWnd, IntPtr lpdwProcessId);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsHungAppWindow(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern unsafe uint SendInput(uint cInputs, byte* pInputs, int cbSize);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, [MarshalAs(UnmanagedType.Bool)] bool fAttach);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EnableWindow(IntPtr hWnd, [MarshalAs(UnmanagedType.Bool)] bool bEnable);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsIconic(IntPtr hWnd);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool IsZoomed(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool SetLayeredWindowAttributes(IntPtr hwnd, uint crKey, byte bAlpha, uint dwFlags);

        [StructLayout(LayoutKind.Sequential)]
        private struct BLENDFUNCTION
        {
            public byte BlendOp;
            public byte BlendFlags;
            public byte SourceConstantAlpha;
            public byte AlphaFormat;
        }

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern unsafe bool UpdateLayeredWindow(IntPtr hWnd, IntPtr hdcDst, POINT* pptDst, SIZE* psize, IntPtr hdcSrc,
            POINT* pptSrc, uint crKey, BLENDFUNCTION* pblend, uint dwFlags);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AdjustWindowRectEx(ref RECT lpRect, uint dwStyle, [MarshalAs(UnmanagedType.Bool)] bool bMenu, uint dwExStyle);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool AdjustWindowRectExForDpi(ref RECT lpRect, uint dwStyle, [MarshalAs(UnmanagedType.Bool)] bool bMenu, uint dwExStyle, uint dpi);

        [DllImport("user32.dll")]
        private static extern uint GetDpiForWindow(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr DefWindowProcW(IntPtr hWnd, uint Msg, IntPtr wParam, IntPtr lParam);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PeekMessageW(out MSG lpMsg, IntPtr hWnd, uint wMsgFilterMin, uint wMsgFilterMax, uint wRemoveMsg);

        [DllImport("user32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool TranslateMessage(ref MSG lpMsg);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr DispatchMessageW(ref MSG lpmsg);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr GetWindowLongPtrW(IntPtr hWnd, int nIndex);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern IntPtr SetWindowLongPtrW(IntPtr hWnd, int nIndex, IntPtr dwNewLong);

        [DllImport("user32.dll")]
        private static extern int GetSystemMetrics(int nIndex);

        [DllImport("user32.dll")]
        private static extern bool GetWindowRect(IntPtr hWnd, out RECT lpRect);

        [DllImport("user32.dll")]
        private static extern void PostQuitMessage(int nExitCode);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetModuleHandleW(string lpModuleName);

        [DllImport("dwmapi.dll")]
        private static extern int DwmSetWindowAttribute(IntPtr hwnd, int dwAttribute, ref uint pvAttribute, int cbAttribute);

        [DllImport("gdi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern int GetDeviceCaps(IntPtr hdc, int nIndex);

        [DllImport("gdi32.dll")]
        private static extern unsafe uint GetFontData(IntPtr hdc, uint dwTable, uint dwOffset, byte* pvBuffer, uint cjBuffer);

        [DllImport("gdi32.dll")]
        private static extern unsafe int GetTextFaceW(IntPtr hdc, int c, char* lpName);

        // gdi32 does not pass every argument a guest can give, so these call the win32u syscalls directly.
        [DllImport("win32u.dll")]
        private static extern unsafe uint NtGdiGetOutlineTextMetricsInternalW(IntPtr hdc, uint cjotm, byte* potm, ulong* ptmd);

        [DllImport("win32u.dll")]
        private static extern unsafe int NtGdiGetRealizationInfo(IntPtr hdc, byte* info);

        private const uint FontLanguageInfoIndex = 6;

        [DllImport("win32u.dll")]
        private static extern unsafe int NtGdiGetDCDword(IntPtr hdc, uint index, uint* value);

        [DllImport("win32u.dll")]
        private static extern unsafe int NtGdiGetCharWidthW(IntPtr hdc, uint first, uint count, ushort* chars, uint flags, uint* buffer);

        [DllImport("win32u.dll")]
        private static extern unsafe int NtGdiGetCharABCWidthsW(IntPtr hdc, uint first, uint count, ushort* chars, uint flags, uint* buffer);

        [DllImport("win32u.dll")]
        private static extern unsafe uint NtGdiGetGlyphOutline(IntPtr hdc, ushort code, uint format, GlyphMetricsData* metrics,
            uint size, byte* buffer, Mat2Data* matrix, int ignoreRotation);

        [DllImport("win32u.dll")]
        private static extern unsafe uint NtGdiGetGlyphIndicesWInternal(IntPtr hdc, ushort* text, int count, ushort* indices, uint mode,
            int subset);

        [DllImport("win32u.dll")]
        private static extern unsafe uint NtGdiGetKerningPairs(IntPtr hdc, uint count, KerningPairData* pairs);

        [DllImport("win32u.dll")]
        private static extern unsafe uint NtGdiGetFontUnicodeRanges(IntPtr hdc, byte* glyphSet);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr GetDC(IntPtr hWnd);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern int ReleaseDC(IntPtr hWnd, IntPtr hDC);

        [DllImport("gdi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool ExtTextOutW(IntPtr hdc, int x, int y, uint fuOptions, ref RECT lprc, string lpString, uint cbCount, IntPtr lpDx);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern int SetTextColor(IntPtr hdc, int crColor);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern int SetBkColor(IntPtr hdc, int crColor);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern int SetBkMode(IntPtr hdc, int iBkMode);

        [DllImport("gdi32.dll")]
        private static extern uint SetTextAlign(IntPtr hdc, uint align);

        private const int GM_ADVANCED = 2;
        private const int MM_TEXT = 1;
        private const int MM_ANISOTROPIC = 8;

        [DllImport("gdi32.dll")]
        private static extern bool BeginPath(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern bool EndPath(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern unsafe int GetPath(IntPtr hdc, GdiPoint* points, byte* types, int count);

        [DllImport("gdi32.dll")]
        private static extern int SetGraphicsMode(IntPtr hdc, int mode);

        [DllImport("gdi32.dll")]
        private static extern int SetMapMode(IntPtr hdc, int mode);

        [DllImport("gdi32.dll")]
        private static extern bool SetWindowExtEx(IntPtr hdc, int cx, int cy, IntPtr previous);

        [DllImport("gdi32.dll")]
        private static extern bool SetViewportExtEx(IntPtr hdc, int cx, int cy, IntPtr previous);

        [DllImport("gdi32.dll")]
        private static extern bool SetWindowOrgEx(IntPtr hdc, int x, int y, IntPtr previous);

        [DllImport("gdi32.dll")]
        private static extern bool SetViewportOrgEx(IntPtr hdc, int x, int y, IntPtr previous);

        [DllImport("gdi32.dll")]
        private static extern int IntersectClipRect(IntPtr hdc, int left, int top, int right, int bottom);

        [DllImport("gdi32.dll")]
        private static extern bool SetWorldTransform(IntPtr hdc, ref WorldTransform transform);

        [DllImport("gdi32.dll")]
        private static extern int SaveDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern bool RestoreDC(IntPtr hdc, int saved);

        [DllImport("gdi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetTextExtentPoint32W(IntPtr hdc, string lpString, int cchString, out SIZE psizl);

        [DllImport("gdi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetTextMetricsW(IntPtr hdc, out TEXTMETRICW lptm);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern IntPtr CreateCompatibleDC(IntPtr hdc);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern IntPtr SelectObject(IntPtr hdc, IntPtr hObject);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern IntPtr GetStockObject(int fnObject);

        private const int STOCK_OBJECT_WHITE_BRUSH = 0;
        private const int STOCK_OBJECT_NULL_BRUSH = 5;
        private const int STOCK_OBJECT_NULL_PEN = 8;
        private const int STOCK_OBJECT_DEFAULT_GUI_FONT = 17;
        private const int STOCK_OBJECT_DC_BRUSH = 18;
        private const int STOCK_OBJECT_DC_PEN = 19;

        private const int TRANSPARENT = 1;
        private const int OPAQUE = 2;
        private const uint BI_RGB = 0;
        private const uint DIB_RGB_COLORS = 0;

        [StructLayout(LayoutKind.Sequential)]
        private struct BITMAPINFOHEADER
        {
            public uint biSize;
            public int biWidth;
            public int biHeight;
            public ushort biPlanes;
            public ushort biBitCount;
            public uint biCompression;
            public uint biSizeImage;
            public int biXPelsPerMeter;
            public int biYPelsPerMeter;
            public uint biClrUsed;
            public uint biClrImportant;
        }

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern IntPtr CreateDIBSection(IntPtr hdc, ref BITMAPINFOHEADER pbmi, uint usage,
            out IntPtr ppvBits, IntPtr hSection, uint offset);

        private const int StretchColorOnColor = 3;

        [DllImport("gdi32.dll")]
        private static extern int SetStretchBltMode(IntPtr hdc, int mode);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern unsafe int StretchDIBits(IntPtr hdc, int xDest, int yDest, int destWidth, int destHeight,
            int xSrc, int ySrc, int srcWidth, int srcHeight, void* bits, ref BITMAPINFOHEADER bmi, uint usage, uint rop);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool BitBlt(IntPtr hdc, int x, int y, int width, int height, IntPtr hdcSrc, int xSrc, int ySrc, uint rop);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GdiAlphaBlend(IntPtr hdcDest, int xDest, int yDest, int destWidth, int destHeight, IntPtr hdcSrc,
            int xSrc, int ySrc, int srcWidth, int srcHeight, uint blendFunction);

        private const uint SRCCOPY = 0x00CC0020;
        private const uint PATCOPY = 0x00F00021;

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern bool DeleteDC(IntPtr hdc);

        [DllImport("gdi32.dll")]
        private static extern bool GdiFlush();

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool MoveToEx(IntPtr hdc, int x, int y, IntPtr lpPoint);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool LineTo(IntPtr hdc, int x, int y);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Rectangle(IntPtr hdc, int left, int top, int right, int bottom);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Ellipse(IntPtr hdc, int left, int top, int right, int bottom);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool RoundRect(IntPtr hdc, int left, int top, int right, int bottom, int width, int height);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern unsafe bool Polygon(IntPtr hdc, POINT* points, int count);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern unsafe bool Polyline(IntPtr hdc, POINT* points, int count);

        [DllImport("gdi32.dll", SetLastError = true)]
        private static extern IntPtr CreatePen(int fnPenStyle, int nWidth, int crColor);

        [DllImport("gdi32.dll")]
        private static extern int SetDCPenColor(IntPtr hdc, int crColor);

        [DllImport("gdi32.dll")]
        private static extern int SetDCBrushColor(IntPtr hdc, int crColor);

        private const int FaceNameChars = 32;

        // Four names of at most LF_FULLFACESIZE characters each, with room to spare.
        private const uint MaxOutlineTextMetricsBytes = 0x2000;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct LOGFONTW
        {
            public int lfHeight;
            public int lfWidth;
            public int lfEscapement;
            public int lfOrientation;
            public int lfWeight;
            public byte lfItalic;
            public byte lfUnderline;
            public byte lfStrikeOut;
            public byte lfCharSet;
            public byte lfOutPrecision;
            public byte lfClipPrecision;
            public byte lfQuality;
            public byte lfPitchAndFamily;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string lfFaceName;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct ENUMLOGFONTEXW
        {
            public LOGFONTW elfLogFont;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 64)]
            public string elfFullName;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string elfStyle;
            [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
            public string elfScript;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct NEWTEXTMETRICW
        {
            public int tmHeight;
            public int tmAscent;
            public int tmDescent;
            public int tmInternalLeading;
            public int tmExternalLeading;
            public int tmAveCharWidth;
            public int tmMaxCharWidth;
            public int tmWeight;
            public int tmOverhang;
            public int tmDigitizedAspectX;
            public int tmDigitizedAspectY;
            public ushort tmFirstChar;
            public ushort tmLastChar;
            public ushort tmDefaultChar;
            public ushort tmBreakChar;
            public byte tmItalic;
            public byte tmUnderlined;
            public byte tmStruckOut;
            public byte tmPitchAndFamily;
            public byte tmCharSet;
            public uint ntmFlags;
            public uint ntmSizeEM;
            public uint ntmCellHeight;
            public uint ntmAvgWidth;
        }

        private delegate int EnumFontFamExProc(IntPtr logFont, IntPtr textMetric, uint fontType, IntPtr parameter);

        [DllImport("gdi32.dll", CharSet = CharSet.Unicode)]
        private static extern int EnumFontFamiliesExW(IntPtr hdc, ref LOGFONTW logFont, EnumFontFamExProc callback, IntPtr parameter, uint flags);

        [DllImport("gdi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFontIndirectW(ref LOGFONTW lplf);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DeleteObject(IntPtr hObject);

        [StructLayout(LayoutKind.Sequential)]
        private struct RGNDATAHEADER
        {
            public uint Size;
            public uint Type;
            public uint Count;
            public uint RegionSize;
            public RECT Bound;
        }

        private const uint RDH_RECTANGLES = 1;

        [DllImport("gdi32.dll")]
        private static extern unsafe IntPtr ExtCreateRegion(IntPtr transform, uint count, byte* data);

        [DllImport("gdi32.dll")]
        private static extern int SelectClipRgn(IntPtr hdc, IntPtr region);

        [DllImport("user32.dll")]
        private static extern IntPtr GetSysColorBrush(int index);

        private const int COLOR_WINDOW = 5;

        [StructLayout(LayoutKind.Sequential)]
        private unsafe struct PAINTSTRUCT
        {
            public IntPtr hdc;
            public int fErase;
            public RECT rcPaint;
            public int fRestore;
            public int fIncUpdate;
            public fixed byte rgbReserved[32];
        }

        [DllImport("user32.dll")]
        private static extern IntPtr BeginPaint(IntPtr hWnd, out PAINTSTRUCT paint);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool EndPaint(IntPtr hWnd, ref PAINTSTRUCT paint);

        [DllImport("gdi32.dll", SetLastError = true)]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PatBlt(IntPtr hdc, int x, int y, int width, int height, uint rop);

        [DllImport("user32.dll")]
        private static extern unsafe int ToUnicodeEx(uint wVirtKey, uint wScanCode, byte* lpKeyState, char* pwszBuff, int cchBuff, uint wFlags, IntPtr dwhkl);

        private const uint ToUnicodeKeepKeyboardState = 0x4;

        [DllImport("user32.dll")]
        private static extern IntPtr GetKeyboardLayout(uint idThread);

        [DllImport("kernel32.dll")]
        private static extern uint GetCurrentThreadId();

        [DllImport("user32.dll", SetLastError = true)]
        private static extern uint MsgWaitForMultipleObjectsEx(uint nCount, ref IntPtr pHandles, uint dwMilliseconds, uint dwWakeMask, uint dwFlags);

        private const int PS_SOLID = 0;

        [StructLayout(LayoutKind.Sequential)]
        private struct SIZE
        {
            public int cx;
            public int cy;
        }

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct TEXTMETRICW
        {
            public int tmHeight;
            public int tmAscent;
            public int tmDescent;
            public int tmInternalLeading;
            public int tmExternalLeading;
            public int tmAveCharWidth;
            public int tmMaxCharWidth;
            public int tmWeight;
            public int tmOverhang;
            public int tmDigitizedAspectX;
            public int tmDigitizedAspectY;
            public ushort tmFirstChar;
            public ushort tmLastChar;
            public ushort tmDefaultChar;
            public ushort tmBreakChar;
            public byte tmItalic;
            public byte tmUnderlined;
            public byte tmStruckOut;
            public byte tmPitchAndFamily;
            public byte tmCharSet;
        }
    }
}
