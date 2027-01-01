using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Settings;
using System.Runtime.Intrinsics;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    public static partial class X11
    {
        private static readonly object SetupSync = new();
        private static bool _processSetup;

        /// <summary>
        /// Xlib aborts the process from its default error handler. Guest code and the Vulkan ICD both
        /// drive this display, so a stale drawable from a race must degrade rather than kill the emulator.
        /// </summary>
        [UnmanagedCallersOnly(CallConvs = new[] { typeof(System.Runtime.CompilerServices.CallConvCdecl) })]
        private static int SwallowXError(IntPtr display, IntPtr errorEvent)
        {
            return 0;
        }

        // XInitThreads must come before any other Xlib call of the process, on every connection.
        public static unsafe IntPtr OpenDisplay()
        {
            lock (SetupSync)
            {
                if (!_processSetup)
                {
                    XInitThreads();
                    XSetErrorHandler(&SwallowXError);
                    _processSetup = true;
                }
            }

            return XOpenDisplay(IntPtr.Zero);
        }

        [LibraryImport("libX11.so.6")]
        public static partial int XInitThreads();

        [LibraryImport("libX11.so.6")]
        public static unsafe partial IntPtr XSetErrorHandler(delegate* unmanaged[Cdecl]<IntPtr, IntPtr, int> handler);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XOpenDisplay(IntPtr display);

        [LibraryImport("libX11.so.6")]
        public static partial int XDefaultScreen(IntPtr display);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XRootWindow(IntPtr display, int screen);

        [LibraryImport("libX11.so.6")]
        public static partial int XDisplayWidth(IntPtr display, int screen);

        [LibraryImport("libX11.so.6")]
        public static partial int XDisplayHeight(IntPtr display, int screen);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XResourceManagerString(IntPtr display);

        [LibraryImport("libX11.so.6")]
        public static partial nuint XWhitePixel(IntPtr display, int screen);

        [LibraryImport("libX11.so.6")]
        public static partial nuint XBlackPixel(IntPtr display, int screen);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XDefaultColormap(IntPtr display, int screen);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XCreateSimpleWindow(
            IntPtr display,
            IntPtr parent,
            int x,
            int y,
            uint width,
            uint height,
            uint borderWidth,
            nuint border,
            nuint background);

        [LibraryImport("libX11.so.6")]
        public static partial int XMapWindow(IntPtr display, IntPtr window);

        [LibraryImport("libX11.so.6")]
        public static partial int XUnmapWindow(IntPtr display, IntPtr window);

        [LibraryImport("libX11.so.6")]
        public static partial int XDestroyWindow(IntPtr display, IntPtr window);

        [LibraryImport("libX11.so.6")]
        public static partial int XIconifyWindow(IntPtr display, IntPtr window, int screen);

        [LibraryImport("libX11.so.6")]
        public static partial int XMoveResizeWindow(IntPtr display, IntPtr window, int x, int y, uint width, uint height);

        [LibraryImport("libX11.so.6")]
        public static partial int XRaiseWindow(IntPtr display, IntPtr window);

        [LibraryImport("libX11.so.6")]
        public static unsafe partial int XRestackWindows(IntPtr display, IntPtr* windows, int count);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetTransientForHint(IntPtr display, IntPtr window, IntPtr owner);

        [LibraryImport("libX11.so.6")]
        public static partial int XDeleteProperty(IntPtr display, IntPtr window, IntPtr property);

        [LibraryImport("libX11.so.6")]
        public static partial int XChangeWindowAttributes(IntPtr display, IntPtr window, nuint valueMask, ref XSetWindowAttributes attributes);

        public const int USPosition = 1 << 0;
        public const int USSize = 1 << 1;
        public const int PWinGravity = 1 << 9;
        public const int StaticGravity = 10;
        public const uint CWOverrideRedirect = 1 << 9;
        public const int XA_ATOM = 4;
        public const int XA_WM_TRANSIENT_FOR = 68;

        // Brovan sets only OverrideRedirect, so the struct declares just that field at its LP64 offset.
        [StructLayout(LayoutKind.Explicit, Size = 112)]
        public struct XSetWindowAttributes
        {
            [FieldOffset(88)] public int OverrideRedirect;
        }

        [LibraryImport("libX11.so.6", StringMarshalling = StringMarshalling.Utf8)]
        public static partial int XStoreName(IntPtr display, IntPtr window, string windowName);

        [LibraryImport("libX11.so.6")]
        public static partial int XResizeWindow(IntPtr display, IntPtr window, uint width, uint height);

        [LibraryImport("libX11.so.6")]
        public static partial int XSelectInput(IntPtr display, IntPtr window, long eventMask);

        [LibraryImport("libX11.so.6")]
        public static partial int XTranslateCoordinates(IntPtr display, IntPtr sourceWindow, IntPtr destinationWindow, int sourceX, int sourceY, out int destinationX, out int destinationY, out IntPtr child);

        [LibraryImport("libX11.so.6")]
        public static partial int XGetWindowProperty(IntPtr display, IntPtr window, IntPtr property, long offset, long length, [MarshalAs(UnmanagedType.I4)] int delete, IntPtr requestedType, out IntPtr actualType, out int actualFormat, out ulong itemCount, out ulong bytesAfter, out IntPtr data);

        [LibraryImport("libX11.so.6")]
        public static partial int XFree(IntPtr data);

        [StructLayout(LayoutKind.Sequential)]
        public struct XRectangle
        {
            public short X;
            public short Y;
            public ushort Width;
            public ushort Height;
        }

        [LibraryImport("libX11.so.6")]
        public static unsafe partial int XSetClipRectangles(IntPtr display, IntPtr gc, int clipXOrigin, int clipYOrigin, XRectangle* rectangles, int count, int ordering);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetClipMask(IntPtr display, IntPtr gc, IntPtr pixmap);

        [LibraryImport("libX11.so.6")]
        public static partial int XQueryPointer(IntPtr display, IntPtr window, out IntPtr rootReturn, out IntPtr childReturn, out int rootX, out int rootY, out int windowX, out int windowY, out uint mask);

        [LibraryImport("libX11.so.6")]
        public static partial int XPending(IntPtr display);

        [LibraryImport("libX11.so.6")]
        public static partial int XConnectionNumber(IntPtr display);

        [LibraryImport("libX11.so.6")]
        public static partial int XNextEvent(IntPtr display, out XEvent @event);

        [LibraryImport("libX11.so.6")]
        [return: MarshalAs(UnmanagedType.I4)]
        public static partial int XSendEvent(
            IntPtr display,
            IntPtr window,
            [MarshalAs(UnmanagedType.I4)] int propagate,
            long eventMask,
            ref XEvent @event);

        [LibraryImport("libX11.so.6")]
        public static partial int XFlush(IntPtr display);

        [LibraryImport("libX11.so.6")]
        public static partial int XSync(IntPtr display, int discard);

        public const int GenericEvent = 35;
        public const int XIAllMasterDevices = 1;
        public const int XI_RawButtonPress = 15;
        public const int XI_RawMotion = 17;

        [LibraryImport("libX11.so.6", StringMarshalling = StringMarshalling.Utf8)]
        public static partial int XQueryExtension(IntPtr display, string name, out int opcode, out int firstEvent, out int firstError);

        [LibraryImport("libX11.so.6")]
        [return: MarshalAs(UnmanagedType.I4)]
        public static partial int XGetEventData(IntPtr display, ref XGenericEventCookie cookie);

        [LibraryImport("libX11.so.6")]
        public static partial void XFreeEventData(IntPtr display, ref XGenericEventCookie cookie);

        [LibraryImport("libXext.so.6")]
        public static unsafe partial void XShapeCombineRectangles(IntPtr display, IntPtr window, int kind, int x, int y, XRectangle* rectangles, int count, int operation, int ordering);

        [LibraryImport("libXext.so.6")]
        public static partial void XShapeCombineMask(IntPtr display, IntPtr window, int kind, int x, int y, IntPtr mask, int operation);

        [LibraryImport("libXi.so.6")]
        public static partial int XIQueryVersion(IntPtr display, ref int major, ref int minor);

        [LibraryImport("libXi.so.6")]
        public static partial int XISelectEvents(IntPtr display, IntPtr window, ref XIEventMask masks, int numMasks);

        [StructLayout(LayoutKind.Sequential)]
        public struct XIEventMask
        {
            public int DeviceId;
            public int MaskLength;
            public IntPtr Mask;
        }

        [StructLayout(LayoutKind.Explicit, Size = 192)]
        public struct XGenericEventCookie
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(32)] public int Extension;
            [FieldOffset(36)] public int EventType;
            [FieldOffset(40)] public uint Cookie;
            [FieldOffset(48)] public IntPtr Data;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XIRawEvent
        {
            [FieldOffset(36)] public int EventType;
            [FieldOffset(56)] public int Detail;
            [FieldOffset(64)] public int ValuatorMaskLength;
            [FieldOffset(72)] public IntPtr ValuatorMask;
            [FieldOffset(88)] public IntPtr RawValues;
        }

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XCreateBitmapFromData(IntPtr display, IntPtr drawable, IntPtr data, uint width, uint height);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XCreatePixmapCursor(IntPtr display, IntPtr source, IntPtr mask,
            ref XColor foreground, ref XColor background, uint x, uint y);

        [LibraryImport("libX11.so.6")]
        public static partial int XDefineCursor(IntPtr display, IntPtr window, IntPtr cursor);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XCreateFontCursor(IntPtr display, uint shape);

        [LibraryImport("libX11.so.6")]
        public static partial int XFreeCursor(IntPtr display, IntPtr cursor);

        [StructLayout(LayoutKind.Sequential)]
        public struct XcursorImage
        {
            public uint Version;
            public uint Size;
            public uint Width;
            public uint Height;
            public uint HotspotX;
            public uint HotspotY;
            public uint Delay;
            public IntPtr Pixels;
        }

        [LibraryImport("libXcursor.so.1")]
        public static partial IntPtr XcursorImageCreate(int width, int height);

        [LibraryImport("libXcursor.so.1")]
        public static partial void XcursorImageDestroy(IntPtr image);

        [LibraryImport("libXcursor.so.1")]
        public static partial IntPtr XcursorImageLoadCursor(IntPtr display, IntPtr image);

        [LibraryImport("libX11.so.6")]
        public static partial int XFreePixmap(IntPtr display, IntPtr pixmap);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XCreatePixmap(IntPtr display, IntPtr drawable, uint width, uint height, uint depth);

        [LibraryImport("libX11.so.6")]
        public static partial int XDefaultDepth(IntPtr display, int screen);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XGetImage(IntPtr display, IntPtr drawable, int x, int y, uint width, uint height,
            nuint planeMask, int format);

        [LibraryImport("libX11.so.6")]
        public static partial int XGetGeometry(IntPtr display, IntPtr drawable, out IntPtr root, out int x, out int y,
            out uint width, out uint height, out uint borderWidth, out uint depth);

        [LibraryImport("libX11.so.6")]
        public static partial int XWarpPointer(IntPtr display, IntPtr sourceWindow, IntPtr destinationWindow,
            int sourceX, int sourceY, uint sourceWidth, uint sourceHeight, int destinationX, int destinationY);

        [LibraryImport("libX11.so.6")]
        public static partial int XGrabPointer(IntPtr display, IntPtr grabWindow, int ownerEvents, uint eventMask,
            int pointerMode, int keyboardMode, IntPtr confineTo, IntPtr cursor, IntPtr time);

        [LibraryImport("libX11.so.6")]
        public static partial int XUngrabPointer(IntPtr display, IntPtr time);

        public const int GrabModeAsync = 1;
        public const int GrabSuccess = 0;

        [LibraryImport("libX11.so.6")]
        public static partial int XCloseDisplay(IntPtr display);

        [LibraryImport("libX11.so.6", StringMarshalling = StringMarshalling.Utf8)]
        public static partial IntPtr XInternAtom(IntPtr display, string atomName, [MarshalAs(UnmanagedType.I4)] int onlyIfExists);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetWMProtocols(IntPtr display, IntPtr window, IntPtr[] protocols, int count);

        [LibraryImport("libX11.so.6")]
        public static partial int XChangeProperty(
            IntPtr display,
            IntPtr window,
            IntPtr property,
            IntPtr type,
            int format,
            int mode,
            IntPtr data,
            int elementCount);

        [LibraryImport("libX11.so.6")]
        public static partial void XSetWMNormalHints(IntPtr display, IntPtr window, ref XSizeHints hints);

        [LibraryImport("libX11.so.6")]
        public static unsafe partial int XLookupString(XEvent* @event, byte* buffer, int bytes, out IntPtr keysym, IntPtr status);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XkbKeycodeToKeysym(IntPtr display, byte keycode, int group, int level);

        [LibraryImport("libX11.so.6")]
        [return: MarshalAs(UnmanagedType.I4)]
        public static partial int XkbSetDetectableAutoRepeat(IntPtr display, [MarshalAs(UnmanagedType.I4)] int detectable, out int supported);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XCreateGC(IntPtr display, IntPtr drawable, nuint valuemask, IntPtr values);

        [LibraryImport("libX11.so.6")]
        public static partial int XFreeGC(IntPtr display, IntPtr gc);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetForeground(IntPtr display, IntPtr gc, nuint foreground);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetFunction(IntPtr display, IntPtr gc, int function);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetGraphicsExposures(IntPtr display, IntPtr gc, int graphicsExposures);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetWindowBackground(IntPtr display, IntPtr window, nuint pixel);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetWindowBackgroundPixmap(IntPtr display, IntPtr window, IntPtr pixmap);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetLineAttributes(IntPtr display, IntPtr gc, uint lineWidth, int lineStyle, int capStyle, int joinStyle);

        [LibraryImport("libX11.so.6")]
        public static partial int XSetFont(IntPtr display, IntPtr gc, IntPtr font);

        [LibraryImport("libX11.so.6")]
        public static partial int XAllocColor(IntPtr display, IntPtr colormap, ref XColor color);

        [LibraryImport("libX11.so.6")]
        public static partial int XDrawLine(IntPtr display, IntPtr drawable, IntPtr gc, int x1, int y1, int x2, int y2);

        [LibraryImport("libX11.so.6")]
        public static unsafe partial int XDrawLines(IntPtr display, IntPtr drawable, IntPtr gc, XPoint* points, int count, int mode);

        [LibraryImport("libX11.so.6")]
        public static partial int XDrawRectangle(IntPtr display, IntPtr drawable, IntPtr gc, int x, int y, uint width, uint height);

        [LibraryImport("libX11.so.6")]
        public static partial int XFillRectangle(IntPtr display, IntPtr drawable, IntPtr gc, int x, int y, uint width, uint height);

        [LibraryImport("libX11.so.6")]
        public static partial int XDrawArc(IntPtr display, IntPtr drawable, IntPtr gc, int x, int y, uint width, uint height, int angle1, int angle2);

        [LibraryImport("libX11.so.6")]
        public static partial int XFillArc(IntPtr display, IntPtr drawable, IntPtr gc, int x, int y, uint width, uint height, int angle1, int angle2);

        [LibraryImport("libX11.so.6")]
        public static partial IntPtr XDefaultVisual(IntPtr display, int screen);

        [LibraryImport("libX11.so.6")]
        public static unsafe partial IntPtr XCreateImage(IntPtr display, IntPtr visual, uint depth, int format, int offset,
            void* data, uint width, uint height, int bitmapPad, int bytesPerLine);

        [LibraryImport("libX11.so.6")]
        public static partial int XPutImage(IntPtr display, IntPtr drawable, IntPtr gc, IntPtr image,
            int srcX, int srcY, int destX, int destY, uint width, uint height);

        [LibraryImport("libX11.so.6")]
        public static partial int XCopyArea(IntPtr display, IntPtr source, IntPtr destination, IntPtr gc,
            int srcX, int srcY, uint width, uint height, int destX, int destY);

        [LibraryImport("libX11.so.6")]
        public static unsafe partial int XFillPolygon(IntPtr display, IntPtr drawable, IntPtr gc, XPoint* points, int count, int shape, int mode);

        private const string RenderLibrary = "libXrender.so.1";
        public const int RenderSource = 1;
        public const nuint RenderRepeat = 1;
        public const int RenderRepeatPad = 2;

        [LibraryImport(RenderLibrary)]
        public static partial int XRenderQueryExtension(IntPtr display, out int eventBase, out int errorBase);

        [LibraryImport(RenderLibrary)]
        public static partial IntPtr XRenderFindVisualFormat(IntPtr display, IntPtr visual);

        // The first field of Attributes is the repeat.
        [LibraryImport(RenderLibrary)]
        public static unsafe partial nuint XRenderCreatePicture(IntPtr display, IntPtr drawable, IntPtr format, nuint mask, void* attributes);

        [LibraryImport(RenderLibrary)]
        public static unsafe partial void XRenderSetPictureTransform(IntPtr display, nuint picture, int* matrix);

        [LibraryImport(RenderLibrary, StringMarshalling = StringMarshalling.Utf8)]
        public static partial void XRenderSetPictureFilter(IntPtr display, nuint picture, string filter, IntPtr values, int count);

        [LibraryImport(RenderLibrary)]
        public static partial void XRenderComposite(IntPtr display, int operation, nuint source, nuint mask, nuint destination,
            int sourceX, int sourceY, int maskX, int maskY, int destinationX, int destinationY, uint width, uint height);

        [LibraryImport(RenderLibrary)]
        public static partial void XRenderFreePicture(IntPtr display, nuint picture);

        [LibraryImport("libX11.so.6", StringMarshalling = StringMarshalling.Utf8)]
        public static partial IntPtr XLoadQueryFont(IntPtr display, string name);

        [LibraryImport("libX11.so.6", StringMarshalling = StringMarshalling.Utf8)]
        public static unsafe partial IntPtr* XListFonts(IntPtr display, string pattern, int maxNames, out int count);

        [LibraryImport("libX11.so.6")]
        public static unsafe partial int XFreeFontNames(IntPtr* list);

        [LibraryImport("libX11.so.6", StringMarshalling = StringMarshalling.Utf8)]
        public static partial int XDrawString(IntPtr display, IntPtr drawable, IntPtr gc, int x, int y, string str, int length);

        [LibraryImport("libX11.so.6", StringMarshalling = StringMarshalling.Utf8)]
        public static partial int XTextWidth(IntPtr font_struct, string str, int length);

        [LibraryImport("libX11.so.6")]
        public static unsafe partial int XDrawString(IntPtr display, IntPtr drawable, IntPtr gc, int x, int y, byte* str, int length);

        [LibraryImport("libX11.so.6")]
        public static unsafe partial int XTextWidth(IntPtr font_struct, byte* str, int length);

        [LibraryImport("libX11.so.6")]
        public static partial int XFreeFont(IntPtr display, IntPtr font_struct);

        public const int KeyPress = 2;
        public const int KeyRelease = 3;
        public const int ButtonPress = 4;
        public const int ButtonRelease = 5;
        public const int MotionNotify = 6;
        public const int LeaveNotify = 8;
        public const int FocusIn = 9;
        public const int FocusOut = 10;
        public const int Expose = 12;
        public const int GraphicsExpose = 13;
        public const int ConfigureNotify = 22;
        public const int PropertyNotify = 28;
        public const int ClientMessage = 33;

        public const long KeyPressMask = 1L << 0;
        public const long KeyReleaseMask = 1L << 1;
        public const long ButtonPressMask = 1L << 2;
        public const long ButtonReleaseMask = 1L << 3;
        public const long LeaveWindowMask = 1L << 5;
        public const long PointerMotionMask = 1L << 6;
        public const long ExposureMask = 1L << 15;
        public const long StructureNotifyMask = 1L << 17;
        public const long SubstructureNotifyMask = 1L << 19;
        public const long SubstructureRedirectMask = 1L << 20;
        public const long FocusChangeMask = 1L << 21;
        public const long PropertyChangeMask = 1L << 22;

        public const uint ShiftMask = 1 << 0;
        public const uint LockMask = 1 << 1;
        public const uint ControlMask = 1 << 2;
        public const uint Mod1Mask = 1 << 3;
        public const uint Mod5Mask = 1 << 7;
        public const uint Button1Mask = 1 << 8;
        public const uint Button2Mask = 1 << 9;
        public const uint Button3Mask = 1 << 10;

        public const int PropModeReplace = 0;
        public const int XA_STRING = 31;
        public const int XA_WM_CLASS = 67;

        public const int GXcopy = 3;
        public const int ZPixmap = 2;

        // XDestroyImage is a macro over this table, so the entry has to be called directly.
        public const int XImageDestroyFunctionOffset = 96;

        [StructLayout(LayoutKind.Explicit)]
        public struct XImage
        {
            [FieldOffset(0)] public int Width;
            [FieldOffset(4)] public int Height;
            [FieldOffset(16)] public IntPtr Data;
            [FieldOffset(40)] public int Depth;
            [FieldOffset(44)] public int BytesPerLine;
            [FieldOffset(48)] public int BitsPerPixel;
        }
        public const int GXxor = 6;
        public const int GXinvert = 10;

        public const int LineSolid = 0;
        public const int CapButt = 1;
        public const int JoinMiter = 0;

        public const int CoordModeOrigin = 0;
        public const int Complex = 0;

        [StructLayout(LayoutKind.Sequential, Size = 192)]
        public struct XEvent
        {
            public int Type;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XKeyEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(24)] public IntPtr Display;
            [FieldOffset(32)] public IntPtr Window;
            [FieldOffset(64)] public int X;
            [FieldOffset(68)] public int Y;
            [FieldOffset(72)] public int XRoot;
            [FieldOffset(76)] public int YRoot;
            [FieldOffset(80)] public uint State;
            [FieldOffset(84)] public uint Keycode;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XAnyEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(32)] public IntPtr Window;
        }

        // XGraphicsExposeEvent has the same rectangle at the same offsets.
        [StructLayout(LayoutKind.Explicit)]
        public struct XExposeEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(32)] public IntPtr Window;
            [FieldOffset(40)] public int X;
            [FieldOffset(44)] public int Y;
            [FieldOffset(48)] public int Width;
            [FieldOffset(52)] public int Height;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XButtonEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(64)] public int X;
            [FieldOffset(68)] public int Y;
            [FieldOffset(72)] public int XRoot;
            [FieldOffset(76)] public int YRoot;
            [FieldOffset(80)] public uint State;
            [FieldOffset(84)] public uint Button;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XMotionEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(64)] public int X;
            [FieldOffset(68)] public int Y;
            [FieldOffset(72)] public int XRoot;
            [FieldOffset(76)] public int YRoot;
            [FieldOffset(80)] public uint State;
        }

        public const int NotifyNormal = 0;
        public const int NotifyGrab = 1;
        public const int NotifyInferior = 2;

        [StructLayout(LayoutKind.Explicit)]
        public struct XCrossingEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(80)] public int Mode;
            [FieldOffset(84)] public int Detail;
            [FieldOffset(96)] public uint State;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XConfigureEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(40)] public IntPtr Window;
            [FieldOffset(48)] public int X;
            [FieldOffset(52)] public int Y;
            [FieldOffset(56)] public int Width;
            [FieldOffset(60)] public int Height;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XFocusChangeEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(32)] public IntPtr Window;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XPropertyEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(32)] public IntPtr Window;
            [FieldOffset(40)] public IntPtr Atom;
        }

        [StructLayout(LayoutKind.Explicit)]
        public struct XClientMessageEvent
        {
            [FieldOffset(0)] public int Type;
            [FieldOffset(32)] public IntPtr Window;
            [FieldOffset(40)] public IntPtr MessageType;
            [FieldOffset(48)] public int Format;
            [FieldOffset(56)] public IntPtr Data0;
            [FieldOffset(64)] public IntPtr Data1;
            [FieldOffset(72)] public IntPtr Data2;
            [FieldOffset(80)] public IntPtr Data3;
            [FieldOffset(88)] public IntPtr Data4;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct XColor
        {
            public nuint Pixel;
            public ushort Red;
            public ushort Green;
            public ushort Blue;
            public byte Flags;
            public byte Pad;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct XPoint
        {
            public short X;
            public short Y;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct XSizeHints
        {
            public nint Flags;
            public int X;
            public int Y;
            public int Width;
            public int Height;
            public int MinWidth;
            public int MinHeight;
            public int MaxWidth;
            public int MaxHeight;
            public int WidthInc;
            public int HeightInc;
            public int MinAspectX;
            public int MinAspectY;
            public int MaxAspectX;
            public int MaxAspectY;
            public int BaseWidth;
            public int BaseHeight;
            public int WinGravity;
        }

        public const int PMinSize = 1 << 4;
        public const int PMaxSize = 1 << 5;

        [StructLayout(LayoutKind.Explicit)]
        public struct XFontStruct
        {
            [FieldOffset(8)] public IntPtr Fid;
            [FieldOffset(20)] public uint MinCharOrByte2;
            [FieldOffset(24)] public uint MaxCharOrByte2;
            [FieldOffset(40)] public uint DefaultChar;
            [FieldOffset(72)] public short MaxWidth;
            [FieldOffset(88)] public int Ascent;
            [FieldOffset(92)] public int Descent;
        }
    }

    public static partial class Wayland
    {
        [LibraryImport("libwayland-client.so.0")]
        public static partial IntPtr wl_display_connect(IntPtr name);

        [LibraryImport("libwayland-client.so.0")]
        public static partial void wl_display_disconnect(IntPtr display);
    }

    internal static partial class Posix
    {
        public const short POLLIN = 0x001;

        [StructLayout(LayoutKind.Sequential)]
        public struct PollFd
        {
            public int Fd;
            public short Events;
            public short RevEvents;
        }

        [LibraryImport("libc", EntryPoint = "poll", SetLastError = true)]
        public static unsafe partial int Poll(PollFd* fds, uint count, int timeout);

        [LibraryImport("libc", EntryPoint = "eventfd", SetLastError = true)]
        public static partial int EventFd(uint initval, int flags);

        [LibraryImport("libc", EntryPoint = "read", SetLastError = true)]
        public static unsafe partial nint Read(int fd, void* buffer, nuint count);

        [LibraryImport("libc", EntryPoint = "write", SetLastError = true)]
        public static unsafe partial nint Write(int fd, void* buffer, nuint count);
    }

    internal sealed class LinuxWinManager : IDisplayConnection, ITextRenderSupport, ITextMetricsSupport, IGdiRenderSupport, IKeyboardTranslateSupport, ITopLevelWindowHost
    {
        private const uint WM_SIZE = 0x0005;
        private const uint WM_MOVE = 0x0003;
        private const uint SIZE_RESTORED = 0;
        private const uint SIZE_MINIMIZED = 1;
        private const uint SIZE_MAXIMIZED = 2;
        private const uint WM_SETFOCUS = 0x0007;
        private const uint WM_KILLFOCUS = 0x0008;
        private const uint WM_KEYDOWN = 0x0100;
        private const uint WM_KEYUP = 0x0101;
        private const uint WM_SYSKEYDOWN = 0x0104;
        private const uint WM_SYSKEYUP = 0x0105;
        private const uint WM_MOUSEMOVE = 0x0200;
        private const uint WM_LBUTTONDOWN = 0x0201;
        private const uint WM_LBUTTONUP = 0x0202;
        private const uint WM_RBUTTONDOWN = 0x0204;
        private const uint WM_RBUTTONUP = 0x0205;
        private const uint WM_MBUTTONDOWN = 0x0207;
        private const uint WM_MBUTTONUP = 0x0208;
        private const uint WM_MOUSEWHEEL = 0x020A;
        private const uint WM_XBUTTONDOWN = 0x020B;
        private const uint WM_XBUTTONUP = 0x020C;

        private const uint MK_LBUTTON = 0x0001;
        private const uint MK_RBUTTON = 0x0002;
        private const uint MK_SHIFT = 0x0004;
        private const uint MK_CONTROL = 0x0008;
        private const uint MK_MBUTTON = 0x0010;
        private const uint MK_XBUTTON1 = 0x0020;
        private const uint MK_XBUTTON2 = 0x0040;

        private const uint VK_MENU = 0x12;
        private const uint VK_F10 = 0x79;

        private const uint PATCOPY = 0x00F00021;
        private const uint BLACKNESS = 0x00000042;
        private const uint WHITENESS = 0x00FF0062;
        private const uint DSTINVERT = 0x00550009;
        private const uint PATINVERT = 0x005A0049;

        private const long WindowEventMask =
            X11.KeyPressMask | X11.KeyReleaseMask |
            X11.ButtonPressMask | X11.ButtonReleaseMask |
            X11.PointerMotionMask | X11.LeaveWindowMask | X11.ExposureMask |
            X11.StructureNotifyMask | X11.FocusChangeMask | X11.PropertyChangeMask;

        private const int StackPointLimit = 128;
        private const int StackClipLimit = 256;
        private const int NetWmStateAtomLimit = 32;
        private const int EFD_CLOEXEC = 0x80000;
        private const int EFD_NONBLOCK = 0x800;

        private readonly ConcurrentDictionary<IntPtr, LinuxWindow> _windows = new();
        private readonly Dictionary<uint, nuint> _pixelCache = new();
        private IntPtr _xDisplay;
        private int _xiOpcode = -1;
        private double _rawRemainderX;
        private double _rawRemainderY;
        private IntPtr _wlDisplay;
        private int _screen;
        private int _connectionFd = -1;

        /// <summary>
        /// Deliberately never closed: a guest thread can call <see cref="Wake"/> while the GUI thread is tearing
        /// the display down, and a closed descriptor number is free for the runtime to hand to something else.
        /// </summary>
        private int _wakeFd = -1;
        private IntPtr _colormap;
        private IntPtr _gc;
        private IntPtr _storeGc;
        private GdiClipRect[] _gcClip;
        private IntPtr _fontStruct;
        private readonly TextMaskCache _textMasks = new TextMaskCache();
        private readonly HostFontPool _fontPool = new HostFontPool();
        private IntPtr _rasterPixmap;
        private IntPtr _rasterGc;
        private int _rasterWidth;
        private int _rasterHeight;
        private nuint _whitePixel;
        private nuint _blackPixel;
        private byte[]? _virtualKeyToKeycode;
        private bool _disposed;

        private int _gcFunction;
        private uint _gcLineWidth;
        private nuint _gcForeground;
        private bool _gcStateKnown;
        private bool _gcExposures = true;

        private IntPtr _wmProtocols;
        private IntPtr _wmDeleteWindow;
        private IntPtr[]? _deleteProtocol;
        private IntPtr _netWmName;
        private IntPtr _netWmState;
        private IntPtr _netWmStateFullscreen;
        private IntPtr _netWmStateMaximizedVert;
        private IntPtr _netWmStateMaximizedHorz;
        private IntPtr _netWmStateHidden;
        private IntPtr _motifWmHints;
        private IntPtr _utf8String;
        private IntPtr _netWmWindowType;
        private IntPtr _netWmWindowTypeNormal;
        private IntPtr _netWmWindowTypeDialog;
        private IntPtr _netActiveWindow;
        private IntPtr _netWmMoveResize;
        private IntPtr _cursor;
        private readonly IntPtr[] _fontCursors = new IntPtr[(int)HostCursorShape.Image];
        private IntPtr _pointerGrab;

        // GUI thread only. An activation the guest asked for comes back as FocusIn, which is not host input.
        private readonly Dictionary<IntPtr, LinuxTopLevel> _topLevels = new();
        private readonly HashSet<IntPtr> _requestedActivations = new();
        private IntPtr _latestActivation;
        private ulong _focusLeftWindow;
        private long _focusLeftDeadline;
        private const int ActivationEchoMilliseconds = 100;
        private IntPtr[] _restackScratch = Array.Empty<IntPtr>();

        public unsafe LinuxWinManager()
        {
            if (!GeneralHelper.IsLinux)
                throw new PlatformNotSupportedException("Linux window manager needs to be used on a Linux system.");

            _xDisplay = X11.OpenDisplay();
            if (_xDisplay != IntPtr.Zero)
            {
                InitializeX11();
                return;
            }

            _wlDisplay = Wayland.wl_display_connect(IntPtr.Zero);
            if (_wlDisplay != IntPtr.Zero)
            {
                Wayland.wl_display_disconnect(_wlDisplay);
                _wlDisplay = IntPtr.Zero;
                throw new PlatformNotSupportedException(
                    "Connected to a Wayland compositor, but Brovan renders through X11. Install XWayland or run an X11 session.");
            }

            string supported = string.Join(", ", Enum.GetValues<LinuxDisplayBackend>().Where(x => x != LinuxDisplayBackend.None));
            throw new PlatformNotSupportedException($"No supported Linux display backend was found. Supported desktop environments: {supported}");
        }

        private void InitializeX11()
        {
            _screen = X11.XDefaultScreen(_xDisplay);
            _connectionFd = X11.XConnectionNumber(_xDisplay);
            _wakeFd = Posix.EventFd(0, EFD_CLOEXEC | EFD_NONBLOCK);
            _colormap = X11.XDefaultColormap(_xDisplay, _screen);
            _whitePixel = X11.XWhitePixel(_xDisplay, _screen);
            _blackPixel = X11.XBlackPixel(_xDisplay, _screen);

            _wmProtocols = X11.XInternAtom(_xDisplay, "WM_PROTOCOLS", 0);
            _wmDeleteWindow = X11.XInternAtom(_xDisplay, "WM_DELETE_WINDOW", 0);
            _netWmName = X11.XInternAtom(_xDisplay, "_NET_WM_NAME", 0);
            _netWmState = X11.XInternAtom(_xDisplay, "_NET_WM_STATE", 0);
            _netWmStateFullscreen = X11.XInternAtom(_xDisplay, "_NET_WM_STATE_FULLSCREEN", 0);
            _netWmStateMaximizedVert = X11.XInternAtom(_xDisplay, "_NET_WM_STATE_MAXIMIZED_VERT", 0);
            _netWmStateMaximizedHorz = X11.XInternAtom(_xDisplay, "_NET_WM_STATE_MAXIMIZED_HORZ", 0);
            _netWmStateHidden = X11.XInternAtom(_xDisplay, "_NET_WM_STATE_HIDDEN", 0);
            _motifWmHints = X11.XInternAtom(_xDisplay, "_MOTIF_WM_HINTS", 0);
            _utf8String = X11.XInternAtom(_xDisplay, "UTF8_STRING", 0);
            _netWmWindowType = X11.XInternAtom(_xDisplay, "_NET_WM_WINDOW_TYPE", 0);
            _netWmWindowTypeNormal = X11.XInternAtom(_xDisplay, "_NET_WM_WINDOW_TYPE_NORMAL", 0);
            _netWmWindowTypeDialog = X11.XInternAtom(_xDisplay, "_NET_WM_WINDOW_TYPE_DIALOG", 0);
            _netActiveWindow = X11.XInternAtom(_xDisplay, "_NET_ACTIVE_WINDOW", 0);
            _netWmMoveResize = X11.XInternAtom(_xDisplay, "_NET_WM_MOVERESIZE", 0);

            X11.XkbSetDetectableAutoRepeat(_xDisplay, 1, out _);

            SelectRawMouse();

            _fontStruct = X11.XLoadQueryFont(_xDisplay, "fixed");
        }

        /// <summary>
        /// Asks XInput2 for mouse travel straight off the device, so a guest in relative mode gets motion that a
        /// pointer position cannot carry: motion past the edge of the screen, and motion a warp did not cause.
        /// </summary>
        private unsafe void SelectRawMouse()
        {
            if (X11.XQueryExtension(_xDisplay, "XInputExtension", out int Opcode, out _, out _) == 0)
                return;

            int Major = 2;
            int Minor = 0;

            try
            {
                if (X11.XIQueryVersion(_xDisplay, ref Major, ref Minor) != 0)
                    return;

                byte* Mask = stackalloc byte[3];
                Mask[0] = 0;
                Mask[1] = 0;
                Mask[2] = 0;
                Mask[X11.XI_RawMotion >> 3] |= (byte)(1 << (X11.XI_RawMotion & 7));
                Mask[X11.XI_RawButtonPress >> 3] |= (byte)(1 << (X11.XI_RawButtonPress & 7));

                X11.XIEventMask Selection = new()
                {
                    DeviceId = X11.XIAllMasterDevices,
                    MaskLength = 3,
                    Mask = (IntPtr)Mask,
                };

                X11.XISelectEvents(_xDisplay, X11.XRootWindow(_xDisplay, _screen), ref Selection, 1);
                X11.XFlush(_xDisplay);
            }
            catch (DllNotFoundException)
            {
                return;
            }
            catch (EntryPointNotFoundException)
            {
                return;
            }

            _xiOpcode = Opcode;
            HostEventQueue.RawMouseAvailable = true;
        }

        private bool IsPointerOverOwnWindow()
        {
            IntPtr window = X11.XRootWindow(_xDisplay, _screen);
            while (X11.XQueryPointer(_xDisplay, window, out _, out IntPtr child, out _, out _, out _, out _, out _) != 0 && child != IntPtr.Zero)
            {
                if (_windows.ContainsKey(child) || _topLevels.ContainsKey(child))
                    return true;

                window = child;
            }

            return false;
        }

        private unsafe void TranslateRawInput(ref X11.XEvent nativeEvent)
        {
            ref X11.XGenericEventCookie Cookie = ref Unsafe.As<X11.XEvent, X11.XGenericEventCookie>(ref nativeEvent);
            if (Cookie.Extension != _xiOpcode || X11.XGetEventData(_xDisplay, ref Cookie) == 0)
                return;

            const int LastButton = 3;
            if (Cookie.EventType == X11.XI_RawButtonPress && Cookie.Data != IntPtr.Zero)
            {
                if (((X11.XIRawEvent*)Cookie.Data)->Detail <= LastButton && !IsPointerOverOwnWindow())
                    HostEventQueue.Enqueue(HostEventQueue.PressElsewhere, 0, 0, 0);
            }
            else if (Cookie.EventType == X11.XI_RawMotion && Cookie.Data != IntPtr.Zero)
            {
                X11.XIRawEvent* Raw = (X11.XIRawEvent*)Cookie.Data;
                byte* Mask = (byte*)Raw->ValuatorMask;
                double* Values = (double*)Raw->RawValues;

                if (Mask != null && Values != null)
                {
                    int Index = 0;
                    double DeltaX = 0;
                    double DeltaY = 0;

                    for (int Axis = 0; Axis < Raw->ValuatorMaskLength * 8 && Axis < 2; Axis++)
                    {
                        if ((Mask[Axis >> 3] & (1 << (Axis & 7))) == 0)
                            continue;

                        if (Axis == 0)
                            DeltaX = Values[Index];
                        else
                            DeltaY = Values[Index];

                        Index++;
                    }

                    // Device units are fractional on a high resolution mouse, and a truncated remainder is slow
                    // aiming that never moves at all.
                    _rawRemainderX += DeltaX;
                    _rawRemainderY += DeltaY;

                    int WholeX = (int)_rawRemainderX;
                    int WholeY = (int)_rawRemainderY;
                    _rawRemainderX -= WholeX;
                    _rawRemainderY -= WholeY;

                    HostEventQueue.EnqueueRawMouseMotion(WholeX, WholeY);
                }
            }

            X11.XFreeEventData(_xDisplay, ref Cookie);
        }

        public bool IsConnected => !_disposed && _xDisplay != IntPtr.Zero;

        public IntPtr NativeHandle => _xDisplay;

        public IWindow CreateWindow(WindowOptions options)
        {
            if (_disposed)
                throw new ObjectDisposedException(nameof(LinuxWinManager));

            options ??= new WindowOptions();

            if (_xDisplay == IntPtr.Zero)
                throw new PlatformNotSupportedException("A live X11 display connection is required for host window creation in the current Linux backend.");

            IntPtr windowHandle = CreateX11Window(options);
            LinuxWindow window = new(this, _xDisplay, windowHandle, options);
            _windows[windowHandle] = window;
            X11.XDefineCursor(_xDisplay, windowHandle, _cursor);

            ApplyDecorations(windowHandle, options.Decorated);
            ApplySizeHints(windowHandle, options.Resizable, Math.Max(options.Width, 1), Math.Max(options.Height, 1));
            ApplyState(windowHandle, options.State);
            return window;
        }

        public void PumpEvents()
        {
            if (_disposed || _xDisplay == IntPtr.Zero)
                return;

            while (X11.XPending(_xDisplay) > 0)
            {
                if (X11.XNextEvent(_xDisplay, out X11.XEvent nativeEvent) != 0)
                    break;

                TranslateEvent(ref nativeEvent);
            }

            // Focus that moved to another window of the guest is no focus change for the application. The FocusIn that
            // answers a pending activation can come in a later batch.
            if (_focusLeftWindow != 0 && (_requestedActivations.Count == 0 || Environment.TickCount64 >= _focusLeftDeadline))
            {
                ReportFocusChange(WM_KILLFOCUS, _focusLeftWindow);
                _focusLeftWindow = 0;
            }

            X11.XFlush(_xDisplay);
        }

        // After a host focus change, a later FocusIn is host focus and no longer answers a pending activation.
        private void ReportFocusChange(uint message, ulong window)
        {
            _requestedActivations.Clear();
            HostEventQueue.Enqueue(message, 0, 0, window);
        }

        public unsafe void WaitForEvents(int timeoutMilliseconds)
        {
            if (_wakeFd < 0)
                return;

            bool displayLive = !_disposed && _xDisplay != IntPtr.Zero && _connectionFd >= 0;

            if (_focusLeftWindow != 0)
            {
                int remaining = (int)Math.Max(_focusLeftDeadline - Environment.TickCount64, 0);
                if (timeoutMilliseconds < 0 || remaining < timeoutMilliseconds)
                    timeoutMilliseconds = remaining;
            }

            // Xlib buffers events on the client side, so the socket can be quiet while a decoded event is
            // already waiting. Polling the descriptor without this check sleeps on top of pending input.
            if (displayLive && X11.XPending(_xDisplay) > 0)
                return;

            Posix.PollFd* descriptors = stackalloc Posix.PollFd[2];
            descriptors[0].Fd = _wakeFd;
            descriptors[0].Events = Posix.POLLIN;
            descriptors[0].RevEvents = 0;

            uint count = 1;
            if (displayLive)
            {
                descriptors[1].Fd = _connectionFd;
                descriptors[1].Events = Posix.POLLIN;
                descriptors[1].RevEvents = 0;
                count = 2;
            }

            if (Posix.Poll(descriptors, count, timeoutMilliseconds) <= 0)
                return;

            if ((descriptors[0].RevEvents & Posix.POLLIN) != 0)
            {
                ulong drained;
                Posix.Read(_wakeFd, &drained, sizeof(ulong));
            }
        }

        public unsafe void Wake()
        {
            int wakeFd = Volatile.Read(ref _wakeFd);
            if (wakeFd < 0)
                return;

            ulong token = 1;
            Posix.Write(wakeFd, &token, sizeof(ulong));
        }

        // A held button grabs the pointer for the window. The end of that grab reports the leave again.
        private static void ReportPointerLeft(ref X11.XEvent nativeEvent, ulong guest)
        {
            const uint AnyButton = X11.Button1Mask | X11.Button2Mask | X11.Button3Mask;

            ref X11.XCrossingEvent crossing = ref Unsafe.As<X11.XEvent, X11.XCrossingEvent>(ref nativeEvent);
            if (crossing.Detail == X11.NotifyInferior || crossing.Mode == X11.NotifyGrab
                || (crossing.Mode == X11.NotifyNormal && (crossing.State & AnyButton) != 0))
            {
                return;
            }

            HostEventQueue.Enqueue(HostEventQueue.PointerLeft, 0, 0, guest);
        }

        private unsafe void TranslateEvent(ref X11.XEvent nativeEvent)
        {
            if (nativeEvent.Type != X11.GenericEvent)
            {
                if (TryTranslateTopLevelEvent(ref nativeEvent))
                    return;

                // The server sends events of a window that is destroyed already.
                if (!_windows.ContainsKey(GetEventWindow(ref nativeEvent)))
                    return;
            }

            switch (nativeEvent.Type)
            {
                case X11.GenericEvent:
                    if (_xiOpcode >= 0)
                        TranslateRawInput(ref nativeEvent);

                    return;

                case X11.KeyPress:
                case X11.KeyRelease:
                    EnqueueKey(ref Unsafe.As<X11.XEvent, X11.XKeyEvent>(ref nativeEvent), nativeEvent.Type == X11.KeyPress, 0);
                    return;

                case X11.ButtonPress:
                case X11.ButtonRelease:
                    {
                        ref X11.XButtonEvent button = ref Unsafe.As<X11.XEvent, X11.XButtonEvent>(ref nativeEvent);
                        TranslateButton(ref button, nativeEvent.Type == X11.ButtonPress, 0);
                        return;
                    }

                case X11.MotionNotify:
                    {
                        ref X11.XMotionEvent motion = ref Unsafe.As<X11.XEvent, X11.XMotionEvent>(ref nativeEvent);
                        EnqueuePointer(WM_MOUSEMOVE, StateToMouseKeys(motion.State), motion.X, motion.Y, motion.XRoot, motion.YRoot, 0);
                        return;
                    }

                case X11.LeaveNotify:
                    ReportPointerLeft(ref nativeEvent, 0);
                    return;

                // XCopyArea sends GraphicsExpose for source areas it could not read.
                case X11.Expose:
                case X11.GraphicsExpose:
                    HostEventQueue.MarkRepaint();
                    return;

                case X11.ConfigureNotify:
                    {
                        ref X11.XConfigureEvent configure = ref Unsafe.As<X11.XEvent, X11.XConfigureEvent>(ref nativeEvent);
                        TryGetWindow(configure.Window, out LinuxWindow? window);
                        window?.OnConfigured(configure.Width, configure.Height);

                        // A reparenting window manager makes ConfigureNotify's coordinates relative to the frame
                        // it inserted, so the client's screen origin has to be resolved against the root instead.
                        if (X11.XTranslateCoordinates(_xDisplay, configure.Window, X11.XRootWindow(_xDisplay, _screen), 0, 0, out int rootX, out int rootY, out _) != 0)
                            HostEventQueue.Enqueue(WM_MOVE, 0, HostEventQueue.MakeLParam(rootX, rootY));

                        HostEventQueue.Enqueue(WM_SIZE, window is { Maximized: true } ? SIZE_MAXIMIZED : SIZE_RESTORED, HostEventQueue.MakeLParam(configure.Width, configure.Height));
                        HostEventQueue.MarkRepaint();
                        return;
                    }

                case X11.PropertyNotify:
                    {
                        ref X11.XPropertyEvent property = ref Unsafe.As<X11.XEvent, X11.XPropertyEvent>(ref nativeEvent);
                        if (property.Atom == _netWmState && TryGetWindow(property.Window, out LinuxWindow? stateWindow) && stateWindow != null)
                            ReportWindowState(stateWindow, property.Window);

                        return;
                    }

                case X11.FocusIn:
                case X11.FocusOut:
                    {
                        ref X11.XFocusChangeEvent focus = ref Unsafe.As<X11.XEvent, X11.XFocusChangeEvent>(ref nativeEvent);
                        bool gained = nativeEvent.Type == X11.FocusIn;

                        if (TryGetWindow(focus.Window, out LinuxWindow? focusWindow) && focusWindow != null)
                            focusWindow.ApplyCursorClip(gained);

                        HostEventQueue.Enqueue(gained ? WM_SETFOCUS : WM_KILLFOCUS, 0, 0);
                        return;
                    }

                case X11.ClientMessage:
                    {
                        ref X11.XClientMessageEvent client = ref Unsafe.As<X11.XEvent, X11.XClientMessageEvent>(ref nativeEvent);
                        if (client.MessageType == _wmProtocols && client.Data0 == _wmDeleteWindow)
                            HostEventQueue.RequestClose();

                        return;
                    }
            }
        }

        private void EnqueueKey(ref X11.XKeyEvent key, bool down, ulong window)
        {
            uint virtualKey = KeysymToVirtualKey(LookupKeysym((byte)key.Keycode));
            if (virtualKey == 0)
                return;

            uint messageKey = Win32kHelper.UnsidedVirtualKey(virtualKey, out uint scanCode);
            bool altHeld = (key.State & X11.Mod1Mask) != 0;
            bool system = altHeld || messageKey == VK_MENU || messageKey == VK_F10;

            uint message = down
                ? (system ? WM_SYSKEYDOWN : WM_KEYDOWN)
                : (system ? WM_SYSKEYUP : WM_KEYUP);

            HostEventQueue.Enqueue(message, messageKey, BuildKeyLParam(scanCode, down, altHeld), window);
        }

        private static void EnqueuePointer(uint message, ulong keys, int x, int y, int rootX, int rootY, ulong window, bool outside = false)
        {
            if (window == 0)
                HostEventQueue.Enqueue(message, keys, HostEventQueue.MakeLParam(x, y));
            else
                HostEventQueue.EnqueuePointer(message, keys, HostEventQueue.MakeLParam(x, y), window, rootX - x, rootY - y, outside);
        }

        private void TranslateButton(ref X11.XButtonEvent button, bool pressed, ulong window, bool outside = false)
        {
            uint keys = StateToMouseKeys(button.State);

            // X delivers wheel notches as press/release pairs; Win32 has a single wheel message.
            if (button.Button is 4 or 5)
            {
                if (pressed)
                {
                    short delta = button.Button == 4 ? (short)120 : (short)-120;
                    HostEventQueue.Enqueue(WM_MOUSEWHEEL, keys | ((ulong)(ushort)delta << 16), HostEventQueue.MakeLParam(button.XRoot, button.YRoot), window);
                }

                return;
            }

            (uint down, uint up, uint flag, ulong xbutton) = button.Button switch
            {
                1 => (WM_LBUTTONDOWN, WM_LBUTTONUP, MK_LBUTTON, 0UL),
                2 => (WM_MBUTTONDOWN, WM_MBUTTONUP, MK_MBUTTON, 0UL),
                3 => (WM_RBUTTONDOWN, WM_RBUTTONUP, MK_RBUTTON, 0UL),
                8 => (WM_XBUTTONDOWN, WM_XBUTTONUP, MK_XBUTTON1, 1UL),
                9 => (WM_XBUTTONDOWN, WM_XBUTTONUP, MK_XBUTTON2, 2UL),
                _ => default,
            };

            if (down == 0)
                return;

            // X reports the button state before the event, and a Win32 button message carries the state after it.
            keys = pressed ? keys | flag : keys & ~flag;
            EnqueuePointer(pressed ? down : up, keys | (xbutton << 16), button.X, button.Y, button.XRoot, button.YRoot, window, outside);
        }

        private static void ServeExpose(LinuxTopLevel topLevel, ref X11.XEvent nativeEvent, ulong guest)
        {
            if (topLevel.Store == null && !topLevel.HasUnstoredPixels)
                return;

            ref X11.XExposeEvent expose = ref Unsafe.As<X11.XEvent, X11.XExposeEvent>(ref nativeEvent);
            GdiClipRect exposed = new GdiClipRect
            {
                Left = expose.X,
                Top = expose.Y,
                Right = expose.X + expose.Width,
                Bottom = expose.Y + expose.Height,
            };

            if (GuestDisplay.Scaled && topLevel.Store is BackingStore store)
                exposed = GuestDisplay.ReachedPart(exposed, topLevel.Width, topLevel.Height, store.Width, store.Height);

            if (topLevel.Store?.TryServe(exposed) != true)
                HostEventQueue.MarkRepaint(guest);
        }

        private static IntPtr GetEventWindow(ref X11.XEvent nativeEvent) => nativeEvent.Type == X11.ConfigureNotify
            ? Unsafe.As<X11.XEvent, X11.XConfigureEvent>(ref nativeEvent).Window
            : Unsafe.As<X11.XEvent, X11.XAnyEvent>(ref nativeEvent).Window;

        private bool TryTranslateTopLevelEvent(ref X11.XEvent nativeEvent)
        {
            if (_topLevels.Count == 0)
                return false;

            IntPtr handle = GetEventWindow(ref nativeEvent);
            if (!_topLevels.TryGetValue(handle, out LinuxTopLevel? topLevel) || topLevel == null)
                return false;

            ulong guest = topLevel.Guest;
            switch (nativeEvent.Type)
            {
                case X11.KeyPress:
                case X11.KeyRelease:
                    EnqueueKey(ref Unsafe.As<X11.XEvent, X11.XKeyEvent>(ref nativeEvent), nativeEvent.Type == X11.KeyPress, guest);
                    return true;

                case X11.ButtonPress:
                case X11.ButtonRelease:
                    {
                        ref X11.XButtonEvent button = ref Unsafe.As<X11.XEvent, X11.XButtonEvent>(ref nativeEvent);
                        TranslateButton(ref button, nativeEvent.Type == X11.ButtonPress, guest, topLevel.IsOutside(button.X, button.Y));
                        return true;
                    }

                case X11.MotionNotify:
                    {
                        ref X11.XMotionEvent motion = ref Unsafe.As<X11.XEvent, X11.XMotionEvent>(ref nativeEvent);
                        EnqueuePointer(WM_MOUSEMOVE, StateToMouseKeys(motion.State), motion.X, motion.Y, motion.XRoot, motion.YRoot, guest,
                            topLevel.IsOutside(motion.X, motion.Y));
                        return true;
                    }

                case X11.LeaveNotify:
                    ReportPointerLeft(ref nativeEvent, guest);
                    return true;

                case X11.Expose:
                case X11.GraphicsExpose:
                    ServeExpose(topLevel, ref nativeEvent, guest);
                    return true;

                case X11.ConfigureNotify:
                    {
                        ref X11.XConfigureEvent configure = ref Unsafe.As<X11.XEvent, X11.XConfigureEvent>(ref nativeEvent);
                        topLevel.Store?.Resize(GuestDisplay.ToGuestX(configure.Width), GuestDisplay.ToGuestY(configure.Height));

                        // Only our own requests move an override-redirect window.
                        if (topLevel.OverrideRedirect)
                            return true;

                        if (X11.XTranslateCoordinates(_xDisplay, handle, X11.XRootWindow(_xDisplay, _screen), 0, 0, out int rootX, out int rootY, out _) != 0)
                        {
                            topLevel.OnConfigured(rootX, rootY, configure.Width, configure.Height);
                            HostEventQueue.Enqueue(WM_MOVE, topLevel.Maximized ? SIZE_MAXIMIZED : SIZE_RESTORED, HostEventQueue.MakeLParam(rootX, rootY), guest);
                        }

                        HostEventQueue.Enqueue(WM_SIZE, topLevel.Maximized ? SIZE_MAXIMIZED : SIZE_RESTORED, HostEventQueue.MakeLParam(configure.Width, configure.Height), guest);
                        return true;
                    }

                case X11.PropertyNotify:
                    {
                        ref X11.XPropertyEvent property = ref Unsafe.As<X11.XEvent, X11.XPropertyEvent>(ref nativeEvent);
                        if (property.Atom != _netWmState)
                            return true;

                        ReadNetWmState(handle, out bool hidden, out bool maximized);
                        if (topLevel.OnStateChanged(hidden, maximized))
                        {
                            HostEventQueue.Enqueue(WM_SIZE, hidden ? SIZE_MINIMIZED : maximized ? SIZE_MAXIMIZED : SIZE_RESTORED,
                                hidden ? 0 : HostEventQueue.MakeLParam(topLevel.Width, topLevel.Height), guest);
                        }

                        return true;
                    }

                case X11.FocusIn:
                    _focusLeftWindow = 0;
                    topLevel.ApplyCursorClip(true);
                    if (_requestedActivations.Remove(handle))
                    {
                        if (handle == _latestActivation)
                            _requestedActivations.Clear();

                        return true;
                    }

                    ReportFocusChange(WM_SETFOCUS, guest);
                    return true;

                case X11.FocusOut:
                    topLevel.ApplyCursorClip(false);
                    _focusLeftWindow = guest;
                    _focusLeftDeadline = Environment.TickCount64 + ActivationEchoMilliseconds;
                    return true;

                case X11.ClientMessage:
                    {
                        ref X11.XClientMessageEvent client = ref Unsafe.As<X11.XEvent, X11.XClientMessageEvent>(ref nativeEvent);
                        if (client.MessageType == _wmProtocols && client.Data0 == _wmDeleteWindow)
                            HostEventQueue.RequestClose(guest);

                        return true;
                    }
            }

            return true;
        }

        public bool TopLevelsAvailable => _xDisplay != IntPtr.Zero;

        // No compositor is assumed, so the guest draws layered windows opaque.
        public bool SupportsLayered => false;

        public bool SupportsClientSurfaces => true;

        public bool SupportsOverlay => true;

        public void UseTopLevels()
        {
        }

        public bool TryCreateTopLevel(in TopLevelFrame frame, ITopLevelWindow owner, out ITopLevelWindow window)
        {
            window = null!;
            if (_disposed || _xDisplay == IntPtr.Zero)
                return false;

            // A popup without a caption is a menu, tooltip or dropdown, which no window manager places or decorates.
            bool overrideRedirect = (frame.GuestStyle & Win32kHelper.WindowStylePopup) != 0 && !Win32kHelper.HasCaption(frame.GuestStyle);

            IntPtr handle = X11.XCreateSimpleWindow(_xDisplay, X11.XRootWindow(_xDisplay, _screen), frame.ContentX, frame.ContentY,
                (uint)Math.Max(frame.ContentWidth, 1), (uint)Math.Max(frame.ContentHeight, 1), 0, _blackPixel, _whitePixel);
            if (handle == IntPtr.Zero)
                return false;

            if (overrideRedirect)
                SetOverrideRedirect(handle);

            X11.XSelectInput(_xDisplay, handle, WindowEventMask);

            LinuxTopLevel created = new(this, _xDisplay, handle, frame, overrideRedirect);
            _topLevels[handle] = created;
            X11.XDefineCursor(_xDisplay, handle, _cursor);

            if (!overrideRedirect)
            {
                SetDeleteProtocol(handle);
                SetClassHint(handle, "Brovan", frame.Title);
                created.SetFrame(frame.Style, frame.GuestStyle, frame.ExStyle);
                created.SetOwner(owner);
            }

            created.Title = frame.Title;
            created.SetClientBounds(frame.ContentX, frame.ContentY, frame.ContentWidth, frame.ContentHeight);
            window = created;
            return true;
        }

        private void SetOverrideRedirect(IntPtr handle)
        {
            X11.XSetWindowAttributes attributes = default;
            attributes.OverrideRedirect = 1;
            X11.XChangeWindowAttributes(_xDisplay, handle, X11.CWOverrideRedirect, ref attributes);
        }

        // The window manager orders managed windows, so only the top one is raised.
        public unsafe void Restack(ReadOnlySpan<ITopLevelWindow> topToBottom)
        {
            if (_restackScratch.Length < topToBottom.Length)
                _restackScratch = new IntPtr[topToBottom.Length];

            IntPtr[] popups = _restackScratch;
            int count = 0;
            IntPtr topManaged = IntPtr.Zero;

            foreach (ITopLevelWindow window in topToBottom)
            {
                LinuxTopLevel topLevel = (LinuxTopLevel)window;
                if (topLevel.OverrideRedirect)
                    popups[count++] = topLevel.NativeHandle;
                else if (topManaged == IntPtr.Zero)
                    topManaged = topLevel.NativeHandle;
            }

            if (topManaged != IntPtr.Zero)
                X11.XRaiseWindow(_xDisplay, topManaged);

            if (count != 0)
            {
                X11.XRaiseWindow(_xDisplay, popups[0]);
                fixed (IntPtr* list = popups)
                    X11.XRestackWindows(_xDisplay, list, count);
            }

            X11.XFlush(_xDisplay);
        }

        internal void RequestActivation(IntPtr handle)
        {
            if (_netActiveWindow == IntPtr.Zero)
                return;

            _requestedActivations.Add(handle);
            _latestActivation = handle;

            SendRootClientMessage(handle, _netActiveWindow, 1, IntPtr.Zero, IntPtr.Zero);
            X11.XFlush(_xDisplay);
        }

        internal void SetWindowType(IntPtr handle, bool dialog)
        {
            if (_netWmWindowType == IntPtr.Zero)
                return;

            IntPtr type = dialog ? _netWmWindowTypeDialog : _netWmWindowTypeNormal;
            unsafe
            {
                X11.XChangeProperty(_xDisplay, handle, _netWmWindowType, (IntPtr)X11.XA_ATOM, 32, X11.PropModeReplace, (IntPtr)(&type), 1);
            }
        }

        internal void ApplyPlacementHints(IntPtr handle, int x, int y, int width, int height)
        {
            X11.XSizeHints hints = default;
            hints.Flags = X11.USPosition | X11.USSize | X11.PWinGravity | X11.PMinSize;
            hints.X = x;
            hints.Y = y;
            hints.Width = width;
            hints.Height = height;
            hints.MinWidth = 1;
            hints.MinHeight = 1;
            hints.WinGravity = X11.StaticGravity;
            X11.XSetWMNormalHints(_xDisplay, handle, ref hints);
        }

        // The glyphs of the cursor font (X11/cursorfont.h) in the order of HostCursorShape.
        private static ReadOnlySpan<byte> CursorGlyphs => [68, 152, 150, 34, 114, 14, 12, 108, 116, 52, 24, 150, 92, 86, 60];

        public void SetCursor(HostCursor cursor)
        {
            IntPtr previous = Array.IndexOf(_fontCursors, _cursor) < 0 ? _cursor : IntPtr.Zero;
            _cursor = cursor == null ? CreateEmptyCursor() : cursor.Shape == HostCursorShape.Image ? CreateImageCursor(cursor) : GetFontCursor(cursor.Shape);
            foreach (IntPtr window in _windows.Keys)
                X11.XDefineCursor(_xDisplay, window, _cursor);
            foreach (IntPtr window in _topLevels.Keys)
                X11.XDefineCursor(_xDisplay, window, _cursor);

            if (previous != IntPtr.Zero)
                X11.XFreeCursor(_xDisplay, previous);
            X11.XFlush(_xDisplay);
        }

        private IntPtr GetFontCursor(HostCursorShape shape)
        {
            ref IntPtr cursor = ref _fontCursors[(int)shape];
            if (cursor == IntPtr.Zero)
                cursor = X11.XCreateFontCursor(_xDisplay, CursorGlyphs[(int)shape]);
            return cursor;
        }

        private unsafe IntPtr CreateEmptyCursor()
        {
            ulong bits = 0;
            IntPtr pixmap = X11.XCreateBitmapFromData(_xDisplay, X11.XRootWindow(_xDisplay, _screen), (IntPtr)(&bits), 8, 8);
            if (pixmap == IntPtr.Zero)
                return IntPtr.Zero;

            X11.XColor blank = default;
            IntPtr cursor = X11.XCreatePixmapCursor(_xDisplay, pixmap, pixmap, ref blank, ref blank, 0, 0);
            X11.XFreePixmap(_xDisplay, pixmap);
            return cursor;
        }

        // X11 has no cursor that inverts the screen, so such a pixel is black here.
        private unsafe IntPtr CreateImageCursor(HostCursor cursor)
        {
            try
            {
                IntPtr image = X11.XcursorImageCreate(cursor.Width, cursor.Height);
                if (image != IntPtr.Zero)
                {
                    X11.XcursorImage* data = (X11.XcursorImage*)image;
                    data->HotspotX = (uint)cursor.HotspotX;
                    data->HotspotY = (uint)cursor.HotspotY;
                    Span<uint> pixels = new((void*)data->Pixels, cursor.Pixels.Length);
                    for (int i = 0; i < pixels.Length; i++)
                        pixels[i] = cursor.Pixels[i] is > 0 and <= 0xFFFFFF ? 0xFF000000 : cursor.Pixels[i];

                    ShapeRows.Premultiply(pixels);
                    IntPtr created = X11.XcursorImageLoadCursor(_xDisplay, image);
                    X11.XcursorImageDestroy(image);
                    if (created != IntPtr.Zero)
                        return created;
                }
            }
            catch (Exception Error) when (Error is DllNotFoundException or EntryPointNotFoundException)
            {
            }

            return GetFontCursor(HostCursorShape.Arrow);
        }

        internal void ForgetTopLevel(IntPtr handle)
        {
            _topLevels.Remove(handle);
            _requestedActivations.Remove(handle);
        }

        private const uint PointerGrabEventMask = (uint)(X11.ButtonPressMask | X11.ButtonReleaseMask | X11.PointerMotionMask);

        // X11 confines a grab to a window, not a rectangle. An ungrab also ends the implicit grab of a held button,
        // so only the window that grabbed releases it.
        internal void ConfinePointer(IntPtr handle, bool confine)
        {
            if (confine)
            {
                if (X11.XGrabPointer(_xDisplay, handle, 0, PointerGrabEventMask, X11.GrabModeAsync, X11.GrabModeAsync, handle, IntPtr.Zero, IntPtr.Zero) == X11.GrabSuccess)
                    _pointerGrab = handle;
            }
            else
            {
                if (_pointerGrab != handle)
                    return;

                X11.XUngrabPointer(_xDisplay, IntPtr.Zero);
                _pointerGrab = IntPtr.Zero;
            }

            X11.XFlush(_xDisplay);
        }

        private void ReportWindowState(LinuxWindow window, IntPtr handle)
        {
            ReadNetWmState(handle, out bool Hidden, out bool Maximized);
            if (!window.OnStateChanged(Hidden, Maximized))
                return;

            if (Hidden)
                HostEventQueue.Enqueue(WM_SIZE, SIZE_MINIMIZED, 0);
            else
                HostEventQueue.Enqueue(WM_SIZE, Maximized ? SIZE_MAXIMIZED : SIZE_RESTORED, HostEventQueue.MakeLParam(window.Width, window.Height));

            HostEventQueue.MarkRepaint();
        }

        private void ReadNetWmState(IntPtr handle, out bool Hidden, out bool Maximized)
        {
            Hidden = false;
            Maximized = false;

            if (_netWmState == IntPtr.Zero)
                return;

            if (X11.XGetWindowProperty(_xDisplay, handle, _netWmState, 0, NetWmStateAtomLimit, 0, IntPtr.Zero, out _, out int Format, out ulong Count, out _, out IntPtr Data) != 0)
                return;

            if (Data == IntPtr.Zero)
                return;

            // A format of 32 means an array of long, not of int32, on LP64.
            if (Format == 32)
            {
                bool Vertical = false;
                bool Horizontal = false;

                for (ulong i = 0; i < Count; i++)
                {
                    IntPtr Atom = Marshal.ReadIntPtr(Data, (int)(i * (ulong)IntPtr.Size));
                    if (Atom == _netWmStateHidden)
                        Hidden = true;
                    else if (Atom == _netWmStateMaximizedVert)
                        Vertical = true;
                    else if (Atom == _netWmStateMaximizedHorz)
                        Horizontal = true;
                }

                Maximized = Vertical && Horizontal;
            }

            X11.XFree(Data);
        }

        private static uint StateToMouseKeys(uint state)
        {
            uint keys = 0;
            if ((state & X11.Button1Mask) != 0)
                keys |= MK_LBUTTON;
            if ((state & X11.Button2Mask) != 0)
                keys |= MK_MBUTTON;
            if ((state & X11.Button3Mask) != 0)
                keys |= MK_RBUTTON;
            if ((state & X11.ShiftMask) != 0)
                keys |= MK_SHIFT;
            if ((state & X11.ControlMask) != 0)
                keys |= MK_CONTROL;

            return keys;
        }

        private static ulong BuildKeyLParam(uint scanCode, bool down, bool altHeld)
        {
            ulong lParam = 1;
            lParam |= (ulong)(scanCode & 0xFF) << 16;

            if ((scanCode & 0xFF00) == Win32kHelper.ExtendedScanCodePrefix)
                lParam |= 1UL << 24;

            if (altHeld)
                lParam |= 1UL << 29;

            if (!down)
                lParam |= (1UL << 30) | (1UL << 31);

            return lParam;
        }

        private IntPtr LookupKeysym(byte keycode)
        {
            return X11.XkbKeycodeToKeysym(_xDisplay, keycode, 0, 0);
        }

        private static uint KeysymToVirtualKey(IntPtr keysymPtr)
        {
            ulong keysym = (ulong)keysymPtr.ToInt64();

            if (keysym >= 'a' && keysym <= 'z')
                return (uint)(keysym - 'a' + 0x41);

            if (keysym >= 'A' && keysym <= 'Z')
                return (uint)keysym;

            if (keysym >= '0' && keysym <= '9')
                return (uint)keysym;

            if (keysym >= 0xFFB0 && keysym <= 0xFFB9) // XK_KP_0 .. XK_KP_9
                return (uint)(keysym - 0xFFB0 + 0x60);

            if (keysym >= 0xFFBE && keysym <= 0xFFD5) // XK_F1 .. XK_F24
                return (uint)(keysym - 0xFFBE + 0x70);

            switch (keysym)
            {
                case 0x0020: return 0x20; // XK_space
                case 0xFF08: return 0x08; // XK_BackSpace
                case 0xFF09: return 0x09; // XK_Tab
                case 0xFF0D: return 0x0D; // XK_Return
                case 0xFF8D: return 0x0D; // XK_KP_Enter
                case 0xFF13: return 0x13; // XK_Pause
                case 0xFF14: return 0x91; // XK_Scroll_Lock
                case 0xFF1B: return 0x1B; // XK_Escape
                case 0xFF50: return 0x24; // XK_Home
                case 0xFF51: return 0x25; // XK_Left
                case 0xFF52: return 0x26; // XK_Up
                case 0xFF53: return 0x27; // XK_Right
                case 0xFF54: return 0x28; // XK_Down
                case 0xFF55: return 0x21; // XK_Prior
                case 0xFF56: return 0x22; // XK_Next
                case 0xFF57: return 0x23; // XK_End
                case 0xFF61: return 0x2C; // XK_Print
                case 0xFF63: return 0x2D; // XK_Insert
                case 0xFF67: return 0x5D; // XK_Menu
                case 0xFF7F: return 0x90; // XK_Num_Lock
                case 0xFFAA: return 0x6A; // XK_KP_Multiply
                case 0xFFAB: return 0x6B; // XK_KP_Add
                case 0xFFAC: return 0x6C; // XK_KP_Separator
                case 0xFFAD: return 0x6D; // XK_KP_Subtract
                case 0xFFAE: return 0x6E; // XK_KP_Decimal
                case 0xFFAF: return 0x6F; // XK_KP_Divide
                case 0xFFE1: return 0xA0; // XK_Shift_L
                case 0xFFE2: return 0xA1; // XK_Shift_R
                case 0xFFE3: return 0xA2; // XK_Control_L
                case 0xFFE4: return 0xA3; // XK_Control_R
                case 0xFFE5: return 0x14; // XK_Caps_Lock
                case 0xFFE9: return 0xA4; // XK_Alt_L
                case 0xFFEA: return 0xA5; // XK_Alt_R
                case 0xFE03: return 0xA5; // XK_ISO_Level3_Shift
                case 0xFFEB: return 0x5B; // XK_Super_L
                case 0xFFEC: return 0x5C; // XK_Super_R
                case 0xFFFF: return 0x2E; // XK_Delete
                case 0x003B: return 0xBA; // XK_semicolon
                case 0x003D: return 0xBB; // XK_equal
                case 0x002C: return 0xBC; // XK_comma
                case 0x002D: return 0xBD; // XK_minus
                case 0x002E: return 0xBE; // XK_period
                case 0x002F: return 0xBF; // XK_slash
                case 0x0060: return 0xC0; // XK_grave
                case 0x005B: return 0xDB; // XK_bracketleft
                case 0x005C: return 0xDC; // XK_backslash
                case 0x005D: return 0xDD; // XK_bracketright
                case 0x0027: return 0xDE; // XK_apostrophe
                default: return 0;
            }
        }

        private byte VirtualKeyToKeycode(uint virtualKey)
        {
            if (virtualKey > byte.MaxValue)
                return 0;

            byte[]? map = _virtualKeyToKeycode;
            if (map == null)
            {
                map = new byte[256];
                for (int keycode = byte.MaxValue; keycode >= 8; keycode--)
                {
                    uint mapped = KeysymToVirtualKey(LookupKeysym((byte)keycode));
                    if (mapped != 0 && mapped <= byte.MaxValue)
                        map[mapped] = (byte)keycode;
                }

                _virtualKeyToKeycode = map;
            }

            return map[virtualKey];
        }

        public unsafe int TranslateKey(uint virtualKey, uint scanCode, ReadOnlySpan<byte> keyState, Span<char> output)
        {
            if (_xDisplay == IntPtr.Zero)
                return 0;

            byte keycode = VirtualKeyToKeycode(virtualKey);
            if (keycode == 0)
                return 0;

            X11.XEvent synthetic = default;
            ref X11.XKeyEvent key = ref Unsafe.As<X11.XEvent, X11.XKeyEvent>(ref synthetic);
            key.Type = X11.KeyPress;
            key.Display = _xDisplay;
            key.State = ModifierStateFromKeys(keyState);
            key.Keycode = keycode;

            foreach (KeyValuePair<IntPtr, LinuxWindow> entry in _windows)
            {
                key.Window = entry.Key;
                break;
            }

            byte* buffer = stackalloc byte[8];
            int written = Math.Min(X11.XLookupString(&synthetic, buffer, 8, out _, IntPtr.Zero), output.Length);
            for (int i = 0; i < written; i++)
                output[i] = (char)buffer[i];

            return Math.Max(written, 0);
        }

        private static uint ModifierStateFromKeys(ReadOnlySpan<byte> keyState)
        {
            uint state = 0;
            if (IsKeyDown(keyState, Win32kHelper.VkShift) || IsKeyDown(keyState, Win32kHelper.VkLShift) || IsKeyDown(keyState, Win32kHelper.VkRShift))
                state |= X11.ShiftMask;
            if ((keyState[Win32kHelper.VkCapital] & Win32kHelper.KeyStateToggled) != 0)
                state |= X11.LockMask;
            if (IsKeyDown(keyState, Win32kHelper.VkControl) || IsKeyDown(keyState, Win32kHelper.VkLControl) || IsKeyDown(keyState, Win32kHelper.VkRControl))
                state |= X11.ControlMask;
            if (IsKeyDown(keyState, Win32kHelper.VkLMenu) || (IsKeyDown(keyState, Win32kHelper.VkMenu) && !IsKeyDown(keyState, Win32kHelper.VkRMenu)))
                state |= X11.Mod1Mask;

            // Windows reports AltGr as Right Alt.
            if (IsKeyDown(keyState, Win32kHelper.VkRMenu))
                state |= X11.Mod5Mask;

            return state;
        }

        private static bool IsKeyDown(ReadOnlySpan<byte> keyState, byte virtualKey) => (keyState[virtualKey] & Win32kHelper.KeyStateDown) != 0;

        public void Dispose()
        {
            if (_disposed)
                return;

            _disposed = true;

            foreach (KeyValuePair<IntPtr, LinuxWindow> entry in _windows)
            {
                if (_windows.TryRemove(entry.Key, out LinuxWindow? window))
                    window.Dispose();
            }

            foreach (LinuxTopLevel topLevel in new List<LinuxTopLevel>(_topLevels.Values))
                topLevel.Dispose();

            if (_xDisplay != IntPtr.Zero)
            {
                if (_fontStruct != IntPtr.Zero)
                {
                    X11.XFreeFont(_xDisplay, _fontStruct);
                    _fontStruct = IntPtr.Zero;
                }

                if (_gc != IntPtr.Zero)
                {
                    X11.XFreeGC(_xDisplay, _gc);
                    _gc = IntPtr.Zero;
                    _gcClip = null;
                }

                if (_storeGc != IntPtr.Zero)
                {
                    X11.XFreeGC(_xDisplay, _storeGc);
                    _storeGc = IntPtr.Zero;
                }

                while (_fontPool.TryTakeUnused(out IntPtr unused))
                    X11.XFreeFont(_xDisplay, unused);

                _textMasks.Clear();
                ReleaseRasterSurface();
                _pixelCache.Clear();
                X11.XCloseDisplay(_xDisplay);
                _xDisplay = IntPtr.Zero;
            }

            if (_wlDisplay != IntPtr.Zero)
            {
                Wayland.wl_display_disconnect(_wlDisplay);
                _wlDisplay = IntPtr.Zero;
            }
        }

        private IntPtr CreateX11Window(WindowOptions options)
        {
            IntPtr rootWindow = X11.XRootWindow(_xDisplay, _screen);

            int width = Math.Max(options.Width, 1);
            int height = Math.Max(options.Height, 1);

            if (options.Center)
            {
                int screenWidth = X11.XDisplayWidth(_xDisplay, _screen);
                int screenHeight = X11.XDisplayHeight(_xDisplay, _screen);
                options = options with
                {
                    X = Math.Max((screenWidth - width) / 2, 0),
                    Y = Math.Max((screenHeight - height) / 2, 0),
                };
            }

            // Win32 window classes default to a COLOR_WINDOW background; matching it here keeps the
            // black-pen GDI primitives the guest draws from landing on a black surface.
            IntPtr window = X11.XCreateSimpleWindow(
                _xDisplay,
                rootWindow,
                options.X,
                options.Y,
                (uint)width,
                (uint)height,
                0,
                _blackPixel,
                _whitePixel);

            X11.XSelectInput(_xDisplay, window, WindowEventMask);
            SetDeleteProtocol(window);

            SetTitle(window, options.Title ?? string.Empty);
            SetClassHint(window, options.AppId, options.Title);

            if (options.Visible)
                X11.XMapWindow(_xDisplay, window);

            X11.XFlush(_xDisplay);
            return window;
        }

        private void SetDeleteProtocol(IntPtr window)
        {
            _deleteProtocol ??= new[] { _wmDeleteWindow };
            X11.XSetWMProtocols(_xDisplay, window, _deleteProtocol, _deleteProtocol.Length);
        }

        internal void SetTitle(IntPtr window, string title)
        {
            X11.XStoreName(_xDisplay, window, title);

            byte[] utf8 = Encoding.UTF8.GetBytes(title);
            unsafe
            {
                fixed (byte* data = utf8)
                    X11.XChangeProperty(_xDisplay, window, _netWmName, _utf8String, 8, X11.PropModeReplace, (IntPtr)data, utf8.Length);
            }
        }

        private void SetClassHint(IntPtr window, string? appId, string? title)
        {
            string instance = string.IsNullOrWhiteSpace(appId) ? "brovan" : appId;
            string className = string.IsNullOrWhiteSpace(title) ? instance : title;

            byte[] value = Encoding.UTF8.GetBytes($"{instance}\0{className}\0");
            unsafe
            {
                fixed (byte* data = value)
                    X11.XChangeProperty(_xDisplay, window, (IntPtr)X11.XA_WM_CLASS, (IntPtr)X11.XA_STRING, 8, X11.PropModeReplace, (IntPtr)data, value.Length);
            }
        }

        internal void ApplyDecorations(IntPtr window, bool decorated)
        {
            if (_motifWmHints == IntPtr.Zero)
                return;

            Span<nint> hints = stackalloc nint[5];
            hints.Clear();
            hints[0] = 2;
            hints[2] = decorated ? 1 : 0;

            unsafe
            {
                fixed (nint* data = hints)
                    X11.XChangeProperty(_xDisplay, window, _motifWmHints, _motifWmHints, 32, X11.PropModeReplace, (IntPtr)data, 5);
            }
        }

        internal void ApplySizeHints(IntPtr window, bool resizable, int width, int height)
        {
            X11.XSizeHints hints = default;

            if (resizable)
            {
                hints.Flags = X11.PMinSize;
                hints.MinWidth = 1;
                hints.MinHeight = 1;
            }
            else
            {
                hints.Flags = X11.PMinSize | X11.PMaxSize;
                hints.MinWidth = width;
                hints.MinHeight = height;
                hints.MaxWidth = width;
                hints.MaxHeight = height;
            }

            X11.XSetWMNormalHints(_xDisplay, window, ref hints);
        }

        internal void ApplyState(IntPtr window, WindowState state)
        {
            switch (state)
            {
                case WindowState.Minimized:
                    X11.XIconifyWindow(_xDisplay, window, _screen);
                    break;

                case WindowState.Maximized:
                    SendWmState(window, false, _netWmStateFullscreen, IntPtr.Zero);
                    SendWmState(window, true, _netWmStateMaximizedVert, _netWmStateMaximizedHorz);
                    break;

                case WindowState.Fullscreen:
                    SendWmState(window, true, _netWmStateFullscreen, IntPtr.Zero);
                    break;

                default:
                    SendWmState(window, false, _netWmStateFullscreen, IntPtr.Zero);
                    SendWmState(window, false, _netWmStateMaximizedVert, _netWmStateMaximizedHorz);
                    X11.XMapWindow(_xDisplay, window);
                    break;
            }

            X11.XFlush(_xDisplay);
        }

        private void SendWmState(IntPtr window, bool add, IntPtr firstProperty, IntPtr secondProperty)
        {
            if (_netWmState == IntPtr.Zero || firstProperty == IntPtr.Zero)
                return;

            SendRootClientMessage(window, _netWmState, add ? 1 : 0, firstProperty, secondProperty);
        }

        private void SendRootClientMessage(IntPtr window, IntPtr messageType, IntPtr data0, IntPtr data1, IntPtr data2, IntPtr data3 = default, IntPtr data4 = default)
        {
            X11.XEvent nativeEvent = default;
            ref X11.XClientMessageEvent client = ref Unsafe.As<X11.XEvent, X11.XClientMessageEvent>(ref nativeEvent);
            client.Type = X11.ClientMessage;
            client.Window = window;
            client.MessageType = messageType;
            client.Format = 32;
            client.Data0 = data0;
            client.Data1 = data1;
            client.Data2 = data2;
            client.Data3 = data3;
            client.Data4 = data4;

            X11.XSendEvent(_xDisplay, X11.XRootWindow(_xDisplay, _screen), 0,
                X11.SubstructureNotifyMask | X11.SubstructureRedirectMask, ref nativeEvent);
        }

        // EWMH numbers the directions clockwise from the top left corner, then the move.
        private static ReadOnlySpan<byte> MoveResizeOfSizeEdge => [0, 7, 3, 1, 0, 2, 5, 6, 4];
        private const int MoveResizeMove = 8;

        // The window manager takes the pointer and its release from here on, so the button grab of the press ends first.
        internal void BeginFrameDrag(IntPtr window, uint command)
        {
            const uint ScSize = 0xF000;
            int Edge = (int)(command & 0xF);
            bool Sizes = (command & 0xFFF0) == ScSize;
            if (_netWmMoveResize == IntPtr.Zero || (Sizes && Edge >= MoveResizeOfSizeEdge.Length)
                || X11.XQueryPointer(_xDisplay, window, out _, out _, out int RootX, out int RootY, out int X, out int Y, out uint Mask) == 0 || (Mask & X11.Button1Mask) == 0)
                return;

            X11.XUngrabPointer(_xDisplay, IntPtr.Zero);
            SendRootClientMessage(window, _netWmMoveResize, RootX, RootY, Sizes ? MoveResizeOfSizeEdge[Edge] : MoveResizeMove, 1, 1);
            X11.XFlush(_xDisplay);
            if (_topLevels.TryGetValue(window, out LinuxTopLevel? topLevel) && topLevel != null)
                HostEventQueue.EnqueuePointer(WM_LBUTTONUP, 0, HostEventQueue.MakeLParam(X, Y), topLevel.Guest, RootX - X, RootY - Y);
        }

        internal bool DestroyWindow(IntPtr handle)
        {
            if (_xDisplay == IntPtr.Zero || handle == IntPtr.Zero)
                return false;

            if (!_windows.TryRemove(handle, out _))
                return false;

            X11.XDestroyWindow(_xDisplay, handle);
            X11.XFlush(_xDisplay);
            return true;
        }

        public bool TryGetWindow(IntPtr handle, out LinuxWindow? window)
        {
            return _windows.TryGetValue(handle, out window);
        }

        // A host window with a backing store draws into its pixmap.
        private IntPtr ResolveDrawable(IntPtr windowHandle)
        {
            return _topLevels.TryGetValue(windowHandle, out LinuxTopLevel? topLevel) && topLevel != null
                ? topLevel.Drawable
                : windowHandle;
        }

        // X11: a new subwindow lands above its siblings.
        private unsafe void PutOverlay(IntPtr window, int x, int y, ReadOnlySpan<uint> pixels, int width, int height)
        {
            IntPtr visual = X11.XDefaultVisual(_xDisplay, _screen);
            IntPtr gc = EnsureStoreGraphicsContext();
            if (visual == IntPtr.Zero || gc == IntPtr.Zero)
                return;

            X11.XMoveResizeWindow(_xDisplay, window, x, y, (uint)width, (uint)height);
            X11.XRaiseWindow(_xDisplay, window);

            fixed (uint* data = pixels)
            {
                IntPtr image = X11.XCreateImage(_xDisplay, visual, (uint)X11.XDefaultDepth(_xDisplay, _screen), X11.ZPixmap, 0, data,
                    (uint)width, (uint)height, 32, 0);
                if (image == IntPtr.Zero)
                    return;

                X11.XPutImage(_xDisplay, window, gc, image, 0, 0, 0, 0, (uint)width, (uint)height);
                ((X11.XImage*)image)->Data = IntPtr.Zero;
                DestroyImage(image);
            }

            X11.XFlush(_xDisplay);
        }

        // No clip and no GraphicsExpose. Copies between a store pixmap and its window, and fills a new pixmap.
        private IntPtr EnsureStoreGraphicsContext()
        {
            if (_storeGc != IntPtr.Zero)
                return _storeGc;

            _storeGc = X11.XCreateGC(_xDisplay, X11.XRootWindow(_xDisplay, _screen), 0, IntPtr.Zero);
            if (_storeGc != IntPtr.Zero)
                X11.XSetGraphicsExposures(_xDisplay, _storeGc, 0);

            return _storeGc;
        }

        // X11: a drawable side is at most 32767.
        private const int MaxStoreExtent = short.MaxValue;

        // Xlib reports a failed XCreatePixmap only to its error handler.
        internal IntPtr TryResizeStore(IntPtr store, int oldWidth, int oldHeight, int width, int height)
        {
            IntPtr gc = EnsureStoreGraphicsContext();
            if (gc == IntPtr.Zero || width > MaxStoreExtent || height > MaxStoreExtent)
                return IntPtr.Zero;

            uint depth = (uint)X11.XDefaultDepth(_xDisplay, _screen);
            IntPtr created = X11.XCreatePixmap(_xDisplay, X11.XRootWindow(_xDisplay, _screen), (uint)width, (uint)height, depth);
            if (created == IntPtr.Zero || X11.XGetGeometry(_xDisplay, created, out _, out _, out _, out _, out _, out _, out _) == 0)
                return IntPtr.Zero;

            X11.XSetForeground(_xDisplay, gc, _whitePixel);
            X11.XFillRectangle(_xDisplay, created, gc, 0, 0, (uint)width, (uint)height);
            if (store != IntPtr.Zero)
            {
                X11.XCopyArea(_xDisplay, store, created, gc, 0, 0, (uint)Math.Min(oldWidth, width), (uint)Math.Min(oldHeight, height), 0, 0);
                X11.XFreePixmap(_xDisplay, store);
            }

            return created;
        }

        internal void FreeStore(IntPtr store)
        {
            if (store != IntPtr.Zero && _xDisplay != IntPtr.Zero)
                X11.XFreePixmap(_xDisplay, store);
        }

        // The protocol has 16 bits for each.
        private static int SurfacePlace(int value) => Math.Clamp(value, short.MinValue, short.MaxValue);

        private static uint SurfaceSize(int value) => (uint)Math.Clamp(value, 1, short.MaxValue);

        // Created with no input selected, so its events go to the parent.
        private IntPtr CreateSurfaceWindow(IntPtr parent, int x, int y, int width, int height, bool shown)
        {
            if (_xDisplay == IntPtr.Zero || parent == IntPtr.Zero)
                return IntPtr.Zero;

            IntPtr window = X11.XCreateSimpleWindow(_xDisplay, parent, SurfacePlace(x), SurfacePlace(y), SurfaceSize(width), SurfaceSize(height), 0,
                _blackPixel, _blackPixel);
            if (window == IntPtr.Zero)
                return IntPtr.Zero;

            X11.XSetWindowBackgroundPixmap(_xDisplay, window, IntPtr.Zero);
            if (shown)
                X11.XMapWindow(_xDisplay, window);

            // The swapchain names the window on another connection.
            X11.XFlush(_xDisplay);
            return window;
        }

        // With no background the server does not clear an exposed area before the store fills it.
        internal void SetStoreBackground(IntPtr window, bool stored)
        {
            if (_xDisplay == IntPtr.Zero || window == IntPtr.Zero)
                return;

            if (stored)
                X11.XSetWindowBackgroundPixmap(_xDisplay, window, IntPtr.Zero);
            else
                X11.XSetWindowBackground(_xDisplay, window, _whitePixel);
        }

        // Use in place through the owner's field.
        private struct XStore
        {
            public IntPtr Pixmap { get; private set; }

            private int _width;
            private int _height;

            public bool TryResize(LinuxWinManager manager, IntPtr window, int width, int height)
            {
                IntPtr resized = manager.TryResizeStore(Pixmap, _width, _height, width, height);
                if (resized == IntPtr.Zero)
                    return false;

                if (Pixmap == IntPtr.Zero)
                    manager.SetStoreBackground(window, true);

                Pixmap = resized;
                _width = width;
                _height = height;
                return true;
            }

            public void Release(LinuxWinManager manager, IntPtr window)
            {
                if (Pixmap == IntPtr.Zero)
                    return;

                manager.FreeStore(Pixmap);
                manager.SetStoreBackground(window, false);
                this = default;
            }

            public readonly void CopyTo(LinuxWinManager manager, IntPtr window, in GdiClipRect rect, int width, int height)
            {
                if (GuestDisplay.Scaled)
                    manager.StretchStore(Pixmap, _width, _height, window, width, height, rect);
                else
                    manager.CopyStore(Pixmap, window, rect);
            }
        }

        private unsafe void StretchStore(IntPtr store, int storeWidth, int storeHeight, IntPtr window, int width, int height, in GdiClipRect rect)
        {
            if (store == IntPtr.Zero || storeWidth <= 0 || storeHeight <= 0)
                return;

            GdiClipRect part = GuestDisplay.ReachedPart(rect, storeWidth, storeHeight, width, height);
            IntPtr format = X11.XRenderFindVisualFormat(_xDisplay, X11.XDefaultVisual(_xDisplay, _screen));
            if (format == IntPtr.Zero || part.Right <= part.Left || part.Bottom <= part.Top)
                return;

            const int One = 0x10000;
            int* matrix = stackalloc int[9] { (int)((long)storeWidth * One / width), 0, 0, 0, (int)((long)storeHeight * One / height), 0, 0, 0, One };
            byte* attributes = stackalloc byte[256];
            new Span<byte>(attributes, 256).Clear();
            *(int*)attributes = X11.RenderRepeatPad;

            nuint source = X11.XRenderCreatePicture(_xDisplay, store, format, X11.RenderRepeat, attributes);
            nuint destination = X11.XRenderCreatePicture(_xDisplay, window, format, 0, null);
            X11.XRenderSetPictureTransform(_xDisplay, source, matrix);
            X11.XRenderSetPictureFilter(_xDisplay, source, "bilinear", IntPtr.Zero, 0);
            X11.XRenderComposite(_xDisplay, X11.RenderSource, source, 0, destination, part.Left, part.Top, 0, 0, part.Left, part.Top,
                (uint)(part.Right - part.Left), (uint)(part.Bottom - part.Top));
            X11.XRenderFreePicture(_xDisplay, source);
            X11.XRenderFreePicture(_xDisplay, destination);
        }

        internal void CopyStore(IntPtr store, IntPtr window, in GdiClipRect rect)
        {
            IntPtr gc = EnsureStoreGraphicsContext();
            if (gc == IntPtr.Zero || store == IntPtr.Zero || rect.Right <= rect.Left || rect.Bottom <= rect.Top)
                return;

            X11.XCopyArea(_xDisplay, store, window, gc, rect.Left, rect.Top, (uint)(rect.Right - rect.Left), (uint)(rect.Bottom - rect.Top),
                rect.Left, rect.Top);
        }

        private IntPtr EnsureGraphicsContext(IntPtr drawable)
        {
            if (_gc != IntPtr.Zero)
                return _gc;

            _gc = X11.XCreateGC(_xDisplay, drawable, 0, IntPtr.Zero);
            _gcClip = null;
            _gcExposures = true;
            if (_gc == IntPtr.Zero)
                return _gc;

            if (_fontStruct != IntPtr.Zero)
                X11.XSetFont(_xDisplay, _gc, ReadFont().Fid);

            _gcStateKnown = false;
            SetGraphicsFunction(_gc, X11.GXcopy);
            SetGraphicsLineWidth(_gc, 1);
            SetGraphicsForeground(_gc, _blackPixel);
            _gcStateKnown = true;
            return _gc;
        }

        private unsafe void ApplyClip(IntPtr gc, GdiClipRect[] clip)
        {
            if (ReferenceEquals(clip, _gcClip))
                return;

            _gcClip = clip;
            if (clip == null)
            {
                X11.XSetClipMask(_xDisplay, gc, IntPtr.Zero);
                return;
            }

            int count = clip.Length;
            X11.XRectangle[] rented = count > StackClipLimit ? ArrayPool<X11.XRectangle>.Shared.Rent(count) : null;
            Span<X11.XRectangle> rectangles = rented != null ? rented.AsSpan(0, count) : stackalloc X11.XRectangle[count];

            try
            {
                // XRectangle holds 16 bit coordinates.
                for (int i = 0; i < count; i++)
                {
                    int left = Math.Clamp(clip[i].Left, short.MinValue, short.MaxValue);
                    int top = Math.Clamp(clip[i].Top, short.MinValue, short.MaxValue);
                    int right = Math.Clamp(clip[i].Right, short.MinValue, short.MaxValue);
                    int bottom = Math.Clamp(clip[i].Bottom, short.MinValue, short.MaxValue);
                    rectangles[i] = new X11.XRectangle
                    {
                        X = (short)left,
                        Y = (short)top,
                        Width = (ushort)Math.Max(right - left, 0),
                        Height = (ushort)Math.Max(bottom - top, 0),
                    };
                }

                fixed (X11.XRectangle* first = rectangles)
                    X11.XSetClipRectangles(_xDisplay, gc, 0, 0, first, count, 0);
            }
            finally
            {
                if (rented != null)
                    ArrayPool<X11.XRectangle>.Shared.Return(rented);
            }
        }

        private void SetGraphicsExposures(IntPtr gc, bool exposures)
        {
            if (_gcExposures == exposures)
                return;

            X11.XSetGraphicsExposures(_xDisplay, gc, exposures ? 1 : 0);
            _gcExposures = exposures;
        }

        private void SetGraphicsFunction(IntPtr gc, int function)
        {
            if (_gcStateKnown && _gcFunction == function)
                return;

            X11.XSetFunction(_xDisplay, gc, function);
            _gcFunction = function;
        }

        private void SetGraphicsLineWidth(IntPtr gc, uint lineWidth)
        {
            if (_gcStateKnown && _gcLineWidth == lineWidth)
                return;

            X11.XSetLineAttributes(_xDisplay, gc, lineWidth, X11.LineSolid, X11.CapButt, X11.JoinMiter);
            _gcLineWidth = lineWidth;
        }

        private void SetGraphicsForeground(IntPtr gc, nuint pixel)
        {
            if (_gcStateKnown && _gcForeground == pixel)
                return;

            X11.XSetForeground(_xDisplay, gc, pixel);
            _gcForeground = pixel;
        }

        private X11.XFontStruct ReadFont() => ReadFont(_fontStruct);

        private static X11.XFontStruct ReadFont(IntPtr fontStruct)
        {
            unsafe
            {
                return *(X11.XFontStruct*)fontStruct;
            }
        }

        private nuint ResolvePixel(uint colorRef)
        {
            if (_pixelCache.TryGetValue(colorRef, out nuint cached))
                return cached;

            X11.XColor color = default;
            color.Red = (ushort)((colorRef & 0xFF) * 257);
            color.Green = (ushort)(((colorRef >> 8) & 0xFF) * 257);
            color.Blue = (ushort)(((colorRef >> 16) & 0xFF) * 257);
            color.Flags = 0x01 | 0x02 | 0x04;

            nuint pixel = X11.XAllocColor(_xDisplay, _colormap, ref color) != 0 ? color.Pixel : _blackPixel;
            _pixelCache[colorRef] = pixel;
            return pixel;
        }

        /// <summary>
        /// Leaves the request in Xlib's output buffer. The GUI loop pumps events after every batch it drains and
        /// flushes before it parks, so a per-primitive flush only costs one socket write per primitive.
        /// </summary>
        public void ExecuteGdiPrimitive(IntPtr windowHandle, GdiPrimitive primitive)
        {
            if (_xDisplay == IntPtr.Zero || windowHandle == IntPtr.Zero)
                return;

            IntPtr drawable = ResolveDrawable(windowHandle);
            IntPtr gc = EnsureGraphicsContext(drawable);
            if (gc == IntPtr.Zero)
                return;

            ApplyClip(gc, primitive.Clip);
            SetGraphicsFunction(gc, X11.GXcopy);
            SetGraphicsLineWidth(gc, (uint)Math.Max(primitive.Pen.Width, 1));

            switch (primitive.Kind)
            {
                case GdiPrimitiveKind.Line:
                    SetGraphicsForeground(gc, ResolvePixel(primitive.Pen.ColorRef));
                    X11.XDrawLine(_xDisplay, drawable, gc, primitive.X1, primitive.Y1, primitive.X2, primitive.Y2);
                    break;

                case GdiPrimitiveKind.FillRect:
                    FillRect(drawable, gc, primitive);
                    break;

                case GdiPrimitiveKind.Rectangle:
                    FillAndOutline(drawable, gc, primitive, rounded: false);
                    break;

                case GdiPrimitiveKind.RoundRect:
                    FillAndOutline(drawable, gc, primitive, rounded: true);
                    break;

                case GdiPrimitiveKind.Ellipse:
                    {
                        Normalize(primitive, out int x, out int y, out uint width, out uint height);
                        if (primitive.HasBrush)
                        {
                            SetGraphicsForeground(gc, ResolvePixel(primitive.Brush.ColorRef));
                            X11.XFillArc(_xDisplay, drawable, gc, x, y, width, height, 0, 360 * 64);
                        }

                        if (primitive.HasPen)
                        {
                            SetGraphicsForeground(gc, ResolvePixel(primitive.Pen.ColorRef));
                            X11.XDrawArc(_xDisplay, drawable, gc, x, y, width, height, 0, 360 * 64);
                        }

                        break;
                    }

                case GdiPrimitiveKind.Polygon:
                case GdiPrimitiveKind.Polyline:
                    DrawPoly(drawable, gc, primitive);
                    break;

                case GdiPrimitiveKind.Blit:
                    DrawBlit(drawable, gc, primitive);
                    break;

                // A copy inside a store pixmap needs no GraphicsExpose, which would name the pixmap.
                case GdiPrimitiveKind.Copy:
                    if (primitive.X2 > primitive.X1 && primitive.Y2 > primitive.Y1)
                    {
                        SetGraphicsExposures(gc, drawable == windowHandle);
                        X11.XCopyArea(_xDisplay, drawable, drawable, gc, primitive.SourceX, primitive.SourceY,
                            (uint)(primitive.X2 - primitive.X1), (uint)(primitive.Y2 - primitive.Y1), primitive.X1, primitive.Y1);
                    }

                    break;
            }
        }

        public bool DrawsRows(in GdiPrimitive primitive) => !primitive.RowsRedFirst && !primitive.Blend;

        private unsafe void DrawBlit(IntPtr windowHandle, IntPtr gc, in GdiPrimitive primitive)
        {
            uint[] pixels = primitive.Pixels;
            IntPtr rows = primitive.Rows;
            int sourceWidth = primitive.SourceWidth;
            int sourceHeight = primitive.SourceHeight;
            if (sourceWidth <= 0 || sourceHeight <= 0)
                return;

            if (rows == IntPtr.Zero && (pixels == null || pixels.Length < sourceWidth * sourceHeight))
                return;

            int width = primitive.X2 - primitive.X1;
            int height = primitive.Y2 - primitive.Y1;
            if (width <= 0 || height <= 0)
                return;

            IntPtr visual = X11.XDefaultVisual(_xDisplay, _screen);
            uint depth = (uint)X11.XDefaultDepth(_xDisplay, _screen);
            if (visual == IntPtr.Zero)
                return;

            if (width == sourceWidth && height == sourceHeight && !primitive.Blend)
            {
                fixed (uint* own = pixels)
                {
                    IntPtr direct = X11.XCreateImage(_xDisplay, visual, depth, X11.ZPixmap, 0, rows != IntPtr.Zero ? (uint*)rows : own,
                        (uint)width, (uint)height, 32, primitive.RowPitch);
                    if (direct == IntPtr.Zero)
                        return;

                    SetGraphicsFunction(gc, X11.GXcopy);
                    X11.XPutImage(_xDisplay, windowHandle, gc, direct, 0, 0, primitive.X1, primitive.Y1, (uint)width, (uint)height);

                    // XDestroyImage frees Data.
                    ((X11.XImage*)direct)->Data = IntPtr.Zero;
                    DestroyImage(direct);
                }

                return;
            }

            // XPutImage does not scale. The box can be far larger than the window.
            if (X11.XGetGeometry(_xDisplay, windowHandle, out _, out _, out _, out uint windowWidth, out uint windowHeight, out _, out _) == 0)
                return;

            int left = (int)Math.Clamp(-(long)primitive.X1, 0, width);
            int top = (int)Math.Clamp(-(long)primitive.Y1, 0, height);
            int columns = (int)Math.Clamp((long)windowWidth - primitive.X1, 0, width) - left;
            int lines = (int)Math.Clamp((long)windowHeight - primitive.Y1, 0, height) - top;
            if (columns <= 0 || lines <= 0)
                return;

            uint* data = (uint*)NativeMemory.Alloc((nuint)((long)columns * lines * sizeof(uint)));

            bool pooled = (ulong)columns * sizeof(int) <= MemoryBudget.PooledIoBytes;
            int[] map = width == sourceWidth ? null : pooled ? ArrayPool<int>.Shared.Rent(columns) : new int[columns];
            try
            {
                if (map != null)
                    BlitRows.FillColumnMap(map.AsSpan(0, columns), left, width, sourceWidth);

                for (int row = 0; row < lines; row++)
                {
                    int sourceRow = BlitRows.SampleAt(top + row, height, sourceHeight);
                    ReadOnlySpan<uint> sourceLine = rows != IntPtr.Zero
                        ? BlitRows.RowAt(primitive, sourceRow)
                        : pixels.AsSpan(sourceRow * sourceWidth, sourceWidth);
                    Span<uint> target = new Span<uint>(data + (long)row * columns, columns);

                    if (map == null)
                        sourceLine.Slice(left, columns).CopyTo(target);
                    else
                        BlitRows.Gather(sourceLine, map.AsSpan(0, columns), target);
                }
            }
            finally
            {
                if (map != null && pooled)
                    ArrayPool<int>.Shared.Return(map);
            }

            if (primitive.Blend && !BlendWithWindow(windowHandle, primitive.BlendFunction, data, primitive.X1 + left, primitive.Y1 + top, columns, lines))
            {
                NativeMemory.Free(data);
                return;
            }

            IntPtr image = X11.XCreateImage(_xDisplay, visual, depth, X11.ZPixmap, 0, data,
                (uint)columns, (uint)lines, 32, 0);

            if (image == IntPtr.Zero)
            {
                NativeMemory.Free(data);
                return;
            }

            SetGraphicsFunction(gc, X11.GXcopy);
            X11.XPutImage(_xDisplay, windowHandle, gc, image, 0, 0, primitive.X1 + left, primitive.Y1 + top, (uint)columns, (uint)lines);
            DestroyImage(image);
        }

        // Reads back the part of the window under the pixels and composites them onto it.
        private unsafe bool BlendWithWindow(IntPtr windowHandle, uint function, uint* data, int x, int y, int width, int height)
        {
            IntPtr image = X11.XGetImage(_xDisplay, windowHandle, x, y, (uint)width, (uint)height, unchecked((nuint)~0UL), X11.ZPixmap);
            if (image == IntPtr.Zero)
                return false;

            X11.XImage view = *(X11.XImage*)image;
            bool read = view.Data != IntPtr.Zero && view.BitsPerPixel == 32 && view.BytesPerLine >= width * sizeof(uint);
            if (read)
            {
                for (int row = 0; row < height; row++)
                {
                    Span<uint> below = new Span<uint>((byte*)view.Data + (long)row * view.BytesPerLine, width);
                    Span<uint> line = new Span<uint>(data + (long)row * width, width);
                    BlitRows.CopyAsOpaque(below, below);
                    HostColor.BlendRow(function, line, below, line);
                }
            }

            DestroyImage(image);
            return read;
        }

        private unsafe void DrawPoly(IntPtr windowHandle, IntPtr gc, in GdiPrimitive primitive)
        {
            GdiPoint[] points = primitive.Points;
            if (points == null || points.Length == 0)
                return;

            bool polygon = primitive.Kind == GdiPrimitiveKind.Polygon;
            bool close = polygon && points.Length > 2 && (points[0].X != points[^1].X || points[0].Y != points[^1].Y);
            int count = points.Length + (close ? 1 : 0);

            X11.XPoint[] rented = count > StackPointLimit ? ArrayPool<X11.XPoint>.Shared.Rent(count) : null;
            Span<X11.XPoint> native = rented != null ? rented.AsSpan(0, count) : stackalloc X11.XPoint[count];

            for (int i = 0; i < points.Length; i++)
            {
                native[i].X = (short)points[i].X;
                native[i].Y = (short)points[i].Y;
            }

            if (close)
                native[count - 1] = native[0];

            fixed (X11.XPoint* buffer = native)
            {
                if (polygon && primitive.HasBrush)
                {
                    SetGraphicsForeground(gc, ResolvePixel(primitive.Brush.ColorRef));
                    X11.XFillPolygon(_xDisplay, windowHandle, gc, buffer, points.Length, X11.Complex, X11.CoordModeOrigin);
                }

                if (!polygon || primitive.HasPen)
                {
                    SetGraphicsForeground(gc, ResolvePixel(primitive.Pen.ColorRef));
                    X11.XDrawLines(_xDisplay, windowHandle, gc, buffer, count, X11.CoordModeOrigin);
                }
            }

            if (rented != null)
                ArrayPool<X11.XPoint>.Shared.Return(rented);
        }

        private void FillRect(IntPtr windowHandle, IntPtr gc, GdiPrimitive primitive)
        {
            Normalize(primitive, out int x, out int y, out uint width, out uint height);

            switch (primitive.Rop)
            {
                case BLACKNESS:
                    SetGraphicsForeground(gc, _blackPixel);
                    break;

                case WHITENESS:
                    SetGraphicsForeground(gc, _whitePixel);
                    break;

                case DSTINVERT:
                    SetGraphicsFunction(gc, X11.GXinvert);
                    break;

                case PATINVERT:
                    SetGraphicsFunction(gc, X11.GXxor);
                    SetGraphicsForeground(gc, ResolvePixel(primitive.Brush.ColorRef));
                    break;

                case PATCOPY:
                default:
                    SetGraphicsForeground(gc, ResolvePixel(primitive.Brush.ColorRef));
                    break;
            }

            X11.XFillRectangle(_xDisplay, windowHandle, gc, x, y, width, height);
        }

        private void FillAndOutline(IntPtr windowHandle, IntPtr gc, GdiPrimitive primitive, bool rounded)
        {
            Normalize(primitive, out int x, out int y, out uint width, out uint height);
            if (width == 0 || height == 0)
                return;

            uint arcWidth = rounded ? (uint)Math.Min(Math.Abs(primitive.RoundedWidth), (int)width) : 0;
            uint arcHeight = rounded ? (uint)Math.Min(Math.Abs(primitive.RoundedHeight), (int)height) : 0;
            bool useArcs = rounded && arcWidth > 1 && arcHeight > 1;

            if (primitive.HasBrush)
            {
                SetGraphicsForeground(gc, ResolvePixel(primitive.Brush.ColorRef));

                if (useArcs)
                    FillRoundRect(windowHandle, gc, x, y, width, height, arcWidth, arcHeight);
                else
                    X11.XFillRectangle(_xDisplay, windowHandle, gc, x, y, width, height);
            }

            if (!primitive.HasPen)
                return;

            SetGraphicsForeground(gc, ResolvePixel(primitive.Pen.ColorRef));

            // Win32 Rectangle excludes the right/bottom edge. XDrawRectangle draws an inclusive border.
            uint outlineWidth = width - 1;
            uint outlineHeight = height - 1;

            if (useArcs)
                OutlineRoundRect(windowHandle, gc, x, y, outlineWidth, outlineHeight, arcWidth, arcHeight);
            else
                X11.XDrawRectangle(_xDisplay, windowHandle, gc, x, y, outlineWidth, outlineHeight);
        }

        private void FillRoundRect(IntPtr windowHandle, IntPtr gc, int x, int y, uint width, uint height, uint arcWidth, uint arcHeight)
        {
            int halfArcWidth = (int)(arcWidth / 2);
            int halfArcHeight = (int)(arcHeight / 2);

            X11.XFillRectangle(_xDisplay, windowHandle, gc, x + halfArcWidth, y, width - arcWidth, height);
            X11.XFillRectangle(_xDisplay, windowHandle, gc, x, y + halfArcHeight, width, height - arcHeight);

            X11.XFillArc(_xDisplay, windowHandle, gc, x, y, arcWidth, arcHeight, 90 * 64, 90 * 64);
            X11.XFillArc(_xDisplay, windowHandle, gc, x + (int)(width - arcWidth), y, arcWidth, arcHeight, 0, 90 * 64);
            X11.XFillArc(_xDisplay, windowHandle, gc, x, y + (int)(height - arcHeight), arcWidth, arcHeight, 180 * 64, 90 * 64);
            X11.XFillArc(_xDisplay, windowHandle, gc, x + (int)(width - arcWidth), y + (int)(height - arcHeight), arcWidth, arcHeight, 270 * 64, 90 * 64);
        }

        private void OutlineRoundRect(IntPtr windowHandle, IntPtr gc, int x, int y, uint width, uint height, uint arcWidth, uint arcHeight)
        {
            int halfArcWidth = (int)(arcWidth / 2);
            int halfArcHeight = (int)(arcHeight / 2);
            int right = x + (int)width;
            int bottom = y + (int)height;

            X11.XDrawLine(_xDisplay, windowHandle, gc, x + halfArcWidth, y, right - halfArcWidth, y);
            X11.XDrawLine(_xDisplay, windowHandle, gc, x + halfArcWidth, bottom, right - halfArcWidth, bottom);
            X11.XDrawLine(_xDisplay, windowHandle, gc, x, y + halfArcHeight, x, bottom - halfArcHeight);
            X11.XDrawLine(_xDisplay, windowHandle, gc, right, y + halfArcHeight, right, bottom - halfArcHeight);

            X11.XDrawArc(_xDisplay, windowHandle, gc, x, y, arcWidth, arcHeight, 90 * 64, 90 * 64);
            X11.XDrawArc(_xDisplay, windowHandle, gc, right - (int)arcWidth, y, arcWidth, arcHeight, 0, 90 * 64);
            X11.XDrawArc(_xDisplay, windowHandle, gc, x, bottom - (int)arcHeight, arcWidth, arcHeight, 180 * 64, 90 * 64);
            X11.XDrawArc(_xDisplay, windowHandle, gc, right - (int)arcWidth, bottom - (int)arcHeight, arcWidth, arcHeight, 270 * 64, 90 * 64);
        }

        private static void Normalize(GdiPrimitive primitive, out int x, out int y, out uint width, out uint height)
        {
            x = Math.Min(primitive.X1, primitive.X2);
            y = Math.Min(primitive.Y1, primitive.Y2);
            width = (uint)Math.Abs(primitive.X2 - primitive.X1);
            height = (uint)Math.Abs(primitive.Y2 - primitive.Y1);
        }

        public void RenderText(IntPtr windowHandle, ulong hwnd, IntPtr font, string text, int x, int y, int rectLeft, int rectTop, int rectRight, int rectBottom, uint options,
            uint textColor, uint backColor, bool opaque, GdiClipRect[] clip)
        {
            if (_xDisplay == IntPtr.Zero || windowHandle == IntPtr.Zero)
                return;

            IntPtr drawable = ResolveDrawable(windowHandle);
            IntPtr gc = EnsureGraphicsContext(drawable);
            if (gc == IntPtr.Zero)
                return;

            ApplyClip(gc, clip);
            SetGraphicsFunction(gc, X11.GXcopy);
            if ((options & ITextMetricsSupport.EtoOpaque) != 0 && rectRight > rectLeft && rectBottom > rectTop)
            {
                SetGraphicsForeground(gc, ResolvePixel(backColor));
                X11.XFillRectangle(_xDisplay, drawable, gc, rectLeft, rectTop, (uint)(rectRight - rectLeft), (uint)(rectBottom - rectTop));
            }

            IntPtr fontStruct = string.IsNullOrEmpty(text) ? IntPtr.Zero : ResolveFont(font);
            if (fontStruct == IntPtr.Zero)
                return;

            X11.XFontStruct metrics = ReadFont(fontStruct);
            if (opaque)
            {
                SetGraphicsForeground(gc, ResolvePixel(backColor));
                X11.XFillRectangle(_xDisplay, drawable, gc, x, y, (uint)Math.Max(0, X11.XTextWidth(fontStruct, text, text.Length)),
                    (uint)Math.Max(0, metrics.Ascent + metrics.Descent));
            }

            SetGraphicsForeground(gc, ResolvePixel(textColor));
            X11.XSetFont(_xDisplay, gc, metrics.Fid);
            X11.XDrawString(_xDisplay, drawable, gc, x, y + metrics.Ascent, text, text.Length);
        }

        public unsafe bool RasterizeText(IntPtr font, string text, Span<uint> pixels, int width, int height,
            int x, int y, uint textColor, uint backColor, bool opaque, uint options)
        {
            int count = width * height;
            if (_xDisplay == IntPtr.Zero || width <= 0 || height <= 0 || pixels.Length < count)
                return false;

            IntPtr fontStruct = ResolveFont(font);
            if (fontStruct == IntPtr.Zero)
                return false;

            uint foreground = HostColor.FromColorRef(textColor);
            uint background = HostColor.FromColorRef(backColor);

            if (_textMasks.TryGet(fontStruct, text, width, height, x, y, out uint[] mask))
            {
                for (int row = 0; row < height; row++)
                    TextRows.Cover(mask.AsSpan(row * width, width), pixels.Slice(row * width, width), foreground, background, opaque);

                return true;
            }

            if (!EnsureRasterSurface(width, height, out IntPtr pixmap, out IntPtr gc))
                return false;

            X11.XFontStruct metrics = ReadFont(fontStruct);

            SetGraphicsFunction(gc, X11.GXcopy);
            X11.XSetForeground(_xDisplay, gc, 0);
            X11.XFillRectangle(_xDisplay, pixmap, gc, 0, 0, (uint)width, (uint)height);

            if (!string.IsNullOrEmpty(text))
            {
                X11.XSetForeground(_xDisplay, gc, _whitePixel);
                X11.XSetFont(_xDisplay, gc, metrics.Fid);
                X11.XDrawString(_xDisplay, pixmap, gc, x, y + metrics.Ascent, text, text.Length);
            }

            IntPtr image = X11.XGetImage(_xDisplay, pixmap, 0, 0, (uint)width, (uint)height, unchecked((nuint)~0UL), X11.ZPixmap);
            if (image == IntPtr.Zero)
                return false;

            X11.XImage view = *(X11.XImage*)image;
            if (view.Data == IntPtr.Zero || view.BytesPerLine <= 0)
            {
                DestroyImage(image);
                return false;
            }

            // The image is a coverage mask, not colour.
            int bytesPerPixel = Math.Max(1, view.BitsPerPixel / 8);
            mask = bytesPerPixel == sizeof(uint) && TextMaskCache.Fits(count, text.Length) ? new uint[count] : null;

            for (int row = 0; row < height; row++)
            {
                byte* line = (byte*)view.Data + (long)row * view.BytesPerLine;
                Span<uint> target = pixels.Slice(row * width, width);

                if (bytesPerPixel == sizeof(uint))
                {
                    ReadOnlySpan<uint> coverage = new ReadOnlySpan<uint>(line, width);
                    TextRows.Cover(coverage, target, foreground, background, opaque);
                    if (mask != null)
                        coverage.CopyTo(mask.AsSpan(row * width, width));

                    continue;
                }

                for (int column = 0; column < width; column++)
                {
                    uint sample = 0;
                    byte* sourcePixel = line + column * bytesPerPixel;
                    for (int b = 0; b < bytesPerPixel; b++)
                        sample |= (uint)sourcePixel[b] << (b * 8);

                    if (sample != 0)
                        target[column] = foreground;
                    else if (opaque)
                        target[column] = background;
                }
            }

            DestroyImage(image);
            if (mask != null)
                _textMasks.Add(fontStruct, text, width, height, x, y, mask);

            return true;
        }

        private unsafe void DestroyImage(IntPtr image)
        {
            delegate* unmanaged<IntPtr, int> destroy =
                *(delegate* unmanaged<IntPtr, int>*)((byte*)image + X11.XImageDestroyFunctionOffset);

            if (destroy != null)
                destroy(image);
        }

        private bool EnsureRasterSurface(int width, int height, out IntPtr pixmap, out IntPtr gc)
        {
            width = RoundRasterSide(width, 256);
            height = RoundRasterSide(height, 32);
            if (_rasterPixmap != IntPtr.Zero && _rasterWidth == width && _rasterHeight == height)
            {
                pixmap = _rasterPixmap;
                gc = _rasterGc;
                return true;
            }

            ReleaseRasterSurface();

            pixmap = IntPtr.Zero;
            gc = IntPtr.Zero;

            uint depth = (uint)X11.XDefaultDepth(_xDisplay, _screen);
            IntPtr created = X11.XCreatePixmap(_xDisplay, X11.XRootWindow(_xDisplay, _screen), (uint)width, (uint)height, depth);
            if (created == IntPtr.Zero)
                return false;

            IntPtr createdGc = X11.XCreateGC(_xDisplay, created, 0, IntPtr.Zero);
            if (createdGc == IntPtr.Zero)
            {
                X11.XFreePixmap(_xDisplay, created);
                return false;
            }

            _rasterPixmap = created;
            _rasterGc = createdGc;
            _rasterWidth = width;
            _rasterHeight = height;

            pixmap = created;
            gc = createdGc;
            return true;
        }

        // X.Org refuses a pixmap side over 32767.
        private static int RoundRasterSide(int side, int step)
        {
            return side > short.MaxValue - step ? side : (side + step - 1) & -step;
        }

        private void ReleaseRasterSurface()
        {
            if (_xDisplay == IntPtr.Zero)
                return;

            if (_rasterGc != IntPtr.Zero)
            {
                X11.XFreeGC(_xDisplay, _rasterGc);
                _rasterGc = IntPtr.Zero;
            }

            if (_rasterPixmap != IntPtr.Zero)
            {
                X11.XFreePixmap(_xDisplay, _rasterPixmap);
                _rasterPixmap = IntPtr.Zero;
            }

            _rasterWidth = 0;
            _rasterHeight = 0;
        }

        public bool MeasureText(IntPtr font, string text, out int width, out int height)
        {
            width = 0;
            height = 0;

            IntPtr fontStruct = ResolveFont(font);
            if (_xDisplay == IntPtr.Zero || fontStruct == IntPtr.Zero || text == null)
                return false;

            X11.XFontStruct metrics = ReadFont(fontStruct);
            width = text.Length == 0 ? 0 : X11.XTextWidth(fontStruct, text, text.Length);
            height = metrics.Ascent + metrics.Descent;
            return true;
        }

        // A LOGFONTW face name is not an X family name, so only the measurable fields translate.
        public IntPtr CreateFont(in FontDescription description)
        {
            if (_xDisplay == IntPtr.Zero)
                return IntPtr.Zero;

            int pixels = Math.Abs(description.Height);
            string weight = description.Weight >= 600 ? "bold" : "medium";
            string slant = description.Italic ? "i" : "r";
            string family = description.PitchAndFamily != 0 && (description.PitchAndFamily & 0x03) == 0x01
                ? "courier"
                : "helvetica";

            string pattern = pixels > 0
                ? $"-*-{family}-{weight}-{slant}-normal--{pixels}-*-*-*-*-*-iso10646-1"
                : $"-*-{family}-{weight}-{slant}-normal--*-*-*-*-*-*-iso10646-1";

            // Pooled under the first pattern, also when the fallback loaded.
            if (_fontPool.TryAcquire(pattern, out IntPtr pooled))
                return pooled;

            IntPtr loaded = X11.XLoadQueryFont(_xDisplay, pattern);
            if (loaded == IntPtr.Zero)
                loaded = X11.XLoadQueryFont(_xDisplay, $"-*-*-{weight}-{slant}-normal--{pixels}-*-*-*-*-*-*-*");

            if (loaded != IntPtr.Zero)
                _fontPool.Add(pattern, loaded);

            return loaded;
        }

        public void DeleteFont(IntPtr font)
        {
            if (_xDisplay == IntPtr.Zero || font == IntPtr.Zero || font == _fontStruct)
                return;

            IntPtr freed = _fontPool.Release(font);
            if (freed != IntPtr.Zero)
            {
                _textMasks.RemoveFont(freed);
                X11.XFreeFont(_xDisplay, freed);
            }
        }

        // An XLFD name carries the family in its second field, one name per size and style.
        public unsafe IReadOnlyList<FontFamilyData> EnumerateFontFamilies(string faceName, byte charSet)
        {
            const int MaxNames = 4096;
            List<FontFamilyData> faces = new List<FontFamilyData>();

            if (_xDisplay == IntPtr.Zero)
                return faces;

            IntPtr* names = X11.XListFonts(_xDisplay, "-*-*-*-*-*-*-*-*-*-*-*-*-*-*", MaxNames, out int count);
            if (names == null)
                return faces;

            HashSet<string> seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            for (int i = 0; i < count; i++)
            {
                string name = Marshal.PtrToStringUTF8(names[i]);
                if (string.IsNullOrEmpty(name) || name[0] != '-')
                    continue;

                int familyStart = name.IndexOf('-', 1) + 1;
                if (familyStart <= 0)
                    continue;

                int familyEnd = name.IndexOf('-', familyStart);
                if (familyEnd <= familyStart)
                    continue;

                string family = name.Substring(familyStart, familyEnd - familyStart);
                if (family.Length == 0 || family == "*" || !seen.Add(family))
                    continue;

                if (!string.IsNullOrEmpty(faceName) && !family.Equals(faceName, StringComparison.OrdinalIgnoreCase))
                    continue;

                faces.Add(new FontFamilyData
                {
                    FaceName = family,
                    FullName = family,
                    Style = "Regular",
                    CharSet = charSet == 0 ? (byte)0 : charSet,
                    PitchAndFamily = 0,
                    Weight = 400,
                    FontType = 0,
                });
            }

            X11.XFreeFontNames(names);
            return faces;
        }

        private IntPtr ResolveFont(IntPtr font)
        {
            return font != IntPtr.Zero ? font : _fontStruct;
        }

        public bool GetTextMetrics(IntPtr font, out TextMetricsData metrics)
        {
            metrics = default;

            IntPtr fontStruct = ResolveFont(font);
            if (_xDisplay == IntPtr.Zero || fontStruct == IntPtr.Zero)
                return false;

            X11.XFontStruct face = ReadFont(fontStruct);

            metrics.Height = face.Ascent + face.Descent;
            metrics.Ascent = face.Ascent;
            metrics.Descent = face.Descent;
            metrics.AveCharWidth = Math.Max(face.MaxWidth / 2, 1);
            metrics.MaxCharWidth = face.MaxWidth;
            metrics.Weight = 400;
            metrics.DigitizedAspectX = 96;
            metrics.DigitizedAspectY = 96;
            metrics.FirstChar = (ushort)face.MinCharOrByte2;
            metrics.LastChar = (ushort)face.MaxCharOrByte2;
            metrics.DefaultChar = (ushort)face.DefaultChar;
            metrics.BreakChar = 0x20;
            metrics.PitchAndFamily = 0x01;
            return true;
        }

        private sealed class LinuxTopLevel : ITopLevelWindow, IBackingStoreTarget
        {
            private readonly LinuxWinManager _manager;
            private readonly IntPtr _display;
            private IntPtr _window;
            private uint _style;
            private string _title = string.Empty;
            private bool _shown;
            private WindowState _state;
            private bool _hidden;
            private bool _maximized;
            private int _width;
            private int _height;
            private bool _configured;
            private int _configuredX;
            private int _configuredY;
            private int _configuredWidth;
            private int _configuredHeight;
            private bool _cursorClipped;
            private XStore _store;
            private IntPtr _overlay;

            private uint _guestStyle;

            internal readonly ulong Guest;
            internal readonly bool OverrideRedirect;

            internal LinuxTopLevel(LinuxWinManager manager, IntPtr display, IntPtr window, in TopLevelFrame frame, bool overrideRedirect)
            {
                _manager = manager;
                _display = display;
                _window = window;
                _style = frame.Style;
                _guestStyle = frame.GuestStyle;
                _width = Math.Max(frame.ContentWidth, 1);
                _height = Math.Max(frame.ContentHeight, 1);
                Guest = frame.Window;
                OverrideRedirect = overrideRedirect;
            }

            internal bool Maximized => _maximized;

            internal IntPtr Drawable => _store.Pixmap != IntPtr.Zero ? _store.Pixmap : _window;

            public BackingStore Store { get; set; }

            public bool HasUnstoredPixels { get; set; }

            public bool TryGetStoreSize(out int width, out int height)
            {
                width = GuestDisplay.ToGuestX(_width);
                height = GuestDisplay.ToGuestY(_height);
                return _window != IntPtr.Zero && !_hidden;
            }

            public bool TryResizeStore(int width, int height) => _window != IntPtr.Zero && _store.TryResize(_manager, _window, width, height);

            public void ReleaseStore() => _store.Release(_manager, _window);

            public void CopyToWindow(in GdiClipRect rect) => _store.CopyTo(_manager, _window, rect, _width, _height);

            public string Title
            {
                get => _title;
                set
                {
                    _title = value ?? string.Empty;
                    if (_window != IntPtr.Zero && !OverrideRedirect)
                        _manager.SetTitle(_window, _title + " - Brovan");
                }
            }

            public int Width
            {
                get => _width;
                set { }
            }

            public int Height
            {
                get => _height;
                set { }
            }

            public bool Visible
            {
                get => _shown;
                set => SetShown(value);
            }

            public WindowState State
            {
                get => _state;
                set
                {
                    _state = value;
                    if (_shown && !OverrideRedirect)
                        _manager.ApplyState(_window, _state);
                }
            }

            public bool Resizable => true;

            public bool Decorated
            {
                get => !OverrideRedirect && Win32kHelper.HasCaption(_style);
                set { }
            }

            public IntPtr NativeHandle => _window;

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
                if (_window == IntPtr.Zero)
                    return false;

                IntPtr child = _manager.CreateSurfaceWindow(_window, x, y, width, height, false);
                if (child == IntPtr.Zero)
                    return false;

                surface = new ClientSurface(this, child);
                return true;
            }

            public void ShowOverlay(int x, int y, ReadOnlySpan<uint> pixels, int width, int height)
            {
                if (_window == IntPtr.Zero || width <= 0 || height <= 0 || pixels.Length < width * height)
                    return;

                if (_overlay == IntPtr.Zero)
                {
                    _overlay = _manager.CreateSurfaceWindow(_window, x, y, width, height, true);
                    if (_overlay == IntPtr.Zero)
                        return;
                }

                _manager.PutOverlay(_overlay, x, y, pixels, width, height);
            }

            public void HideOverlay()
            {
                if (_overlay == IntPtr.Zero)
                    return;

                X11.XDestroyWindow(_display, _overlay);
                X11.XFlush(_display);
                _overlay = IntPtr.Zero;
            }

            private sealed class ClientSurface : IPresentationSurface
            {
                private readonly LinuxTopLevel _parent;
                private IntPtr _window;

                internal ClientSurface(LinuxTopLevel parent, IntPtr window)
                {
                    _parent = parent;
                    _window = window;
                }

                public IntPtr NativeHandle => _window;

                public void SetBounds(int x, int y, int width, int height)
                {
                    if (_window == IntPtr.Zero)
                        return;

                    X11.XMoveResizeWindow(_parent._display, _window, SurfacePlace(x), SurfacePlace(y), SurfaceSize(width), SurfaceSize(height));
                    X11.XFlush(_parent._display);
                }

                public void SetRegion(GdiClipRect[] rects, int x, int y)
                {
                    if (_window == IntPtr.Zero)
                        return;

                    if (rects is { Length: 0 })
                    {
                        X11.XUnmapWindow(_parent._display, _window);
                    }
                    else
                    {
                        CutWindow(_parent._display, _window, rects, x, y);
                        X11.XMapWindow(_parent._display, _window);
                    }

                    // The driver presents on a connection of its own, and X gives no order between two connections.
                    X11.XSync(_parent._display, 0);
                }

                public void Raise()
                {
                    if (_window == IntPtr.Zero)
                        return;

                    X11.XRaiseWindow(_parent._display, _window);
                    X11.XFlush(_parent._display);
                }

                public void Dispose()
                {
                    if (_window == IntPtr.Zero)
                        return;

                    X11.XDestroyWindow(_parent._display, _window);
                    X11.XFlush(_parent._display);
                    _window = IntPtr.Zero;
                }
            }

            public void SetFrame(uint style, uint guestStyle, uint exStyle)
            {
                _style = style;
                _guestStyle = guestStyle;
                if (!OverrideRedirect)
                    _manager.ApplyDecorations(_window, Win32kHelper.HasCaption(style));
            }

            public void SetOwner(ITopLevelWindow owner)
            {
                if (OverrideRedirect)
                    return;

                if (owner != null)
                    X11.XSetTransientForHint(_display, _window, owner.NativeHandle);
                else
                    X11.XDeleteProperty(_display, _window, (IntPtr)X11.XA_WM_TRANSIENT_FOR);

                _manager.SetWindowType(_window, owner != null && Win32kHelper.HasCaption(_guestStyle));
            }

            // A window manager that ignores StaticGravity shifts the client by its frame on every request,
            // so a request for the place the client already has would move it again.
            public void SetClientBounds(int x, int y, int width, int height)
            {
                if (_configured)
                    GuestDisplay.KeepPlace(ref x, ref y, ref width, ref height, _configuredX, _configuredY, _configuredWidth, _configuredHeight);

                _width = Math.Max(width, 1);
                _height = Math.Max(height, 1);
                if (_configured && x == _configuredX && y == _configuredY && _width == _configuredWidth && _height == _configuredHeight)
                    return;

                if (!OverrideRedirect)
                    _manager.ApplyPlacementHints(_window, x, y, _width, _height);

                X11.XMoveResizeWindow(_display, _window, x, y, (uint)_width, (uint)_height);
                X11.XFlush(_display);

                // No window manager answers for this one.
                if (OverrideRedirect)
                    OnConfigured(x, y, _width, _height);
            }

            private static bool _shapeFailed;

            public void SetShape(GdiClipRect[] rects, int x, int y) => CutWindow(_display, _window, rects, x, y);

            private static unsafe void CutWindow(IntPtr display, IntPtr window, GdiClipRect[] rects, int x, int y)
            {
                const int ShapeBounding = 0;
                const int ShapeSet = 0;
                const int Unsorted = 0;

                if (_shapeFailed)
                    return;

                try
                {
                    if (rects == null)
                    {
                        X11.XShapeCombineMask(display, window, ShapeBounding, 0, 0, IntPtr.Zero, ShapeSet);
                    }
                    else
                    {
                        X11.XRectangle[] parts = new X11.XRectangle[Math.Max(rects.Length, 1)];
                        for (int i = 0; i < rects.Length; i++)
                        {
                            int left = Math.Clamp(rects[i].Left + x, 0, short.MaxValue);
                            int top = Math.Clamp(rects[i].Top + y, 0, short.MaxValue);
                            parts[i].X = (short)left;
                            parts[i].Y = (short)top;
                            parts[i].Width = (ushort)Math.Clamp(rects[i].Right + x - left, 0, ushort.MaxValue);
                            parts[i].Height = (ushort)Math.Clamp(rects[i].Bottom + y - top, 0, ushort.MaxValue);
                        }

                        fixed (X11.XRectangle* first = parts)
                            X11.XShapeCombineRectangles(display, window, ShapeBounding, 0, 0, first, rects.Length, ShapeSet, Unsorted);
                    }

                    X11.XFlush(display);
                }
                catch (Exception Error) when (Error is DllNotFoundException or EntryPointNotFoundException)
                {
                    _shapeFailed = true;
                    Brovan.Core.Helpers.Utils.LogError($"[LinuxWinManager] Windows keep their rectangular shape: {Error.Message}");
                }
            }

            // The guest drops input to a disabled window itself.
            public void SetEnabled(bool enabled)
            {
            }

            public void SetShown(bool shown)
            {
                if (shown == _shown)
                    return;

                _shown = shown;
                if (shown)
                {
                    X11.XMapWindow(_display, _window);
                    if (!OverrideRedirect && _state != WindowState.Normal)
                        _manager.ApplyState(_window, _state);
                }
                else
                {
                    X11.XUnmapWindow(_display, _window);
                }

                X11.XFlush(_display);
            }

            public bool IsForeground => false;

            // The window manager gives focus to managed windows only.
            public void Activate(bool insists)
            {
                if (_shown && !OverrideRedirect)
                    _manager.RequestActivation(_window);
            }

            public void SetLayeredAttributes(uint colorKey, byte alpha, uint flags)
            {
            }

            public void UpdateLayered(LayeredUpdate update)
            {
            }

            public void BeginFrameDrag(uint command) => _manager.BeginFrameDrag(_window, command);

            internal bool IsOutside(int x, int y) => x < 0 || y < 0 || x >= _width || y >= _height;

            public void WarpCursor(int clientX, int clientY)
            {
                // The place of the window is known once the window manager has answered.
                int hostX = GuestDisplay.ToHostX(_configuredX, clientX) - _configuredX;
                int hostY = GuestDisplay.ToHostY(_configuredY, clientY) - _configuredY;
                X11.XWarpPointer(_display, IntPtr.Zero, _window, 0, 0, 0, 0, hostX, hostY);
                X11.XFlush(_display);
            }

            public void SetCursorClip(bool enabled, int clientLeft, int clientTop, int clientRight, int clientBottom)
            {
                _cursorClipped = enabled;
                ApplyCursorClip(true);
            }

            internal void ApplyCursorClip(bool focused) => _manager.ConfinePointer(_window, _cursorClipped && focused);

            internal bool OnStateChanged(bool hidden, bool maximized)
            {
                if (_hidden == hidden && _maximized == maximized)
                    return false;

                _hidden = hidden;
                _maximized = maximized;
                return true;
            }

            internal void OnConfigured(int x, int y, int width, int height)
            {
                _configured = true;
                _configuredX = x;
                _configuredY = y;
                _configuredWidth = width;
                _configuredHeight = height;
                _width = Math.Max(width, 1);
                _height = Math.Max(height, 1);
            }

            public void Present()
            {
            }

            public void Show() => SetShown(true);

            public void Hide() => SetShown(false);

            public void Close() => Dispose();

            public void Dispose()
            {
                if (_window == IntPtr.Zero)
                    return;

                if (_cursorClipped)
                    _manager.ConfinePointer(_window, false);

                ReleaseStore();
                HideOverlay();
                _manager.ForgetTopLevel(_window);
                X11.XDestroyWindow(_display, _window);
                X11.XFlush(_display);
                _window = IntPtr.Zero;
            }
        }

        public sealed class LinuxWindow : IWindow
        {
            private readonly LinuxWinManager _manager;
            private readonly IntPtr _display;
            private readonly IntPtr _window;
            private bool _disposed;
            private string _title;
            private int _width;
            private int _height;
            private bool _visible;
            private bool _decorated;
            private WindowState _state;
            private bool _hidden;
            private bool _maximized;
            private readonly bool _resizable;
            private bool _cursorClipped;

            internal LinuxWindow(LinuxWinManager manager, IntPtr display, IntPtr window, WindowOptions options)
            {
                _manager = manager;
                _display = display;
                _window = window;
                _title = options.Title ?? string.Empty;
                _width = Math.Max(options.Width, 1);
                _height = Math.Max(options.Height, 1);
                _visible = options.Visible;
                _decorated = options.Decorated;
                _resizable = options.Resizable;
                _state = options.State;
            }

            public string Title
            {
                get => _title;
                set
                {
                    EnsureAlive();
                    _title = string.Concat(value, " - Brovan") ?? string.Empty;
                    _manager.SetTitle(_window, _title);
                    X11.XFlush(_display);
                }
            }

            public int Width
            {
                get => _width;
                set
                {
                    EnsureAlive();
                    _width = Math.Max(value, 1);
                    Resize();
                }
            }

            public int Height
            {
                get => _height;
                set
                {
                    EnsureAlive();
                    _height = Math.Max(value, 1);
                    Resize();
                }
            }

            public bool Visible
            {
                get => _visible;
                set
                {
                    EnsureAlive();
                    _visible = value;

                    if (_visible)
                    {
                        X11.XMapWindow(_display, _window);
                        _manager.ApplyState(_window, _state);
                    }
                    else
                    {
                        X11.XUnmapWindow(_display, _window);
                    }

                    X11.XFlush(_display);
                }
            }

            public WindowState State
            {
                get => _state;
                set
                {
                    EnsureAlive();
                    _state = value;

                    if (_visible)
                        _manager.ApplyState(_window, _state);
                }
            }

            public bool Resizable => _resizable;

            public bool Decorated
            {
                get => _decorated;
                set
                {
                    EnsureAlive();
                    _decorated = value;
                    _manager.ApplyDecorations(_window, _decorated);
                    X11.XFlush(_display);
                }
            }

            public void WarpCursor(int clientX, int clientY)
            {
                EnsureAlive();

                X11.XWarpPointer(_display, IntPtr.Zero, _window, 0, 0, 0, 0, clientX, clientY);
                X11.XFlush(_display);
            }

            // X11 confines a grab to a window, never to a rectangle.
            public void SetCursorClip(bool enabled, int clientLeft, int clientTop, int clientRight, int clientBottom)
            {
                EnsureAlive();

                _cursorClipped = enabled;
                ApplyCursorClip(true);
            }

            internal void ApplyCursorClip(bool focused) => _manager.ConfinePointer(_window, _cursorClipped && focused);

            public void Present()
            {
                EnsureAlive();

                _manager.SetTitle(_window, _title);
                _manager.ApplyDecorations(_window, _decorated);
                Resize();

                if (_visible)
                {
                    X11.XMapWindow(_display, _window);
                    _manager.ApplyState(_window, _state);
                }
                else
                {
                    X11.XUnmapWindow(_display, _window);
                }

                X11.XFlush(_display);
            }

            public IntPtr NativeHandle => _window;

            public void Show() => Visible = true;

            public void Hide() => Visible = false;

            public void Close() => Dispose();

            public void Dispose()
            {
                if (_disposed)
                    return;

                _cursorClipped = false;
                ApplyCursorClip(false);
                _disposed = true;
                _manager.DestroyWindow(_window);
            }

            internal void OnConfigured(int width, int height)
            {
                _width = Math.Max(width, 1);
                _height = Math.Max(height, 1);
            }

            internal bool Maximized => _maximized;

            internal bool OnStateChanged(bool hidden, bool maximized)
            {
                if (_hidden == hidden && _maximized == maximized)
                    return false;

                _hidden = hidden;
                _maximized = maximized;
                _state = hidden ? WindowState.Minimized : maximized ? WindowState.Maximized : WindowState.Normal;
                return true;
            }

            private void Resize()
            {
                _manager.ApplySizeHints(_window, _resizable, _width, _height);
                X11.XResizeWindow(_display, _window, (uint)_width, (uint)_height);
                X11.XFlush(_display);
            }

            private void EnsureAlive()
            {
                if (_disposed)
                    throw new ObjectDisposedException(nameof(LinuxWindow));
            }
        }
    }

    internal static class TextRows
    {
        internal static void Cover(ReadOnlySpan<uint> coverage, Span<uint> target, uint foreground, uint background, bool opaque)
        {
            int count = target.Length;
            if (coverage.Length < count)
                throw new ArgumentException("The coverage row is shorter than the target row.", nameof(coverage));

            int column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> foregroundWide = Vector128.Create(foreground);
                Vector128<uint> backgroundWide = Vector128.Create(background);

                for (; column <= count - Vector128<uint>.Count; column += Vector128<uint>.Count)
                {
                    Span<uint> block = target.Slice(column, Vector128<uint>.Count);
                    Vector128<uint> clear = Vector128.Equals(Vector128.Create(coverage.Slice(column, Vector128<uint>.Count)), Vector128<uint>.Zero);
                    Vector128<uint> kept = opaque ? backgroundWide : Vector128.Create((ReadOnlySpan<uint>)block);
                    Vector128.ConditionalSelect(clear, kept, foregroundWide).CopyTo(block);
                }
            }

            for (; column < count; column++)
            {
                if (coverage[column] != 0)
                    target[column] = foreground;
                else if (opaque)
                    target[column] = background;
            }
        }
    }
}
