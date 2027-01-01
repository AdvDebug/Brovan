using System.Buffers;
using System.Buffers.Binary;
using System.Globalization;
using System.Numerics;
using System.Runtime.InteropServices;
using System.Runtime.CompilerServices;
using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using System.Runtime.Intrinsics;
using System.Runtime.Intrinsics.X86;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT merges input of one source only (IsEqualInputSource).
    internal enum Win32kInputMerge : byte
    {
        Never,
        Hardware,
        Injected,
    }

    internal readonly struct Win32kMessage
    {
        public readonly ulong Hwnd;
        public readonly uint Message;
        public readonly ulong WParam;
        public readonly ulong LParam;
        public readonly uint Time;
        public readonly int X;
        public readonly int Y;

        // Set only for a thread message, which has no window to name its reader.
        public readonly uint TargetThreadId;

        // A message NT sends, queued here instead.
        public readonly bool Notification;

        // Host input, and not a message that a program posted.
        public readonly bool IsInput;

        // Mouse input whose window says at the read what the pointer hit.
        public readonly bool AsksHit;

        // 0 for a message that is no input.
        public readonly uint Serial;

        // Mouse input whose window is decided at the read. It is beyond the window that the host holds the pointer for, or on
        // the frame that the guest draws.
        public readonly bool Outside;

        public readonly ulong ExtraInfo;

        public readonly Win32kInputMerge Merge;

        public Win32kMessage WithoutMerge() => new Win32kMessage(Hwnd, Message, WParam, LParam, Time, X, Y, TargetThreadId, Notification, IsInput,
            AsksHit, Serial, Outside, ExtraInfo);

        // NT keeps this apart from the posted messages, which are read first.
        public bool IsInputQueued => IsInput || Message == Win32kHelper.WM_INPUT;

        public Win32kMessage(ulong Hwnd, uint Message, ulong WParam, ulong LParam, uint Time, int X, int Y, uint TargetThreadId = 0, bool Notification = false,
            bool IsInput = false, bool AsksHit = false, uint Serial = 0, bool Outside = false, ulong ExtraInfo = 0,
            Win32kInputMerge Merge = Win32kInputMerge.Never)
        {
            this.Merge = Merge;
            this.ExtraInfo = ExtraInfo;
            this.Outside = Outside;
            this.IsInput = IsInput;
            this.AsksHit = AsksHit;
            this.Serial = Serial;
            this.Hwnd = Hwnd;
            this.Message = Message;
            this.WParam = WParam;
            this.LParam = LParam;
            this.Time = Time;
            this.X = X;
            this.Y = Y;
            this.TargetThreadId = TargetThreadId;
            this.Notification = Notification;
        }
    }

    internal readonly record struct Win32kClick(bool Valid, uint Message, ulong XButton, ulong Hwnd, uint Time, int X, int Y);

    internal struct Win32kPenBrush
    {
        public bool IsPen;
        public uint Style;
        public uint ColorRef;
        public int PenWidth;

        // Null for one colour. Hatch is lbHatch, which is a hatch style or what the program gave for the pattern.
        public BrushPattern Pattern;
        public ulong Hatch;

        // Null for a brush and a pen of CreatePen.
        public ExtendedPen Extended;

        public readonly bool IsTextHatch => (IsPen ? Extended?.BrushStyle : Style) == Win32kHelper.BrushStyleHatched && Hatch >= Win32kHelper.FirstTextHatch;

        public readonly uint DashStyle => Style & Win32kHelper.PenStyleMask;

        public readonly bool IsNull => Style == (IsPen ? Win32kHelper.PenStyleNull : Win32kHelper.BrushStyleNull);
    }

    internal readonly struct Win32kKeyMapping
    {
        public readonly byte ScanCode;
        public readonly bool Extended;
        public readonly byte VirtualKey;
        public readonly byte SidedVirtualKey;
        public readonly char Character;
        public readonly char ShiftedCharacter;

        public Win32kKeyMapping(byte ScanCode, bool Extended, byte VirtualKey, byte SidedVirtualKey, char Character, char ShiftedCharacter)
        {
            this.ScanCode = ScanCode;
            this.Extended = Extended;
            this.VirtualKey = VirtualKey;
            this.SidedVirtualKey = SidedVirtualKey;
            this.Character = Character;
            this.ShiftedCharacter = ShiftedCharacter;
        }
    }

    internal struct Win32kWindowClassDefinition
    {
        public uint cbSize;
        public uint style;
        public ulong lpfnWndProc;
        public int cbClsExtra;
        public int cbWndExtra;
        public ulong hInstance;
        public ulong hIcon;
        public ulong hCursor;
        public ulong hbrBackground;
        public ulong lpszMenuName;
        public ulong lpszClassName;
        public ulong hIconSm;
    }

    internal struct Win32kBitmap
    {
        public int Width;
        public int Height;
        public ushort Planes;
        public ushort BitsPerPixel;
        public int Stride;
        public ulong BitsAddress;
        public uint BitsSize;
        public bool DibSection;
        public bool TopDown;
        public ulong ViewBase;
        public ulong SectionHandle;
        public uint SectionOffset;
        public bool CallerOwnsBits;
        public ForeignWindows.Surface Foreign;

        // A monochrome bitmap without a table is drawn in the colours of the DC.
        public uint[] Colors;
        public uint RedMask;
        public uint GreenMask;
        public uint BlueMask;

        public bool HasMasks => (RedMask | GreenMask | BlueMask) != 0;

        public bool IsConverted => Colors != null
            || (HasMasks && !(RedMask == 0x00FF0000 && GreenMask == 0x0000FF00 && BlueMask == 0x000000FF));
    }

    internal readonly ref struct CallBuffer
    {
        private readonly byte[] Rented;
        private readonly bool Pooled;
        internal readonly Span<byte> Span;

        internal CallBuffer(int Length)
        {
            Pooled = (uint)Length <= MemoryBudget.PooledIoBytes;
            Rented = Pooled ? ArrayPool<byte>.Shared.Rent(Length) : new byte[Length];
            Span = Rented.AsSpan(0, Length);
        }

        public void Dispose()
        {
            if (Pooled)
                ArrayPool<byte>.Shared.Return(Rented);
        }
    }

    internal sealed class Win32kMessageQueue
    {
        private Win32kMessage[] Messages = new Win32kMessage[16];
        private ulong[] Arrivals = new ulong[16];
        private ulong InputArrival;
        private int Head;

        public ulong LastArrival { get; private set; }

        public ulong NoteArrival() => ++LastArrival;

        // The reader of input changes with the capture, and a look of the new one did not see it.
        public void RenewInput() => InputArrival = NoteArrival();

        public ulong ArrivalOf(int Index)
        {
            ulong Arrival = Arrivals[Place(Index)];
            return this[Index].IsInputQueued ? Math.Max(Arrival, InputArrival) : Arrival;
        }

        public int Count { get; private set; }

        public int InputCount { get; private set; }

        public ref readonly Win32kMessage this[int Index] => ref Slot(Index);

        private int Place(int Index)
        {
            ArgumentOutOfRangeException.ThrowIfGreaterThanOrEqual((uint)Index, (uint)Count);
            return (Head + Index) & (Messages.Length - 1);
        }

        private ref Win32kMessage Slot(int Index) => ref Messages[Place(Index)];

        public void Enqueue(in Win32kMessage Message)
        {
            if (Count == Messages.Length)
            {
                (Messages, Arrivals, Head) = (Grow(Messages, Head), Grow(Arrivals, Head), 0);
            }

            Count++;
            Slot(Count - 1) = Message;
            Arrivals[Place(Count - 1)] = NoteArrival();
            InputCount += Message.IsInputQueued ? 1 : 0;
        }

        private static T[] Grow<T>(T[] Full, int Head)
        {
            T[] Larger = new T[Full.Length * 2];
            Full.AsSpan(Head).CopyTo(Larger);
            Full.AsSpan(0, Head).CopyTo(Larger.AsSpan(Full.Length - Head));
            return Larger;
        }

        public Win32kMessage Dequeue()
        {
            Win32kMessage Message = Slot(0);
            InputCount -= Message.IsInputQueued ? 1 : 0;
            Head = (Head + 1) & (Messages.Length - 1);
            Count--;
            return Message;
        }

        public void Replace(int Index, in Win32kMessage Message)
        {
            ref Win32kMessage Queued = ref Slot(Index);
            InputCount += (Message.IsInputQueued ? 1 : 0) - (Queued.IsInputQueued ? 1 : 0);
            Queued = Message;
            Arrivals[Place(Index)] = NoteArrival();
        }

        public void RemoveAt(int Index)
        {
            InputCount -= Slot(Index).IsInputQueued ? 1 : 0;
            for (int i = Index; i + 1 < Count; i++)
            {
                Slot(i) = Slot(i + 1);
                Arrivals[Place(i)] = Arrivals[Place(i + 1)];
            }

            Count--;
        }

        public Enumerator GetEnumerator() => new Enumerator(this);

        public struct Enumerator
        {
            private readonly Win32kMessageQueue Queue;
            private int Index;

            internal Enumerator(Win32kMessageQueue Queue)
            {
                this.Queue = Queue;
                Index = -1;
            }

            public readonly Win32kMessage Current => Queue[Index];

            public bool MoveNext() => ++Index < Queue.Count;
        }
    }

    internal static partial class Win32kHelper
    {
        private const uint EtoOpaque = ITextMetricsSupport.EtoOpaque;
        private const uint EtoClipped = ITextMetricsSupport.EtoClipped;

        private const uint USER_TIMER_MINIMUM = 0x0000000A;
        private const uint USER_TIMER_MAXIMUM = 0x7FFFFFFF;

        // NT refuses a buffer larger than this, or a count whose entries would need one, before it does any work.
        internal const uint MaxGdiBufferBytes = 0x2710000;

        internal const uint GdiError = ITextMetricsSupport.NoFontData;

        internal const uint ERROR_SUCCESS = 0;
        internal const uint ERROR_INVALID_FUNCTION = 1;
        internal const uint ERROR_INVALID_HANDLE = 6;
        internal const uint ERROR_ACCESS_DENIED = 5;
        internal const uint ERROR_GEN_FAILURE = 31;
        internal const uint ERROR_INVALID_PARAMETER = 87;
        internal const uint ERROR_INVALID_STATE = 5023;
        internal const uint ERROR_MR_MID_NOT_FOUND = 317;
        internal const uint ERROR_NOT_FOUND = 1168;
        internal const uint ERROR_INVALID_FLAGS = 1004;
        internal const uint ERROR_MESSAGE_SYNC_ONLY = 1159;
        internal const uint ERROR_POPUP_ALREADY_ACTIVE = 1446;
        internal const uint ERROR_INVALID_CURSOR_HANDLE = 1402;
        internal const uint ERROR_INVALID_ACCEL_HANDLE = 1403;
        internal const uint ERROR_CALL_NOT_IMPLEMENTED = 120;
        internal const uint ERROR_INSUFFICIENT_BUFFER = 122;
        internal const uint ERROR_INVALID_NAME = 123;
        internal const uint ERROR_BAD_PATHNAME = 161;
        internal const uint ERROR_BUSY = 170;
        internal const uint ERROR_ALREADY_EXISTS = 183;
        internal const uint ERROR_NOACCESS = 998;
        internal const uint ERROR_PRIVILEGE_NOT_HELD = 1314;
        internal const uint ERROR_INVALID_USER_BUFFER = 1784;
        internal const uint ERROR_INVALID_WINDOW_HANDLE = 1400;
        internal const uint ERROR_HOTKEY_NOT_REGISTERED = 1419;
        private const uint ERROR_TIMEOUT = 1460;
        private const uint SMTO_BLOCK = 0x1;
        private const uint SMTO_NOTIMEOUTIFNOTHUNG = 0x8;
        private const uint SMTO_ERRORONEXIT = 0x20;
        internal const uint ERROR_INVALID_MENU_HANDLE = 1401;
        internal const uint ERROR_CHILD_WINDOW_MENU = 1436;
        internal const uint ERROR_NO_SYSTEM_MENU = 1437;
        internal const uint ERROR_MENU_ITEM_NOT_FOUND = 1456;
        internal const uint ERROR_FILE_NOT_FOUND = 2;
        internal const uint ERROR_NOT_ENOUGH_MEMORY = 8;
        internal const uint ERROR_CAN_NOT_COMPLETE = 1003;
        internal const uint ERROR_NOT_ENOUGH_QUOTA = 1816;
        internal const uint ERROR_INCORRECT_SIZE = 1462;
        internal const uint ERROR_TLW_WITH_WSCHILD = 1406;
        internal const uint ERROR_CANNOT_FIND_WND_CLASS = 1407;
        internal const uint ERROR_CLASS_DOES_NOT_EXIST = 1411;
        internal const uint ERROR_CLASS_HAS_WINDOWS = 1412;
        internal const uint ERROR_INVALID_THREAD_ID = 1444;
        internal const uint ERROR_NO_SCROLLBARS = 1447;
        internal const uint ERROR_ALREADY_INITIALIZED = 1247;
        internal const uint ERROR_NOT_SUPPORTED = 50;
        internal const uint ERROR_NO_SYSTEM_RESOURCES = 1450;

        internal const int MaxClassExtraBytes = 0x10000;

        internal const string KeyboardPreloadKey = @"\Keyboard Layout\Preload";
        internal const string KeyboardLayoutsKey = @"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Keyboard Layouts";
        private const string DesktopSettingsKey = @"\Control Panel\Desktop";
        private const string UserPreferencesMaskValue = "UserPreferencesMask";

        // NT: the session default that the user's UserPreferencesMask overlays (win32kbase Win32UserInitialize).
        private const ulong DefaultUserPreferencesMask = 0x00000012_80033E9E;

        // SPI_GETCLIENTAREAANIMATION (0x1042) reads bit (0x1042 - 0x1000) / 2.
        private const ulong ClientAreaAnimationBit = 1UL << 33;

        internal const byte PenHandleType = 0x30;
        internal const byte BrushHandleType = 0x10;
        internal const byte BitmapHandleType = 0x05;
        internal const byte RegionHandleType = 0x04;
        internal const byte FontHandleType = 0x0A;
        internal const byte PaletteHandleType = 0x08;
        internal const byte ColorSpaceHandleType = 0x09;

        // ENUMLOGFONTEXDVW through the design vector's axis count.
        internal const int StoredEnumLogFontSize = 0x164;

        private const int UseDefault = unchecked((int)0x80000000);
        private const int UseDefault16 = 0x8000;

        internal const uint WindowStylePopup = 0x80000000;
        internal const uint WindowStyleChild = 0x40000000;
        internal const uint WindowStyleMinimize = 0x20000000;
        internal const uint WindowStyleVisible = 0x10000000;
        internal const uint WindowStyleDisabled = 0x08000000;
        internal const uint WindowStyleClipSiblings = 0x04000000;
        internal const uint WindowStyleClipChildren = 0x02000000;
        internal const uint WindowStyleMaximize = 0x01000000;
        internal const uint WindowStyleBorder = 0x00800000;
        internal const uint WindowStyleDlgFrame = 0x00400000;
        internal const uint WindowStyleCaption = WindowStyleBorder | WindowStyleDlgFrame;
        internal const uint WindowStyleThickFrame = 0x00040000;
        internal const uint WindowStyleMaximizeBox = 0x00010000;
        internal const uint WindowStyleMinimizeBox = 0x00020000;
        internal const uint WindowStyleSysMenu = 0x00080000;
        internal const uint WindowStyleVScroll = 0x00200000;
        internal const uint WindowStyleHScroll = 0x00100000;
        internal const uint WindowExStyleDlgModalFrame = 0x00000001;
        internal const uint WindowExStyleLeftScrollBar = 0x00004000;
        internal const uint WindowExStyleLayoutRtl = 0x00400000;
        internal const uint WindowExStyleNoParentNotify = 0x00000004;
        internal const uint WindowExStyleTopmost = 0x00000008;
        internal const uint WindowExStyleTransparent = 0x00000020;
        internal const uint WindowExStyleToolWindow = 0x00000080;
        private const uint WindowExStyleContextHelp = 0x00000400;
        internal const uint WindowExStyleWindowEdge = 0x00000100;
        internal const uint WindowExStyleClientEdge = 0x00000200;
        internal const uint WindowExStyleStaticEdge = 0x00020000;
        internal const uint WindowExStyleLayered = 0x00080000;
        internal const uint WindowExStyleNoRedirectionBitmap = 0x00200000;
        internal const uint WindowExStyleComposited = 0x02000000;
        internal const uint WindowExStyleNoActivate = 0x08000000;

        internal const uint WM_NULL = 0x0000;
        internal const uint WM_CREATE = 0x0001;
        internal const uint WM_DESTROY = 0x0002;
        internal const uint WM_NCCREATE = 0x0081;
        internal const uint WM_SIZE = 0x0005;
        internal const uint WM_ACTIVATE = 0x0006;
        internal const uint WM_SETFOCUS = 0x0007;
        internal const uint WM_KILLFOCUS = 0x0008;
        internal const uint WM_ACTIVATEAPP = 0x001C;
        internal const uint WM_NCACTIVATE = 0x0086;
        private const uint WM_QUERYENDSESSION = 0x0011;
        internal const uint WM_QUERYOPEN = 0x0013;
        internal const uint WM_MOUSEACTIVATE = 0x0021;
        private const uint WM_VKEYTOITEM = 0x002E;
        internal const uint WM_CHARTOITEM = 0x002F;
        private const uint WM_POWERBROADCAST = 0x0218;
        private const uint WM_DEVICECHANGE = 0x0219;
        internal const uint WM_MOVE = 0x0003;
        internal const uint WM_WINDOWPOSCHANGING = 0x0046;
        internal const uint WM_WINDOWPOSCHANGED = 0x0047;
        internal const uint SIZE_MINIMIZED = 1;
        internal const uint SIZE_MAXIMIZED = 2;
        internal const uint WM_CLOSE = 0x0010;
        internal const uint WM_COPYDATA = 0x004A;
        internal const uint WM_CONTEXTMENU = 0x007B;
        internal const uint WM_QUIT = 0x0012;
        internal const uint WM_ERASEBKGND = 0x0014;
        internal const uint WM_SETCURSOR = 0x0020;
        internal const uint WM_GETTEXT = 0x000D;
        internal const uint WM_GETTEXTLENGTH = 0x000E;
        private const uint WM_SHOWWINDOW = 0x0018;
        internal const uint WM_NCCALCSIZE = 0x0083;
        internal const uint WM_NCHITTEST = 0x0084;
        internal const uint WM_NCPAINT = 0x0085;
        internal const uint WM_CTLCOLORMSGBOX = 0x0132;
        internal const uint WM_CTLCOLOREDIT = 0x0133;
        internal const uint WM_CTLCOLORLISTBOX = 0x0134;
        internal const uint WM_CTLCOLORBTN = 0x0135;
        internal const uint WM_CTLCOLORDLG = 0x0136;
        internal const uint WM_CTLCOLORSCROLLBAR = 0x0137;
        internal const uint WM_CTLCOLORSTATIC = 0x0138;

        internal const int COLOR_SCROLLBAR = 0;
        internal const int COLOR_WINDOW = 5;
        internal const int COLOR_BTNFACE = 15;
        internal const uint WM_NCDESTROY = 0x0082;
        internal const uint WM_PAINT = 0x000F;
        internal const uint WM_TIMER = 0x0113;
        internal const uint WM_SYSTIMER = 0x0118;
        internal const uint WM_SETTEXT = 0x000C;
        internal const uint WM_SETREDRAW = 0x000B;
        internal const uint WM_KEYDOWN = 0x0100;
        internal const uint WM_KEYUP = 0x0101;
        internal const uint WM_CHAR = 0x0102;
        internal const uint WM_DEADCHAR = 0x0103;
        internal const uint WM_SYSKEYDOWN = 0x0104;
        internal const uint WM_SYSKEYUP = 0x0105;
        internal const uint WM_SYSCHAR = 0x0106;
        internal const uint WM_SYSDEADCHAR = 0x0107;
        internal const uint WM_DPICHANGED = 0x02E0;
        internal const uint WM_SETTINGCHANGE = 0x001A;
        private const uint WM_NOTIFYFORMAT = 0x0055;
        private const ulong NfQuery = 3;
        private const ulong NfrAnsi = 1;
        private const ulong NfrUnicode = 2;
        internal const uint WM_DISPLAYCHANGE = 0x007E;
        internal const uint WM_INPUT = 0x00FF;
        internal const uint WM_MOUSEMOVE = 0x0200;
        internal const uint WM_PARENTNOTIFY = 0x0210;
        internal const int DoubleClickTime = 500;
        internal const int DoubleClickSize = 4;

        internal const uint WM_LBUTTONDOWN = 0x0201;
        internal const uint WM_LBUTTONUP = 0x0202;
        internal const uint WM_RBUTTONDOWN = 0x0204;
        internal const uint WM_RBUTTONUP = 0x0205;
        internal const uint WM_MBUTTONDOWN = 0x0207;
        internal const uint WM_MBUTTONUP = 0x0208;
        internal const uint WM_MOUSEWHEEL = 0x020A;
        internal const uint WM_XBUTTONDOWN = 0x020B;
        internal const uint WM_XBUTTONUP = 0x020C;
        private const uint WM_CAPTURECHANGED = 0x0215;
        internal const uint WM_POINTERUPDATE = 0x0245;
        internal const uint WM_POINTERDOWN = 0x0246;
        internal const uint WM_POINTERUP = 0x0247;
        internal const uint WM_MOUSEHWHEEL = 0x020E;

        internal const uint QS_KEY = 0x0001;
        internal const uint QS_MOUSEMOVE = 0x0002;
        internal const uint QS_MOUSEBUTTON = 0x0004;
        internal const uint QS_POSTMESSAGE = 0x0008;
        internal const uint QS_TIMER = 0x0010;
        internal const uint QS_PAINT = 0x0020;
        internal const uint QS_SENDMESSAGE = 0x0040;
        internal const uint QS_HOTKEY = 0x0080;
        internal const uint QS_ALLPOSTMESSAGE = 0x0100;
        internal const uint QS_RAWINPUT = 0x0400;
        internal const uint QS_TOUCH = 0x0800;
        internal const uint QS_POINTER = 0x1000;
        internal const uint QS_MOUSE = QS_MOUSEMOVE | QS_MOUSEBUTTON;
        internal const uint QS_INPUT = QS_MOUSE | QS_KEY | QS_RAWINPUT | QS_TOUCH | QS_POINTER;
        internal const uint QS_ALLEVENTS = QS_INPUT | QS_POSTMESSAGE | QS_TIMER | QS_PAINT | QS_HOTKEY;
        internal const uint QS_ALLINPUT = QS_ALLEVENTS | QS_SENDMESSAGE;

        // NT: what a read without PM_QS flags asks for (CalcWakeMask).
        internal const uint QS_ALLREAD = QS_ALLINPUT | QS_ALLPOSTMESSAGE;

        internal const ushort DisplayBitsPerPixel = 32;

        private const uint WA_INACTIVE = 0;
        private const uint WA_ACTIVE = 1;

        private const ulong HWND_BROADCAST = 0xFFFF;
        private const ulong FirstDeviceContextHandle = 0x770001;
        private const ulong FirstDeferWindowPosHandle = 0x780001;
        private const uint PM_REMOVE = 0x0001;
        private const int MSG64_SIZE = 48;
        private const int MSG32_SIZE = 28;
        private const int PAINTSTRUCT64_SIZE = 72;
        private const int PAINTSTRUCT32_SIZE = 64;
        private const long MaxBitmapBytes = 0x40000000;
        private const long MaxBlitPixels = MaxBitmapBytes / 4;
        private const uint BitmapCopyChunkBytes = 0x10000;

        private static readonly ConditionalWeakTable<BinaryEmulator, Win32kState> States = new();

        private sealed class Win32kState
        {
            public readonly GdiPathBudget PathBudget = new();
            public readonly Win32kMessageQueue MessageQueue = new();
            public readonly List<Win32kTimer> Timers = new();
            public readonly Dictionary<ulong, Win32kCursorIcon> CursorIcons = new();
            public ulong NextWindowlessTimerId = 1;
            public readonly Dictionary<ulong, Win32kDeviceContext> DeviceContexts = new();
            public readonly Dictionary<ulong, Win32kPenBrush> PenBrushObjects = new();

            // PALETTEENTRY values, red in the low byte.
            public readonly Dictionary<ulong, uint[]> Palettes = new();
            public readonly Dictionary<ushort, byte[]> AcceleratorTables = new();
            public readonly Dictionary<ulong, Win32kBitmap> Bitmaps = new();

            // GDI objects that a DC or one of its saved states selects, and whether they are deleted.
            public readonly Dictionary<ulong, GdiObjectUse> ObjectUses = new();
            public readonly Dictionary<ulong, GdiClipRect[]> RegionRects = new();

            // The regions of windows, which no program can delete.
            public readonly HashSet<ulong> ShapeRegions = new();
            public readonly Dictionary<ulong, Win32kFont> Fonts = new();
            public readonly Dictionary<string, IReadOnlyList<FontFamilyData>> FontFamilies = new();

            // Advance width per character, biased by one so that zero reads as unmeasured.
            public readonly Dictionary<IntPtr, int[]> CharAdvanceWidthsByFont = new();
            public readonly FontRealizations FontRealizations = new();

            public ulong StockBitmap;
            public readonly ulong[] StockObjects = new ulong[StockObjectCount];
            public readonly ulong[] UnawareStockObjects = new ulong[StockObjectCount];
            public ulong DisplaySurfaceBitmap;
            public ulong NextDeviceContext = FirstDeviceContextHandle;
            public ulong CaptureWindow;

            // The pointer, its clip and its warps are in real pixels.
            public int CursorScreenX;
            public int CursorScreenY;

            public ulong LastActiveWindow;

            public readonly Queue<ulong> PendingWindowPosChanged = new();
            public readonly List<Win32kInputAttachment> InputAttachments = new();
            public readonly List<Win32kSentNotification> SentNotifications = new();
            public ulong LastSent;
            public int QueuedNotifications;
            public ulong CursorHandle;
            public ulong UpdateLockWindow;
            public readonly ulong[] SystemCursors = new ulong[Win32k.SystemCursors.Count];
            public readonly List<ulong> SharedCursorIcons = new();
            public long CursorBytes;
            public readonly ulong[] SystemIcons = new ulong[Win32k.SystemIcons.Count];
            public bool CursorAssigned;
            public int CursorShowCount;
            public HostCursor HostCursor = HostCursor.Get(HostCursorShape.Arrow);
            public bool CursorClipped;
            public GdiClipRect CursorClip;
            public bool CursorHiddenWhileTyping;
            public bool HostFocused = true;

            // Another guest program took the foreground, and the host still has its focus here.
            public bool FocusYielded;

            // Zero when the key is up, 1 for WM_KEYDOWN, 2 for WM_SYSKEYDOWN.
            public readonly byte[] KeyDownMessage = new byte[256];
            public int KeysHeld;

            // When a click on an icon of this process gave it the right to the foreground, or 0. A newer host focus ends it.
            public long ForegroundGrantTick;
            // NT: the process flag of ApplyForegroundPolicy. The first activation, an input and 30 s end it.
            public long StartForegroundRightUntil;
            // NT: gppiInputProvider. An input that changes nothing counts, and the input of the user does not end it.
            public bool ProvidedInput;
            public ulong InjectedPressRoot;

            // The same time once the process has used the right.
            public long ForegroundTakenTick;

            // The popup menu that has the focus of the host in place of the hidden window that it belongs to.
            public ulong PopupInFront;

            // Alt was the last system key that went down. NT ends such an Alt key with WM_SYSKEYUP.
            public bool AltAlone;

            // 0x80 held, 0x01 flips on every press. Mouse buttons live here too.
            public readonly byte[] KeyState = new byte[256];

            // NT: the state of a message queue follows the input that was read from it, and KeyState the input that came.
            public readonly byte[] ReadKeyState = new byte[256];
            public readonly bool[] UnreadKeys = new bool[256];
            public bool KeyStateUnread;

            public readonly Queue<PointerWarp> PointerWarps = new();
            public readonly byte[] KeyPressedSinceQuery = new byte[256];

            public readonly Dictionary<ulong, List<Win32kDeferredWindowPos>> DeferredWindowPositions = new();
            public ulong NextDeferHandle = FirstDeferWindowPosHandle;

            public Win32kCaret Caret;
            public uint CaretBlinkTime = DefaultCaretBlinkTime;
            public readonly HashSet<uint> AllowedMessages = new();

            public Win32kClick LastClick;
            public (ulong Hwnd, uint Hit) PressedFrameButton;
            public readonly MouseTrack Track = new();
            public uint LastInputSerial;
            public bool LastInputIsKey;
            public bool HasOutsideInput;

            public uint QueuedWakeBits;
            public bool QueuedWakeBitsValid;

            public IReadOnlyList<uint> KeyboardLayouts;
            public uint KeyboardLayoutsGeneration;

            public ulong? UserPreferencesMask;

            public bool MouseInPointer;
            public uint PointerFlags;
            public uint PointerFrameId;
            public uint PointerButtonChange;
            public int PointerScreenX;
            public int PointerScreenY;
            public ulong PointerTargetHwnd;

            // Scratch lists. Never hold one across a call into the guest.
            public readonly List<GdiClipRect> RedrawArea = new();
            public readonly List<GdiClipRect> InvalidateArea = new();
            public readonly List<GdiClipRect> InvalidateSubtract = new();
            public readonly List<GdiClipRect> UnionPieces = new();

            public readonly List<GdiClipRect> ScrollClip = new();
            public readonly List<GdiClipRect> ScrollSource = new();
            public readonly List<GdiClipRect> ScrollTarget = new();
            public readonly List<GdiClipRect> ScrollValid = new();
            public readonly List<GdiClipRect> ScrollExposed = new();
            public readonly List<GdiClipRect> ScrollWork = new();

            public readonly List<GdiClipRect> RegionA = new();
            public readonly List<GdiClipRect> RegionB = new();
            public readonly List<GdiClipRect> RegionResult = new();

            public readonly List<GdiClipRect> DcArea = new();
            public readonly List<GdiClipRect> ShapeArea = new();
            public readonly List<GdiClipRect> ShapeEdge = new();
            public readonly List<GdiClipRect> ShapeRest = new();
            public readonly List<GdiClipRect> DcWork = new();
            public readonly List<GdiClipRect> ClipShift = new();
            public readonly List<GdiClipRect> ClipCombine = new();
            public readonly List<GdiClipRect> PaintArea = new();
        }

        // NT: EngSetLastError writes the 64-bit TEB. wow64 copies the error to a 32-bit program after a call, but not after a turbo thunk,
        // whose kind is above the service number in the stub.
        internal static void SetLastGdiError(BinaryEmulator Instance, uint Error)
        {
            if (!Instance.IsX86Guest || Instance.WinHelper.ReadSyscallNumber() >> 16 == 0)
                Instance.SetLastWinError(Error);
        }

        internal static NTSTATUS FailGdiCall(BinaryEmulator Instance, uint Error)
        {
            SetLastGdiError(Instance, Error);
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS FailWithError(BinaryEmulator Instance, uint Error)
        {
            Instance.SetLastWinError(Error);
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT wants the alignment only from an x64 caller.
        internal static bool IsWritableParameter(BinaryEmulator Instance, ulong Address, uint Length)
        {
            return (Instance.WinHelper.PointerSize != 8 || (Address & 3) == 0) && Instance.WinHelper.ProbeForWrite(Address, Length) == NTSTATUS.STATUS_SUCCESS;
        }

        // For a call that answers a handle or a BOOL and takes its error from a status.
        internal static NTSTATUS FailWithStatus(BinaryEmulator Instance, NTSTATUS Status)
        {
            SetLastStatus(Instance, Status, true);
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static void GetRegionScratch(BinaryEmulator Instance, out List<GdiClipRect> A, out List<GdiClipRect> B, out List<GdiClipRect> Result)
        {
            Win32kState State = GetState(Instance);
            A = State.RegionA;
            B = State.RegionB;
            Result = State.RegionResult;
            A.Clear();
            B.Clear();
            Result.Clear();
        }

        internal struct Win32kDeferredWindowPos
        {
            public ulong Hwnd;
            public ulong InsertAfter;
            public int X;
            public int Y;
            public int Width;
            public int Height;
            public uint Flags;
        }

        internal sealed class Win32kCursorIcon
        {
            public ushort ResourceType;
            public ulong MaskBitmap;
            public ulong ColorBitmap;
            public int Width;
            public int Height;
            public int HotspotX;
            public int HotspotY;
            public uint Flags;
            public uint BitsPerPixel;

            public bool IsEmpty;

            // The resource it came from. A name that is a number is in Id.
            public string Module;
            public string Name;
            public ulong Id;

            // Of an animated one, which has no image of its own.
            public ulong[] Frames;
            public int[] Steps;
            public uint[] Rates;

            public HostCursor Host;

            public int ChargedBytes;
        }

        internal sealed class Win32kTimer
        {
            public ulong Hwnd;
            public ulong Id;
            public ulong Proc;
            public uint Elapse;
            public long Due;
            public uint ThreadId;

            // NT: TMRF_SYSTEM. SetTimer and KillTimer do not find it, and a read gives WM_SYSTIMER.
            public bool IsSystem;

            internal uint Message => IsSystem ? WM_SYSTIMER : WM_TIMER;
        }

        internal sealed class Win32kCaret
        {
            public ulong Hwnd;
            public ulong Bitmap;
            public int X;
            public int Y;
            public int Width;
            public int Height;
            public int ShowCount;
        }

        private sealed class Win32kFont
        {
            public FontDescription Description;
            public IntPtr HostFont;
            public byte[] EnumLogFont;
        }

        private sealed class GdiObjectUse
        {
            public int Uses;
            public ulong OwnerDc;
            public bool DeletePending;
        }

        private struct Win32kDcState
        {
            public ulong Bitmap;
            public ulong Font;
            public GdiClipRect[] Clip;
            public WorldTransform World;
            public uint MapMode;
            public bool ArcsClockwise;
            public int DashPosition;
            public ulong DrawnPen;
            public GdiPoint Position;
            public DcTransform PositionTransform;
            public GdiPath Path;
            public bool PathIsOpen;
            public float MiterLimit;

            // Rented, DcAttributeSaveSize bytes used.
            public byte[] Attributes;
        }

        // NT: DC::vCopyTo saves and restores this much of DC_ATTR.
        private const int DcAttributeSaveSize = 0x1B0;

        private sealed class Win32kDeviceContext
        {
            public ulong Handle;
            public ulong Hwnd;
            public bool WindowDc;
            public bool Owned;
            public bool Display;

            public bool OfDesktop;
            public ForeignWindows.Surface Foreign;
            public ulong SelectedBitmap;
            public ulong SelectedFont;
            public ulong SelectedPalette;
            public List<Win32kDcState> SavedStates;

            public WorldTransform World = WorldTransform.Identity;
            public uint MapMode = WinSysHelper.MapModeText;
            public bool ArcsClockwise;

            // Logical units are pixels.
            public bool IsPlain => MapMode == WinSysHelper.MapModeText && World.IsShift;

            // Where the next line goes on in the dashes of a thin pen, and the pen of the last shape.
            public int DashPosition;
            public ulong DrawnPen;

            // The current position in 1/16 pixels, valid with the transform it was made with.
            public GdiPoint Position;
            public DcTransform PositionTransform;

            public GdiPath Path;
            public bool PathIsOpen;
            public float MiterLimit = WidePen.DefaultMiterLimit;

            // Device coordinates. Null when not set.
            public GdiClipRect[] Clip;
            public GdiClipRect[] PaintArea;

            // Caches, valid while their source arrays are unchanged.
            public GdiClipRect[] CombinedClip;
            public GdiClipRect[] CombinedClipSource;
            public GdiClipRect[] CombinedPaintArea;
            public GdiClipRect[] DrawClip;
            public GdiClipRect[] DrawClipSource;
            public GdiClipRect[] DrawClipVisible;
            public int DrawClipX;
            public int DrawClipY;

            public uint BoundsFlags;
            public int BoundsLeft;
            public int BoundsTop;
            public int BoundsRight;
            public int BoundsBottom;
        }

        private static Win32kState GetState(BinaryEmulator Instance)
        {
            if (Instance?.Win32kStateCache is Win32kState Cached)
                return Cached;

            return FindState(Instance);
        }

        private static Win32kState FindState(BinaryEmulator Instance)
        {
            Win32kState State = States.GetValue(Instance, static _ => new Win32kState());
            Volatile.Write(ref Instance.Win32kStateCache, State);
            return State;
        }

        internal const uint SwpNoSize = 0x0001;
        internal const uint SwpNoMove = 0x0002;
        internal const uint SwpNoZOrder = 0x0004;
        internal const uint SwpNoRedraw = 0x0008;
        internal const uint SwpNoActivate = 0x0010;
        internal const uint SwpFrameChanged = 0x0020;

        internal static bool ApplyWindowPos(BinaryEmulator Instance, in Win32kDeferredWindowPos Position)
        {
            const uint SWP_NOSIZE = SwpNoSize;
            const uint SWP_NOMOVE = SwpNoMove;
            const uint SWP_NOZORDER = SwpNoZOrder;
            const uint SWP_SHOWWINDOW = 0x0040;
            const uint SWP_HIDEWINDOW = 0x0080;

            WinWindow Window = Instance.WinHelper.GetWindow(Position.Hwnd);
            if (Window == null)
                return false;

            bool WasVisible = Window.Visible;
            int OldX = Window.X;
            int OldY = Window.Y;
            uint OldWidth = Window.Width;
            uint OldHeight = Window.Height;

            if ((Position.Flags & SWP_NOMOVE) == 0)
            {
                Window.X = Position.X;
                Window.Y = Position.Y;
            }

            if ((Position.Flags & SWP_NOSIZE) == 0)
            {
                Window.Width = (uint)Math.Max(Position.Width, 0);
                Window.Height = (uint)Math.Max(Position.Height, 0);
            }

            Window.NotePlaceRequest(Window.X != OldX || Window.Y != OldY, Window.Width != OldWidth || Window.Height != OldHeight);

            if ((Position.Flags & SWP_HIDEWINDOW) != 0)
                SetVisible(Window, false);
            else if ((Position.Flags & SWP_SHOWWINDOW) != 0)
                SetVisible(Window, true);

            bool Restacked = (Position.Flags & SWP_NOZORDER) == 0 && Instance.WinHelper.UpdateWindowZOrder(Position.Hwnd, Position.InsertAfter);

            // NT: xxxCalcValidRects computes the new client area before it invalidates.
            if (Window.Width != OldWidth || Window.Height != OldHeight || (Position.Flags & SwpFrameChanged) != 0)
            {
                DropOutdatedFrame(Window);
                Window.MenuBarStale = true;
                Win32kMenu.UpdateBar(Instance, Window);
            }

            InvalidateAfterWindowPos(Instance, Window, WasVisible, Position.Flags, OldX, OldY, OldWidth, OldHeight, Restacked);

            Instance.WinHelper.MaterializeUserWindow(Window);
            ActivateAfterShow(Instance, Window, WasVisible && !Window.Visible, Window.Visible && (Position.Flags & SwpNoActivate) == 0);
            return true;
        }

        internal static void ActivateAfterShow(BinaryEmulator Instance, WinWindow Window, bool Leaving, bool Activate)
        {
            if (Window.ParentHwnd != 0)
                return;

            if (Leaving && Window.Hwnd == Instance.WinHelper.ActiveWindow)
                ActivateNextWindow(Instance, Window);
            else if (Activate && CanActivateImplicitly(Window))
                ActivateWindow(Instance, Window, false);
        }

        internal const uint SwpNoSendChanging = 0x0400;
        internal const uint SwpNoClientSize = 0x0800;
        internal const uint SwpNoClientMove = 0x1000;
        private const uint SwpNothingChanged = 0x1807;
        private const uint SwpChangeMask = 0x18E7;
        private const int WindowPosStructSize = 0x28;
        private const int WindowPosStructSize32 = 0x1C;

        internal static bool IsOverlapped(WinWindow Window) => (Window.Style & (WindowStyleChild | WindowStylePopup)) == 0;

        internal const uint SwpShowWindow = 0x0040;
        internal const uint SwpHideWindow = 0x0080;

        /// <returns>False when another process holds the session lock. Nothing changed then.</returns>
        internal static bool TryChangeParent(BinaryEmulator Instance, WinWindow Window, ulong NewParentHwnd, out uint Error, out ulong Previous)
        {
            Previous = 0;
            Error = ERROR_INVALID_WINDOW_HANDLE;
            WinWindow NewParent = Win32kMessageOnlyParent.IsHwndMessage(NewParentHwnd) ? Win32kMessageOnlyParent.Ensure(Instance)
                : Instance.WinHelper.GetSessionWindow(NewParentHwnd);
            if (NewParentHwnd != 0 && NewParent is not { Destroyed: false })
                return true;

            // NT: only between windows of one process.
            Error = ERROR_INVALID_STATE;
            if (NewParent?.Foreign == null && Win32kDpi.GivesContext(NewParent) && NewParent.DpiContext != Window.DpiContext)
                return true;

            // NT: ValidateNewParent refuses a window that the window owns.
            Error = ERROR_INVALID_PARAMETER;
            WinWindow Owner = NewParent;
            for (int Depth = 0; Owner != null && Depth < MaxWindowTreeDepth; Depth++)
            {
                if (Depth != 0 && Owner == Window)
                    return true;

                Owner = Instance.WinHelper.GetSessionWindow(Owner.OwnerHwnd);
            }

            ulong Before = Window.ParentHwnd;
            if (!Instance.WinHelper.TryReparentWindow(Window, NewParent?.Hwnd ?? 0, out bool Busy))
                return !Busy;

            // NT: the window is hidden and shown again, and its thread hears of both.
            if (Window.Visible && !IsOwnedByCurrentThread(Instance, Window))
            {
                PostNotification(Instance, Window.Hwnd, WM_SHOWWINDOW, 0, 0, WithoutSender: false);
                PostNotification(Instance, Window.Hwnd, WM_SHOWWINDOW, 1, 0, WithoutSender: false);
                QueueWindowPosChanged(Instance, GetState(Instance), Window.Hwnd, SwpNothingChanged | SwpNoActivate | SwpShowWindow);
            }

            Error = 0;
            Previous = Before != 0 ? Before : Instance.WinHelper.DesktopWindowHandle;
            return true;
        }

        // NT: _FChildVisible.
        internal static bool IsParentShown(BinaryEmulator Instance, WinWindow Window)
        {
            for (int Depth = 0; Window.ParentHwnd != 0 && Depth < MaxWindowTreeDepth; Depth++)
            {
                Window = Instance.WinHelper.GetSessionWindow(Window.ParentHwnd);
                if (Window == null || !Window.Visible)
                    return Window == null;
            }

            return true;
        }

        internal static bool SendOwedSizeMove(BinaryEmulator Instance, WinWindow Window, ulong Result)
        {
            if (!Window.SizeMoveOwed)
                return false;

            if (IsOwnedByCurrentThread(Instance, Window))
                return ContinueShowWindow(Instance, new WinWindowShow { Hwnd = Window.Hwnd, Step = WinWindowShowStep.Size, Result = Result });

            Window.SizeMoveOwed = false;
            GetClientRect(Instance, Window, out int Left, out int Top, out int Width, out int Height);
            PostNotification(Instance, Window.Hwnd, WM_SIZE, 0, HostEventQueue.MakeLParam(Width, Height), WithoutSender: false);
            PostNotification(Instance, Window.Hwnd, WM_MOVE, 0, HostEventQueue.MakeLParam(Left, Top), WithoutSender: false);
            return false;
        }

        // NT: the part of xxxShowWindowEx that changes neither the minimized nor the maximized state.
        internal static bool ContinueShowWindow(BinaryEmulator Instance, WinWindowShow Show)
        {
            while (Show.Step != WinWindowShowStep.Done)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Show.Hwnd);
                if (Window == null || Window.Destroyed)
                    return false;

                switch (Show.Step++)
                {
                    case WinWindowShowStep.Command:
                        if (Show.RestoresToMaximized)
                        {
                            SetShowState(Window, Window.Minimized, true);
                            Window.WasMaximized = true;
                        }

                        return NtUserShowWindow.Show(Instance, Window, Show.Command, Show.Result);

                    case WinWindowShowStep.Message:
                        if (InvokeWindowProc(Instance, Show.Hwnd, Window.WndProc, WM_SHOWWINDOW, Show.Shows ? 1UL : 0UL, 0, Show))
                            return true;
                        break;

                    case WinWindowShowStep.Position:
                        if (Show.Shows)
                        {
                            if (Window.ParentHwnd == 0)
                                Instance.WinHelper.LinkTopLevelWindow(Window);
                            Instance.WinHelper.SetThreadWindowContext(Window);
                        }

                        if (!IsParentShown(Instance, Window))
                        {
                            SetVisible(Window, Show.Shows);
                            Instance.WinHelper.MaterializeUserWindow(Window);
                            break;
                        }

                        Win32kDeferredWindowPos Position = new Win32kDeferredWindowPos { Hwnd = Show.Hwnd, Flags = Show.PositionFlags };
                        if (SendWindowPos(Instance, Window, new WinWindowPosChange { Position = Position, Result = Show.Result, Then = Show }))
                            return true;
                        break;

                    case WinWindowShowStep.Size:
                        if (!Window.SizeMoveOwed)
                            return false;

                        Window.SizeMoveOwed = false;
                        GetClientSize(Instance, Window, out int Width, out int Height);
                        if (InvokeWindowProc(Instance, Show.Hwnd, Window.WndProc, WM_SIZE,
                            Window.Minimized ? SIZE_MINIMIZED : Window.Maximized ? SIZE_MAXIMIZED : 0, HostEventQueue.MakeLParam(Width, Height), Show))
                            return true;
                        break;

                    case WinWindowShowStep.Move:
                        GetClientRect(Instance, Window, out int Left, out int Top, out _, out _);
                        if (InvokeWindowProc(Instance, Show.Hwnd, Window.WndProc, WM_MOVE, 0, HostEventQueue.MakeLParam(Left, Top), Show))
                            return true;
                        break;
                }
            }

            return false;
        }

        // True while a window procedure runs. ContinueWindowPos then finishes the change.
        internal static bool SendWindowPos(BinaryEmulator Instance, WinWindow Window, in Win32kDeferredWindowPos Position)
        {
            return SendWindowPos(Instance, Window, new WinWindowPosChange { Position = Position });
        }

        internal static bool SendWindowPos(BinaryEmulator Instance, WinWindow Window, WinWindowPosChange Change)
        {
            if ((Change.Position.Flags & SwpNoSendChanging) == 0 && IsOwnedByCurrentThread(Instance, Window)
                && SendWindowPosMessage(Instance, Window, WM_WINDOWPOSCHANGING, Change.Position, Change))
            {
                return true;
            }

            return FinishWindowPos(Instance, Window, Change);
        }

        private static bool SendWindowPositions(BinaryEmulator Instance, List<Win32kDeferredWindowPos> Positions, int Start, ulong Result = 1)
        {
            // NT: xxxEndDeferWindowPosEx activates the first window that asks for it.
            int Activated = 0;
            while (Activated < Positions.Count && (Positions[Activated].Flags & SwpNoActivate) != 0)
                Activated++;

            for (int i = Start; i < Positions.Count; i++)
            {
                WinWindow Window = Instance.WinHelper.GetSessionWindow(Positions[i].Hwnd);
                if (Window?.Foreign != null)
                    RemoteWindowChange.PostPosition(Instance, Window, Positions[i]);
                else if (Window != null && SendWindowPos(Instance, Window, new WinWindowPosChange
                    { Position = Positions[i], Batch = Positions, Next = i + 1, Activates = i == Activated, Result = Result }))
                {
                    return true;
                }
            }

            return false;
        }

        internal static bool ContinueWindowPos(BinaryEmulator Instance, WinWindowPosChange Change, out ulong Result)
        {
            Result = Change.Result;
            WinWindow Window = Change.Changed ? null : Instance.WinHelper.GetWindow(Change.Position.Hwnd);
            if (Window != null && !Window.Destroyed && Change.Applied)
            {
                if (SendWindowPosChanged(Instance, Window, Change))
                    return true;
            }
            else if (Window != null && !Window.Destroyed)
            {
                if (Change.CalculatedClient != 0)
                    TakeCalculatedClient(Instance, Window, Change);
                else
                    ReadWindowPos(Instance, Change.WindowPos, ref Change.Position);

                if (FinishWindowPos(Instance, Window, Change))
                    return true;
            }
            else if (!Change.Applied && Change.Batch == null)
            {
                Result = 0;
                return false;
            }

            if (Change.Then != null)
                return Change.Then.Resume(Instance, ref Result);

            return Change.Batch != null && SendWindowPositions(Instance, Change.Batch, Change.Next, Change.Result);
        }

        // NT: xxxCalcValidRects.
        private static uint DropVisibleFlags(uint Flags, bool Visible)
        {
            if (Visible)
                return Flags & ~SwpShowWindow;

            Flags &= ~SwpHideWindow;
            return (Flags & SwpShowWindow) == 0 ? Flags | SwpNoRedraw : Flags;
        }

        internal static void ReadWindowPos(BinaryEmulator Instance, ulong Address, ref Win32kDeferredWindowPos Position)
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            int Size = PointerSize == 8 ? WindowPosStructSize : WindowPosStructSize32;
            Span<byte> Data = stackalloc byte[WindowPosStructSize];
            Data = Data.Slice(0, Size);
            if (!Instance.ReadMemory(Address, Data, (uint)Size))
                return;

            Position.InsertAfter = WinSysHelper.ReadPointerField(Data, 1, PointerSize);
            Span<byte> Geometry = Data.Slice(2 * (int)PointerSize);
            Position.X = BinaryPrimitives.ReadInt32LittleEndian(Geometry.Slice(0x00));
            Position.Y = BinaryPrimitives.ReadInt32LittleEndian(Geometry.Slice(0x04));
            Position.Width = BinaryPrimitives.ReadInt32LittleEndian(Geometry.Slice(0x08));
            Position.Height = BinaryPrimitives.ReadInt32LittleEndian(Geometry.Slice(0x0C));
            Position.Flags = BinaryPrimitives.ReadUInt32LittleEndian(Geometry.Slice(0x10));
        }

        // NT: TransformSWPCoords.
        internal static void ConvertWindowPos(BinaryEmulator Instance, WinWindow Window, ref Win32kDeferredWindowPos Position)
        {
            uint From = Win32kDpi.GetThreadContext(Instance);
            if (Win32kDpi.HaveSamePixels(From, Window.DpiContext))
                return;

            if ((Position.Flags & (SwpNoMove | SwpNoSize)) == 0 && Window.ParentHwnd == 0)
            {
                GdiClipRect Rect = Win32kDpi.ConvertRect(MakeRect(Position.X, Position.Y, (uint)Math.Max(Position.Width, 0), (uint)Math.Max(Position.Height, 0)),
                    From, Window.DpiContext);
                (Position.X, Position.Y, Position.Width, Position.Height) = (Rect.Left, Rect.Top, Rect.Right - Rect.Left, Rect.Bottom - Rect.Top);
                return;
            }

            Win32kDpi.ConvertPoint(ref Position.X, ref Position.Y, From, Window.DpiContext);
            Win32kDpi.ConvertPoint(ref Position.Width, ref Position.Height, From, Window.DpiContext);
        }

        // NT: xxxCalcValidRects and xxxSendChangedMsgs skip what did not change.
        private static bool FinishWindowPos(BinaryEmulator Instance, WinWindow Window, WinWindowPosChange Change)
        {
            if (!Change.ClientCalculated && SendCalculateClient(Instance, Window, Change))
                return true;

            int OldX = Window.X;
            int OldY = Window.Y;
            uint OldWidth = Window.Width;
            uint OldHeight = Window.Height;
            uint OldExStyle = Window.ExStyle;
            bool WasVisible = Window.Visible;
            int OldZOrder = Instance.WinHelper.GetZOrderIndex(Window);
            GetClientRect(Instance, Window, out int OldClientX, out int OldClientY, out int OldClientWidth, out int OldClientHeight);
            if (Window.Minimized)
                OldClientWidth = OldClientHeight = 0;
            if (Change.HasOldClient)
            {
                OldClientX = Change.OldClientX;
                OldClientY = Change.OldClientY;
                OldClientWidth = Change.OldClientWidth;
                OldClientHeight = Change.OldClientHeight;
            }

            if (Change.ClientCalculated)
            {
                Window.OwnFrame = Change.OwnFrame;
                Window.FrameOutdated = false;
            }

            if (!Change.SetsShape)
            {
                ApplyWindowPos(Instance, Change.Position);
            }
            else
            {
                GdiClipRect[] OldShape = Window.Shape;
                SetShape(Instance, Window, Change.Shape);
                ApplyWindowPos(Instance, Change.Position with { Flags = Change.Position.Flags | SwpNoRedraw });
                if ((Change.Position.Flags & SwpNoRedraw) == 0)
                    InvalidateAfterShape(Instance, Window, OldShape);
            }

            // A child move changes no host frame.
            if (Window.ParentHwnd == 0)
                Instance.WinHelper.PresentDesktop();

            uint Flags = DropVisibleFlags(Change.Position.Flags, WasVisible) | SwpNoClientSize | SwpNoClientMove;
            if (Window.X == OldX && Window.Y == OldY)
                Flags |= SwpNoMove;
            if (Window.Width == OldWidth && Window.Height == OldHeight)
                Flags |= SwpNoSize;

            // NT: ValidateZorder drops a restack that changes nothing.
            if (Window.ExStyle == OldExStyle && Instance.WinHelper.GetZOrderIndex(Window) == OldZOrder)
                Flags |= SwpNoZOrder;

            GetClientRect(Instance, Window, out int ClientX, out int ClientY, out int ClientWidth, out int ClientHeight);
            if (Window.Minimized)
                ClientWidth = ClientHeight = 0;
            if (ClientX != OldClientX || ClientY != OldClientY)
                Flags &= ~SwpNoClientMove;
            if (ClientWidth != OldClientWidth || ClientHeight != OldClientHeight)
                Flags &= ~SwpNoClientSize;

            Change.Position.X = Window.X;
            Change.Position.Y = Window.Y;
            Change.Position.Width = (int)Window.Width;
            Change.Position.Height = (int)Window.Height;
            Change.Position.Flags = Flags;
            Change.Applied = true;

            // NT: xxxSwpActivate.
            if (Change.Activates && (Flags & SwpNoActivate) == 0 && IsChild(Window) && IsOwnedByCurrentThread(Instance, Window)
                && InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_CHILDACTIVATE, 0, 0, Change))
            {
                return true;
            }

            return SendWindowPosChanged(Instance, Window, Change);
        }

        private const uint WM_CHILDACTIVATE = 0x0022;

        private static bool SendWindowPosChanged(BinaryEmulator Instance, WinWindow Window, WinWindowPosChange Change)
        {
            Change.Changed = true;
            if ((Change.Position.Flags & SwpChangeMask) == SwpNothingChanged)
                return false;

            if (!IsOwnedByCurrentThread(Instance, Window))
            {
                QueueWindowPosChanged(Instance, GetState(Instance), Window.Hwnd, Change.Position.Flags);
                return false;
            }

            return SendWindowPosMessage(Instance, Window, WM_WINDOWPOSCHANGED, Change.Position, Change);
        }

        // NCCALCSIZE_PARAMS is three rectangles and a pointer to the WINDOWPOS.
        private const int CalculateClientRects = 3;

        // NT: xxxCalcValidRects asks when the size changes or the frame does. A child's rectangles are in its parent's client area.
        private static bool SendCalculateClient(BinaryEmulator Instance, WinWindow Window, WinWindowPosChange Change)
        {
            Win32kDeferredWindowPos Position = Change.Position;
            if ((Position.Flags & SwpNoMove) != 0)
            {
                Position.X = Window.X;
                Position.Y = Window.Y;
            }

            if ((Position.Flags & SwpNoSize) != 0)
            {
                Position.Width = (int)Window.Width;
                Position.Height = (int)Window.Height;
            }

            Position.Width = Math.Max(Position.Width, 0);
            Position.Height = Math.Max(Position.Height, 0);
            if (Position.X == Window.X && Position.Y == Window.Y)
                Position.Flags |= SwpNoMove;
            if (Position.Width == (int)Window.Width && Position.Height == (int)Window.Height)
                Position.Flags |= SwpNoSize;
            Position.Flags = DropVisibleFlags(Position.Flags, Window.Visible) | SwpNoClientSize | SwpNoClientMove;

            if ((Position.Flags & (SwpNoSize | SwpFrameChanged)) == SwpNoSize || !IsOwnedByCurrentThread(Instance, Window)
                || !TryBeginWindowProcCallback(Instance, Window.WndProc, out ulong Callback, out ulong ArgumentBuffer))
                return false;

            GetClientRect(Instance, Window, out int ClientX, out int ClientY, out int ClientWidth, out int ClientHeight);
            if (Change.HasOldClient)
                (ClientX, ClientY, ClientWidth, ClientHeight) = (Change.OldClientX, Change.OldClientY, Change.OldClientWidth, Change.OldClientHeight);

            bool Wide = Is64(Instance);
            int PointerSize = Instance.WinHelper.PointerSize;
            ulong Parameters = ArgumentBuffer + WindowProcArgumentHeaderSize;
            Span<byte> Data = stackalloc byte[CalculateClientRects * GuestRectSize + 8 + WindowPosStructSize];
            Data.Clear();
            WriteGuestRect(Data, MakeRect(Position.X, Position.Y, (uint)Position.Width, (uint)Position.Height));
            WriteGuestRect(Data.Slice(GuestRectSize), MakeRect(Window.X, Window.Y, Window.Width, Window.Height));
            WriteGuestRect(Data.Slice(2 * GuestRectSize), MakeRect(ClientX, ClientY, (uint)ClientWidth, (uint)ClientHeight));
            int PositionOffset = CalculateClientRects * GuestRectSize + PointerSize;
            WinSysHelper.WritePointerField(Data.Slice(CalculateClientRects * GuestRectSize), 0, (uint)PointerSize, Parameters + (ulong)PositionOffset);
            WinSysHelper.WriteWindowPos(Data.Slice(PositionOffset, Wide ? WindowPosStructSize : WindowPosStructSize32), Wide, Position);
            if (!Instance._emulator.WriteMemory(Parameters, Data))
                return false;

            Change.Position = Position;
            Change.CalculatedClient = Parameters;
            return EnterWindowProc(Instance, Callback, ArgumentBuffer, Window, WM_NCCALCSIZE, 1, Parameters, Change);
        }

        internal static bool SendCalculateClient(BinaryEmulator Instance, WinWindow Window, WinWindowCreation Creation)
        {
            if (!TryBeginWindowProcCallback(Instance, Window.WndProc, out ulong Callback, out ulong ArgumentBuffer))
                return false;

            GetAbsoluteWindowPosition(Instance, Window, out int Left, out int Top);
            Creation.CalculatedClient = ArgumentBuffer + WindowProcArgumentHeaderSize;
            if (!TryWriteGuestRect(Instance, Creation.CalculatedClient, MakeRect(Left, Top, Window.Width, Window.Height)))
                return false;

            return EnterWindowProc(Instance, Callback, ArgumentBuffer, Window, WM_NCCALCSIZE, 0, Creation.CalculatedClient, Creation);
        }

        private const uint WM_GETMINMAXINFO = 0x0024;

        // MINMAXINFO is five points: the minimized size, the maximized size and place, and the two track sizes.
        private const int MinMaxInfoSize = 40;
        private const int MinMaxMaximum = 8;

        internal static bool IsSmallerThanWorkArea(WinWindow Window)
        {
            GdiClipRect Work = Win32kDpi.GetWorkArea(Window.DpiContext);
            return Window.Width < Work.Right - Work.Left || Window.Height < Work.Bottom - Work.Top;
        }

        // NT: the borders of a maximized child lie outside the client area of its parent.
        internal static GdiClipRect GetMaximizedPlace(BinaryEmulator Instance, WinWindow Window)
        {
            GdiClipRect Around = Win32kDpi.GetScreenRect(Window.DpiContext);
            if (Instance.WinHelper.GetSessionWindow(Window.ParentHwnd) is { } Parent)
                GetClientSize(Instance, Parent, out Around.Right, out Around.Bottom);

            GetOuterFrame(Instance, Window, out int Border, out _);
            return new GdiClipRect { Left = -Border, Top = -Border, Right = Around.Right + Border, Bottom = Around.Bottom + Border };
        }

        // NT: xxxInitSendValidateMinMaxInfoEx.
        internal static bool SendMinMaxInfo(BinaryEmulator Instance, WinWindow Window, in GdiClipRect Maximum, out ulong Address, WinCallbackContinuation Then)
        {
            Address = 0;
            if (!IsOwnedByCurrentThread(Instance, Window) || !TryBeginWindowProcCallback(Instance, Window.WndProc, out ulong Callback, out ulong ArgumentBuffer))
                return false;

            uint Dpi = Win32kDpi.GetDpi(Window.DpiContext);
            uint SystemDpi = HostDisplayMetrics.SystemDpi;
            GetOuterFrame(Instance, Window, out int Border, out int Caption);
            bool Titled = Caption != 0 && (Window.ExStyle & WindowExStyleToolWindow) == 0;
            int Around = WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricPaddedBorder, Dpi) + 2;
            GdiClipRect Screen = Win32kDpi.GetScreenRect(Window.DpiContext);

            Span<int> Info = stackalloc int[MinMaxInfoSize / sizeof(int)]
            {
                WinSysHelper.MinimizedWidth(SystemDpi),
                WinSysHelper.MinimizedHeight(SystemDpi),
                Maximum.Right - Maximum.Left,
                Maximum.Bottom - Maximum.Top,
                Maximum.Left,
                Maximum.Top,
                Titled ? WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricMinimumWidth, Dpi) : Math.Max(2 * Border, 2),
                Titled ? WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricMinimumHeight, Dpi) : Math.Max(2 * Border, 2),
                Screen.Right - Screen.Left + 2 * (WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricFrameWidth, Dpi) + Around),
                Screen.Bottom - Screen.Top + 2 * (WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricFrameHeight, Dpi) + Around),
            };
            ulong Parameters = ArgumentBuffer + WindowProcArgumentHeaderSize;
            if (!Instance.WriteMemory(Parameters, MemoryMarshal.AsBytes(Info)))
                return false;

            Address = Parameters;
            return EnterWindowProc(Instance, Callback, ArgumentBuffer, Window, WM_GETMINMAXINFO, 0, Parameters, Then);
        }

        internal static void ReadMaximizedPlace(BinaryEmulator Instance, ulong Address, ref GdiClipRect Maximum)
        {
            // The size comes first.
            if (TryReadGuestRect(Instance, Address + MinMaxMaximum, out GdiClipRect Asked))
                Maximum = MakeRect(Asked.Right, Asked.Bottom, (uint)Math.Max(Asked.Left, 0), (uint)Math.Max(Asked.Top, 0));
        }

        // NT: xxxAdjustSize.
        internal static bool HasSizeLimits(WinWindow Window) => IsOverlapped(Window) || (Window.Style & WindowStyleThickFrame) != 0;

        internal static void LimitSize(BinaryEmulator Instance, WinWindow Window, ulong Address, ref int Width, ref int Height)
        {
            const int MaxSize = 0xFFFF;

            Span<int> Info = stackalloc int[MinMaxInfoSize / sizeof(int)];
            if (!Instance.ReadMemory(Address, MemoryMarshal.AsBytes(Info)))
                return;

            GetOuterFrame(Instance, Window, out int Border, out _);
            (int LeastX, int LeastY) = Window.Minimized ? (Info[0], Info[1]) : (Math.Max(Info[6], 2 * Border), Math.Max(Info[7], 2 * Border));
            (int MostX, int MostY) = Window.Minimized ? (Info[2], Info[3]) : (Info[8], Info[9]);
            Width = Math.Clamp(Math.Max(Math.Min(Width, MostX), LeastX), 0, MaxSize);
            Height = Math.Clamp(Math.Max(Math.Min(Height, MostY), LeastY), 0, MaxSize);
        }

        private static bool LimitChangingSize(BinaryEmulator Instance, WinWindow Window, ulong WindowPos)
        {
            Win32kDeferredWindowPos Position = default;
            Position.Flags = SwpNoSize;
            ReadWindowPos(Instance, WindowPos, ref Position);
            if ((Position.Flags & SwpNoSize) != 0 || !HasSizeLimits(Window))
                return false;

            WinSizeLimit Limit = new WinSizeLimit { Hwnd = Window.Hwnd, WindowPos = WindowPos };
            return SendMinMaxInfo(Instance, Window, GetMaximizedPlace(Instance, Window), out Limit.Limits, Limit);
        }

        internal static void FinishChangingSize(BinaryEmulator Instance, WinSizeLimit Limit)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Limit.Hwnd);
            ulong SizeAddress = Limit.WindowPos + 2 * (ulong)Instance.WinHelper.PointerSize + 2 * sizeof(int);
            Span<int> Size = stackalloc int[2];
            if (Window == null || !Instance.ReadMemory(SizeAddress, MemoryMarshal.AsBytes(Size)))
                return;

            LimitSize(Instance, Window, Limit.Limits, ref Size[0], ref Size[1]);
            Instance.WriteMemory(SizeAddress, MemoryMarshal.AsBytes(Size));
        }

        // NT: ParkIcon. The minimized windows stand in rows from the lower left corner of the parent.
        internal static GdiClipRect FindMinimizedPlace(BinaryEmulator Instance, WinWindow Window)
        {
            const int MaxPlaces = 5000;

            WinWindow Parent = Instance.WinHelper.GetSessionWindow(Window.ParentHwnd);
            int Width = WinSysHelper.MinimizedWidth(HostDisplayMetrics.SystemDpi);
            int Height = WinSysHelper.MinimizedHeight(HostDisplayMetrics.SystemDpi);

            // A parent in another process can be gone before the thread of its child ends the child.
            if (Parent == null)
                return MakeRect(Window.X, Window.Y, (uint)Width, (uint)Height);

            GetClientSize(Instance, Parent, out int ParentWidth, out int ParentHeight);
            int Columns = Math.Max(ParentWidth / Width, 1);

            GdiClipRect Place = default;
            for (int Index = 0; Index < MaxPlaces; Index++)
            {
                Place = MakeRect(Index % Columns * Width, ParentHeight - Height * (Index / Columns + 1), (uint)Width, (uint)Height);
                if (!IsPlaceTaken(Instance, Parent, Window, Place))
                    break;
            }

            return Place;
        }

        // NT: xxxArrangeIconicWindows.
        internal static bool ArrangeMinimizedWindows(BinaryEmulator Instance, WinWindow Parent, out int Count)
        {
            const uint NoCopyBits = 0x0100;

            GetClientSize(Instance, Parent, out int ParentWidth, out int ParentHeight);
            int Width = WinSysHelper.MinimizedWidth(HostDisplayMetrics.SystemDpi);
            int Height = WinSysHelper.MinimizedHeight(HostDisplayMetrics.SystemDpi);
            int Columns = Math.Max(ParentWidth / Width, 1);

            List<WinWindow> Minimized = new List<WinWindow>();
            for (int i = Parent.Children.Count - 1; i >= 0; i--)
            {
                if (Instance.WinHelper.GetWindow(Parent.Children[i]) is { Visible: true, Minimized: true } Child)
                    Minimized.Add(Child);
            }

            List<WinWindow> Ordered = new List<WinWindow>(Minimized.Count);
            foreach (WinWindow Child in Minimized)
            {
                int At = 0;
                while (At < Ordered.Count && !StandsBefore(Child, Ordered[At]))
                    At++;
                Ordered.Insert(At, Child);
            }

            List<Win32kDeferredWindowPos> Positions = new List<Win32kDeferredWindowPos>(Ordered.Count);
            for (int i = 0; i < Ordered.Count; i++)
            {
                Positions.Add(new Win32kDeferredWindowPos
                {
                    Hwnd = Ordered[i].Hwnd,
                    X = i % Columns * Width,
                    Y = ParentHeight - Height * (i / Columns + 1),
                    Width = Width,
                    Height = Height,
                    Flags = SwpNoZOrder | SwpNoActivate | NoCopyBits,
                });
            }

            Count = Positions.Count;
            return SendWindowPositions(Instance, Positions, 0, (ulong)Count);

            bool StandsBefore(WinWindow First, WinWindow Second)
            {
                int FirstRow = NearestRow(First);
                int SecondRow = NearestRow(Second);
                return FirstRow != SecondRow ? FirstRow < SecondRow : First.X < Second.X;
            }

            int NearestRow(WinWindow Child) => (int)Math.Floor(((long)ParentHeight + Height / 2 - Child.Y) / (double)Height);
        }

        private static bool IsPlaceTaken(BinaryEmulator Instance, WinWindow Parent, WinWindow Except, in GdiClipRect Place)
        {
            if (Parent == null)
                return false;

            foreach (ulong Hwnd in Parent.Children)
            {
                WinWindow Sibling = Instance.WinHelper.GetWindow(Hwnd);
                if (Sibling is { Visible: true, Minimized: true } && Sibling != Except
                    && !IsEmpty(Intersect(MakeRect(Sibling.X, Sibling.Y, Sibling.Width, Sibling.Height), Place)))
                {
                    return true;
                }
            }

            return false;
        }

        private static void TakeCalculatedClient(BinaryEmulator Instance, WinWindow Window, WinWindowPosChange Change)
        {
            GdiClipRect WindowRect = MakeRect(Change.Position.X, Change.Position.Y, (uint)Change.Position.Width, (uint)Change.Position.Height);
            Change.OwnFrame = ReadOwnFrame(Instance, Window, WindowRect, Change.CalculatedClient, Window.OwnFrame);
            Change.CalculatedClient = 0;
            Change.ClientCalculated = true;
        }

        internal static void TakeCalculatedClient(BinaryEmulator Instance, WinWindow Window, WinWindowCreation Creation)
        {
            GetAbsoluteWindowPosition(Instance, Window, out int Left, out int Top);
            Window.OwnFrame = ReadOwnFrame(Instance, Window, MakeRect(Left, Top, Window.Width, Window.Height), Creation.CalculatedClient, null);
            Instance.WinHelper.MaterializeUserWindow(Window);
        }

        private static WindowInsets? ReadOwnFrame(BinaryEmulator Instance, WinWindow Window, in GdiClipRect WindowRect, ulong Address, WindowInsets? Fallback)
        {
            if (!TryReadGuestRect(Instance, Address, out GdiClipRect Client))
                return Fallback;

            GdiClipRect Default = CalculateClientRect(Instance, Window, WindowRect);
            if (Client.Left == Default.Left && Client.Top == Default.Top && Client.Right == Default.Right && Client.Bottom == Default.Bottom)
                return null;

            return new WindowInsets(ClampInset((long)Client.Left - WindowRect.Left), ClampInset((long)Client.Top - WindowRect.Top),
                ClampInset((long)WindowRect.Right - Client.Right), ClampInset((long)WindowRect.Bottom - Client.Bottom));
        }

        // A client area outside its window is kept inside, because the host shows only the window.
        private static int ClampInset(long Inset) => (int)Math.Clamp(Inset, 0, short.MaxValue);

        // NT: xxxCalcClientRect.
        private static GdiClipRect CalculateClientRect(BinaryEmulator Instance, WinWindow Window, in GdiClipRect WindowRect)
        {
            GdiClipRect Client = WindowRect;
            if (Window.Minimized)
            {
                Client.Right = Client.Left;
                Client.Bottom = Client.Top;
                return Client;
            }

            GetDefaultFrameInsets(Instance, Window, WindowRect.Right - WindowRect.Left, WindowRect.Bottom - WindowRect.Top,
                out int Left, out int Top, out int Right, out int Bottom);
            Client.Left += Left;
            Client.Top += Top;
            Client.Right = Math.Max(Client.Right - Right, Client.Left);
            Client.Bottom = Math.Max(Client.Bottom - Bottom, Client.Top);
            return Client;
        }

        private static bool SendWindowPosMessage(BinaryEmulator Instance, WinWindow Window, uint Message, in Win32kDeferredWindowPos Position,
            WinWindowPosChange Change, ulong SyscallRetryRip = 0, ulong? DeferredSyscallResult = null)
        {
            if (!TryBeginWindowProcCallback(Instance, Window.WndProc, out ulong Callback, out ulong ArgumentBuffer))
                return false;

            bool Wide = Is64(Instance);
            Span<byte> Data = stackalloc byte[WindowPosStructSize];
            Data = Data.Slice(0, Wide ? WindowPosStructSize : WindowPosStructSize32);
            Data.Clear();
            WinSysHelper.WriteWindowPos(Data, Wide, Position);

            ulong WindowPos = ArgumentBuffer + WindowProcArgumentHeaderSize;
            if (!Instance._emulator.WriteMemory(WindowPos, Data))
                return false;

            if (Change != null)
                Change.WindowPos = WindowPos;

            return EnterWindowProc(Instance, Callback, ArgumentBuffer, Window, Message, 0, WindowPos, Change, SyscallRetryRip, DeferredSyscallResult);
        }

        internal static bool IsOwnedByCurrentThread(BinaryEmulator Instance, WinWindow Window)
        {
            return Window.OwnerThreadId == (Instance.CurrentThread?.ThreadId ?? 0);
        }

        // NT: zzzBltValidBits. No bits are copied, so a moved child and a resized top-level window repaint whole.
        private static void InvalidateAfterWindowPos(BinaryEmulator Instance, WinWindow Window, bool WasVisible, uint Flags,
            int OldX, int OldY, uint OldWidth, uint OldHeight, bool Restacked)
        {
            const uint SWP_NOCOPYBITS = 0x0100;
            const uint CS_VREDRAW = 0x0001;
            const uint CS_HREDRAW = 0x0002;

            GdiClipRect Old = MakeRect(OldX, OldY, OldWidth, OldHeight);
            if (!Window.Visible)
            {
                if (!WasVisible)
                    return;

                ClearUpdateTree(Instance, Window);
                if ((Flags & SwpNoRedraw) == 0)
                    InvalidateParentArea(Instance, Window, Old);

                return;
            }

            bool Moved = Window.X != OldX || Window.Y != OldY;
            bool Sized = Window.Width != OldWidth || Window.Height != OldHeight;
            bool KeepsBits = WasVisible && (Flags & (SwpFrameChanged | SWP_NOCOPYBITS)) == 0;
            if ((Flags & SwpNoRedraw) != 0 || (KeepsBits && !Moved && !Sized && !Restacked))
                return;

            if (Window.ParentHwnd == 0)
            {
                if (!KeepsBits || Sized)
                    InvalidateWholeWindow(Instance, Window);

                return;
            }

            List<GdiClipRect> Invalid = GetState(Instance).RedrawArea;
            Invalid.Clear();
            if (WasVisible)
                UnionRect(Instance, Invalid, Old);

            UnionRect(Instance, Invalid, MakeRect(Window.X, Window.Y, Window.Width, Window.Height));

            uint ClassStyle = Instance.WinHelper.GetWindowClass(Window.ClassAtom)?.Style ?? 0;
            bool Redraws = (Window.Width != OldWidth && (ClassStyle & CS_HREDRAW) != 0)
                || (Window.Height != OldHeight && (ClassStyle & CS_VREDRAW) != 0);

            List<GdiClipRect> Valid = GetState(Instance).InvalidateSubtract;
            Valid.Clear();
            if (KeepsBits && !Restacked && !Redraws)
            {
                if (Moved)
                {
                    Valid.Add(MakeRect(Window.X, Window.Y, Window.Width, Window.Height));
                    IntersectShape(Valid, Window.Shape, Window.X, Window.Y);
                }
                else
                {
                    GetFrameInsets(Instance, Window, out int InsetLeft, out int InsetTop, out int InsetRight, out int InsetBottom);
                    GetClientRect(Instance, Window, out int ClientLeft, out int ClientTop, out int ClientWidth, out int ClientHeight);
                    long OldClientWidth = (long)OldWidth - InsetLeft - InsetRight;
                    long OldClientHeight = (long)OldHeight - InsetTop - InsetBottom;

                    GdiClipRect Both = MakeRect(ClientLeft, ClientTop, (uint)Math.Max(Math.Min(ClientWidth, OldClientWidth), 0),
                        (uint)Math.Max(Math.Min(ClientHeight, OldClientHeight), 0));
                    if (!IsEmpty(Both))
                        Valid.Add(Both);

                    if (Window.PaintPending)
                    {
                        foreach (GdiClipRect Owed in Window.UpdateRegion)
                            SubtractRect(Valid, ShiftRect(Owed, ClientLeft, ClientTop));
                    }
                }

                foreach (GdiClipRect Rect in Valid)
                    SubtractRect(Invalid, Rect);
            }

            if (Moved || Valid.Count == 0)
                InvalidateWholeWindow(Instance, Window);

            InvalidateParentArea(Instance, Window, Invalid);
        }

        // NT: invalidated in the parent with RDW_ERASE | RDW_ALLCHILDREN. The composed desktop keeps no update region.
        internal static void InvalidateParentArea(BinaryEmulator Instance, WinWindow Window)
        {
            InvalidateParentArea(Instance, Window, MakeRect(Window.X, Window.Y, Window.Width, Window.Height));
        }

        private static void InvalidateParentArea(BinaryEmulator Instance, WinWindow Window, in GdiClipRect Area)
        {
            List<GdiClipRect> Invalid = GetState(Instance).RedrawArea;
            Invalid.Clear();
            if (!IsEmpty(Area))
                Invalid.Add(Area);

            InvalidateParentArea(Instance, Window, Invalid);
        }

        // What a child of another process showed and does not show any more. Client coordinates of the parent.
        internal static void InvalidateUncovered(BinaryEmulator Instance, WinWindow Parent, in GdiClipRect Old, in GdiClipRect Now)
        {
            List<GdiClipRect> Invalid = GetState(Instance).RedrawArea;
            Invalid.Clear();
            if (!IsEmpty(Old))
                Invalid.Add(Old);

            SubtractRect(Invalid, Now);
            InvalidateInParent(Instance, Parent, Invalid);
        }

        // Coordinates of the surface of a top-level window.
        internal static void InvalidateSurface(BinaryEmulator Instance, WinWindow TopLevel, IReadOnlyList<GdiClipRect> Area)
        {
            if (TopLevel == null || Area.Count == 0)
                return;

            GetContentInsets(Instance, TopLevel, out int Left, out int Top, out _, out _);
            List<GdiClipRect> Invalid = GetState(Instance).RedrawArea;
            Invalid.Clear();
            foreach (GdiClipRect Rect in Area)
                Invalid.Add(ShiftRect(Rect, -Left, -Top));

            InvalidateInParent(Instance, TopLevel, Invalid);
        }

        private static void InvalidateParentArea(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Area)
        {
            InvalidateInParent(Instance, Window.ParentHwnd != 0 ? Instance.WinHelper.GetWindow(Window.ParentHwnd) : null, Area);
        }

        private static void InvalidateInParent(BinaryEmulator Instance, WinWindow Parent, List<GdiClipRect> Area)
        {
            if (Parent == null || Parent.Destroyed || !Parent.Visible || Area.Count == 0)
                return;

            GetScreenRects(Instance, Parent, out _, out GdiClipRect ParentClient);
            List<GdiClipRect> Screen = GetState(Instance).InvalidateArea;
            Screen.Clear();
            foreach (GdiClipRect Rect in Area)
                Screen.Add(ShiftRect(Rect, ParentClient.Left, ParentClient.Top));

            InternalInvalidate(Instance, Parent, Screen, RdwUncovered);
            Instance.WinHelper.PresentInvalidation();
        }

        internal static ulong BeginDeferWindowPos(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            ulong Handle = State.NextDeferHandle++;
            State.DeferredWindowPositions[Handle] = new List<Win32kDeferredWindowPos>();
            return Handle;
        }

        internal static bool DeferWindowPos(BinaryEmulator Instance, ulong Handle, in Win32kDeferredWindowPos Position)
        {
            if (!GetState(Instance).DeferredWindowPositions.TryGetValue(Handle, out List<Win32kDeferredWindowPos> Positions))
                return false;

            Positions.Add(Position);
            return true;
        }

        // Pending while a window procedure runs. ContinueWindowPos then finishes the batch.
        internal static bool EndDeferWindowPos(BinaryEmulator Instance, ulong Handle, out bool Pending)
        {
            Pending = false;
            Win32kState State = GetState(Instance);
            if (!State.DeferredWindowPositions.Remove(Handle, out List<Win32kDeferredWindowPos> Positions))
                return false;

            Pending = SendWindowPositions(Instance, Positions, 0);
            return true;
        }

        internal static bool CreateCaret(BinaryEmulator Instance, ulong Hwnd, ulong Bitmap, int Width, int Height)
        {
            if (Instance.WinHelper.GetWindow(Hwnd) == null)
                return false;

            GetState(Instance).Caret = new Win32kCaret
            {
                Hwnd = Hwnd,
                Bitmap = Bitmap,
                Width = Width,
                Height = Height,
                ShowCount = 0,
            };
            return true;
        }

        internal static bool DestroyCaret(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            if (State.Caret == null)
                return false;

            State.Caret = null;
            return true;
        }

        private const uint DefaultCaretBlinkTime = 530;

        internal static uint GetCaretBlinkTime(BinaryEmulator Instance) => GetState(Instance).CaretBlinkTime;

        internal static void SetCaretBlinkTime(BinaryEmulator Instance, uint Milliseconds) => GetState(Instance).CaretBlinkTime = Milliseconds;

        internal static void AllowMessage(BinaryEmulator Instance, uint Message) => GetState(Instance).AllowedMessages.Add(Message);

        internal static bool DropAllowedMessage(BinaryEmulator Instance, uint Message) => GetState(Instance).AllowedMessages.Remove(Message);

        internal static Win32kCaret GetOwnedCaret(BinaryEmulator Instance, ulong Hwnd)
        {
            Win32kCaret Caret = GetState(Instance).Caret;
            if (Caret == null)
                return null;

            return Hwnd == 0 || Caret.Hwnd == Hwnd ? Caret : null;
        }

        internal static ulong GetCaptureWindow(BinaryEmulator Instance)
        {
            return GetState(Instance).CaptureWindow;
        }

        // NT keeps one capture window per input queue. Here the process has one, and only the queue of that window sees it.
        internal static ulong GetCaptureOfThread(BinaryEmulator Instance, uint ThreadId)
        {
            ulong Capture = GetState(Instance).CaptureWindow;
            return Instance.WinHelper.GetWindow(Capture) is { } Window && SharesInputQueue(Instance, Window, ThreadId) ? Capture : 0;
        }

        private static void SetCaptureWindow(BinaryEmulator Instance, Win32kState State, ulong Hwnd)
        {
            State.CaptureWindow = Hwnd;
            State.MessageQueue.RenewInput();
            Instance.WinHelper.SetUserCaptureActive(Hwnd != 0);
            Instance.WakeSignal.Bump();
        }

        // NT: xxxCapture. The window that had the capture hears who takes it, also when that is the window itself.
        internal static void ChangeCapture(BinaryEmulator Instance, ulong Hwnd, ulong Result)
        {
            if (!MoveCapture(Instance, Hwnd, Result))
                Instance.SetRawSyscallReturn(Result);
        }

        // True while the window that had it hears of the change.
        internal static bool MoveCapture(BinaryEmulator Instance, ulong Hwnd, ulong Result)
        {
            Win32kState State = GetState(Instance);
            WinWindow Previous = Instance.WinHelper.GetWindow(GetCaptureOfThread(Instance, Instance.CurrentThread?.ThreadId ?? 0));
            if (Previous != null || Hwnd != 0)
                SetCaptureWindow(Instance, State, Hwnd);

            State.Track.CoolItem(Instance);
            State.Track.Settle(Instance);

            if (Previous is { WndProc: not 0 })
            {
                if (!IsOwnedByCurrentThread(Instance, Previous))
                    PostNotification(Instance, Previous.Hwnd, WM_CAPTURECHANGED, 0, Hwnd, WithoutSender: false);
                else
                    return InvokeWindowProc(Instance, Previous.Hwnd, Previous.WndProc, WM_CAPTURECHANGED, 0, Hwnd, DeferredSyscallResult: Result);
            }

            return false;
        }

        // For a menu that ends with its thread, which runs no window procedure.
        internal static void ForgetCapture(BinaryEmulator Instance, ulong Hwnd)
        {
            Win32kState State = GetState(Instance);
            if (State.CaptureWindow == Hwnd)
                SetCaptureWindow(Instance, State, 0);
        }

        internal static void ForgetInputWindow(BinaryEmulator Instance, ulong Hwnd)
        {
            Win32kState State = GetState(Instance);
            State.Track.Forget(Instance, Hwnd);
            if (State.CaptureWindow != Hwnd)
                return;

            SetCaptureWindow(Instance, State, 0);
            State.Track.Settle(Instance);
        }

        private const ulong NoWindowFilter = 1;

        internal static bool TryGetWindowFilter(BinaryEmulator Instance, ulong Hwnd, out ulong Filter)
        {
            // NT: (HWND)-1 and its 16-bit form.
            bool NoWindow = Hwnd == 0xFFFF || Hwnd == (Instance.WinHelper.PointerSize == 8 ? ulong.MaxValue : uint.MaxValue);
            Filter = NoWindow ? NoWindowFilter : Hwnd;
            return NoWindow || Hwnd == 0 || Instance.WinHelper.GetWindow(Hwnd) != null;
        }

        private static bool PassesWindowFilter(Dictionary<ulong, WinWindow> Windows, ulong Hwnd, ulong Filter)
        {
            if (Filter == 0 || Hwnd == Filter)
                return true;

            if (Filter == NoWindowFilter)
                return Hwnd == 0;

            for (int Depth = 0; Depth < MaxWindowTreeDepth && Windows.TryGetValue(Hwnd, out WinWindow Window) && Window != null && IsChild(Window); Depth++)
            {
                Hwnd = Window.ParentHwnd;
                if (Hwnd == Filter)
                    return true;
            }

            return false;
        }

        internal static NTSTATUS GetWindowDeviceContext(BinaryEmulator Instance, ulong Hwnd, bool WindowDc, bool FromCache)
        {
            Hwnd = Instance.WinHelper.DesktopAsNull(Hwnd);
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Hwnd != 0 && Window == null)
                return Instance.WinHelper.ForeignWindows.GetDc(Instance, Hwnd, WindowDc);

            ulong Hdc = !FromCache && Window != null ? GetClientDc(Instance, Window, WindowDc) : CreateDeviceContext(Instance, Hwnd, WindowDc, true);
            if (Hdc == 0)
                return FailWithError(Instance, ERROR_INVALID_WINDOW_HANDLE);

            if (Hwnd == 0)
                GetState(Instance).DeviceContexts[Hdc].OfDesktop = true;

            Instance.SetRawSyscallReturn(Hdc);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A window whose class has CS_OWNDC keeps one DC for its life.
        private static ulong GetClientDc(BinaryEmulator Instance, WinWindow Window, bool WindowDc = false)
        {
            const uint CS_OWNDC = 0x0020;

            if (Window.OwnDc != 0)
            {
                // What the parents show can have changed since.
                PublishDcVisibleArea(Instance, Window.OwnDc);
                return Window.OwnDc;
            }

            bool Owned = ((Instance.WinHelper.GetWindowClass(Window.ClassAtom)?.Style ?? 0) & CS_OWNDC) != 0;
            ulong Hdc = CreateDeviceContext(Instance, Window.Hwnd, WindowDc && !Owned, true);
            if (Hdc != 0 && Owned)
            {
                GetState(Instance).DeviceContexts[Hdc].Owned = true;
                Window.OwnDc = Hdc;
            }

            return Hdc;
        }

        internal static void FreeOwnDc(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window.OwnDc == 0 || !GetState(Instance).DeviceContexts.TryGetValue(Window.OwnDc, out Win32kDeviceContext Dc))
                return;

            Dc.Owned = false;
            ReleaseDeviceContext(Instance, Window.OwnDc);
            Window.OwnDc = 0;
        }

        // NT: SelectWindowRgn. The window keeps its own copy of the region.
        private static void SetShape(BinaryEmulator Instance, WinWindow Window, GdiClipRect[] Shape)
        {
            if (Shape == null)
            {
                FreeShape(Instance, Window);
                return;
            }

            if (Window.ShapeRegion == 0)
            {
                ulong Region = CreateRectRegion(Instance, default);
                if (Region == 0)
                {
                    Utils.LogError("[-] win32k: a window keeps its shape, because there is no region for the new one.");
                    return;
                }

                Window.ShapeRegion = Region;
                GetState(Instance).ShapeRegions.Add(Region);
            }

            Window.Shape = Shape;

            GetAbsoluteWindowPosition(Instance, Window, out int Left, out int Top);
            PlaceShapeRegion(Instance, Window, Left, Top);
        }

        internal static void PlaceShapeRegion(BinaryEmulator Instance, WinWindow Window, int Left, int Top)
        {
            List<GdiClipRect> Placed = new List<GdiClipRect>(Window.Shape.Length);
            foreach (GdiClipRect Rect in Window.Shape)
                Placed.Add(ShiftRect(Rect, Left, Top));

            if (WriteRegion(Instance, Window.ShapeRegion, Placed) != RegionError)
                Window.ShapeCorner = (Left, Top);
        }

        internal static void FreeShape(BinaryEmulator Instance, WinWindow Window)
        {
            Window.Shape = null;
            if (Window.ShapeRegion == 0)
                return;

            Win32kState State = GetState(Instance);
            State.ShapeRegions.Remove(Window.ShapeRegion);
            State.RegionRects.Remove(Window.ShapeRegion);
            Instance.WinHelper.FreeGdiHandle(Window.ShapeRegion);
            Window.ShapeRegion = 0;
        }

        private static bool IsInShape(WinWindow Window, int X, int Y)
        {
            if (Window.Shape == null)
                return true;

            foreach (GdiClipRect Rect in Window.Shape)
            {
                if (RectContains(Rect, X, Y))
                    return true;
            }

            return false;
        }

        // Left and Top are the corner of the window in the coordinates of the rectangles.
        internal static void IntersectShape(List<GdiClipRect> Rects, GdiClipRect[] Shape, int Left, int Top)
        {
            if (Shape == null)
                return;

            GdiClipRect[] Before = Rects.ToArray();
            Rects.Clear();
            foreach (GdiClipRect Rect in Before)
            {
                foreach (GdiClipRect Part in Shape)
                {
                    GdiClipRect Both = Intersect(Rect, ShiftRect(Part, Left, Top));
                    if (!IsEmpty(Both))
                        Rects.Add(Both);
                }

                if (HasTooManyPieces(Rects))
                    return;
            }
        }

        // Nothing is drawn in a window whose area would be in too many pieces.
        private static bool HasTooManyPieces(List<GdiClipRect> Rects)
        {
            if (Rects.Count <= MaxCombinedRects)
                return false;

            FailCombination();
            Rects.Clear();
            return true;
        }

        internal static void SubtractWindow(List<GdiClipRect> Rects, WinWindow Window, int Left, int Top)
        {
            GdiClipRect Whole = MakeRect(Left, Top, Window.Width, Window.Height);
            if (Window.Shape == null)
            {
                SubtractRect(Rects, Whole);
                return;
            }

            foreach (GdiClipRect Part in Window.Shape)
            {
                SubtractRect(Rects, Intersect(Whole, ShiftRect(Part, Left, Top)));
                if (HasTooManyPieces(Rects))
                    return;
            }
        }

        // NT: what the window no longer covers is the parent's to paint, and what it covers now is its own.
        private static void InvalidateAfterShape(BinaryEmulator Instance, WinWindow Window, GdiClipRect[] OldShape)
        {
            if (!Window.Visible)
                return;

            if (Window.ParentHwnd == 0)
            {
                InvalidateWholeWindow(Instance, Window);
                return;
            }

            GdiClipRect Whole = MakeRect(Window.X, Window.Y, Window.Width, Window.Height);
            List<GdiClipRect> Before = new List<GdiClipRect> { Whole };
            IntersectShape(Before, OldShape, Window.X, Window.Y);
            List<GdiClipRect> Uncovered = new List<GdiClipRect>(Before);
            SubtractWindow(Uncovered, Window, Window.X, Window.Y);
            InvalidateParentArea(Instance, Window, Uncovered);

            List<GdiClipRect> Covered = new List<GdiClipRect> { Whole };
            IntersectShape(Covered, Window.Shape, Window.X, Window.Y);
            if (!TrySubtractRects(Covered, CollectionsMarshal.AsSpan(Before)) || Covered.Count == 0)
                return;

            GetAbsoluteWindowPosition(Instance, Window, out int Left, out int Top);
            for (int i = 0; i < Covered.Count; i++)
                Covered[i] = ShiftRect(Covered[i], Left - Window.X, Top - Window.Y);
            InternalInvalidate(Instance, Window, Covered, RdwWholeWindow);
        }

        // NT: DeleteDC on the own DC of a window cleans it and keeps it.
        private static bool DeleteDeviceContext(BinaryEmulator Instance, ulong Hdc)
        {
            Dictionary<ulong, Win32kDeviceContext> Contexts = GetState(Instance).DeviceContexts;
            if (!Contexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) || !Dc.Owned)
                return ReleaseDeviceContext(Instance, Hdc);

            if (Dc.SavedStates != null)
                ReturnSavedStates(Instance, Dc, 0);

            DropPath(Dc);
            DropObject(Instance, Dc.SelectedBitmap);
            Instance.WinHelper.ResetDcAttributes((ushort)Hdc);
            Win32kDeviceContext Clean = NewDeviceContext(Instance, Hdc, Dc.Hwnd, false, true);
            Clean.Owned = true;
            Contexts[Hdc] = Clean;
            PublishDcVisibleArea(Instance, Hdc);
            return true;
        }

        internal static ulong CreateForeignDeviceContext(BinaryEmulator Instance, ForeignWindows.Surface Surface)
        {
            ulong Hdc = CreateDeviceContext(Instance, 0, false, true);
            if (Hdc == 0)
                return 0;

            GetState(Instance).DeviceContexts[Hdc].Foreign = Surface;
            PublishDcVisibleArea(Instance, Hdc);
            return Hdc;
        }

        internal static bool TryCreateForeignBitmap(BinaryEmulator Instance, ForeignWindows.Surface Surface)
        {
            Surface.Bitmap = CreateBitmap(Instance, Surface.Width, Surface.Height, 1, 32, DibSection: true, TopDown: true);
            if (Surface.Bitmap == 0)
                return false;

            Dictionary<ulong, Win32kBitmap> Bitmaps = GetState(Instance).Bitmaps;
            Win32kBitmap Bitmap = Bitmaps[Surface.Bitmap];
            Bitmap.Foreign = Surface;
            Bitmaps[Surface.Bitmap] = Bitmap;
            Surface.Bits = Bitmap.BitsAddress;
            return true;
        }

        internal static void FreeForeignBitmap(BinaryEmulator Instance, ForeignWindows.Surface Surface) => FreeBitmap(Instance, Surface.Bitmap);

        // A DC of the kernel with a bitmap of one bit. A program can draw into it, but gdi32 reads and sets no attribute of it.
        // ReleaseDeviceContext frees both.
        internal static ulong CreateKernelMonoDc(BinaryEmulator Instance, int Width, int Height)
        {
            if (!IsBlitExtentValid(Width, Height))
                return 0;

            ulong Bitmap = CreateBitmap(Instance, Width, Height, 1, 1, false, false);
            ulong Hdc = Bitmap == 0 ? 0 : Instance.WinHelper.AllocateGdiHandle(0x01, Public: true);
            if (Hdc != 0)
            {
                GetState(Instance).DeviceContexts[Hdc] = NewDeviceContext(Instance, Hdc, 0, false, false);
                TrySelectDcBitmap(Instance, Hdc, Bitmap, out _);
                PatBltDcPixels(Instance, Hdc, 0, 0, Width, Height, PatCopy, 0xFFFFFF);
            }

            DeleteBitmap(Instance, Bitmap);
            return Hdc;
        }

        internal static ulong CreateDeviceContext(BinaryEmulator Instance, ulong Hwnd, bool WindowDc, bool Display = false)
        {
            if (Hwnd != 0 && Instance.WinHelper.GetWindow(Hwnd) == null)
                return 0;

            ulong GdiHandle = Instance.WinHelper.AllocateGdiHandle(0x01);
            if (GdiHandle == 0)
                return 0;

            GetState(Instance).DeviceContexts[GdiHandle] = NewDeviceContext(Instance, GdiHandle, Hwnd, WindowDc, Display);
            PublishDcVisibleArea(Instance, GdiHandle);
            return GdiHandle;
        }

        private static Win32kDeviceContext NewDeviceContext(BinaryEmulator Instance, ulong Handle, ulong Hwnd, bool WindowDc, bool Display)
        {
            return new Win32kDeviceContext
            {
                Handle = Handle,
                Hwnd = Hwnd,
                WindowDc = WindowDc,
                Display = Display || Hwnd != 0,
                SelectedBitmap = EnsureStockBitmap(Instance),
                SelectedFont = GetDefaultDcFont(Instance),
                SelectedPalette = GetState(Instance).StockObjects[DefaultPaletteIndex],
            };
        }

        internal static bool ReleaseDeviceContext(BinaryEmulator Instance, ulong Hdc, bool EndsPaint = false)
        {
            if (Hdc == 0)
                return false;

            Dictionary<ulong, Win32kDeviceContext> Contexts = GetState(Instance).DeviceContexts;
            if (!Contexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            if (Dc.Owned)
            {
                // NT: a ReleaseDC between BeginPaint and EndPaint leaves the area of the paint.
                if (EndsPaint)
                {
                    Dc.PaintArea = null;
                    PublishDcVisibleArea(Instance, Hdc);
                }

                return true;
            }

            Contexts.Remove(Hdc);
            if (Dc.SavedStates != null)
                ReturnSavedStates(Instance, Dc, 0);

            DropPath(Dc);
            DropObject(Instance, Dc.SelectedBitmap);
            Instance.WinHelper.FreeGdiHandle(Hdc);
            if (Dc.Foreign != null)
                Instance.WinHelper.ForeignWindows.ReleaseContext(Instance, Dc.Foreign);
            return true;
        }

        private static void HoldObject(BinaryEmulator Instance, ulong Hdc, ulong Handle)
        {
            if (Handle == 0 || IsStockObject(Instance, Handle))
                return;

            Win32kState State = GetState(Instance);
            if (!State.ObjectUses.TryGetValue(Handle, out GdiObjectUse Use))
            {
                Use = new GdiObjectUse();
                State.ObjectUses[Handle] = Use;
            }

            Use.Uses++;
            Use.OwnerDc = Hdc;
        }

        // NT frees a deleted object when its last DC or saved state lets go of it.
        private static void DropObject(BinaryEmulator Instance, ulong Handle)
        {
            Win32kState State = GetState(Instance);
            if (Handle == 0 || !State.ObjectUses.TryGetValue(Handle, out GdiObjectUse Use) || --Use.Uses != 0)
                return;

            State.ObjectUses.Remove(Handle);
            if (Use.DeletePending)
                FreeBitmap(Instance, Handle);
        }

        // NT: a bitmap that one DC or its saved states hold can't be selected into another, and a deleted one into none.
        internal static bool IsBitmapHeldElsewhere(BinaryEmulator Instance, ulong Hdc, ulong Bitmap)
        {
            return GetState(Instance).ObjectUses.TryGetValue(Bitmap, out GdiObjectUse Use) && (Use.DeletePending || Use.OwnerDc != Hdc);
        }

        internal static bool DeleteBitmap(BinaryEmulator Instance, ulong Handle)
        {
            if (IsStockObject(Instance, Handle))
                return true;

            if (GetState(Instance).ObjectUses.TryGetValue(Handle, out GdiObjectUse Use))
            {
                Use.DeletePending = true;
                return true;
            }

            return FreeBitmap(Instance, Handle);
        }

        private static bool FreeBitmap(BinaryEmulator Instance, ulong Handle) => RemoveBitmap(Instance, Handle) && Instance.WinHelper.FreeGdiHandle(Handle);

        internal static ulong GetHwndFromDc(BinaryEmulator Instance, ulong Hdc)
        {
            if (Hdc == 0)
                return 0;

            Win32kState State = GetState(Instance);
            if (State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return Dc.Hwnd;

            return 0;
        }

        internal static ulong GetWindowFromDc(BinaryEmulator Instance, ulong Hdc)
            => GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc)
                ? Dc.OfDesktop ? Instance.WinHelper.DesktopWindowHandle : Dc.Foreign?.Hwnd ?? Dc.Hwnd
                : 0;

        // A DC of no window has its origin at the origin of the screen.
        internal static bool TryGetDcScreenOrigin(BinaryEmulator Instance, ulong Hdc, out int X, out int Y)
        {
            X = 0;
            Y = 0;
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            WinWindow Window = Instance.WinHelper.GetSessionWindow(Dc.Foreign?.Hwnd ?? Dc.Hwnd);
            if (Window == null)
                return true;

            GetScreenRects(Instance, Window, out GdiClipRect Outer, out GdiClipRect Client);
            GdiClipRect Area = Win32kDpi.ConvertRect(Dc.Foreign?.Frame ?? Dc.WindowDc ? Outer : Client, Window.DpiContext, Win32kDpi.GetThreadContext(Instance));
            X = Area.Left;
            Y = Area.Top;
            return true;
        }

        internal static bool IsKnownDc(BinaryEmulator Instance, ulong Hdc)
        {
            if (Hdc == 0)
                return false;

            return GetState(Instance).DeviceContexts.ContainsKey(Hdc);
        }

        // NT includes the live DC state in the save depth.
        internal static bool TryDescribeDc(BinaryEmulator Instance, ulong Hdc, out bool MemoryDc, out int SaveDepth)
        {
            MemoryDc = false;
            SaveDepth = 0;
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            MemoryDc = !Dc.Display;
            SaveDepth = 1 + (Dc.SavedStates?.Count ?? 0);
            return true;
        }

        internal static bool TrySelectDcBitmap(BinaryEmulator Instance, ulong Hdc, ulong Bitmap, out ulong Previous)
        {
            Previous = 0;

            Win32kState State = GetState(Instance);
            if (!State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) || IsBitmapHeldElsewhere(Instance, Hdc, Bitmap))
                return false;

            ulong Old = Dc.SelectedBitmap;
            Previous = Old != 0 ? Old : EnsureStockBitmap(Instance);
            Dc.SelectedBitmap = Bitmap;
            Instance.WinHelper.PublishDcDibSection(Hdc, TryGetBitmap(Instance, Bitmap, out Win32kBitmap Selected) && Selected.DibSection);
            HoldObject(Instance, Hdc, Bitmap);
            DropObject(Instance, Old);
            PublishDcVisibleArea(Instance, Hdc);
            return true;
        }

        // gdi32 answers a batched SelectClipRgn from the visible bounds in DC_ATTR.
        internal static void PublishDcVisibleArea(BinaryEmulator Instance, ulong Hdc)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return;

            List<GdiClipRect> Area = GetState(Instance).DcArea;
            GetDcVisibleArea(Instance, Dc, Area);
            GetRegionBounds(Area, out GdiClipRect Bounds);
            Instance.WinHelper.WriteDcVisibleArea(Hdc, GetRegionType(Area), Bounds);
        }

        internal static bool TrySetDcBounds(BinaryEmulator Instance, ulong Hdc, uint Flags, bool HasRect,
            int Left, int Top, int Right, int Bottom, out uint Previous)
        {
            const uint DcbReset = 0x0001;
            const uint DcbAccumulate = 0x0002;
            const uint DcbEnable = 0x0004;
            const uint DcbDisable = 0x0008;

            Previous = 0;

            Win32kState State = GetState(Instance);
            if (!State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            Previous = Dc.BoundsFlags == 0 ? DcbDisable : Dc.BoundsFlags;

            bool Empty = (Flags & DcbReset) != 0 ||
                (Dc.BoundsRight <= Dc.BoundsLeft && Dc.BoundsBottom <= Dc.BoundsTop);

            if ((Flags & DcbReset) != 0)
            {
                Dc.BoundsLeft = 0;
                Dc.BoundsTop = 0;
                Dc.BoundsRight = 0;
                Dc.BoundsBottom = 0;
            }

            if (HasRect && (Flags & DcbAccumulate) != 0 && (Right != Left || Bottom != Top))
            {
                int NewLeft = Math.Min(Left, Right);
                int NewTop = Math.Min(Top, Bottom);
                int NewRight = Math.Max(Left, Right);
                int NewBottom = Math.Max(Top, Bottom);

                Dc.BoundsLeft = Empty ? NewLeft : Math.Min(Dc.BoundsLeft, NewLeft);
                Dc.BoundsTop = Empty ? NewTop : Math.Min(Dc.BoundsTop, NewTop);
                Dc.BoundsRight = Empty ? NewRight : Math.Max(Dc.BoundsRight, NewRight);
                Dc.BoundsBottom = Empty ? NewBottom : Math.Max(Dc.BoundsBottom, NewBottom);
            }

            if ((Flags & (DcbEnable | DcbDisable)) != 0)
                Dc.BoundsFlags = Flags & (DcbEnable | DcbDisable);

            return true;
        }

        internal static ulong CreatePen(BinaryEmulator Instance, uint Style, int Width, uint ColorRef)
        {
            if (Style == PenStyleNull)
                return GetState(Instance).StockObjects[NullPenIndex];

            return CreatePenBrush(Instance, new Win32kPenBrush { IsPen = true, Style = Style, ColorRef = ColorRef, PenWidth = Math.Abs(Width) });
        }

        internal static ulong CreatePenBrush(BinaryEmulator Instance, in Win32kPenBrush PenBrush, bool Stock = false)
        {
            byte Type = !PenBrush.IsPen ? BrushHandleType : PenBrush.Extended == null ? PenHandleType : ExtendedPenHandleType;
            ulong Handle = Instance.WinHelper.AllocateGdiHandle(Type, Stock);
            if (Handle != 0)
                GetState(Instance).PenBrushObjects[Handle] = PenBrush;

            return Handle;
        }

        // Public fonts can exist before the host display.
        internal static ulong CreateFont(BinaryEmulator Instance, in FontDescription Description, byte[] EnumLogFont, bool Stock = false, bool Public = false)
        {
            IntPtr HostFont = IntPtr.Zero;
            if (!Public)
            {
                HostFont = Instance.WinHelper.CreateHostFont(Description);
                if (HostFont == IntPtr.Zero)
                    return 0;
            }

            ulong Handle = Instance.WinHelper.AllocateGdiHandle(FontHandleType, Stock, Public);
            if (Handle == 0)
            {
                Instance.WinHelper.DeleteHostFont(HostFont);
                return 0;
            }

            GetState(Instance).Fonts[Handle] = new Win32kFont { Description = Description, HostFont = HostFont, EnumLogFont = EnumLogFont };
            return Handle;
        }

        internal static bool TryGetFontEnumLogFont(BinaryEmulator Instance, ulong Handle, out byte[] EnumLogFont)
        {
            if (Handle != 0 && GetState(Instance).Fonts.TryGetValue(Handle, out Win32kFont Font))
            {
                EnumLogFont = Font.EnumLogFont;
                return true;
            }

            EnumLogFont = null;
            return false;
        }

        internal static bool RemoveFont(BinaryEmulator Instance, ulong Handle)
        {
            Win32kState State = GetState(Instance);
            if (!State.Fonts.Remove(Handle, out Win32kFont Font))
                return false;

            State.CharAdvanceWidthsByFont.Remove(Font.HostFont);
            Instance.WinHelper.DeleteHostFont(Font.HostFont);
            return true;
        }

        internal static ulong SelectFont(BinaryEmulator Instance, ulong Hdc, ulong Font)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Context))
                return 0;

            ulong Previous = Context.SelectedFont;
            Context.SelectedFont = Font;
            return Previous;
        }

        // A device context with no font selected uses the message font SERVERINFO advertises.
        internal static IntPtr ResolveDcFont(BinaryEmulator Instance, ulong Hdc)
        {
            Win32kFont Font = ResolveDcFontObject(Instance, Hdc, out Win32kDeviceContext Dc);
            IntPtr HostFont = ResolveHostFont(Instance, Font);
            if (Dc == null || Dc.IsPlain && !IsTurned(Font) || !Instance.WinHelper.TryGetRealizedFonts(out _)
                || !Instance.WinHelper.TryReadDcMapping(Hdc, Dc.MapMode, Dc.World, out DcMapping Mapping))
                return HostFont;

            return ScaleFont(Instance, Font, HostFont, Dc.IsPlain, Mapping);
        }

        private static bool IsTurned(Win32kFont Font) => Font != null && (Font.Description.Escapement | Font.Description.Orientation) != 0;

        // NT realizes no font of more than some 107000 pixels. The host decides about the ones near that.
        private const double MaxFontPixels = 1 << 17;
        private static readonly IntPtr UnrealizableFont = -1;

        // GDI takes the scale from the DC, so one HFONT serves every scale on a backend with realized font facts. Another backend gets a
        // font of the device height, which only draws.
        private static IntPtr ScaleFont(BinaryEmulator Instance, Win32kFont Font, IntPtr HostFont, bool Plain, in DcMapping Mapping)
        {
            if (Plain && !Mapping.Advanced)
                return HostFont;

            DcMapping Scale = Mapping.Linear;
            DcTransform Transform = new DcTransform(Scale);
            FontDescription Description = Font?.Description ?? default;
            double Height = Math.Abs((double)Description.Height) * Transform.ScaleY;
            double Width = Math.Abs((double)Description.Width) * Transform.ScaleX;
            if (!(Height <= MaxFontPixels) || !(Width <= MaxFontPixels) || !float.IsFinite(Transform.ScaleX))
                return UnrealizableFont;

            FontRealizations Realizations = GetState(Instance).FontRealizations;
            if (Realizations.TryGet(HostFont, Scale, out IntPtr Realized))
                return Realized;

            Realized = Instance.WinHelper.TryGetRealizedFonts(out _)
                ? Instance.WinHelper.CreateScaledHostFont(HostFont, Scale)
                : Font == null ? IntPtr.Zero : Instance.WinHelper.CreateHostFont(Description with
                {
                    Height = Math.Sign(Description.Height) * Math.Max(1, (int)Math.Round(Height)),
                    Width = (int)Math.Round(Width),
                });
            if (Realized == IntPtr.Zero)
                return HostFont;

            DeleteFontRealization(Instance, Realizations.Add(HostFont, Scale, Realized));
            return Realized;
        }

        internal static void DropFontRealizations(BinaryEmulator Instance, IntPtr HostFont)
        {
            while (GetState(Instance).FontRealizations.TakeOneOf(HostFont) is not 0 and IntPtr Realized)
                DeleteFontRealization(Instance, Realized);
        }

        // The draws that wait in the queue of the GUI thread come before the deletion.
        private static void DeleteFontRealization(BinaryEmulator Instance, IntPtr Realized)
        {
            if (Realized == IntPtr.Zero)
                return;

            GetState(Instance).CharAdvanceWidthsByFont.Remove(Realized);
            Instance.WinHelper.DeleteHostFont(Realized);
        }

        private static IntPtr ResolveHostFont(BinaryEmulator Instance, Win32kFont Font)
        {
            if (Font == null)
                return Instance.WinHelper.EnsureDefaultTextFont(Win32kDpi.GetDpi(Win32kDpi.GetThreadContext(Instance)));

            if (Font.HostFont == IntPtr.Zero)
                Font.HostFont = Instance.WinHelper.CreateHostFont(Font.Description);

            return Font.HostFont;
        }

        // NT names the face it realized, which can differ from the requested one.
        internal static string GetDcFaceName(BinaryEmulator Instance, ulong Hdc)
        {
            string Realized = TryGetRealizedFont(Instance, Hdc, out ITextMetricsSupport Text, out IntPtr Font)
                ? Text.GetRealizedFace(Font)
                : null;

            return Realized
                ?? ResolveDcFontObject(Instance, Hdc)?.Description.FaceName
                ?? Instance.WinHelper.DefaultFaceName;
        }

        internal static bool TryGetRealizedFont(BinaryEmulator Instance, ulong Hdc, out ITextMetricsSupport Text, out IntPtr Font)
        {
            Font = IntPtr.Zero;
            if (!Instance.WinHelper.TryGetRealizedFonts(out Text))
                return false;

            Font = ResolveDcFont(Instance, Hdc);
            if (Font != IntPtr.Zero)
                return true;

            Text = null;
            return false;
        }

        // Text is null on a backend without realized-font facts, and the caller then measures each character.
        internal static bool TryGetWidthSource(BinaryEmulator Instance, ulong Hdc, out ITextMetricsSupport Text, out IntPtr Font)
        {
            Font = ResolveDcFont(Instance, Hdc);
            return TryGetWidthSource(Instance, Font, out Text);
        }

        private static bool TryGetWidthSource(BinaryEmulator Instance, IntPtr Font, out ITextMetricsSupport Text) =>
            !Instance.WinHelper.TryGetRealizedFonts(out Text) || Font != IntPtr.Zero;

        // Without realized-font facts the font is raster, so A and C are 0 and a code is its own glyph index.
        internal static bool TryGetCharWidths(BinaryEmulator Instance, ITextMetricsSupport Text, IntPtr Font, bool Abc, uint First,
            ReadOnlySpan<ushort> Codes, uint Flags, Span<uint> Output)
        {
            if (Text != null)
            {
                return Abc
                    ? Text.GetCharAbcWidths(Font, First, Codes, (AbcWidthFlags)Flags, Output)
                    : Text.GetCharWidths(Font, First, Codes, (CharWidthFlags)Flags, Output);
            }

            int[] Cache = GetCharAdvanceWidthCache(Instance, Font);
            uint IntegerFlag = Abc ? (uint)AbcWidthFlags.Integer : (uint)CharWidthFlags.Integer;
            bool Integer = (Flags & IntegerFlag) != 0;
            int Stride = Abc ? 3 : 1;
            int Count = Output.Length / Stride;

            for (int Index = 0; Index < Count; Index++)
            {
                char Character = (char)(Codes.IsEmpty ? First + (uint)Index : Codes[Index]);
                int Width = GetCharAdvanceWidth(Instance, Font, Cache, Character, FallbackCharWidth);
                Span<uint> Entry = Output.Slice(Index * Stride, Stride);
                Entry.Clear();
                Entry[Abc ? 1 : 0] = Integer ? (uint)Width : BitConverter.SingleToUInt32Bits(Width);
            }

            return true;
        }

        private const int FallbackCharWidth = 8;

        internal static bool CopyCharWidths(BinaryEmulator Instance, ulong Hdc, uint First, uint Count, ulong CodesPtr, uint Flags,
            ulong BufferPtr, bool Abc)
        {
            if (!IsKnownDc(Instance, Hdc))
            {
                SetLastGdiError(Instance, ERROR_INVALID_HANDLE);
                return false;
            }

            if (!TryGetWidthSource(Instance, Hdc, out ITextMetricsSupport Text, out IntPtr Font))
                return false;

            int EntryBytes = Abc ? 12 : 4;
            int ChunkEntries = NtReadFile.IoChunkBytes / (EntryBytes + 2);
            for (uint Done = 0; Done < Count;)
            {
                int Entries = (int)Math.Min(Count - Done, (uint)ChunkEntries);
                int OutputBytes = Entries * EntryBytes;
                Span<byte> Scratch = Instance.WinHelper.Shared.GetSpan((ulong)Entries * (ulong)(EntryBytes + 2)).Slice(0, Entries * (EntryBytes + 2));
                Span<byte> Output = Scratch.Slice(0, OutputBytes);
                Span<byte> Codes = CodesPtr != 0 ? Scratch.Slice(OutputBytes, Entries * 2) : Span<byte>.Empty;

                if (!Codes.IsEmpty && !Instance.ReadMemory(CodesPtr + (ulong)Done * 2, Codes, (uint)Codes.Length))
                    return false;

                if (!TryGetCharWidths(Instance, Text, Font, Abc, First + Done, MemoryMarshal.Cast<byte, ushort>(Codes), Flags,
                        MemoryMarshal.Cast<byte, uint>(Output)))
                    return false;

                if (!Instance.WriteMemory(BufferPtr + (ulong)Done * (ulong)EntryBytes, Output))
                    return false;

                Done += (uint)Entries;
            }

            return true;
        }

        internal static uint GetGlyphIndices(BinaryEmulator Instance, ulong Hdc, ulong TextPtr, int Count, ulong IndicesPtr, uint Mode,
            bool Subset)
        {
            if (Count < 0 || !IsKnownDc(Instance, Hdc))
                return GdiError;

            bool CountGlyphs = Count == 0 && TextPtr == 0 && IndicesPtr == 0 && Mode == 0;
            if (!CountGlyphs && (uint)Count > MaxGlyphIndices)
                return GdiError;

            if (!TryGetRealizedFont(Instance, Hdc, out ITextMetricsSupport Text, out IntPtr Font))
                return GdiError;

            uint KnownMode = Mode <= 1 ? Mode : 0;
            if (CountGlyphs || Count == 0)
                return Text.GetGlyphIndices(Font, CountGlyphs, ReadOnlySpan<ushort>.Empty, Span<ushort>.Empty, KnownMode, Subset);

            int ChunkChars = NtReadFile.IoChunkBytes / 4;
            for (int Done = 0; Done < Count;)
            {
                int Chars = Math.Min(Count - Done, ChunkChars);
                Span<byte> Scratch = Instance.WinHelper.Shared.GetSpan((ulong)Chars * 4).Slice(0, Chars * 4);
                Span<byte> Source = Scratch.Slice(0, Chars * 2);
                Span<byte> Target = Scratch.Slice(Chars * 2, Chars * 2);

                if (!Instance.ReadMemory(TextPtr + (ulong)Done * 2, Source, (uint)Source.Length))
                    return GdiError;

                uint Mapped = Text.GetGlyphIndices(Font, false, MemoryMarshal.Cast<byte, ushort>(Source),
                    MemoryMarshal.Cast<byte, ushort>(Target), KnownMode, Subset);
                if (Mapped == GdiError || !Instance.WriteMemory(IndicesPtr + (ulong)Done * 2, Target))
                    return GdiError;

                Done += Chars;
            }

            return (uint)Count;
        }

        private const uint MaxGlyphIndices = MaxGdiBufferBytes / (2 * sizeof(ushort));

        // NT reports the realized charset, which is never DEFAULT_CHARSET.
        internal static byte GetDcCharSet(BinaryEmulator Instance, ulong Hdc)
        {
            if (Instance.WinHelper.GetTextMetrics(ResolveDcFont(Instance, Hdc), out TextMetricsData Metrics))
                return Metrics.CharSet;

            Win32kFont Font = ResolveDcFontObject(Instance, Hdc);
            return Font != null ? Font.Description.CharSet : DefaultCharSet;
        }

        private const byte DefaultCharSet = 1;
        private const byte OemCharSet = 255;

        // NT: GreGetCharSet and MAPPER::bFoundExactMatch. The code page of the A text calls lies below the charset.
        internal static uint GetDcCodePage(BinaryEmulator Instance, ulong Hdc)
        {
            const byte TmpfDevice = 0x08;

            if (!IsKnownDc(Instance, Hdc))
            {
                SetLastGdiError(Instance, ERROR_INVALID_HANDLE);
                return DefaultCharSet << 16;
            }

            byte CharSet = GetDcCharSet(Instance, Hdc);
            uint CodePage = CharSet switch
            {
                0 => 1252,
                2 => 42,
                128 => 932,
                129 => 949,
                130 => 1361,
                134 => 936,
                136 => 950,
                161 => 1253,
                162 => 1254,
                163 => 1258,
                177 => 1255,
                178 => 1256,
                186 => 1257,
                204 => 1251,
                222 => 874,
                238 => 1250,
                254 => 65001,
                // A raster font has no charset list, and NT takes the ANSI code page then.
                OemCharSet when Instance.WinHelper.GetTextMetrics(ResolveDcFont(Instance, Hdc), out TextMetricsData Metrics)
                    && (Metrics.PitchAndFamily & (TmpfTrueType | TmpfDevice)) != 0 => 1,
                _ => 0,
            };
            return (uint)CharSet << 16 | CodePage;
        }

        private static Win32kFont ResolveDcFontObject(BinaryEmulator Instance, ulong Hdc) => ResolveDcFontObject(Instance, Hdc, out _);

        private static Win32kFont ResolveDcFontObject(BinaryEmulator Instance, ulong Hdc, out Win32kDeviceContext Context)
        {
            Context = null;
            Win32kState State = GetState(Instance);
            if (Hdc != 0 && State.DeviceContexts.TryGetValue(Hdc, out Context) &&
                Context.SelectedFont != 0 && State.Fonts.TryGetValue(Context.SelectedFont, out Win32kFont Font))
            {
                return Font;
            }

            return null;
        }

        internal static ulong CreateSolidBrush(BinaryEmulator Instance, uint ColorRef)
        {
            return CreatePenBrush(Instance, new Win32kPenBrush { ColorRef = ColorRef });
        }

        internal static ulong CreatePaletteHandle(BinaryEmulator Instance, uint[] Entries)
        {
            ulong Handle = Instance.WinHelper.AllocateGdiHandle(PaletteHandleType);
            if (Handle != 0)
                GetState(Instance).Palettes[Handle] = Entries;

            SetLastGdiError(Instance, Handle == 0 ? ERROR_INVALID_PARAMETER : ERROR_SUCCESS);
            return Handle;
        }

        // NT: the entries of the stock palette. A display without a palette uses no other default.
        private static readonly uint[] DefaultPaletteEntries =
        [
            0x000000, 0x000080, 0x008000, 0x008080, 0x800000, 0x800080, 0x808000, 0xC0C0C0, 0xC0DCC0, 0xF0CAA6,
            0xF0FBFF, 0xA4A0A0, 0x808080, 0x0000FF, 0x00FF00, 0x00FFFF, 0xFF0000, 0xFF00FF, 0xFFFF00, 0xFFFFFF,
        ];

        internal static bool TryGetPalette(BinaryEmulator Instance, ulong Handle, out uint[] Entries)
        {
            Win32kState State = GetState(Instance);
            if (State.Palettes.TryGetValue(Handle, out Entries))
                return true;

            Entries = DefaultPaletteEntries;
            return Handle != 0 && Handle == State.StockObjects[DefaultPaletteIndex];
        }

        // NT: the entries between the halves of the default palette (win32kbase), each with PC_NOCOLLAPSE.
        private static readonly uint[] HalftoneMiddle =
        [
            0x330000, 0x000033, 0x330033, 0x333300, 0x161616, 0x1C1C1C, 0x222222, 0x292929, 0x555555, 0x4D4D4D, 0x424242, 0x393939,
            0x807CFF, 0x5050FF, 0x9300D6, 0xFFECCC, 0xC6D6EF, 0xD6E7E7, 0x90A9AD, 0x00FF33, 0x000066, 0x000099, 0x0000CC, 0x003300,
            0x003333, 0x003366, 0x003399, 0x0033CC, 0x0033FF, 0x006600, 0x006633, 0x006666, 0x006699, 0x0066CC, 0x0066FF, 0x009900,
            0x009933, 0x009966, 0x009999, 0x0099CC, 0x0099FF, 0x00CC00, 0x00CC33, 0x00CC66, 0x00CC99, 0x00CCCC, 0x00CCFF, 0x00FF66,
            0x00FF99, 0x00FFCC, 0x33FF00, 0xFF0033, 0x330066, 0x330099, 0x3300CC, 0x3300FF, 0xFF3300, 0x333333, 0x333366, 0x333399,
            0x3333CC, 0x3333FF, 0x336600, 0x336633, 0x336666, 0x336699, 0x3366CC, 0x3366FF, 0x339900, 0x339933, 0x339966, 0x339999,
            0x3399CC, 0x3399FF, 0x33CC00, 0x33CC33, 0x33CC66, 0x33CC99, 0x33CCCC, 0x33CCFF, 0x33FF33, 0x33FF66, 0x33FF99, 0x33FFCC,
            0x33FFFF, 0x660000, 0x660033, 0x660066, 0x660099, 0x6600CC, 0x6600FF, 0x663300, 0x663333, 0x663366, 0x663399, 0x6633CC,
            0x6633FF, 0x666600, 0x666633, 0x666666, 0x666699, 0x6666CC, 0x669900, 0x669933, 0x669966, 0x669999, 0x6699CC, 0x6699FF,
            0x66CC00, 0x66CC33, 0x66CC99, 0x66CCCC, 0x66CCFF, 0x66FF00, 0x66FF33, 0x66FF99, 0x66FFCC, 0xCC00FF, 0xFF00CC, 0x999900,
            0x993399, 0x990099, 0x9900CC, 0x990000, 0x993333, 0x990066, 0x9933CC, 0x9900FF, 0x996600, 0x996633, 0x993366, 0x996699,
            0x9966CC, 0x9933FF, 0x999933, 0x999966, 0x999999, 0x9999CC, 0x9999FF, 0x99CC00, 0x99CC33, 0x66CC66, 0x99CC99, 0x99CCCC,
            0x99CCFF, 0x99FF00, 0x99FF33, 0x99CC66, 0x99FF99, 0x99FFCC, 0x99FFFF, 0xCC0000, 0x990033, 0xCC0066, 0xCC0099, 0xCC00CC,
            0x993300, 0xCC3333, 0xCC3366, 0xCC3399, 0xCC33CC, 0xCC33FF, 0xCC6600, 0xCC6633, 0x996666, 0xCC6699, 0xCC66CC, 0x9966FF,
            0xCC9900, 0xCC9933, 0xCC9966, 0xCC9999, 0xCC99CC, 0xCC99FF, 0xCCCC00, 0xCCCC33, 0xCCCC66, 0xCCCC99, 0xCCCCCC, 0xCCCCFF,
            0xCCFF00, 0xCCFF33, 0x99FF66, 0xCCFF99, 0xCCFFCC, 0xCCFFFF, 0xCC0033, 0xFF0066, 0xFF0099, 0xCC3300, 0xFF3333, 0xFF3366,
            0xFF3399, 0xFF33CC, 0xFF33FF, 0xFF6600, 0xFF6633, 0xCC6666, 0xFF6699, 0xFF66CC, 0xCC66FF, 0xFF9900, 0xFF9933, 0xFF9966,
            0xFF9999, 0xFF99CC, 0xFF99FF, 0xFFCC00, 0xFFCC33, 0xFFCC66, 0xFFCC99, 0xFFCCCC, 0xFFCCFF, 0xFFFF33, 0xCCFF66, 0xFFFF99,
            0xFFFFCC, 0x6666FF, 0x66FF66, 0x66FFFF, 0xFF6666, 0xFF66FF, 0xFFFF66, 0x2100A5, 0x5F5F5F, 0x777777, 0x868686, 0x969696,
            0xCBCBCB, 0xB2B2B2, 0xD7D7D7, 0xDDDDDD, 0xE3E3E3, 0xEAEAEA, 0xF1F1F1, 0xF8F8F8,
        ];

        internal static ulong CreateHalftonePalette(BinaryEmulator Instance)
        {
            int Half = DefaultPaletteEntries.Length / 2;
            uint[] Entries = new uint[MaxDibColors];
            DefaultPaletteEntries.AsSpan(0, Half).CopyTo(Entries);
            DefaultPaletteEntries.AsSpan(Half).CopyTo(Entries.AsSpan(MaxDibColors - Half));
            for (int Index = 0; Index < HalftoneMiddle.Length; Index++)
                Entries[Half + Index] = HalftoneMiddle[Index] | EntryNoCollapse;

            return CreatePaletteHandle(Instance, Entries);
        }

        private const uint EntryNoCollapse = 0x04000000;

        internal static bool TryResizePalette(BinaryEmulator Instance, ulong Handle, int Count)
        {
            Dictionary<ulong, uint[]> Palettes = GetState(Instance).Palettes;
            if (!Palettes.TryGetValue(Handle, out uint[] Entries) || Count <= 0 || Count > MaxPaletteEntries)
                return false;

            Array.Resize(ref Entries, Count);
            Palettes[Handle] = Entries;
            return true;
        }

        internal const int MaxPaletteEntries = 1024;

        internal static Win32kPenBrush ResolvePenBrush(BinaryEmulator Instance, ulong Handle, bool IsPen)
        {
            if (Handle != 0 && GetState(Instance).PenBrushObjects.TryGetValue(Handle, out Win32kPenBrush Found))
                return Found;

            return new Win32kPenBrush { IsPen = IsPen, ColorRef = 0x00000000, PenWidth = 1 };
        }

        internal static Win32kPenBrush ResolveDcPenBrush(BinaryEmulator Instance, ulong Hdc, ulong Handle, bool IsPen)
        {
            Win32kPenBrush Found = ResolvePenBrush(Instance, Handle, IsPen);
            if (Handle != 0 && Handle == GetState(Instance).StockObjects[IsPen ? DcPenIndex : DcBrushIndex])
                Found.ColorRef = Instance.WinHelper.ReadDcObjectColor(Hdc, IsPen);
            else if (Found.IsTextHatch)
                Found.ColorRef = GetTextHatchColor(Instance, Hdc, Found.Hatch);

            return Found;
        }

        internal static bool TryGetPenBrush(BinaryEmulator Instance, ulong Handle, out Win32kPenBrush PenBrush)
        {
            if (Handle != 0)
                return GetState(Instance).PenBrushObjects.TryGetValue(Handle, out PenBrush);

            PenBrush = default;
            return false;
        }

        internal static bool RemovePenBrush(BinaryEmulator Instance, ulong Handle)
        {
            return GetState(Instance).PenBrushObjects.Remove(Handle);
        }

        internal const uint MapVirtualKeyToScanCode = 0;
        internal const uint MapVirtualScanCodeToKey = 1;
        internal const uint MapVirtualKeyToChar = 2;
        internal const uint MapVirtualScanCodeToKeyEx = 3;
        internal const uint MapVirtualKeyToScanCodeEx = 4;

        internal const byte VkCancel = 0x03;
        internal const byte VkBack = 0x08;
        internal const byte VkTab = 0x09;
        internal const byte VkReturn = 0x0D;
        internal const byte VkShift = 0x10;
        internal const byte VkControl = 0x11;
        internal const byte VkMenu = 0x12;
        internal const byte VkPause = 0x13;
        internal const byte VkCapital = 0x14;
        internal const byte VkEscape = 0x1B;
        internal const byte VkSpace = 0x20;
        internal const byte VkPrior = 0x21;
        internal const byte VkNext = 0x22;
        internal const byte VkEnd = 0x23;
        internal const byte VkHome = 0x24;
        internal const byte VkLeft = 0x25;
        internal const byte VkUp = 0x26;
        internal const byte VkRight = 0x27;
        internal const byte VkDown = 0x28;
        internal const byte VkSnapshot = 0x2C;
        internal const byte VkInsert = 0x2D;
        internal const byte VkDelete = 0x2E;
        internal const byte VkLWin = 0x5B;
        internal const byte VkRWin = 0x5C;
        internal const byte VkApps = 0x5D;
        internal const byte VkNumpad0 = 0x60;
        internal const byte VkMultiply = 0x6A;
        internal const byte VkAdd = 0x6B;
        internal const byte VkSubtract = 0x6D;
        internal const byte VkDecimal = 0x6E;
        internal const byte VkDivide = 0x6F;
        internal const byte VkF1 = 0x70;
        internal const byte VkNumLock = 0x90;
        internal const byte VkScroll = 0x91;
        internal const byte VkLShift = 0xA0;
        internal const byte VkRShift = 0xA1;
        internal const byte VkLControl = 0xA2;
        internal const byte VkRControl = 0xA3;
        internal const byte VkLMenu = 0xA4;
        internal const byte VkRMenu = 0xA5;
        internal const byte VkOem1 = 0xBA;
        internal const byte VkOemPlus = 0xBB;
        internal const byte VkOemComma = 0xBC;
        internal const byte VkOemMinus = 0xBD;
        internal const byte VkOemPeriod = 0xBE;
        internal const byte VkOem2 = 0xBF;
        internal const byte VkOem3 = 0xC0;
        internal const byte VkOem4 = 0xDB;
        internal const byte VkOem5 = 0xDC;
        internal const byte VkOem6 = 0xDD;
        internal const byte VkOem7 = 0xDE;
        internal const byte VkOem102 = 0xE2;

        internal const uint ExtendedScanCodePrefix = 0xE000;

        /// <summary>
        /// US layout, set 1 scan codes. Non-extended rows come first so a virtual-key lookup resolves to the
        /// main-keyboard scan code the way MapVirtualKey does (VK_RETURN to 0x1C, not to the numpad's 0xE01C).
        /// </summary>
        private static readonly Win32kKeyMapping[] KeyMappings =
        {
            new(0x01, false, VkEscape, VkEscape, '\x1B', '\x1B'),
            new(0x02, false, (byte)'1', (byte)'1', '1', '!'),
            new(0x03, false, (byte)'2', (byte)'2', '2', '@'),
            new(0x04, false, (byte)'3', (byte)'3', '3', '#'),
            new(0x05, false, (byte)'4', (byte)'4', '4', '$'),
            new(0x06, false, (byte)'5', (byte)'5', '5', '%'),
            new(0x07, false, (byte)'6', (byte)'6', '6', '^'),
            new(0x08, false, (byte)'7', (byte)'7', '7', '&'),
            new(0x09, false, (byte)'8', (byte)'8', '8', '*'),
            new(0x0A, false, (byte)'9', (byte)'9', '9', '('),
            new(0x0B, false, (byte)'0', (byte)'0', '0', ')'),
            new(0x0C, false, VkOemMinus, VkOemMinus, '-', '_'),
            new(0x0D, false, VkOemPlus, VkOemPlus, '=', '+'),
            new(0x0E, false, VkBack, VkBack, '\b', '\b'),
            new(0x0F, false, VkTab, VkTab, '\t', '\t'),
            new(0x10, false, (byte)'Q', (byte)'Q', 'q', 'Q'),
            new(0x11, false, (byte)'W', (byte)'W', 'w', 'W'),
            new(0x12, false, (byte)'E', (byte)'E', 'e', 'E'),
            new(0x13, false, (byte)'R', (byte)'R', 'r', 'R'),
            new(0x14, false, (byte)'T', (byte)'T', 't', 'T'),
            new(0x15, false, (byte)'Y', (byte)'Y', 'y', 'Y'),
            new(0x16, false, (byte)'U', (byte)'U', 'u', 'U'),
            new(0x17, false, (byte)'I', (byte)'I', 'i', 'I'),
            new(0x18, false, (byte)'O', (byte)'O', 'o', 'O'),
            new(0x19, false, (byte)'P', (byte)'P', 'p', 'P'),
            new(0x1A, false, VkOem4, VkOem4, '[', '{'),
            new(0x1B, false, VkOem6, VkOem6, ']', '}'),
            new(0x1C, false, VkReturn, VkReturn, '\r', '\r'),
            new(0x1D, false, VkControl, VkLControl, '\0', '\0'),
            new(0x1E, false, (byte)'A', (byte)'A', 'a', 'A'),
            new(0x1F, false, (byte)'S', (byte)'S', 's', 'S'),
            new(0x20, false, (byte)'D', (byte)'D', 'd', 'D'),
            new(0x21, false, (byte)'F', (byte)'F', 'f', 'F'),
            new(0x22, false, (byte)'G', (byte)'G', 'g', 'G'),
            new(0x23, false, (byte)'H', (byte)'H', 'h', 'H'),
            new(0x24, false, (byte)'J', (byte)'J', 'j', 'J'),
            new(0x25, false, (byte)'K', (byte)'K', 'k', 'K'),
            new(0x26, false, (byte)'L', (byte)'L', 'l', 'L'),
            new(0x27, false, VkOem1, VkOem1, ';', ':'),
            new(0x28, false, VkOem7, VkOem7, '\'', '"'),
            new(0x29, false, VkOem3, VkOem3, '`', '~'),
            new(0x2A, false, VkShift, VkLShift, '\0', '\0'),
            new(0x2B, false, VkOem5, VkOem5, '\\', '|'),
            new(0x2C, false, (byte)'Z', (byte)'Z', 'z', 'Z'),
            new(0x2D, false, (byte)'X', (byte)'X', 'x', 'X'),
            new(0x2E, false, (byte)'C', (byte)'C', 'c', 'C'),
            new(0x2F, false, (byte)'V', (byte)'V', 'v', 'V'),
            new(0x30, false, (byte)'B', (byte)'B', 'b', 'B'),
            new(0x31, false, (byte)'N', (byte)'N', 'n', 'N'),
            new(0x32, false, (byte)'M', (byte)'M', 'm', 'M'),
            new(0x33, false, VkOemComma, VkOemComma, ',', '<'),
            new(0x34, false, VkOemPeriod, VkOemPeriod, '.', '>'),
            new(0x35, false, VkOem2, VkOem2, '/', '?'),
            new(0x36, false, VkShift, VkRShift, '\0', '\0'),
            new(0x37, false, VkMultiply, VkMultiply, '*', '*'),
            new(0x38, false, VkMenu, VkLMenu, '\0', '\0'),
            new(0x39, false, VkSpace, VkSpace, ' ', ' '),
            new(0x3A, false, VkCapital, VkCapital, '\0', '\0'),
            new(0x3B, false, VkF1 + 0, VkF1 + 0, '\0', '\0'),
            new(0x3C, false, VkF1 + 1, VkF1 + 1, '\0', '\0'),
            new(0x3D, false, VkF1 + 2, VkF1 + 2, '\0', '\0'),
            new(0x3E, false, VkF1 + 3, VkF1 + 3, '\0', '\0'),
            new(0x3F, false, VkF1 + 4, VkF1 + 4, '\0', '\0'),
            new(0x40, false, VkF1 + 5, VkF1 + 5, '\0', '\0'),
            new(0x41, false, VkF1 + 6, VkF1 + 6, '\0', '\0'),
            new(0x42, false, VkF1 + 7, VkF1 + 7, '\0', '\0'),
            new(0x43, false, VkF1 + 8, VkF1 + 8, '\0', '\0'),
            new(0x44, false, VkF1 + 9, VkF1 + 9, '\0', '\0'),
            new(0x45, false, VkNumLock, VkNumLock, '\0', '\0'),
            new(0x46, false, VkScroll, VkScroll, '\0', '\0'),
            new(0x47, false, VkNumpad0 + 7, VkNumpad0 + 7, '7', '7'),
            new(0x48, false, VkNumpad0 + 8, VkNumpad0 + 8, '8', '8'),
            new(0x49, false, VkNumpad0 + 9, VkNumpad0 + 9, '9', '9'),
            new(0x4A, false, VkSubtract, VkSubtract, '-', '-'),
            new(0x4B, false, VkNumpad0 + 4, VkNumpad0 + 4, '4', '4'),
            new(0x4C, false, VkNumpad0 + 5, VkNumpad0 + 5, '5', '5'),
            new(0x4D, false, VkNumpad0 + 6, VkNumpad0 + 6, '6', '6'),
            new(0x4E, false, VkAdd, VkAdd, '+', '+'),
            new(0x4F, false, VkNumpad0 + 1, VkNumpad0 + 1, '1', '1'),
            new(0x50, false, VkNumpad0 + 2, VkNumpad0 + 2, '2', '2'),
            new(0x51, false, VkNumpad0 + 3, VkNumpad0 + 3, '3', '3'),
            new(0x52, false, VkNumpad0 + 0, VkNumpad0 + 0, '0', '0'),
            new(0x53, false, VkDecimal, VkDecimal, '.', '.'),
            new(0x56, false, VkOem102, VkOem102, '\\', '|'),
            new(0x57, false, VkF1 + 10, VkF1 + 10, '\0', '\0'),
            new(0x58, false, VkF1 + 11, VkF1 + 11, '\0', '\0'),
            new(0x45, false, VkPause, VkPause, '\0', '\0'),
            new(0x1C, true, VkReturn, VkReturn, '\r', '\r'),
            new(0x1D, true, VkControl, VkRControl, '\0', '\0'),
            new(0x35, true, VkDivide, VkDivide, '/', '/'),
            new(0x37, true, VkSnapshot, VkSnapshot, '\0', '\0'),
            new(0x38, true, VkMenu, VkRMenu, '\0', '\0'),
            new(0x47, true, VkHome, VkHome, '\0', '\0'),
            new(0x48, true, VkUp, VkUp, '\0', '\0'),
            new(0x49, true, VkPrior, VkPrior, '\0', '\0'),
            new(0x4B, true, VkLeft, VkLeft, '\0', '\0'),
            new(0x4D, true, VkRight, VkRight, '\0', '\0'),
            new(0x4F, true, VkEnd, VkEnd, '\0', '\0'),
            new(0x50, true, VkDown, VkDown, '\0', '\0'),
            new(0x51, true, VkNext, VkNext, '\0', '\0'),
            new(0x52, true, VkInsert, VkInsert, '\0', '\0'),
            new(0x53, true, VkDelete, VkDelete, '\0', '\0'),
            new(0x5B, true, VkLWin, VkLWin, '\0', '\0'),
            new(0x5C, true, VkRWin, VkRWin, '\0', '\0'),
            new(0x5D, true, VkApps, VkApps, '\0', '\0'),
        };

        internal static uint MapVirtualKey(uint Code, uint MapType)
        {
            switch (MapType)
            {
                case MapVirtualKeyToScanCode:
                case MapVirtualKeyToScanCodeEx:
                {
                    for (int i = 0; i < KeyMappings.Length; i++)
                    {
                        Win32kKeyMapping Mapping = KeyMappings[i];
                        if (Mapping.VirtualKey != Code && Mapping.SidedVirtualKey != Code)
                            continue;

                        if (MapType == MapVirtualKeyToScanCodeEx && Mapping.Extended)
                            return ExtendedScanCodePrefix | Mapping.ScanCode;

                        return Mapping.ScanCode;
                    }

                    return 0;
                }

                case MapVirtualScanCodeToKey:
                case MapVirtualScanCodeToKeyEx:
                {
                    bool Extended = (Code & 0xFF00) == ExtendedScanCodePrefix;
                    byte ScanCode = (byte)Code;

                    for (int i = 0; i < KeyMappings.Length; i++)
                    {
                        Win32kKeyMapping Mapping = KeyMappings[i];
                        if (Mapping.ScanCode != ScanCode || Mapping.Extended != Extended)
                            continue;

                        return MapType == MapVirtualScanCodeToKeyEx ? Mapping.SidedVirtualKey : Mapping.VirtualKey;
                    }

                    return 0;
                }

                case MapVirtualKeyToChar:
                {
                    if (!TryGetKeyMapping(Code, out Win32kKeyMapping Mapping) || Mapping.Character == '\0')
                        return 0;

                    return char.ToUpperInvariant(Mapping.Character);
                }
            }

            return 0;
        }

        internal const int KeyStateSize = 256;
        internal const int MaxKeyCharacters = 16;
        private const uint ScanCodeKeyUp = 0x8000;
        internal const byte KeyStateDown = 0x80;
        internal const byte KeyStateToggled = 0x01;

        private const uint TranslateFailWithoutCharacter = 0x2;
        private const uint MoreCharactersFollow = 0x02000000;

        internal static bool TranslateMessage(BinaryEmulator Instance, in Win32kMessage Message, uint Flags)
        {
            if (Instance.WinHelper.GetWindow(Message.Hwnd) == null)
                return false;

            uint CharMessage;
            uint DeadCharMessage;
            switch (Message.Message)
            {
                case WM_KEYDOWN:
                case WM_KEYUP:
                case WM_SYSKEYUP:
                    CharMessage = WM_CHAR;
                    DeadCharMessage = WM_DEADCHAR;
                    break;
                case WM_SYSKEYDOWN:
                    CharMessage = WM_SYSCHAR;
                    DeadCharMessage = WM_SYSDEADCHAR;
                    break;
                default:
                    return false;
            }

            Span<byte> KeyState = stackalloc byte[KeyStateSize];
            CopyKeyboardState(Instance, KeyState);

            Span<char> Characters = stackalloc char[MaxKeyCharacters];
            uint LParam = (uint)Message.LParam;
            int Count = TranslateKey(Instance, (ushort)Message.WParam, LParam >> 16, KeyState, Characters);
            if (Count == 0)
                return (Flags & TranslateFailWithoutCharacter) == 0;

            uint Posted = CharMessage;
            if (Count < 0)
            {
                Posted = DeadCharMessage;
                Count = -Count;
            }

            for (int Index = 0; Index < Count; Index++)
                PostMessage(Instance, Message.Hwnd, Posted, Characters[Index], Index < Count - 1 ? LParam | MoreCharactersFollow : LParam);

            return true;
        }

        internal static int TranslateKey(BinaryEmulator Instance, uint VirtualKey, uint ScanCode, ReadOnlySpan<byte> KeyState, Span<char> Output)
        {
            if ((ScanCode & ScanCodeKeyUp) != 0 || Output.IsEmpty || KeyState.Length < KeyStateSize)
                return 0;

            if (VirtualKey == VkPacket)
            {
                Output[0] = WinEmulatedThread.GetState(Instance.CurrentThread).PacketCharacter;
                return 1;
            }

            if (Instance.WinHelper.TryTranslateHostKey(VirtualKey, ScanCode, KeyState, Output, out int Count))
                return Count;

            bool Shift = (KeyState[VkShift] & KeyStateDown) != 0;
            bool CapsLock = (KeyState[VkCapital] & KeyStateToggled) != 0;
            bool Control = (KeyState[VkControl] & KeyStateDown) != 0;
            bool Menu = (KeyState[VkMenu] & KeyStateDown) != 0;

            // NT ignores Alt alone or with Shift in the US layout.
            if ((Menu && Control) || !TryTranslateKey(VirtualKey, Shift, CapsLock, Control, out char Character))
                return 0;

            Output[0] = Character;
            return 1;
        }

        private static bool TryTranslateKey(uint VirtualKey, bool Shift, bool CapsLock, bool Control, out char Character)
        {
            Character = '\0';
            if (!TryGetKeyMapping(VirtualKey, out Win32kKeyMapping Mapping))
                return false;

            char Translated = Shift ? Mapping.ShiftedCharacter : Mapping.Character;
            if (Translated == '\0')
                return false;

            if (CapsLock && char.IsAsciiLetter(Mapping.Character))
                Translated = Shift ? Mapping.Character : Mapping.ShiftedCharacter;

            if (Control)
            {
                if (!char.IsAsciiLetter(Translated))
                    return false;

                Translated = (char)(char.ToUpperInvariant(Translated) - 'A' + 1);
            }

            Character = Translated;
            return true;
        }

        // Console records use generic VKs and ENHANCED_KEY for right Ctrl/Alt.
        internal static void CompleteHostKey(ref HostInputEvent Key)
        {
            if (Key.VirtualKey == 0 && Key.Character != '\0' && TryFindCharacterKey(Key.Character, out Win32kKeyMapping Typed, out bool Shifted))
            {
                Key.VirtualKey = Typed.VirtualKey;
                if (Shifted)
                    Key.ControlKeyState |= HostInputEvent.ShiftPressed;
            }

            if (Key.VirtualKey == 0 || !TryGetKeyMapping(Key.VirtualKey, out Win32kKeyMapping Mapping))
                return;

            Key.VirtualKey = Mapping.VirtualKey;
            if (Key.ScanCode == 0)
                Key.ScanCode = Mapping.ScanCode;

            if (Mapping.Extended)
                Key.ControlKeyState |= HostInputEvent.EnhancedKey;
        }

        private static bool TryFindCharacterKey(char Character, out Win32kKeyMapping Mapping, out bool Shifted)
        {
            for (int i = 0; i < KeyMappings.Length; i++)
            {
                Mapping = KeyMappings[i];
                if (Mapping.Character == Character || Mapping.ShiftedCharacter == Character)
                {
                    Shifted = Mapping.Character != Character;
                    return true;
                }
            }

            Mapping = default;
            Shifted = false;
            return false;
        }

        private const short NoKey = -1;
        private const short WithShift = 0x100;
        private const short WithControl = 0x200;

        // InternalVkKeyScanEx in win32kbase, over the tables of kbdus.dll.
        internal static short FindKeyOfCharacter(char Character)
        {
            switch ((int)Character)
            {
                case 0x00:
                    return WithControl | WithShift | '2';
                case 0x03:
                    return VkCancel;
                case 0x0A:
                    return WithControl | VkReturn;
                case 0x1C:
                    return WithControl | VkOem5;
                case 0x1D:
                    return WithControl | VkOem6;
                case 0x1E:
                    return WithControl | WithShift | '6';
                case 0x1F:
                    return WithControl | WithShift | VkOemMinus;
                case 0x7F:
                    return WithControl | VkBack;
            }

            if (TryFindCharacterKey(Character, out Win32kKeyMapping Mapping, out bool Shifted))
                return (short)(Shifted ? WithShift | Mapping.VirtualKey : Mapping.VirtualKey);
            return Character < ' ' ? (short)(WithControl | (Character + '@')) : NoKey;
        }

        internal static uint UnsidedVirtualKey(uint VirtualKey, out uint ScanCodeEx)
        {
            if (!TryGetKeyMapping(VirtualKey, out Win32kKeyMapping Mapping))
            {
                ScanCodeEx = 0;
                return VirtualKey;
            }

            ScanCodeEx = Mapping.Extended ? ExtendedScanCodePrefix | Mapping.ScanCode : Mapping.ScanCode;
            return Mapping.VirtualKey;
        }

        private static bool TryGetKeyMapping(uint VirtualKey, out Win32kKeyMapping Mapping)
        {
            for (int i = 0; i < KeyMappings.Length; i++)
            {
                if (KeyMappings[i].VirtualKey == VirtualKey || KeyMappings[i].SidedVirtualKey == VirtualKey)
                {
                    Mapping = KeyMappings[i];
                    return true;
                }
            }

            Mapping = default;
            return false;
        }

        /// <summary>
        /// Byte length of one scanline. GDI pads plain bitmaps to a WORD and DIB sections to a DWORD.
        /// </summary>
        internal static int GetBitmapStride(int Width, int Planes, int BitsPerPixel, bool DibSection)
        {
            long Bits = (long)Width * Planes * BitsPerPixel;
            if (Bits <= 0 || Bits > int.MaxValue)
                return 0;

            return DibSection ? (int)(((Bits + 31) / 32) * 4) : (int)(((Bits + 15) / 16) * 2);
        }

        internal static void SetLastStatus(BinaryEmulator Instance, NTSTATUS Status, bool SetError)
        {
            Instance.SetLastStatusValue(Status);
            if (SetError)
                Instance.SetLastWinError(StatusToError(Status));
        }

        // RtlNtStatusToDosError, for the statuses that callers pass.
        internal static uint StatusToError(NTSTATUS Status)
        {
            return Status switch
            {
                NTSTATUS.STATUS_UNSUCCESSFUL => ERROR_GEN_FAILURE,
                NTSTATUS.STATUS_ACCESS_DENIED => ERROR_ACCESS_DENIED,
                NTSTATUS.STATUS_INVALID_PARAMETER => ERROR_INVALID_PARAMETER,
                NTSTATUS.STATUS_NOT_FOUND => ERROR_NOT_FOUND,
                NTSTATUS.STATUS_INVALID_INFO_CLASS => ERROR_INVALID_PARAMETER,
                NTSTATUS.STATUS_INVALID_BUFFER_SIZE => ERROR_INVALID_USER_BUFFER,
                NTSTATUS.STATUS_ACCESS_VIOLATION or NTSTATUS.STATUS_DATATYPE_MISALIGNMENT => ERROR_NOACCESS,
                NTSTATUS.STATUS_OBJECT_NAME_INVALID => ERROR_INVALID_NAME,
                NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND => ERROR_FILE_NOT_FOUND,
                NTSTATUS.STATUS_NO_MEMORY => ERROR_NOT_ENOUGH_MEMORY,
                NTSTATUS.STATUS_OBJECT_NAME_COLLISION => ERROR_ALREADY_EXISTS,
                NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH or NTSTATUS.STATUS_INVALID_HANDLE => ERROR_INVALID_HANDLE,
                NTSTATUS.STATUS_BUFFER_TOO_SMALL => ERROR_INSUFFICIENT_BUFFER,
                NTSTATUS.STATUS_NOT_SUPPORTED => ERROR_NOT_SUPPORTED,
                NTSTATUS.STATUS_INSUFFICIENT_RESOURCES => ERROR_NO_SYSTEM_RESOURCES,
                // NT gives these their DXGI_ERROR form (RtlNtStatusToDosError).
                NTSTATUS.STATUS_GRAPHICS_PRESENT_REDIRECTION_DISABLED or NTSTATUS.STATUS_GRAPHICS_TRY_AGAIN_LATER => 0xC0262000 | ((uint)Status & 0xFFF),
                _ => ERROR_MR_MID_NOT_FOUND,
            };
        }

        // A stretch computes only what the target shows, so its box can be larger than a block.
        internal static bool IsBlitTargetValid(int X, int Y, int Width, int Height)
        {
            const int Limit = 1 << 29;
            return Width is > 0 and <= Limit && Height is > 0 and <= Limit && X is >= -Limit and <= Limit && Y is >= -Limit and <= Limit;
        }

        // A blit block is built in host memory, so a guest extent gets the budget a bitmap gets.
        internal static bool IsBlitExtentValid(int Width, int Height)
        {
            return Width > 0 && Height > 0 && (long)Width * Height <= MaxBlitPixels;
        }

        // NT accepts DeleteObject on shared GDI objects without deleting them.
        internal static bool IsStockObject(BinaryEmulator Instance, ulong Handle)
        {
            if (Handle == 0)
                return false;

            Win32kState State = GetState(Instance);
            return Handle == State.StockBitmap || Handle == State.DisplaySurfaceBitmap || Array.IndexOf(State.StockObjects, Handle) >= 0
                || Array.IndexOf(State.UnawareStockObjects, Handle) >= 0 || Instance.WinHelper.IsSystemColorBrush(Handle)
                || Instance.WinHelper.IsMenuFont(Handle)
                || State.ShapeRegions.Contains(Handle) || (State.Bitmaps.TryGetValue(Handle, out Win32kBitmap Bitmap) && Bitmap.Foreign != null);
        }

        private const int StockObjectCount = 22;
        internal const int WhiteBrushIndex = 0;
        internal const int BlackPenIndex = 7;
        private const int OemFixedFontIndex = 10;
        internal const int SystemFontIndex = 13;
        internal const int DefaultPaletteIndex = 15;
        private const int SystemFixedFontIndex = 16;
        private const int DefaultGuiFontIndex = 17;
        private const int DcBrushIndex = 18;
        private const int DcPenIndex = 19;
        private const int StockColorSpaceIndex = 20;
        private const int StockBitmapIndex = 21;
        private const ulong GdiSharedStockObjectsOffset = 0x1800B0;
        private const ulong GdiSharedUnawareStockObjectsOffset = GdiSharedStockObjectsOffset + StockObjectCount * 8;
        private const ulong GdiSharedGuiFontPlateauOffset = GdiSharedUnawareStockObjectsOffset + StockObjectCount * 8;
        private const uint GdiSharedGuiFontPlateaus = 16;
        private const int DefaultGuiFontPoints = 8;
        private const string DefaultGuiFontFace = "MS Shell Dlg";
        private const uint LargeFontsDpi = 120;
        private const int NullPenIndex = 8;
        internal const uint BrushStyleNull = 1;
        internal const uint PenStyleNull = 5;
        internal const uint PenStyleInsideFrame = 6;

        private static readonly (int Index, Win32kPenBrush Object)[] StockPensAndBrushes =
        {
            (0, new Win32kPenBrush { ColorRef = 0x00FFFFFF }),
            (1, new Win32kPenBrush { ColorRef = 0x00C0C0C0 }),
            (2, new Win32kPenBrush { ColorRef = 0x00808080 }),
            (3, new Win32kPenBrush { ColorRef = 0x00404040 }),
            (4, new Win32kPenBrush { ColorRef = 0x00000000 }),
            (5, new Win32kPenBrush { Style = BrushStyleNull }),
            (6, new Win32kPenBrush { IsPen = true, ColorRef = 0x00FFFFFF }),
            (7, new Win32kPenBrush { IsPen = true, ColorRef = 0x00000000 }),
            (NullPenIndex, new Win32kPenBrush { IsPen = true, Style = PenStyleNull, PenWidth = 1 }),
            (18, new Win32kPenBrush { ColorRef = 0x00FFFFFF }),
            (19, new Win32kPenBrush { IsPen = true, ColorRef = 0x00000000 }),
        };

        private readonly record struct StockFont(int Index, string FaceName, int Height, int Width, int Weight, byte CharSet,
            byte OutPrecision, byte ClipPrecision, byte Quality, byte PitchAndFamily);

        private static readonly StockFont[] SmallStockFonts =
        {
            new(10, "Terminal", 12, 8, 400, 255, 1, 2, 2, 0x31),
            new(11, "Courier", 12, 9, 400, 0, 0, 2, 2, 0x01),
            new(12, "MS Sans Serif", 12, 9, 400, 0, 0, 2, 2, 0x02),
            new(13, "System", 16, 7, 700, 0, 1, 2, 2, 0x22),
            new(14, "System", 16, 7, 700, 0, 1, 2, 2, 0x22),
            new(16, "Fixedsys", 15, 8, 400, 0, 1, 2, 2, 0x31),
        };

        private static readonly StockFont[] LargeStockFonts =
        {
            new(10, "8514oem", 20, 10, 400, 255, 1, 2, 2, 0x31),
            new(11, "Courier", 12, 9, 400, 0, 0, 2, 2, 0x01),
            new(12, "MS Sans Serif", 12, 9, 400, 0, 0, 2, 2, 0x02),
            new(13, "System", 20, 9, 700, 0, 1, 2, 2, 0x22),
            new(14, "System", 20, 9, 700, 0, 1, 2, 2, 0x22),
            new(16, "Fixedsys", 20, 10, 400, 0, 1, 2, 2, 0x31),
        };

        // gdi32 reads stock handles directly from shared memory.
        internal static void PublishStockObjects(BinaryEmulator Instance, ulong SharedMemory)
        {
            Win32kState State = GetState(Instance);
            ulong[] Handles = State.StockObjects;

            foreach ((int Index, Win32kPenBrush Object) in StockPensAndBrushes)
                Handles[Index] = CreatePenBrush(Instance, Object, Stock: true);

            uint SystemDpi = HostDisplayMetrics.SystemDpi;
            bool LargeFonts = SystemDpi >= LargeFontsDpi;
            foreach (StockFont Font in LargeFonts ? LargeStockFonts : SmallStockFonts)
                Handles[Font.Index] = CreateStockFont(Instance, Font);

            ulong[] Unaware = State.UnawareStockObjects;
            foreach (StockFont Font in SmallStockFonts)
            {
                if (Font.Index is OemFixedFontIndex or SystemFontIndex or SystemFixedFontIndex)
                    Unaware[Font.Index] = LargeFonts ? CreateStockFont(Instance, Font) : Handles[Font.Index];
            }

            int SystemGuiFontHeight = (int)((DefaultGuiFontPoints * SystemDpi + 36) / 72);
            ulong SystemGuiFont = CreateGuiFont(Instance, SystemGuiFontHeight, Stock: true);
            Unaware[DefaultGuiFontIndex] = SystemDpi == HostDisplayMetrics.DefaultDpi
                ? SystemGuiFont
                : CreateGuiFont(Instance, (int)((SystemGuiFontHeight * HostDisplayMetrics.DefaultDpi + SystemDpi / 2) / SystemDpi), Stock: false);

            Handles[DefaultPaletteIndex] = Instance.WinHelper.AllocateGdiHandle(PaletteHandleType, Stock: true);
            Handles[StockColorSpaceIndex] = Instance.WinHelper.AllocateGdiHandle(ColorSpaceHandleType, Stock: true);

            Handles[StockBitmapIndex] = EnsureStockBitmap(Instance);

            Instance._emulator.WriteMemory(SharedMemory + GdiSharedUnawareStockObjectsOffset, MemoryMarshal.AsBytes(Unaware.AsSpan()));

            if (LargeFonts && SystemDpi % 24 == 0 && (SystemDpi - LargeFontsDpi) / 24 < GdiSharedGuiFontPlateaus)
                Instance._emulator.WriteMemory(SharedMemory + GdiSharedGuiFontPlateauOffset + (SystemDpi - LargeFontsDpi) / 24 * 8, SystemGuiFont, 8);

            Handles[DefaultGuiFontIndex] = SystemGuiFont;
            Instance._emulator.WriteMemory(SharedMemory + GdiSharedStockObjectsOffset, MemoryMarshal.AsBytes(Handles.AsSpan()));
        }

        private static ulong CreateGuiFont(BinaryEmulator Instance, int Pixels, bool Stock)
        {
            return CreateStockFont(Instance, new StockFont(DefaultGuiFontIndex, DefaultGuiFontFace, -Pixels, 0, 400, 0, 0, 0, 0, 0), Stock);
        }

        private static ulong CreateStockFont(BinaryEmulator Instance, in StockFont Font, bool Stock = true)
            => CreatePublicFont(Instance, new FontDescription(Font.Height, Font.Width, Font.Weight, false, false, false,
                Font.CharSet, Font.PitchAndFamily, Font.FaceName, Font.OutPrecision, Font.Quality), Font.ClipPrecision, Stock);

        internal static ulong CreatePublicFont(BinaryEmulator Instance, in FontDescription Description, byte ClipPrecision, bool Stock)
        {
            byte[] EnumLogFont = new byte[StoredEnumLogFontSize];
            WinSysHelper.WriteLogFont(EnumLogFont, Description, ClipPrecision);
            return CreateFont(Instance, Description, EnumLogFont, Stock, Public: true);
        }

        internal static ulong GetStockObject(BinaryEmulator Instance, int Index) => GetState(Instance).StockObjects[Index];

        internal static ulong GetDefaultDcFont(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            ulong Unaware = State.UnawareStockObjects[SystemFontIndex];
            bool IsUnaware = Win32kDpi.GetAwareness(Win32kDpi.GetThreadContext(Instance)) == Win32kDpi.AwarenessUnaware;
            return IsUnaware && Unaware != 0 ? Unaware : State.StockObjects[SystemFontIndex];
        }

        // Every DC starts on this, so a caller that selects its own bitmap has one to select back.
        internal static ulong EnsureStockBitmap(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            if (State.StockBitmap == 0)
                State.StockBitmap = CreateBitmap(Instance, 1, 1, 1, 1, false, false, Stock: true);

            return State.StockBitmap;
        }

        internal static ulong CreateCompatibleBitmap(BinaryEmulator Instance, ulong Hdc, int Width, int Height)
        {
            if (!TryGetBitmap(Instance, GetDcSelectedBitmap(Instance, Hdc), out Win32kBitmap Source))
                return 0;

            // The caller deletes what it gets back, so a zero extent still needs its own bitmap.
            if (Width == 0 || Height == 0)
                return CreateBitmap(Instance, 1, 1, 1, 1, false, false);

            return CreateBitmap(Instance, Width, Height, Source.Planes, Source.BitsPerPixel, false, false);
        }

        internal static ulong CreateBitmap(BinaryEmulator Instance, int Width, int Height, ushort Planes, ushort BitsPerPixel, bool DibSection, bool TopDown, bool Stock = false)
        {
            if (!TryGetBitmapLayout(Width, Height, Planes, BitsPerPixel, DibSection, out int Stride, out uint BitsSize))
                return 0;

            ulong BitsAddress = Instance.MapUniqueAddress(BitsSize, MemoryProtection.ReadWrite);
            if (BitsAddress == 0)
                return 0;

            ulong Handle = AddBitmap(Instance, new Win32kBitmap
            {
                Width = Width,
                Height = Height,
                Planes = Planes,
                BitsPerPixel = BitsPerPixel,
                Stride = Stride,
                BitsAddress = BitsAddress,
                BitsSize = BitsSize,
                DibSection = DibSection,
                TopDown = TopDown,
            }, Stock);

            if (Handle == 0)
                Instance.UnmapMemoryRegion(BitsAddress);

            return Handle;
        }

        internal static bool TryGetBitmapLayout(int Width, int Height, ushort Planes, ushort BitsPerPixel, bool DibSection, out int Stride, out uint BitsSize)
        {
            Stride = GetBitmapStride(Width, Planes, BitsPerPixel, DibSection);
            BitsSize = 0;
            if (Width <= 0 || Height <= 0 || Planes == 0 || BitsPerPixel == 0 || Stride == 0)
                return false;

            long TotalBytes = (long)Stride * Height;
            if (TotalBytes > MaxBitmapBytes)
                return false;

            BitsSize = (uint)TotalBytes;
            return true;
        }

        internal static void SetBitmapFormat(BinaryEmulator Instance, ulong Handle, in Win32kBitmap Format)
        {
            ref Win32kBitmap Bitmap = ref CollectionsMarshal.GetValueRefOrNullRef(GetState(Instance).Bitmaps, Handle);
            if (Unsafe.IsNullRef(ref Bitmap))
                return;

            Bitmap.Colors = Format.Colors;
            Bitmap.RedMask = Format.RedMask;
            Bitmap.GreenMask = Format.GreenMask;
            Bitmap.BlueMask = Format.BlueMask;
        }

        // The bitmap owns its bits from here on, and RemoveBitmap releases them, unless CallerOwnsBits.
        internal static ulong AddBitmap(BinaryEmulator Instance, in Win32kBitmap Bitmap, bool Stock = false)
        {
            ulong Handle = Instance.WinHelper.AllocateGdiHandle(BitmapHandleType, Stock);
            if (Handle != 0)
                GetState(Instance).Bitmaps[Handle] = Bitmap;

            return Handle;
        }

        // Rows zero copies every row.
        internal static ulong CopyBitmap(BinaryEmulator Instance, ulong Handle, int Rows = 0)
        {
            if (!TryGetBitmap(Instance, Handle, out Win32kBitmap Source) || !Instance.IsRegionMapped(Source.BitsAddress, Source.BitsSize))
                return 0;

            int Height = Rows > 0 && Rows < Source.Height ? Rows : Source.Height;
            ulong Copy = CreateBitmap(Instance, Source.Width, Height, Source.Planes, Source.BitsPerPixel, false, Source.TopDown);
            if (Copy == 0 || !TryGetBitmap(Instance, Copy, out Win32kBitmap Target))
                return 0;

            SetBitmapFormat(Instance, Copy, Source with { Colors = (uint[])Source.Colors?.Clone() });
            int RowBytes = Math.Min(Source.Stride, Target.Stride);
            Span<byte> Row = Instance.WinHelper.Shared.GetSpan((ulong)RowBytes).Slice(0, RowBytes);
            for (int Y = 0; Y < Height; Y++)
            {
                int SourceLine = Source.TopDown ? Y : Source.Height - 1 - Y;
                int TargetLine = Target.TopDown ? Y : Height - 1 - Y;
                ulong From = Source.BitsAddress + (ulong)((long)SourceLine * Source.Stride);
                ulong To = Target.BitsAddress + (ulong)((long)TargetLine * Target.Stride);

                if (!Instance.ReadMemory(From, Row, (uint)RowBytes) || !Instance.WriteMemory(To, Row))
                {
                    DeleteGdiObject(Instance, Copy);
                    return 0;
                }
            }

            return Copy;
        }

        internal static bool DrawDcText(BinaryEmulator Instance, ulong Hdc, string Text, int[] Dx, int X, int Y, uint Options, uint Align, GdiClipRect? Rect,
            uint TextColor, uint BackColor, bool Opaque)
        {
            if (HasOpenPath(Instance, Hdc))
                return AddTextToPath(Instance, Hdc, Text, Dx, X, Y, Options, Align, Rect, Opaque);

            ulong Hwnd = GetHwndFromDc(Instance, Hdc);
            if (Hwnd == 0)
                return TryRenderTextToDcBitmap(Instance, Hdc, Text, Dx, X, Y, Options, Align, Rect, TextColor, BackColor, Opaque);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return true;

            if (Rect is not GdiClipRect Bounds)
            {
                GetClientSize(Instance, Window, out int Width, out int Height);
                Bounds = new GdiClipRect { Right = Width, Bottom = Height };
            }

            return EnqueueWindowText(Instance, Hwnd, Hdc, Text, Dx, X, Y, Options, Align, Bounds, TextColor, BackColor, Opaque);
        }

        private static bool EnqueueWindowText(BinaryEmulator Instance, ulong Hwnd, ulong Hdc, string Text, int[] Dx, int X, int Y, uint Options,
            uint Align, GdiClipRect Bounds, uint TextColor, uint BackColor, bool Opaque)
        {
            Win32kFont Selected = ResolveDcFontObject(Instance, Hdc, out Win32kDeviceContext Dc);
            IntPtr Font = ResolveHostFont(Instance, Selected);
            if (Dc != null && (!Dc.IsPlain || Dx != null || IsTurned(Selected)))
            {
                DcTransform Transform = GetTextTransform(Instance, Dc, Selected, out DcMapping Mapping);
                if (!TryPlaceTextRect(Instance, Dc, Transform, ref Bounds, ref Options, BackColor, out GdiClipRect[] CutTo))
                    return false;

                if (string.IsNullOrEmpty(Text))
                {
                    if ((Options & EtoOpaque) != 0)
                        PatBltDcPixels(Instance, Hdc, Bounds.Left, Bounds.Top, Bounds.Right - Bounds.Left, Bounds.Bottom - Bounds.Top, PatCopy, BackColor);
                    return true;
                }

                if (!TryLayOutText(Instance, Selected, Text, Transform, Mapping, Options, Align, ref Font, ref Dx, ref X, ref Y, out TextLayout Layout, out _))
                    return false;

                Layout.CutTo = CutTo;
                bool Realized = Instance.WinHelper.TryGetRealizedFonts(out _);
                if (Realized || Dx == null)
                {
                    Instance.WinHelper.EnqueueTextRender(Hwnd, Hdc, Font, Text, X, Y, Bounds.Left, Bounds.Top, Bounds.Right, Bounds.Bottom, Options,
                        TextColor, BackColor, Opaque, Realized ? Layout : null);
                    return true;
                }

                for (int Index = 0; Index < Text.Length; Index++)
                {
                    Instance.WinHelper.EnqueueTextRender(Hwnd, Hdc, Font, Text.Substring(Index, 1), X, Y, Bounds.Left, Bounds.Top, Bounds.Right, Bounds.Bottom,
                        Index == 0 ? Options : Options & ~EtoOpaque, TextColor, BackColor, Opaque);
                    Advance(Dx, Options, Index, ref X, ref Y);
                }

                return true;
            }

            if ((Align & (TaCenter | TaBaseline)) != 0 && !string.IsNullOrEmpty(Text))
            {
                if (!TryMeasureDcText(Instance, Font, Text, Options, Align, out int Width, out int Height, out int Ascent))
                    return false;

                AlignBox(Align, Width, Height, Ascent, ref X, ref Y);
            }

            Instance.WinHelper.EnqueueTextRender(Hwnd, Hdc, Font, Text, X, Y, Bounds.Left, Bounds.Top, Bounds.Right, Bounds.Bottom, Options,
                TextColor, BackColor, Opaque);
            return true;
        }

        // A turned font looks different in GM_ADVANCED even without a scale.
        private static DcTransform GetTextTransform(BinaryEmulator Instance, Win32kDeviceContext Dc, Win32kFont Selected, out DcMapping Mapping)
        {
            if (Dc.IsPlain && IsTurned(Selected) && Instance.WinHelper.TryReadDcMapping(Dc.Handle, Dc.MapMode, Dc.World, out Mapping) && Mapping.Advanced)
                return new DcTransform(Mapping);

            return GetDcTransform(Instance, Dc, out Mapping);
        }

        // Turns the rectangle of the call into pixels from logical 0,0, and fills a turned one at once.
        private static bool TryPlaceTextRect(BinaryEmulator Instance, Win32kDeviceContext Dc, in DcTransform Transform, ref GdiClipRect Rect, ref uint Options,
            uint BackColor, out GdiClipRect[] CutTo)
        {
            CutTo = null;
            if (Transform.IsShift || (Options & (EtoOpaque | EtoClipped)) == 0)
                return true;

            if (Transform.KeepsAxes)
            {
                Rect = ShiftRect(Transform.ToDeviceBox(Rect), -(long)Transform.OriginX, -(long)Transform.OriginY);
                return true;
            }

            GetDcDeviceExtent(Instance, Dc, out GdiClipRect Extent);
            List<GdiClipRect> Area = new List<GdiClipRect>();
            if (!TryGetTurnedBox(Transform, Rect, Extent, Area))
                return false;

            for (int i = 0; i < Area.Count; i++)
                Area[i] = ShiftRect(Area[i], -(long)Transform.OriginX, -(long)Transform.OriginY);

            foreach (GdiClipRect Row in (Options & EtoOpaque) != 0 ? Area : new List<GdiClipRect>())
                PatBltDcPixels(Instance, Dc.Handle, Row.Left, Row.Top, Row.Right - Row.Left, Row.Bottom - Row.Top, PatCopy, BackColor);

            if ((Options & EtoClipped) != 0)
                CutTo = Area.ToArray();

            Options &= ~(EtoOpaque | EtoClipped);
            return true;
        }

        internal static GdiClipRect[] CutClip(GdiClipRect[] Clip, GdiClipRect[] CutTo)
        {
            if (Clip == null || CutTo == null)
                return Clip ?? CutTo;

            List<GdiClipRect> Both = new List<GdiClipRect>();
            CombineRegions(Clip, CutTo, RgnAnd, Both);
            return Both.ToArray();
        }

        internal static void MoveLayout(TextLayout Layout, ref int X, ref int Y, int Dx, int Dy)
        {
            Layout.Box = ShiftRect(Layout.Box, Dx, Dy);
            for (int i = 0; i < (Layout.CutTo?.Length ?? 0); i++)
                Layout.CutTo[i] = ShiftRect(Layout.CutTo[i], Dx, Dy);

            if (Layout.Mapping == null)
            {
                X = unchecked(X + Dx);
                Y = unchecked(Y + Dy);
                return;
            }

            Layout.ShiftX = unchecked(Layout.ShiftX + Dx);
            Layout.ShiftY = unchecked(Layout.ShiftY + Dy);
        }

        // The position is in pixels from logical 0,0, or logical with a mapping. It becomes the top left corner on a backend without
        // realized font facts, and there turned text stays straight.
        private static bool TryLayOutText(BinaryEmulator Instance, Win32kFont Selected, string Text, in DcTransform Transform, in DcMapping Mapping,
            uint Options, uint Align, ref IntPtr Font, ref int[] Dx, ref int X, ref int Y, out TextLayout Layout, out GdiClipRect Cell)
        {
            Layout = null;
            Cell = default;
            bool Realized = Instance.WinHelper.TryGetRealizedFonts(out _);
            bool Mapped = Realized && !Transform.IsShift;
            if (!Transform.IsShift)
            {
                Font = ScaleFont(Instance, Selected, Font, false, Mapping);
                if (Font == UnrealizableFont)
                    return false;
            }

            if (!Realized && !Transform.IsShift)
            {
                (int DeviceX, int DeviceY) = Transform.ToDevice(X, Y);
                X = unchecked(DeviceX - Transform.OriginX);
                Y = unchecked(DeviceY - Transform.OriginY);
                Dx = ScaleAdvances(Dx, Options, Transform);
            }

            if (!TryMeasureDcText(Instance, Font, Text, Options, Align | TaBaseline, out int Width, out int Height, out int Ascent))
                return false;

            long Across = Width;
            long Down = 0;
            if (Dx != null)
            {
                int Step = (Options & ITextMetricsSupport.EtoPdy) != 0 ? 2 : 1;
                Across = 0;
                for (int Index = 0; Index < Dx.Length; Index += Step)
                {
                    Across += Math.Abs((long)Dx[Index]);
                    Down += Step == 2 ? Math.Abs((long)Dx[Index + 1]) : 0;
                }
            }

            if (!Realized)
            {
                AlignBox(Align, (int)Math.Min(Across, int.MaxValue), Height, Ascent, ref X, ref Y);
                Align = 0;
            }

            // NT: a glyph can reach beyond the box of its text, as the end of a slanted one does.
            long Reach = Height + Down;
            GdiClipRect Box;
            if (Realized && IsTurned(Selected))
            {
                Reach += Across + Height;
                Box = MakeRect(X - Reach, Y - Reach, X + Reach, Y + Reach);
            }
            else
            {
                uint Horizontal = Align & TaCenter;
                uint Vertical = Align & TaBaseline;
                long Left = Horizontal == TaCenter ? X - (Across + 1) / 2 : Horizontal == TaRight ? X - Across : X;
                long Top = Vertical == TaBottom ? (long)Y - Height : Vertical == TaBaseline ? (long)Y - Ascent : Y;
                Cell = MakeRect(Left, Top, Left + Across, Top + Height);
                Box = MakeRect(Left - Reach, Top - Reach, Left + Across + Reach, Top + Height + Reach);
            }

            Layout = new TextLayout { Dx = Dx, Align = Align & (TaCenter | TaBaseline), Box = Box };
            if (Mapped)
            {
                // The rounding of a glyph can move it by a pixel.
                Box = Transform.ToDeviceBox(Box);
                Layout.Box = MakeRect((long)Box.Left - Transform.OriginX - 2, (long)Box.Top - Transform.OriginY - 2, (long)Box.Right - Transform.OriginX + 2,
                    (long)Box.Bottom - Transform.OriginY + 2);
                Layout.Mapping = Mapping;
                Layout.ShiftX = unchecked(-Transform.OriginX);
                Layout.ShiftY = unchecked(-Transform.OriginY);
            }

            return true;
        }

        // Each character ends at the rounded sum, so the errors do not add up.
        private static int[] ScaleAdvances(int[] Dx, uint Options, in DcTransform Transform)
        {
            if (Dx == null)
                return null;

            bool Pairs = (Options & ITextMetricsSupport.EtoPdy) != 0;
            int[] Scaled = new int[Dx.Length];
            Span<double> Sums = stackalloc double[2];
            for (int Index = 0; Index < Dx.Length; Index++)
            {
                int Axis = Pairs ? Index & 1 : 0;
                double Before = Math.Round(Sums[Axis]);
                Sums[Axis] += Dx[Index] * (double)(Axis == 0 ? Transform.ScaleX : Transform.ScaleY);
                Scaled[Index] = (int)Math.Clamp(Math.Round(Sums[Axis]) - Before, int.MinValue, int.MaxValue);
            }

            return Scaled;
        }

        private static GdiClipRect MakeRect(long Left, long Top, long Right, long Bottom) => new GdiClipRect
        {
            Left = (int)Math.Clamp(Left, int.MinValue, int.MaxValue),
            Top = (int)Math.Clamp(Top, int.MinValue, int.MaxValue),
            Right = (int)Math.Clamp(Right, int.MinValue, int.MaxValue),
            Bottom = (int)Math.Clamp(Bottom, int.MinValue, int.MaxValue),
        };

        private static void Advance(int[] Dx, uint Options, int Index, ref int X, ref int Y)
        {
            bool Pairs = (Options & ITextMetricsSupport.EtoPdy) != 0;
            X = unchecked(X + Dx[Pairs ? 2 * Index : Index]);
            Y = unchecked(Y - (Pairs ? Dx[2 * Index + 1] : 0));
        }

        // Draws into the part of the box that the clip shows, so a run wider than the bitmap costs no more than the bitmap.
        private static bool TryRenderLaidOutText(BinaryEmulator Instance, in Win32kBitmap Bitmap, Win32kFont Selected, IntPtr Font, string Text, int[] Dx,
            in DcTransform Transform, in DcMapping Mapping, int X, int Y, uint Options, uint Align, uint TextColor, uint BackColor, bool Opaque, GdiClipRect[] Clip)
        {
            if (!TryLayOutText(Instance, Selected, Text, Transform, Mapping, Options, Align, ref Font, ref Dx, ref X, ref Y, out TextLayout Layout,
                    out GdiClipRect Cell))
                return false;

            MoveLayout(Layout, ref X, ref Y, Transform.OriginX, Transform.OriginY);
            Cell = ShiftRect(Cell, Transform.OriginX, Transform.OriginY);
            GdiClipRect Box = Intersect(Layout.Box, new GdiClipRect { Right = Bitmap.Width, Bottom = Bitmap.Height });
            if (Clip != null)
                Box = Intersect(Box, GetBoundsOf(Clip));

            if (IsEmpty(Box))
                return true;

            int Width = Box.Right - Box.Left;
            int Height = Box.Bottom - Box.Top;
            if (!IsBlitExtentValid(Width, Height))
                return false;

            int Count = Width * Height;
            uint[] Rented = RentGuiPixels(Count, out bool Pooled);
            try
            {
                Span<uint> Pixels = Rented.AsSpan(0, Count);
                if (!TryReadBitmapBlock(Instance, Bitmap, Box.Left, Box.Top, Width, Height, Pixels))
                    return false;

                MoveLayout(Layout, ref X, ref Y, -Box.Left, -Box.Top);
                if (Instance.WinHelper.TryGetRealizedFonts(out _))
                {
                    if (!Instance.WinHelper.RasterizeText(Font, Text, Layout, Pixels, Width, Height, X, Y, TextColor, BackColor, Opaque, Options))
                        return false;
                }
                else
                {
                    if (Opaque)
                        FillPart(Pixels, Width, Height, ShiftRect(Cell, -Box.Left, -Box.Top), HostColor.FromColorRef(BackColor));

                    for (int Index = 0; Index < Text.Length; Index++)
                    {
                        if (!Instance.WinHelper.RasterizeText(Font, Dx == null ? Text : Text.Substring(Index, 1), Pixels, Width, Height, X, Y,
                                TextColor, BackColor, false, Options))
                            return false;

                        if (Dx == null)
                            break;

                        Advance(Dx, Options, Index, ref X, ref Y);
                    }
                }

                return TryBlitBlockIntoBitmap(Instance, Bitmap, Box.Left, Box.Top, Width, Height, Pixels, Width, Height, SrcCopyRop, 0, Clip);
            }
            finally
            {
                if (Pooled)
                    ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        private static void FillPart(Span<uint> Pixels, int Width, int Height, in GdiClipRect Rect, uint Color)
        {
            GdiClipRect Part = Intersect(Rect, new GdiClipRect { Right = Width, Bottom = Height });
            for (int Row = Part.Top; Row < Part.Bottom && Part.Right > Part.Left; Row++)
                Pixels.Slice(Row * Width + Part.Left, Part.Right - Part.Left).Fill(Color);
        }

        private static GdiClipRect GetBoundsOf(GdiClipRect[] Rects)
        {
            if (Rects.Length == 0)
                return default;

            GdiClipRect Bounds = Rects[0];
            foreach (GdiClipRect Rect in Rects)
            {
                Bounds.Left = Math.Min(Bounds.Left, Rect.Left);
                Bounds.Top = Math.Min(Bounds.Top, Rect.Top);
                Bounds.Right = Math.Max(Bounds.Right, Rect.Right);
                Bounds.Bottom = Math.Max(Bounds.Bottom, Rect.Bottom);
            }

            return Bounds;
        }

        private static void AlignBox(uint Align, int Width, int Height, int Ascent, ref int X, ref int Y)
        {
            uint Horizontal = Align & TaCenter;
            if (Horizontal == TaCenter)
                X -= (Width + 1) / 2;
            else if (Horizontal == TaRight)
                X -= Width;

            uint Vertical = Align & TaBaseline;
            if (Vertical == TaBottom)
                Y -= Height;
            else if (Vertical == TaBaseline)
                Y -= Ascent;
        }

        internal const uint TaUpdateCp = 0x1;
        private const uint TaRight = 0x2;
        private const uint TaCenter = 0x6;
        private const uint TaBottom = 0x8;
        private const uint TaBaseline = 0x18;

        // NT: centered text moves the current position only by its Dy steps.
        internal static void MovePastText(BinaryEmulator Instance, ulong Hdc, string Text, int[] Dx, int X, int Y, uint Options, uint Align)
        {
            if (Text.Length == 0)
                return;

            Win32kFont Selected = ResolveDcFontObject(Instance, Hdc);
            long Across = 0;
            long Up = 0;
            if (Dx != null)
            {
                int Step = (Options & ITextMetricsSupport.EtoPdy) != 0 ? 2 : 1;
                for (int Index = 0; Index < Dx.Length; Index += Step)
                {
                    Across += Dx[Index];
                    Up += Step == 2 ? Dx[Index + 1] : 0;
                }
            }
            else if (TryMeasureDcText(Instance, ResolveDcFont(Instance, Hdc), Text, Options, 0, out int Width, out _, out _))
            {
                Across = Width;
            }

            uint Horizontal = Align & TaCenter;
            Across = Horizontal == TaCenter ? 0 : Horizontal == TaRight ? -Across : Across;
            if (IsTurned(Selected))
            {
                (double Sine, double Cosine) = Math.SinCos(Selected.Description.Escapement * Math.PI / 1800);
                (Across, Up) = ((long)Math.Round(Across * Cosine - Up * Sine), (long)Math.Round(Across * Sine + Up * Cosine));
            }

            SetLogicalPosition(Instance, Hdc, unchecked((int)(X + Across)), unchecked((int)(Y - Up)));
        }

        internal static bool TryRenderTextToDcBitmap(BinaryEmulator Instance, ulong Hdc, string Text, int[] Dx, int X, int Y, uint Options, uint Align,
            GdiClipRect? Rect, uint TextColor, uint BackColor, bool Opaque, IntPtr Font = default)
        {
            Win32kState State = GetState(Instance);
            if (!State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) || Dc.Hwnd != 0 || Dc.SelectedBitmap == 0)
                return false;

            if (!State.Bitmaps.TryGetValue(Dc.Foreign?.Bitmap ?? Dc.SelectedBitmap, out Win32kBitmap Bitmap) || !CanBlitBitmap(Bitmap))
                return false;

            Win32kFont Selected = State.Fonts.GetValueOrDefault(Dc.SelectedFont);
            DcTransform Transform = GetTextTransform(Instance, Dc, Selected, out DcMapping Mapping);
            TryGetDcClip(Instance, Hdc, out GdiClipRect[] Clip);

            if (Rect is GdiClipRect Given)
            {
                if (!TryPlaceTextRect(Instance, Dc, Transform, ref Given, ref Options, BackColor, out GdiClipRect[] CutTo))
                    return false;

                if (CutTo != null)
                {
                    for (int i = 0; i < CutTo.Length; i++)
                        CutTo[i] = ShiftRect(CutTo[i], Transform.OriginX, Transform.OriginY);

                    Clip = CutClip(Clip, CutTo);
                }
                else if ((Options & EtoClipped) != 0)
                {
                    IntersectClipInto(State.RegionA, Clip, ShiftRect(Given, Transform.OriginX, Transform.OriginY));
                    Clip = State.RegionA.ToArray();
                }

                if ((Options & EtoOpaque) != 0 && !IsEmpty(Given)
                    && !PatBltDcPixels(Instance, Hdc, Given.Left, Given.Top, Given.Right - Given.Left, Given.Bottom - Given.Top, PatCopy, BackColor))
                    return false;
            }

            if (string.IsNullOrEmpty(Text))
                return true;

            if (Font == IntPtr.Zero)
                Font = ResolveHostFont(Instance, Selected);

            if (Dx != null || !Transform.IsShift || IsTurned(Selected))
                return TryRenderLaidOutText(Instance, Bitmap, Selected, Font, Text, Dx, Transform, Mapping, X, Y, Options, Align, TextColor, BackColor, Opaque, Clip);

            X += Transform.OriginX;
            Y += Transform.OriginY;
            if (!TryMeasureDcText(Instance, Font, Text, Options, Align, out int TextWidth, out int TextHeight, out int Ascent))
                return false;

            // The longer path draws no more than the bitmap shows.
            if (!IsBlitExtentValid(TextWidth, TextHeight) || !IsBlitExtentValid(unchecked(TextWidth + TextHeight), TextHeight))
                return TryRenderLaidOutText(Instance, Bitmap, Selected, Font, Text, Dx, Transform, Mapping, X - Transform.OriginX, Y - Transform.OriginY, Options, Align,
                    TextColor, BackColor, Opaque, Clip);

            AlignBox(Align, TextWidth, TextHeight, Ascent, ref X, ref Y);

            // NT: a glyph can reach beyond the box of its text, as the end of a slanted one does.
            int Margin = TextHeight / 2;
            int Width = TextWidth + 2 * Margin;

            X -= Margin;
            int Count = Width * TextHeight;
            uint[] Rented = RentGuiPixels(Count, out bool Pooled);
            try
            {
                Span<uint> Pixels = Rented.AsSpan(0, Count);
                uint Back = HostColor.FromColorRef(BackColor);
                if (Opaque)
                    Pixels.Fill(Back);
                else if (!TryReadBitmapBlock(Instance, Bitmap, X, Y, Width, TextHeight, Pixels))
                    return false;

                if (!Instance.WinHelper.RasterizeText(Font, Text, Pixels, Width, TextHeight, Margin, 0, TextColor, BackColor, Opaque, Options))
                    return false;

                if (Opaque)
                {
                    X += CutToBackground(Pixels, Margin, TextWidth, TextHeight, Back, out int Shown);
                    Width = Shown;
                }

                return TryBlitBlockIntoBitmap(Instance, Bitmap, X, Y, Width, TextHeight, Pixels, Width, TextHeight, SrcCopyRop, 0, Clip);
            }
            finally
            {
                if (Pooled)
                    ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        // NT: the background of opaque text covers the box of the text and all of each glyph.
        private static int CutToBackground(Span<uint> Pixels, int Margin, int TextWidth, int Height, uint Back, out int Shown)
        {
            int Width = TextWidth + 2 * Margin;
            int Left = Margin;
            int Right = Margin + TextWidth;
            for (int Row = 0; Row < Height; Row++)
            {
                Span<uint> Line = Pixels.Slice(Row * Width, Width);
                int First = Line[..Left].IndexOfAnyExcept(Back);
                if (First >= 0)
                    Left = First;

                Right += Line[Right..].LastIndexOfAnyExcept(Back) + 1;
            }

            Shown = Right - Left;
            for (int Row = 0; Row < Height; Row++)
                Pixels.Slice(Row * Width + Left, Shown).CopyTo(Pixels[(Row * Shown)..]);

            return Left;
        }

        private static bool TryMeasureDcText(BinaryEmulator Instance, IntPtr Font, string Text, uint Options, uint Align,
            out int Width, out int Height, out int Ascent)
        {
            Width = 0;
            Height = 0;
            Ascent = 0;
            bool GlyphIndex = (Options & ITextMetricsSupport.EtoGlyphIndex) != 0;
            TextMetricsData Metrics = default;
            if ((GlyphIndex || (Align & TaBaseline) == TaBaseline) && !Instance.WinHelper.GetTextMetrics(Font, out Metrics))
                return false;

            Ascent = Metrics.Ascent;
            if (!GlyphIndex)
                return Instance.WinHelper.MeasureText(Font, Text, out Width, out Height);

            uint[] Widths = ArrayPool<uint>.Shared.Rent(Text.Length);
            try
            {
                Span<uint> Advances = Widths.AsSpan(0, Text.Length);
                uint Flags = (uint)(CharWidthFlags.Integer | CharWidthFlags.GlyphIndices);
                if (!TryGetWidthSource(Instance, Font, out ITextMetricsSupport Source)
                    || !TryGetCharWidths(Instance, Source, Font, false, 0, MemoryMarshal.Cast<char, ushort>(Text.AsSpan()), Flags,
                        Advances))
                    return false;

                long Total = 0;
                foreach (uint Advance in Advances)
                    Total += (int)Advance;

                if (Total <= 0 || Total > int.MaxValue)
                    return false;

                Width = (int)Total;
                Height = Metrics.Height;
                return true;
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Widths);
            }
        }

        internal static bool FillDcRect(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, uint ColorRef)
        {
            return IsEmpty(Rect) || FillDcBox(Instance, Hdc, Rect.Left, Rect.Top, Rect.Right - Rect.Left, Rect.Bottom - Rect.Top, PatCopy,
                new Win32kPenBrush { ColorRef = ColorRef }, false);
        }

        private static void IntersectClipInto(List<GdiClipRect> Target, GdiClipRect[] Clip, in GdiClipRect Bounds)
        {
            Target.Clear();
            if (Clip == null)
            {
                if (!IsEmpty(Bounds))
                    Target.Add(Bounds);
                return;
            }

            Target.AddRange(Clip);
            IntersectClip(Target, Bounds);
        }

        // NT: CreateBitmap, GetBitmapBits and SetBitmapBits move WORD aligned scanlines, top row first.
        internal static uint GetBitmapBitsSize(in Win32kBitmap Bitmap)
        {
            return (uint)GetBitmapStride(Bitmap.Width, Bitmap.Planes, Bitmap.BitsPerPixel, false) * (uint)Bitmap.Height;
        }

        internal static uint CopyBitmapBits(BinaryEmulator Instance, in Win32kBitmap Bitmap, ulong Buffer, uint Count, bool IntoBitmap)
        {
            uint RowBytes = (uint)GetBitmapStride(Bitmap.Width, Bitmap.Planes, Bitmap.BitsPerPixel, false);
            uint Size = Math.Min(Count, GetBitmapBitsSize(Bitmap));
            if (Buffer == 0 || Size == 0)
                return 0;

            Span<byte> Chunk = Instance.WinHelper.Shared.GetSpan(Math.Min(BitmapCopyChunkBytes, Size));
            uint Done = 0;
            for (int Row = 0; Done < Size; Row++)
            {
                ulong RowAddress = BitmapRowAddress(Bitmap, Row);
                uint RowSize = Math.Min(RowBytes, Size - Done);
                for (uint Offset = 0; Offset < RowSize;)
                {
                    int Part = (int)Math.Min(BitmapCopyChunkBytes, RowSize - Offset);
                    Span<byte> Slice = Chunk.Slice(0, Part);
                    ulong Guest = Buffer + Done + Offset;
                    ulong Bits = RowAddress + Offset;
                    if (!Instance.ReadMemory(IntoBitmap ? Guest : Bits, Slice, (uint)Part))
                        return 0;

                    if (!Instance.WriteMemory(IntoBitmap ? Bits : Guest, Slice))
                        return 0;

                    Offset += (uint)Part;
                }

                Done += RowSize;
            }

            return Size;
        }

        internal const int BitmapCoreHeaderSize = 12;
        internal const int BitmapInfoHeaderSize = 40;
        internal const uint BI_RGB = 0;
        internal const uint BI_BITFIELDS = 3;
        internal const uint DIB_RGB_COLORS = 0;
        internal const uint DIB_PAL_COLORS = 1;
        private const int BitfieldMasksOffset = 0x28;
        internal const int MaxDibColors = 256;

        internal struct DibHeader
        {
            public ulong Address;
            public int Width;
            public int Height;
            public ushort Planes;
            public ushort BitsPerPixel;
            public uint Compression;
            public uint HeaderSize;
            public uint ColorsUsed;
            public uint RedMask;
            public uint GreenMask;
            public uint BlueMask;
            public bool TopDown => Height < 0;
            public int Rows => Height < 0 ? -Height : Height;
        }

        internal static bool TryReadDibHeader(BinaryEmulator Instance, ulong Address, out DibHeader Header)
        {
            Header = default;

            if (Address == 0 || !Instance.IsRegionMapped(Address, BitmapCoreHeaderSize))
                return false;

            uint HeaderSize = Instance.ReadMemoryUInt(Address);
            int ReadSize = HeaderSize == BitmapCoreHeaderSize ? BitmapCoreHeaderSize : BitmapInfoHeaderSize;
            if (HeaderSize != BitmapCoreHeaderSize && HeaderSize < BitmapInfoHeaderSize)
                return false;

            if (!Instance.IsRegionMapped(Address, (ulong)ReadSize))
                return false;

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan((ulong)ReadSize);
            if (!Instance.ReadMemory(Address, Buffer, (uint)ReadSize))
                return false;

            Header.Address = Address;
            Header.HeaderSize = HeaderSize;

            if (ReadSize == BitmapCoreHeaderSize)
            {
                Header.Width = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(0x04, 2));
                Header.Height = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(0x06, 2));
                Header.Planes = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(0x08, 2));
                Header.BitsPerPixel = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(0x0A, 2));
                Header.Compression = BI_RGB;
                return true;
            }

            Header.Width = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x04, 4));
            Header.Height = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x08, 4));
            Header.Planes = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(0x0C, 2));
            Header.BitsPerPixel = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(0x0E, 2));
            Header.Compression = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x10, 4));
            Header.ColorsUsed = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x20, 4));
            if (Header.Compression != BI_BITFIELDS)
                return true;

            // NT: the three masks follow a BITMAPINFOHEADER, and a V4 or V5 header holds them at the same offset.
            Span<byte> Masks = stackalloc byte[12];
            if (!Instance.ReadMemory(Address + BitfieldMasksOffset, Masks, (uint)Masks.Length))
                return false;

            Header.RedMask = BinaryPrimitives.ReadUInt32LittleEndian(Masks.Slice(0, 4));
            Header.GreenMask = BinaryPrimitives.ReadUInt32LittleEndian(Masks.Slice(4, 4));
            Header.BlueMask = BinaryPrimitives.ReadUInt32LittleEndian(Masks.Slice(8, 4));
            return true;
        }

        // Hdc gives the palette that a DIB_PAL_COLORS table names entries of.
        internal static bool TryReadDibColors(BinaryEmulator Instance, ulong Hdc, in DibHeader Header, uint Usage, Span<uint> Colors, out int Count)
        {
            Count = 0;
            if (Usage > DIB_PAL_COLORS)
                return false;

            int Max = 1 << Header.BitsPerPixel;
            bool Core = Header.HeaderSize == BitmapCoreHeaderSize;
            int Entries = Core || Header.ColorsUsed == 0 || Header.ColorsUsed > (uint)Max ? Max : (int)Header.ColorsUsed;
            int EntrySize = Usage == DIB_PAL_COLORS ? 2 : Core ? 3 : 4;

            Span<byte> Table = stackalloc byte[MaxDibColors * 4];
            Table = Table.Slice(0, Entries * EntrySize);
            if (!Instance.ReadMemory(Header.Address + Header.HeaderSize, Table, (uint)Table.Length))
                return false;

            TryGetPalette(Instance, GetDcSelectedPalette(Instance, Hdc), out uint[] Palette);
            for (int i = 0; i < Entries; i++)
            {
                int Offset = i * EntrySize;
                if (Usage == DIB_PAL_COLORS)
                {
                    Colors[i] = HostColor.FromColorRef(Palette[BinaryPrimitives.ReadUInt16LittleEndian(Table.Slice(Offset)) % Palette.Length] & 0x00FFFFFF);
                    continue;
                }

                Colors[i] = (uint)(Table[Offset] | (Table[Offset + 1] << 8) | (Table[Offset + 2] << 16));
            }

            Count = Entries;
            return true;
        }

        internal static bool TryReadDibFormat(BinaryEmulator Instance, ulong Hdc, in DibHeader Header, uint Usage, out Win32kBitmap Format)
        {
            Format = default;
            switch (Header.BitsPerPixel)
            {
                case 1 or 4 or 8 when Header.Compression == BI_RGB:
                    Format.Colors = new uint[1 << Header.BitsPerPixel];
                    return TryReadDibColors(Instance, Hdc, Header, Usage, Format.Colors, out _);

                case 16 or 32 when Header.Compression == BI_BITFIELDS:
                    Format.RedMask = Header.RedMask;
                    Format.GreenMask = Header.GreenMask;
                    Format.BlueMask = Header.BlueMask;
                    return Format.HasMasks;

                case 16 when Header.Compression == BI_RGB:
                    Format.RedMask = 0x7C00;
                    Format.GreenMask = 0x03E0;
                    Format.BlueMask = 0x001F;
                    return true;

                case 24 or 32:
                    return Header.Compression == BI_RGB;

                default:
                    return false;
            }
        }

        // Reads a block that lies inside bits of BufferRows rows, with Y in rows from the top of those rows.
        private static bool TryReadDibBlock(BinaryEmulator Instance, ulong Hdc, ulong BitsAddress, in DibHeader Header, uint Usage, long BufferRows,
            int X, int Y, int Width, int Height, Span<uint> Destination)
        {
            if (BitsAddress == 0 || Header.Planes != 1 || Width < 0 || Height < 0)
                return false;

            int Bpp = Header.BitsPerPixel;
            bool Indexed = Bpp == 1 || Bpp == 4 || Bpp == 8;
            bool Masked = Bpp == 16 || (Bpp == 32 && Header.Compression == BI_BITFIELDS);
            if (!Indexed && Bpp != 16 && Bpp != 24 && Bpp != 32)
                return false;

            if (Header.Compression != BI_RGB && (Header.Compression != BI_BITFIELDS || !Masked))
                return false;

            Span<uint> Colors = stackalloc uint[MaxDibColors];
            int ColorCount = 0;
            if (Indexed && !TryReadDibColors(Instance, Hdc, Header, Usage, Colors, out ColorCount))
                return false;

            uint RedMask = Header.Compression == BI_BITFIELDS ? Header.RedMask : (Bpp == 16 ? 0x7C00u : 0x00FF0000u);
            uint GreenMask = Header.Compression == BI_BITFIELDS ? Header.GreenMask : (Bpp == 16 ? 0x03E0u : 0x0000FF00u);
            uint BlueMask = Header.Compression == BI_BITFIELDS ? Header.BlueMask : (Bpp == 16 ? 0x001Fu : 0x000000FFu);
            if (Bpp == 32 && RedMask == 0x00FF0000 && GreenMask == 0x0000FF00 && BlueMask == 0x000000FF)
                Masked = false;

            int BytesPerPixel = Bpp / 8;
            int Stride = GetBitmapStride(Header.Width, 1, Bpp, true);
            if (Header.Width <= 0 || Stride <= 0 || BufferRows <= 0 || (ulong)Stride * (ulong)BufferRows > uint.MaxValue)
                return false;

            if (X < 0 || Y < 0 || (long)X + Width > Header.Width || (long)Y + Height > BufferRows)
                return false;

            if (!Instance.IsRegionMapped(BitsAddress, (ulong)Stride * (ulong)BufferRows))
                return false;

            if (Width == 0 || Height == 0)
                return true;

            int FirstByte = Indexed ? (X * Bpp) >> 3 : X * BytesPerPixel;
            int ByteCount = Indexed ? (((X + Width) * Bpp + 7) >> 3) - FirstByte : Width * BytesPerPixel;

            // A 32 bpp row with the usual masks is already the pixels.
            if (Bpp == 32 && !Masked && BitConverter.IsLittleEndian)
            {
                for (int Row = 0; Row < Height; Row++)
                {
                    long StoredRow = Header.TopDown ? Y + Row : BufferRows - 1 - (Y + Row);
                    Span<byte> Target = MemoryMarshal.AsBytes(Destination.Slice(Row * Width, Width));
                    if (!Instance.ReadMemory(BitsAddress + (ulong)(StoredRow * Stride) + (ulong)FirstByte, Target, (uint)ByteCount))
                        return false;
                }

                return true;
            }

            if (Indexed)
                Colors.Slice(ColorCount).Clear();

            byte[] Rented = ArrayPool<byte>.Shared.Rent(ByteCount);
            try
            {
                Span<byte> Line = Rented.AsSpan(0, ByteCount);

                for (int Row = 0; Row < Height; Row++)
                {
                    Span<uint> Target = Destination.Slice(Row * Width, Width);
                    long StoredRow = Header.TopDown ? Y + Row : BufferRows - 1 - (Y + Row);
                    if (!Instance.ReadMemory(BitsAddress + (ulong)(StoredRow * Stride) + (ulong)FirstByte, Line, (uint)ByteCount))
                        return false;

                    if (Indexed)
                        DibRows.WidenIndexed(Line, (X * Bpp) & 7, Bpp, Target, Colors);
                    else if (Masked)
                        DibRows.WidenMasked(Line, BytesPerPixel, Target, RedMask, GreenMask, BlueMask);
                    else if (BytesPerPixel == 3)
                        DibRows.Widen24(Line, Target);
                    else
                    {
                        for (int Column = 0; Column < Width; Column++)
                            Target[Column] = BinaryPrimitives.ReadUInt32LittleEndian(Line.Slice(Column * 4, 4));
                    }
                }

                return true;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Rented);
            }
        }

        // NT: DIB source rows count up from the bottom scan. The bits hold scans FirstScan to FirstScan + Scans - 1.
        internal static long GetDibSourceTop(long FirstScan, long Scans, int SourceY, int SourceHeight)
        {
            return FirstScan + Scans - SourceY - SourceHeight;
        }

        // NT: only the part of the source inside the bits is drawn, to the same share of the destination. Drawn is
        // false when no part of the source is inside.
        internal static bool TryDrawDibRect(BinaryEmulator Instance, ulong Hdc, ulong BitsAddress, in DibHeader Header, uint Usage,
            long BufferRows, int DestX, int DestY, int DestWidth, int DestHeight, int SourceX, long SourceTop, int SourceWidth,
            int SourceHeight, bool MirrorX, bool MirrorY, uint Rop, out bool Drawn, out bool Parked, bool Turned = false)
        {
            return TryDrawDibRect(Instance, Hdc, default, BitsAddress, Header, Usage, BufferRows, DestX, DestY, DestWidth, DestHeight,
                SourceX, SourceTop, SourceWidth, SourceHeight, MirrorX, MirrorY, Rop, out Drawn, out Parked, Turned);
        }

        // A Target with bits is drawn into directly, with no DC.
        private static bool TryDrawDibRect(BinaryEmulator Instance, ulong Hdc, in Win32kBitmap Target, ulong BitsAddress, in DibHeader Header,
            uint Usage, long BufferRows, int DestX, int DestY, int DestWidth, int DestHeight, int SourceX, long SourceTop, int SourceWidth,
            int SourceHeight, bool MirrorX, bool MirrorY, uint Rop, out bool Drawn, out bool Parked, bool Turned = false)
        {
            Drawn = false;
            Parked = false;
            if (!IsBlitTargetValid(DestX, DestY, DestWidth, DestHeight) || !IsBlitExtentValid(SourceWidth, SourceHeight))
                return false;

            long Left = Math.Max(SourceX, 0L);
            long Right = Math.Min((long)SourceX + SourceWidth, Header.Width);
            long Top = Math.Max(SourceTop, 0L);
            long Bottom = Math.Min(SourceTop + SourceHeight, BufferRows);
            if (Right <= Left || Bottom <= Top)
                return TryReadDibBlock(Instance, Hdc, BitsAddress, Header, Usage, BufferRows, 0, 0, 0, 0, Span<uint>.Empty);

            int BlockWidth = (int)(Right - Left);
            int BlockHeight = (int)(Bottom - Top);
            GdiClipRect Inside = new()
            {
                Left = (int)(Left - SourceX),
                Top = (int)(Top - SourceTop),
                Right = (int)(Right - SourceX),
                Bottom = (int)(Bottom - SourceTop),
            };

            if (Target.BitsAddress == 0 && !Turned && DestWidth == SourceWidth && DestHeight == SourceHeight && !MirrorX && !MirrorY
                && (long)DestX + Inside.Right <= int.MaxValue && (long)DestY + Inside.Bottom <= int.MaxValue)
            {
                int CutX = DestX + Inside.Left;
                int CutY = DestY + Inside.Top;
                int CutLeft = (int)Left;
                int CutTop = (int)Top;
                if (!CutToDrawBox(Instance, Hdc, ref CutX, ref CutY, ref BlockWidth, ref BlockHeight, ref CutLeft, ref CutTop))
                {
                    Drawn = TryReadDibBlock(Instance, Hdc, BitsAddress, Header, Usage, BufferRows, 0, 0, 0, 0, Span<uint>.Empty);
                    return Drawn;
                }

                (Left, Top) = (CutLeft, CutTop);
                (Inside.Left, Inside.Top) = (CutX - DestX, CutY - DestY);
                (Inside.Right, Inside.Bottom) = (Inside.Left + BlockWidth, Inside.Top + BlockHeight);
            }

            if (Target.BitsAddress == 0 && WaitsForBlitRoom(Instance, Hdc, BlockWidth, BlockHeight))
            {
                Parked = true;
                return true;
            }

            bool ForWindow = false;
            bool Pooled = true;
            uint[] Pixels = Target.BitsAddress != 0
                ? ArrayPool<uint>.Shared.Rent(BlockWidth * BlockHeight)
                : RentWindowBlock(Instance, Hdc, BlockWidth * BlockHeight, out ForWindow, out Pooled);
            bool Handed = false;
            try
            {
                Span<uint> Block = Pixels.AsSpan(0, BlockWidth * BlockHeight);
                if (!TryReadDibBlock(Instance, Hdc, BitsAddress, Header, Usage, BufferRows, (int)Left, (int)Top, BlockWidth, BlockHeight, Block))
                    return false;

                Drawn = true;
                BlitRows.Mirror(Block, ref Inside, SourceWidth, SourceHeight, MirrorX, MirrorY);
                if (Turned)
                    return BlitTurnedBlock(Instance, Hdc, DestX, DestY, DestWidth, DestHeight, Block, default, Inside, SourceWidth, SourceHeight, Rop, null, false);

                StretchJoin Join = Target.BitsAddress != 0 ? StretchJoin.None : Instance.WinHelper.ReadDcStretchJoin(Hdc);
                return DrawSourcePart(Instance, Hdc, Target, DestX, DestY, DestWidth, DestHeight, Pixels, ForWindow, Pooled, Inside, SourceWidth,
                    SourceHeight, false, Join, Rop, false, out Handed);
            }
            finally
            {
                if (!Handed && Pooled)
                    ArrayPool<uint>.Shared.Return(Pixels);
            }
        }

        internal static bool TrySetDibBitsToDevice(BinaryEmulator Instance, ulong Hdc, int DestX, int DestY, int Width, int Height,
            int SourceX, int SourceY, uint StartScan, uint Scans, ulong BitsAddress, in DibHeader Header, uint Usage, out bool Parked)
        {
            // NT moves the corner and keeps the size in pixels.
            if (HasScale(Instance, Hdc))
                (DestX, DestY) = GetDcTransform(Instance, Hdc).ToPixel(DestX, DestY);

            long SourceTop = GetDibSourceTop(StartScan, Scans, SourceY, Height);
            return TryDrawDibRect(Instance, Hdc, BitsAddress, Header, Usage, Scans, DestX, DestY, Width, Height, SourceX, SourceTop,
                Width, Height, false, false, SrcCopyRop, out _, out Parked);
        }

        // NT: GrepSetDIBits draws the whole DIB at the top left of the bitmap.
        internal static bool TrySetDibBitsToBitmap(BinaryEmulator Instance, in Win32kBitmap Bitmap, uint StartScan, uint Scans,
            ulong BitsAddress, in DibHeader Header, uint Usage)
        {
            long SourceTop = GetDibSourceTop(StartScan, Scans, 0, Header.Rows);
            return Bitmap.BitsAddress != 0 && TryDrawDibRect(Instance, 0, Bitmap, BitsAddress, Header, Usage, Scans, 0, 0, Header.Width,
                Header.Rows, 0, SourceTop, Header.Width, Header.Rows, false, false, SrcCopyRop, out _, out _);
        }

        // Layout of the region object NtGdiCreateRectRgn builds.
        internal const int RegionObjectSize = 0x30;
        private const int RegionTypeOffset = 0x04;

        internal const int RegionNull = 1;
        internal const int RegionSimple = 2;
        internal const int RegionComplex = 3;
        internal const int RegionError = 0;

        // A complex region keeps its rectangles here. gdi32 reads a simple one from the attribute block.
        internal static bool TryReadRegion(BinaryEmulator Instance, ulong Handle, List<GdiClipRect> Rects)
        {
            Rects.Clear();

            ulong Object = Instance.WinHelper.GetGdiKernelObject(Handle, RegionHandleType);
            if (Object == 0 || !Instance.IsRegionMapped(Object, RegionObjectSize))
                return false;

            Span<byte> Buffer = stackalloc byte[20];
            if (!Instance.ReadMemory(Object + RegionTypeOffset, Buffer))
                return false;

            int Type = BinaryPrimitives.ReadInt32LittleEndian(Buffer);
            if (Type == RegionComplex && GetState(Instance).RegionRects.TryGetValue(Handle, out GdiClipRect[] Stored))
            {
                Rects.AddRange(Stored);
                return true;
            }

            GdiClipRect Rect = ReadGuestRect(Buffer.Slice(4));
            if (!IsEmpty(Rect))
                Rects.Add(Rect);

            return true;
        }

        internal static int WriteRegion(BinaryEmulator Instance, ulong Handle, List<GdiClipRect> Rects)
        {
            ulong Object = Instance.WinHelper.GetGdiKernelObject(Handle, RegionHandleType);
            if (Object == 0 || !Instance.IsRegionMapped(Object, RegionObjectSize))
                return RegionError;

            int Type = GetRegionType(Rects);
            GetRegionBounds(Rects, out GdiClipRect Bounds);
            GdiClipRect[] Bands = Type == RegionComplex ? BandRegion(Rects) : null;
            if (Type == RegionComplex && Bands == null)
            {
                Utils.LogError($"[-] win32k: a region of more than {MaxRegionRects} rectangles is not made.");
                return RegionError;
            }

            Span<byte> Buffer = stackalloc byte[20];
            BinaryPrimitives.WriteInt32LittleEndian(Buffer, Type);
            WriteGuestRect(Buffer.Slice(4), Bounds);
            if (!Instance.WriteMemory(Object + RegionTypeOffset, Buffer))
                return RegionError;

            Dictionary<ulong, GdiClipRect[]> Stored = GetState(Instance).RegionRects;
            if (Type == RegionComplex)
                Stored[Handle] = Bands;
            else
                Stored.Remove(Handle);

            return Type;
        }

        internal const int MaxRegionRects = 8192;

        // NT keeps a region as bands from top to bottom, each with its spans from left to right, and GetRegionData shows them.
        // Null when there are too many.
        private static GdiClipRect[] BandRegion(List<GdiClipRect> Rects)
        {
            if (Rects.Count > MaxRegionRects)
                return null;

            int[] Edges = new int[Rects.Count * 2];
            for (int i = 0; i < Rects.Count; i++)
                (Edges[2 * i], Edges[2 * i + 1]) = (Rects[i].Top, Rects[i].Bottom);

            Array.Sort(Edges);
            Rects.Sort(static (A, B) => A.Top.CompareTo(B.Top));

            List<GdiClipRect> Bands = new List<GdiClipRect>(Rects.Count);
            List<GdiClipRect> Active = new List<GdiClipRect>();
            int Next = 0;
            int Above = 0;
            for (int e = 1; e < Edges.Length; e++)
            {
                (int Top, int Bottom) = (Edges[e - 1], Edges[e]);
                if (Top == Bottom)
                    continue;

                int Kept = 0;
                for (int i = 0; i < Active.Count; i++)
                {
                    if (Active[i].Bottom > Top)
                        Active[Kept++] = Active[i];
                }

                Active.RemoveRange(Kept, Active.Count - Kept);
                for (; Next < Rects.Count && Rects[Next].Top <= Top; Next++)
                {
                    if (IsEmpty(Rects[Next]))
                        continue;

                    int At = Active.Count;
                    while (At > 0 && Active[At - 1].Left > Rects[Next].Left)
                        At--;
                    Active.Insert(At, Rects[Next]);
                }

                int First = Bands.Count;
                foreach (GdiClipRect Rect in Active)
                {
                    if (Bands.Count > First && Rect.Left <= Bands[^1].Right)
                        Bands[^1] = Bands[^1] with { Right = Math.Max(Bands[^1].Right, Rect.Right) };
                    else
                        Bands.Add(new GdiClipRect { Left = Rect.Left, Top = Top, Right = Rect.Right, Bottom = Bottom });
                }

                if (TryExtendBand(Bands, Above, First, Bottom))
                    continue;

                if (Bands.Count > MaxRegionRects)
                    return null;

                Above = First;
            }

            return Bands.Count > MaxRegionRects ? null : Bands.ToArray();
        }

        internal static bool TryExtendBand(List<GdiClipRect> Bands, int Above, int First, int Bottom)
        {
            Span<GdiClipRect> All = CollectionsMarshal.AsSpan(Bands);
            if (!ContinuesBand(All.Slice(Above, First - Above), All.Slice(First)))
                return false;

            for (int i = Above; i < First; i++)
                All[i].Bottom = Bottom;

            Bands.RemoveRange(First, Bands.Count - First);
            return true;
        }

        private static bool ContinuesBand(ReadOnlySpan<GdiClipRect> Above, ReadOnlySpan<GdiClipRect> Below)
        {
            if (Above.Length != Below.Length || Above.IsEmpty || Above[0].Bottom != Below[0].Top)
                return false;

            for (int i = 0; i < Above.Length; i++)
            {
                if (Above[i].Left != Below[i].Left || Above[i].Right != Below[i].Right)
                    return false;
            }

            return true;
        }

        internal static GdiClipRect OrderRect(int X1, int Y1, int X2, int Y2) => new GdiClipRect
        {
            Left = Math.Min(X1, X2),
            Top = Math.Min(Y1, Y2),
            Right = Math.Max(X1, X2),
            Bottom = Math.Max(Y1, Y2),
        };

        // The first four arguments of the calls that create a region. NT refuses a coordinate beyond its limit.
        internal static bool TryGetRegionRect(BinaryEmulator Instance, out GdiClipRect Rect)
        {
            Rect = default;
            for (int i = 0; i < 4; i++)
            {
                if (!RegionPath.IsCoordinate((int)Instance.WinHelper.GetArg(i)))
                {
                    FailGdiCall(Instance, ERROR_INVALID_PARAMETER);
                    return false;
                }
            }

            Rect = OrderRect((int)Instance.WinHelper.GetArg(0), (int)Instance.WinHelper.GetArg(1), (int)Instance.WinHelper.GetArg(2), (int)Instance.WinHelper.GetArg(3));
            return true;
        }

        internal static ulong CreateRectRegion(BinaryEmulator Instance, in GdiClipRect Rect)
        {
            ulong Handle = Instance.WinHelper.AllocateGdiHandle(RegionHandleType);
            ulong Object = Handle == 0 ? 0 : Instance.WinHelper.GetGdiRegionObject(Handle);
            if (Object == 0)
                return Handle;

            Span<byte> Buffer = stackalloc byte[RegionObjectSize];
            Buffer.Clear();
            BinaryPrimitives.WriteInt32LittleEndian(Buffer, RegionObjectSize);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(RegionTypeOffset), IsEmpty(Rect) ? RegionNull : RegionSimple);
            WriteGuestRect(Buffer.Slice(RegionTypeOffset + sizeof(int)), Rect);
            if (Instance.WriteMemory(Object, Buffer))
                Instance.WinHelper.AttachGdiKernelObject(Handle, Object);

            return Handle;
        }

        // 0 when the region is too large to make.
        internal static ulong CreateRegion(BinaryEmulator Instance, List<GdiClipRect> Rects)
        {
            ulong Region = CreateRectRegion(Instance, default);
            if (Region == 0 || WriteRegion(Instance, Region, Rects) != RegionError)
                return Region;

            DeleteGdiObject(Instance, Region);
            return 0;
        }

        internal static ulong CreatePathRegion(BinaryEmulator Instance, RegionPath Path, bool Winding)
        {
            GetRegionScratch(Instance, out List<GdiClipRect> Rects, out _, out _);
            if (Path.TryFill(Winding, Rects))
                return CreateRegion(Instance, Rects);

            Utils.LogError("[-] win32k: a region with too many rows or edges is not made.");
            return 0;
        }

        // NT orders the rectangle, and one without area counts as its first point.
        internal static bool IsInRegion(BinaryEmulator Instance, ulong Region, in GdiClipRect Area)
        {
            GetRegionScratch(Instance, out List<GdiClipRect> Rects, out _, out _);
            if (!TryReadRegion(Instance, Region, Rects))
                return false;

            GdiClipRect Asked = OrderRect(Area.Left, Area.Top, Area.Right, Area.Bottom);
            foreach (ref readonly GdiClipRect Rect in CollectionsMarshal.AsSpan(Rects))
            {
                if (Asked.Left < Rect.Right && Math.Max(Asked.Right, Asked.Left + 1) > Rect.Left
                    && Asked.Top < Rect.Bottom && Math.Max(Asked.Bottom, Asked.Top + 1) > Rect.Top)
                    return true;
            }

            return false;
        }

        internal static int GetRegionType(List<GdiClipRect> Rects) => GetRegionType(CollectionsMarshal.AsSpan(Rects));

        // NT merges a region into bands, so disjoint rectangles that fill their bounds are one rectangle.
        private static int GetRegionType(ReadOnlySpan<GdiClipRect> Rects)
        {
            ulong Covered = 0;
            GdiClipRect Bounds = default;
            foreach (GdiClipRect Rect in Rects)
            {
                if (IsEmpty(Rect))
                    continue;

                Bounds = Covered == 0 ? Rect : new GdiClipRect
                {
                    Left = Math.Min(Bounds.Left, Rect.Left),
                    Top = Math.Min(Bounds.Top, Rect.Top),
                    Right = Math.Max(Bounds.Right, Rect.Right),
                    Bottom = Math.Max(Bounds.Bottom, Rect.Bottom),
                };
                Covered += GetRectArea(Rect);
            }

            if (Covered == 0)
                return RegionNull;

            return Covered == GetRectArea(Bounds) ? RegionSimple : RegionComplex;
        }

        internal static void GetRegionBounds(List<GdiClipRect> Rects, out GdiClipRect Bounds)
        {
            Bounds = default;
            if (Rects.Count == 0)
                return;

            Bounds = Rects[0];
            for (int i = 1; i < Rects.Count; i++)
            {
                Bounds.Left = Math.Min(Bounds.Left, Rects[i].Left);
                Bounds.Top = Math.Min(Bounds.Top, Rects[i].Top);
                Bounds.Right = Math.Max(Bounds.Right, Rects[i].Right);
                Bounds.Bottom = Math.Max(Bounds.Bottom, Rects[i].Bottom);
            }
        }

        internal const int RgnAnd = 1;
        internal const int RgnOr = 2;
        internal const int RgnXor = 3;
        internal const int RgnDiff = 4;
        internal const int RgnCopy = 5;

        internal static bool CombineRegions(List<GdiClipRect> A, List<GdiClipRect> B, int Mode, List<GdiClipRect> Result)
        {
            return CombineRegions(CollectionsMarshal.AsSpan(A), CollectionsMarshal.AsSpan(B), Mode, Result);
        }

        // Inputs and result are disjoint rectangles. Result must not share storage with an input.
        internal static bool CombineRegions(ReadOnlySpan<GdiClipRect> A, ReadOnlySpan<GdiClipRect> B, int Mode, List<GdiClipRect> Result)
        {
            Result.Clear();
            switch (Mode)
            {
                case RgnCopy:
                    Result.AddRange(A);
                    return true;

                case RgnAnd:
                    foreach (ref readonly GdiClipRect First in A)
                    {
                        foreach (ref readonly GdiClipRect Second in B)
                        {
                            if (First.Left >= Second.Right || First.Right <= Second.Left || First.Top >= Second.Bottom || First.Bottom <= Second.Top)
                                continue;

                            GdiClipRect Rect = Intersect(First, Second);
                            if (!IsEmpty(Rect))
                                Result.Add(Rect);
                        }

                        if (Result.Count > MaxCombinedRects)
                            return FailCombination();
                    }
                    return true;

                case RgnDiff:
                    Result.AddRange(A);
                    return TrySubtractRects(Result, B);

                case RgnOr:
                    Result.AddRange(B);
                    if (!TrySubtractRects(Result, A))
                        return false;
                    Result.AddRange(A);
                    return true;

                case RgnXor:
                    List<GdiClipRect> Other = XorScratch ??= new List<GdiClipRect>();
                    Other.Clear();
                    Other.AddRange(B);
                    Result.AddRange(A);
                    if (!TrySubtractRects(Other, A) || !TrySubtractRects(Result, B))
                        return false;
                    Result.AddRange(Other);
                    return true;
            }

            return false;
        }

        // Two regions can cross in as many pieces as the product of their rectangles.
        private const int MaxCombinedRects = MaxRegionRects * 4;

        private static bool TrySubtractRects(List<GdiClipRect> Rects, ReadOnlySpan<GdiClipRect> Cuts)
        {
            foreach (ref readonly GdiClipRect Cut in Cuts)
            {
                SubtractRect(Rects, Cut);
                if (Rects.Count > MaxCombinedRects)
                    return FailCombination();
            }

            return true;
        }

        private static bool FailCombination()
        {
            Utils.LogError($"[-] win32k: two regions that cross in more than {MaxCombinedRects} pieces are not combined.");
            return false;
        }

        [ThreadStatic]
        private static List<GdiClipRect> XorScratch;

        internal static bool IsWindowDc(BinaryEmulator Instance, ulong Hdc)
        {
            return Hdc != 0 && GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && Dc.WindowDc && Dc.Hwnd != 0;
        }

        private static void GetDcDeviceExtent(BinaryEmulator Instance, Win32kDeviceContext Dc, out GdiClipRect Extent)
        {
            Extent = default;

            if (Dc.Hwnd != 0)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Dc.Hwnd);
                if (Window != null && Dc.WindowDc)
                {
                    Extent.Right = (int)Window.Width;
                    Extent.Bottom = (int)Window.Height;
                }
                else if (Window != null)
                {
                    GetClientSize(Instance, Window, out Extent.Right, out Extent.Bottom);
                }

                return;
            }

            if (Dc.Foreign != null)
            {
                Extent.Right = Dc.Foreign.Width;
                Extent.Bottom = Dc.Foreign.Height;
                return;
            }

            if (Dc.Display)
            {
                Extent.Right = HostDisplayMetrics.ScreenWidth;
                Extent.Bottom = HostDisplayMetrics.ScreenHeight;
                return;
            }

            if (GetState(Instance).Bitmaps.TryGetValue(Dc.SelectedBitmap, out Win32kBitmap Bitmap))
            {
                Extent.Right = Bitmap.Width;
                Extent.Bottom = Bitmap.Height;
            }
        }

        private static void GetDcVisibleArea(BinaryEmulator Instance, Win32kDeviceContext Dc, List<GdiClipRect> Rects)
        {
            Rects.Clear();
            GetDcDeviceExtent(Instance, Dc, out GdiClipRect Extent);
            if (Extent.Right <= Extent.Left || Extent.Bottom <= Extent.Top)
                return;

            if (Dc.Hwnd != 0 && Dc.WindowDc)
            {
                GdiClipRect[] Frame = Instance.WinHelper.GetWindowFrameClip(Dc.Hwnd);
                if (Frame == null)
                {
                    Rects.Add(Extent);
                }
                else
                {
                    Instance.WinHelper.GetWindowSurfaceOrigin(Dc.Hwnd, out int WindowX, out int WindowY, out _);
                    foreach (GdiClipRect Rect in Frame)
                        Rects.Add(ShiftRect(Rect, -(long)WindowX, -(long)WindowY));

                    IntersectClip(Rects, Extent);
                }
            }
            else
            {
                AddClientVisibleArea(Instance, Dc.Hwnd, Dc.Hwnd != 0 ? Instance.WinHelper.GetWindowClip(Dc.Hwnd) : null, Extent, Rects);
            }

            if (Dc.PaintArea != null)
                IntersectRegion(Instance, Rects, Dc.PaintArea);
        }

        // Rects must not be DcWork.
        private static void IntersectRegion(BinaryEmulator Instance, List<GdiClipRect> Rects, ReadOnlySpan<GdiClipRect> Other)
        {
            List<GdiClipRect> Work = GetState(Instance).DcWork;
            Work.Clear();
            Work.AddRange(Rects);
            CombineRegions(CollectionsMarshal.AsSpan(Work), Other, RgnAnd, Rects);
        }

        private static void AddClientVisibleArea(BinaryEmulator Instance, ulong Hwnd, GdiClipRect[] Visible, in GdiClipRect Extent, List<GdiClipRect> Rects)
        {
            if (Visible == null)
            {
                Rects.Add(Extent);
                return;
            }

            AddSurfaceRectsAsClient(Instance, Hwnd, Visible, Rects);
            IntersectClip(Rects, Extent);
        }

        private static void AddSurfaceRectsAsClient(BinaryEmulator Instance, ulong Hwnd, GdiClipRect[] Surface, List<GdiClipRect> Client)
        {
            Instance.WinHelper.GetSurfaceOrigin(Hwnd, out int SurfaceX, out int SurfaceY);
            foreach (GdiClipRect Rect in Surface)
                Client.Add(ShiftRect(Rect, -(long)SurfaceX, -(long)SurfaceY));
        }

        private static void GetDcEffectiveArea(BinaryEmulator Instance, Win32kDeviceContext Dc, List<GdiClipRect> Rects)
        {
            GetDcVisibleArea(Instance, Dc, Rects);
            if (Dc.Clip == null)
                return;

            IntersectRegion(Instance, Rects, Dc.Clip);
        }

        // NT: with no clip region, a combination starts from the whole surface of the DC.
        private static List<GdiClipRect> GetDcClipBase(BinaryEmulator Instance, Win32kDeviceContext Dc, List<GdiClipRect> Base)
        {
            Base.Clear();
            if (Dc.Clip != null)
            {
                Base.AddRange(Dc.Clip);
                return Base;
            }

            GetDcDeviceExtent(Instance, Dc, out GdiClipRect Extent);
            if (Extent.Right > Extent.Left && Extent.Bottom > Extent.Top)
                Base.Add(Extent);
            return Base;
        }

        // NT reports COMPLEXREGION for any clip that is not empty.
        internal static int ClipDcRect(BinaryEmulator Instance, ulong Hdc, int Left, int Top, int Right, int Bottom, bool Exclude)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return RegionError;

            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            GdiClipRect Given = new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom };
            List<GdiClipRect> Clip = GetState(Instance).RegionA;
            if (!Transform.KeepsAxes)
            {
                List<GdiClipRect> Turned = new List<GdiClipRect>();

                // NT rounds the corners for GreIntersectClipRect and keeps them for GreExcludeClipRect.
                bool TryFill(GdiClipRect? Visible, int Limit)
                {
                    if (Exclude)
                        return TryGetTurnedBox(Transform, Given, Visible, Turned);

                    RegionPath Path = new RegionPath { Visible = Visible };
                    Path.AddFigure(Transform.ToDeviceCorners(Given));
                    return Path.TryFill(false, Turned, Limit);
                }

                // A clip with more boxes than a region can hold is cut to the surface.
                if (!Exclude && Dc.Clip == null && TryFill(null, MaxRegionRects))
                {
                    Dc.Clip = Turned.ToArray();
                }
                else
                {
                    List<GdiClipRect> Before = GetDcClipBase(Instance, Dc, new List<GdiClipRect>());
                    GetRegionBounds(Before, out GdiClipRect Bounds);
                    if (!TryFill(Bounds, RegionPath.MaxDrawnRects) || !CombineRegions(Before, Turned, Exclude ? RgnDiff : RgnAnd, Clip))
                        return RegionError;

                    Dc.Clip = Clip.ToArray();
                }

                return Dc.Clip.Length == 0 ? RegionNull : RegionComplex;
            }

            GdiClipRect Rect = Transform.ToDeviceBox(Given);
            if (Exclude)
            {
                GetDcClipBase(Instance, Dc, Clip);
                SubtractRect(Clip, Rect);
            }
            else
            {
                IntersectClipInto(Clip, Dc.Clip, Rect);
            }

            Dc.Clip = Clip.ToArray();
            return Clip.Count == 0 ? RegionNull : RegionComplex;
        }

        // The device pixels of a box that the transform turns or shears.
        private static bool TryGetTurnedBox(in DcTransform Transform, in GdiClipRect Rect, GdiClipRect? Visible, List<GdiClipRect> Area)
        {
            RegionPath Path = new RegionPath { Visible = Visible };
            Path.AddFigure([
                Transform.ToFix(Rect.Left, Rect.Top), Transform.ToFix(Rect.Right, Rect.Top),
                Transform.ToFix(Rect.Right, Rect.Bottom), Transform.ToFix(Rect.Left, Rect.Bottom),
            ]);
            Area.Clear();
            return Path.TryFill(true, Area, RegionPath.MaxDrawnRects);
        }

        internal static int SelectDcClipRegion(BinaryEmulator Instance, ulong Hdc, ulong Region, int Mode)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return RegionError;

            if (Region == 0)
            {
                if (Mode != RgnCopy)
                    return RegionError;

                Dc.Clip = null;
                return RegionSimple;
            }

            List<GdiClipRect> Source = GetState(Instance).RegionA;
            if (!TryReadRegion(Instance, Region, Source))
                return RegionError;

            return SetDcClip(Instance, Dc, Source, Mode);
        }

        // The reset flag with RGN_COPY drops the clip region.
        internal static int SelectDcClipRect(BinaryEmulator Instance, ulong Hdc, int Mode, GdiClipRect Rect)
        {
            const int ResetFlag = 0x08000000;

            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return RegionError;

            if ((Mode & ResetFlag) != 0)
            {
                Dc.Clip = null;
                return RegionSimple;
            }

            List<GdiClipRect> Source = GetState(Instance).RegionA;
            Source.Clear();
            if (Rect.Left < Rect.Right && Rect.Top < Rect.Bottom)
                Source.Add(Rect);

            return SetDcClip(Instance, Dc, Source, Mode);
        }

        // Source must not be RegionB or RegionResult.
        private static int SetDcClip(BinaryEmulator Instance, Win32kDeviceContext Dc, List<GdiClipRect> Source, int Mode)
        {
            Win32kState State = GetState(Instance);
            List<GdiClipRect> Result = State.RegionResult;
            Result.Clear();
            if (Mode == RgnCopy)
                Result.AddRange(Source);
            else if (!CombineRegions(GetDcClipBase(Instance, Dc, State.RegionB), Source, Mode, Result))
                return RegionError;

            Dc.Clip = Result.ToArray();
            return GetRegionType(Result);
        }

        internal static bool DeleteGdiObject(BinaryEmulator Instance, ulong Handle)
        {
            if (IsStockObject(Instance, Handle) || Instance.WinHelper.Clipboard?.HoldsBitmap(Handle) == true)
                return true;

            Win32kState State = GetState(Instance);
            if (State.DeviceContexts.ContainsKey(Handle))
                return DeleteDeviceContext(Instance, Handle);

            if (State.Bitmaps.ContainsKey(Handle))
                return DeleteBitmap(Instance, Handle);

            RemovePenBrush(Instance, Handle);
            RemoveFont(Instance, Handle);
            State.Palettes.Remove(Handle);
            State.RegionRects.Remove(Handle);
            return Instance.WinHelper.FreeGdiHandle(Handle);
        }

        internal static int OffsetDcClip(BinaryEmulator Instance, ulong Hdc, int X, int Y)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return RegionError;

            if (Dc.Clip == null)
                return RegionSimple;

            (long DeviceX, long DeviceY) = GetDcTransform(Instance, Dc, out _).ToPixelLength(X, Y);
            GdiClipRect[] Moved = new GdiClipRect[Dc.Clip.Length];
            for (int i = 0; i < Moved.Length; i++)
                Moved[i] = ShiftRect(Dc.Clip[i], DeviceX, DeviceY);

            Dc.Clip = Moved;
            return GetRegionType(Moved);
        }

        // In logical coordinates.
        internal static int GetDcClipBox(BinaryEmulator Instance, ulong Hdc, out GdiClipRect Box)
        {
            Box = default;
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return RegionError;

            List<GdiClipRect> Area = GetState(Instance).DcArea;
            GetDcEffectiveArea(Instance, Dc, Area);
            GetRegionBounds(Area, out Box);

            if (Area.Count != 0)
            {
                DcTransform Transform = GetDcTransform(Instance, Dc, out _);
                if (!Transform.HasInverse)
                    return RegionError;

                Box = Transform.ToLogicalBox(Box);
                if (!Transform.KeepsAxes)
                    return RegionComplex;
            }

            return GetRegionType(Area);
        }

        // In pixels from logical 0,0.
        internal static int GetDcPixelBox(BinaryEmulator Instance, ulong Hdc, out GdiClipRect Box, out DcTransform Transform)
        {
            Box = default;
            Transform = default;
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return RegionError;

            List<GdiClipRect> Area = GetState(Instance).DcArea;
            GetDcEffectiveArea(Instance, Dc, Area);
            GetRegionBounds(Area, out Box);
            Transform = GetDcTransform(Instance, Dc, out _);
            Box = ShiftRect(Box, -(long)Transform.OriginX, -(long)Transform.OriginY);
            return GetRegionType(Area);
        }

        private const int RandomRegionClip = 1;
        private const int RandomRegionMeta = 2;
        private const int RandomRegionApi = 3;
        private const int RandomRegionSystem = 4;

        // CLIPRGN is in device coordinates, SYSRGN in screen coordinates.
        internal static int GetDcRandomRegion(BinaryEmulator Instance, ulong Hdc, ulong Region, int Code)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return -1;

            List<GdiClipRect> Rects = GetState(Instance).DcArea;
            Rects.Clear();
            switch (Code)
            {
                case RandomRegionClip:
                case RandomRegionApi:
                    if (Dc.Clip == null)
                        return 0;
                    Rects.AddRange(Dc.Clip);
                    break;

                case RandomRegionMeta:
                    return 0;

                case RandomRegionSystem:
                    GetDcVisibleArea(Instance, Dc, Rects);
                    if (Dc.Hwnd != 0 && Rects.Count != 0)
                    {
                        GetScreenRects(Instance, Instance.WinHelper.GetWindow(Dc.Hwnd), out GdiClipRect Outer, out GdiClipRect Client);
                        GdiClipRect Area = Dc.WindowDc ? Outer : Client;
                        for (int i = 0; i < Rects.Count; i++)
                            Rects[i] = ShiftRect(Rects[i], Area.Left, Area.Top);
                    }
                    break;

                default:
                    return -1;
            }

            return WriteRegion(Instance, Region, Rects) == RegionError ? -1 : 1;
        }

        internal static bool IsDcAreaVisible(BinaryEmulator Instance, ulong Hdc, int Left, int Top, int Right, int Bottom)
        {
            return GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && IsDeviceAreaVisible(Instance, Dc,
                GetDcTransform(Instance, Dc, out _).ToDeviceBox(new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom }));
        }

        // Turns the point into a pixel from logical 0,0.
        internal static bool TryPlacePixel(BinaryEmulator Instance, ulong Hdc, ref int X, ref int Y)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            (int DeviceX, int DeviceY) = Transform.ToDevice(X, Y);
            X = unchecked(DeviceX - Transform.OriginX);
            Y = unchecked(DeviceY - Transform.OriginY);
            return IsDeviceAreaVisible(Instance, Dc, new GdiClipRect { Left = DeviceX, Top = DeviceY, Right = unchecked(DeviceX + 1), Bottom = unchecked(DeviceY + 1) });
        }

        private static bool IsDeviceAreaVisible(BinaryEmulator Instance, Win32kDeviceContext Dc, in GdiClipRect Box)
        {
            List<GdiClipRect> Area = GetState(Instance).DcArea;
            GetDcEffectiveArea(Instance, Dc, Area);
            foreach (GdiClipRect Rect in Area)
            {
                if (Box.Left < Rect.Right && Box.Right > Rect.Left && Box.Top < Rect.Bottom && Box.Bottom > Rect.Top)
                    return true;
            }

            return false;
        }

        internal static void SetDcPaintArea(BinaryEmulator Instance, ulong Hdc, List<GdiClipRect> Area)
        {
            if (GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                Dc.PaintArea = Area.ToArray();
        }

        // Device coordinates.
        internal static bool TryGetDcClip(BinaryEmulator Instance, ulong Hdc, out GdiClipRect[] Clip)
        {
            Clip = null;
            return GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && TryGetDcClip(Instance, Dc, out Clip);
        }

        private static bool TryGetDcClip(BinaryEmulator Instance, Win32kDeviceContext Dc, out GdiClipRect[] Clip)
        {
            Clip = null;
            if (Dc.Clip == null && Dc.PaintArea == null)
                return false;

            Win32kState State = GetState(Instance);

            if (Dc.PaintArea == null || Dc.Clip == null)
            {
                Clip = Dc.Clip ?? Dc.PaintArea;
                return true;
            }

            if (Dc.CombinedClip == null || !ReferenceEquals(Dc.CombinedClipSource, Dc.Clip) || !ReferenceEquals(Dc.CombinedPaintArea, Dc.PaintArea))
            {
                List<GdiClipRect> Rects = State.ClipCombine;
                CombineRegions(Dc.Clip, Dc.PaintArea, RgnAnd, Rects);
                Dc.CombinedClip = Rects.ToArray();
                Dc.CombinedClipSource = Dc.Clip;
                Dc.CombinedPaintArea = Dc.PaintArea;
            }

            Clip = Dc.CombinedClip;
            return true;
        }

        // Surface coordinates.
        internal static GdiClipRect[] GetDcDrawClip(BinaryEmulator Instance, ulong Hdc, GdiClipRect[] Visible, int SurfaceX, int SurfaceY)
        {
            Win32kState State = GetState(Instance);
            if (!State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) || !TryGetDcClip(Instance, Dc, out GdiClipRect[] DcClip))
                return Visible;

            if (Dc.DrawClip != null && ReferenceEquals(Dc.DrawClipSource, DcClip) && ReferenceEquals(Dc.DrawClipVisible, Visible)
                && Dc.DrawClipX == SurfaceX && Dc.DrawClipY == SurfaceY)
            {
                return Dc.DrawClip;
            }

            List<GdiClipRect> Rects = State.ClipShift;
            Rects.Clear();
            foreach (GdiClipRect Rect in DcClip)
                Rects.Add(ShiftRect(Rect, SurfaceX, SurfaceY));

            if (Visible != null)
            {
                CombineRegions(CollectionsMarshal.AsSpan(Rects), Visible, RgnAnd, State.ClipCombine);
                Rects = State.ClipCombine;
            }

            GdiClipRect[] Result = Rects.ToArray();

            Dc.DrawClip = Result;
            Dc.DrawClipSource = DcClip;
            Dc.DrawClipVisible = Visible;
            Dc.DrawClipX = SurfaceX;
            Dc.DrawClipY = SurfaceY;
            return Result;
        }

        internal static bool PatBltDc(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, uint Rop, ulong Brush)
        {
            Win32kPenBrush Pattern = ResolveDcPenBrush(Instance, Hdc, Brush, false);
            return DrawsNothing(Pattern, Rop) || FillDcBox(Instance, Hdc, X, Y, Width, Height, Rop, Pattern, false);
        }

        private static bool FillDcBox(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, uint Rop, in Win32kPenBrush Brush, bool KeepsGround)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) || Dc.IsPlain)
                return FillDcPixels(Instance, Hdc, X, Y, Width, Height, Rop, Brush, KeepsGround);

            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            GdiClipRect Box = new GdiClipRect { Left = X, Top = Y, Right = unchecked(X + Width), Bottom = unchecked(Y + Height) };
            if (Transform.KeepsAxes)
            {
                Box = ShiftRect(Transform.ToDeviceBox(Box), -(long)Transform.OriginX, -(long)Transform.OriginY);
                return FillDcPixels(Instance, Hdc, Box.Left, Box.Top, Box.Right - Box.Left, Box.Bottom - Box.Top, Rop, Brush, KeepsGround);
            }

            GetDcDeviceExtent(Instance, Dc, out GdiClipRect Extent);
            List<GdiClipRect> Area = new List<GdiClipRect>();
            if (!TryGetTurnedBox(Transform, Box, Extent, Area))
                return false;

            foreach (GdiClipRect Part in Area)
            {
                if (!FillDcPixels(Instance, Hdc, Part.Left - Transform.OriginX, Part.Top - Transform.OriginY, Part.Right - Part.Left, Part.Bottom - Part.Top,
                        Rop, Brush, KeepsGround))
                    return false;
            }

            return true;
        }

        internal static bool PatBltDcPixels(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, uint Rop, uint ColorRef)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            if (Dc.Hwnd != 0)
            {
                Instance.WinHelper.EnqueueGdiFillRect(Dc.Hwnd, Hdc, X, Y, X + Width, Y + Height, ColorRef, Rop);
                return true;
            }

            if (!TryGetDcBitmap(Instance, Dc, out Win32kBitmap Target) || !CanBlitBitmap(Target))
                return false;

            if (Width < 0)
            {
                X += Width;
                Width = -Width;
            }

            if (Height < 0)
            {
                Y += Height;
                Height = -Height;
            }

            if (Width == 0 || Height == 0)
                return true;

            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            int OffsetX = Transform.OriginX;
            int OffsetY = Transform.OriginY;
            TryGetDcClip(Instance, Dc, out GdiClipRect[] Clip);
            uint PatternPixel = HostColor.FromColorRef(ColorRef);
            ReadOnlySpan<uint> Unused = stackalloc uint[1];
            return TryBlitBlockIntoBitmap(Instance, Target, X + OffsetX, Y + OffsetY, Width, Height, Unused, 1, 1, Rop, PatternPixel, Clip);
        }

        internal const uint SrcCopyRop = 0x00CC0020;

        internal static ulong FindDcForBitmap(BinaryEmulator Instance, ulong BitmapHandle)
        {
            return BitmapHandle != 0 && GetState(Instance).ObjectUses.TryGetValue(BitmapHandle, out GdiObjectUse Use) ? Use.OwnerDc : 0;
        }

        internal const uint WorldTransformIdentity = 1;
        internal const uint WorldTransformLeftMultiply = 2;
        internal const uint WorldTransformRightMultiply = 3;
        internal const uint WorldTransformSet = 4;

        internal static DcTransform GetDcTransform(BinaryEmulator Instance, ulong Hdc)
        {
            return GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc)
                ? GetDcTransform(Instance, Dc, out _)
                : new DcTransform(0, 0, WorldTransform.Identity);
        }

        private static DcTransform GetDcTransform(BinaryEmulator Instance, Win32kDeviceContext Dc, out DcMapping Mapping)
        {
            Mapping = default;
            if (!Dc.IsPlain && Instance.WinHelper.TryReadDcMapping(Dc.Handle, Dc.MapMode, Dc.World, out Mapping))
                return new DcTransform(Mapping);

            Instance.WinHelper.ReadDcPageOrigin(Dc.Handle, out int PageX, out int PageY);
            return new DcTransform(PageX, PageY, Dc.World);
        }

        internal static bool HasScale(BinaryEmulator Instance, ulong Hdc)
            => GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && !Dc.IsPlain;

        internal static bool TryGetDcMapping(BinaryEmulator Instance, ulong Hdc, out DcMapping Mapping)
        {
            Mapping = default;
            return GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc)
                && Instance.WinHelper.TryReadDcMapping(Hdc, Dc.MapMode, Dc.World, out Mapping);
        }

        internal static bool TryModifyWorldTransform(BinaryEmulator Instance, ulong Hdc, in WorldTransform Xform, uint Mode)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            WorldTransform World;
            switch (Mode)
            {
                case WorldTransformIdentity:
                    World = WorldTransform.Identity;
                    break;

                case WorldTransformLeftMultiply:
                    World = Xform.Then(Dc.World);
                    break;

                case WorldTransformRightMultiply:
                    World = Dc.World.Then(Xform);
                    break;

                case WorldTransformSet:
                    World = Xform;
                    break;

                default:
                    return false;
            }

            if (!IsWorldInRange(World))
                return false;

            // NT leaves DC_ATTR unchanged when identity is already set.
            bool Identity = World == WorldTransform.Identity;
            if ((Mode == WorldTransformIdentity || Mode == WorldTransformSet) && Identity && Dc.World == World)
                return true;

            Dc.World = World;
            Instance.WinHelper.MarkDcWorldTransformChanged(Hdc, Identity);
            return true;
        }

        // NT: bWorldMatrixInRange asks only for an inverse.
        private static bool IsWorldInRange(in WorldTransform World)
        {
            if (World.M12 == 0 && World.M21 == 0)
                return World.M11 != 0 && World.M22 != 0;
            if (World.M11 == 0 && World.M22 == 0)
                return World.M12 != 0 && World.M21 != 0;

            return World.M11 * World.M22 - World.M12 * World.M21 != 0;
        }

        private const uint ArcCounterClockwise = 1;
        private const uint ArcClockwise = 2;

        internal static uint GetDcArcDirection(BinaryEmulator Instance, ulong Hdc)
            => GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && Dc.ArcsClockwise ? ArcClockwise : ArcCounterClockwise;

        internal static uint SetDcArcDirection(BinaryEmulator Instance, ulong Hdc, uint Direction)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return 0;

            if (Direction is not (ArcCounterClockwise or ArcClockwise))
            {
                SetLastGdiError(Instance, ERROR_INVALID_PARAMETER);
                return 0;
            }

            uint Previous = GetDcArcDirection(Instance, Hdc);
            Dc.ArcsClockwise = Direction == ArcClockwise;
            return Previous;
        }

        // NT: DC::iSetMapMode. The old mode comes back, or 0 for one that does not exist.
        internal static uint SetDcMapMode(BinaryEmulator Instance, ulong Hdc, uint Mode)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return 0;

            uint Previous = Dc.MapMode;
            if (Mode == Previous && Mode != WinSysHelper.MapModeIsotropic)
                return Previous;

            if (Mode is < WinSysHelper.MapModeText or > WinSysHelper.MapModeAnisotropic)
                return 0;

            const uint Twips = 6;
            Dc.MapMode = Mode;
            if (Mode == WinSysHelper.MapModeText)
            {
                Instance.WinHelper.SetDcMapMode(Hdc, Mode, 1, 1, 1, 1, 0x3090, 0x740);
                return Previous;
            }

            if (Mode == WinSysHelper.MapModeAnisotropic)
            {
                Instance.WinHelper.SetDcMapMode(Hdc, Mode, 0, 0, 0, 0, 0x400, 0x840);
                return Previous;
            }

            int Across = NtGdiGetDeviceCaps.GetDeviceCapability(Instance, NtGdiGetDeviceCaps.HORZRES);
            int Down = NtGdiGetDeviceCaps.GetDeviceCapability(Instance, NtGdiGetDeviceCaps.VERTRES);
            int WindowCx = ToMapUnits(Mode, NtGdiGetDeviceCaps.GetDeviceCapability(Instance, NtGdiGetDeviceCaps.HORZSIZE) * 1000);
            int WindowCy = ToMapUnits(Mode, NtGdiGetDeviceCaps.GetDeviceCapability(Instance, NtGdiGetDeviceCaps.VERTSIZE) * 1000);
            (uint SetFlags, uint ClearFlags) = Mode switch
            {
                WinSysHelper.MapModeIsotropic => (0x4490u, 0x840u),
                Twips => (0x22D0u, 0x1D00u),
                _ => (0x40D0u, 0xC00u),
            };
            Instance.WinHelper.SetDcMapMode(Hdc, Mode, WindowCx, WindowCy, Across, -Down, SetFlags, ClearFlags);
            return Previous;
        }

        // MM_LOMETRIC, MM_HIMETRIC, MM_LOENGLISH, MM_HIENGLISH and MM_TWIPS from a size in micrometres. MM_ISOTROPIC starts as MM_LOMETRIC.
        private static int ToMapUnits(uint Mode, long Micrometres) => (int)(Mode switch
        {
            3 => (Micrometres + 5) / 10,
            4 => (Micrometres + 127) / 254,
            5 => (Micrometres * 10 + 127) / 254,
            6 => (Micrometres * 144 + 1270) / 2540,
            _ => (Micrometres + 50) / 100,
        });

        internal static int SaveDeviceContext(BinaryEmulator Instance, ulong Hdc)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return 0;

            byte[] Attributes = null;
            ulong AttributeBlock = Instance.WinHelper.GetDcAttributeAddress(Hdc);
            if (AttributeBlock != 0)
            {
                Attributes = ArrayPool<byte>.Shared.Rent(DcAttributeSaveSize);
                if (!Instance.ReadMemory(AttributeBlock, Attributes.AsSpan(0, DcAttributeSaveSize)))
                {
                    ArrayPool<byte>.Shared.Return(Attributes);
                    Attributes = null;
                }
            }

            Dc.SavedStates ??= new List<Win32kDcState>();
            HoldObject(Instance, Hdc, Dc.SelectedBitmap);
            Dc.Path?.Hold();
            Dc.SavedStates.Add(new Win32kDcState
            {
                Bitmap = Dc.SelectedBitmap, Font = Dc.SelectedFont, Clip = Dc.Clip, World = Dc.World, MapMode = Dc.MapMode, ArcsClockwise = Dc.ArcsClockwise, DashPosition = Dc.DashPosition,
                DrawnPen = Dc.DrawnPen, Position = Dc.Position, PositionTransform = Dc.PositionTransform, Path = Dc.Path, PathIsOpen = Dc.PathIsOpen, MiterLimit = Dc.MiterLimit,
                Attributes = Attributes,
            });
            return Dc.SavedStates.Count;
        }

        internal static bool RestoreDeviceContext(BinaryEmulator Instance, ulong Hdc, int Level)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc)
                || Dc.SavedStates == null || Dc.SavedStates.Count == 0)
                return false;

            // A negative level counts back from the top, so RestoreDC(-1) pops one state.
            int Target = Level < 0 ? Dc.SavedStates.Count + Level : Level - 1;
            if ((uint)Target >= (uint)Dc.SavedStates.Count)
                return false;

            Win32kDcState Saved = Dc.SavedStates[Target];
            ulong Old = Dc.SelectedBitmap;
            HoldObject(Instance, Hdc, Saved.Bitmap);
            Dc.SelectedBitmap = Saved.Bitmap;
            Dc.SelectedFont = Saved.Font;
            Dc.Clip = Saved.Clip;
            Dc.World = Saved.World;
            Dc.MapMode = Saved.MapMode;
            Dc.ArcsClockwise = Saved.ArcsClockwise;
            Dc.DashPosition = Saved.DashPosition;
            Dc.DrawnPen = Saved.DrawnPen;
            Dc.Position = Saved.Position;
            Dc.PositionTransform = Saved.PositionTransform;
            Saved.Path?.Hold();
            DropPath(Dc);
            Dc.Path = Saved.Path;
            Dc.PathIsOpen = Saved.PathIsOpen;
            Dc.MiterLimit = Saved.MiterLimit;

            ulong AttributeBlock = Instance.WinHelper.GetDcAttributeAddress(Hdc);
            if (Saved.Attributes != null && AttributeBlock != 0)
                Instance.WriteMemory(AttributeBlock, Saved.Attributes.AsSpan(0, DcAttributeSaveSize));

            ReturnSavedStates(Instance, Dc, Target);
            DropObject(Instance, Old);

            PublishDcVisibleArea(Instance, Hdc);
            return true;
        }

        private static void ReturnSavedStates(BinaryEmulator Instance, Win32kDeviceContext Dc, int First)
        {
            for (int i = First; i < Dc.SavedStates.Count; i++)
            {
                if (Dc.SavedStates[i].Attributes != null)
                    ArrayPool<byte>.Shared.Return(Dc.SavedStates[i].Attributes);

                Dc.SavedStates[i].Path?.Release();
                DropObject(Instance, Dc.SavedStates[i].Bitmap);
            }

            Dc.SavedStates.RemoveRange(First, Dc.SavedStates.Count - First);
        }

        internal static ulong SelectDcPalette(BinaryEmulator Instance, ulong Hdc, ulong Palette)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return 0;

            ulong Previous = Dc.SelectedPalette;
            Dc.SelectedPalette = Palette;
            return Previous;
        }

        // A screen context reports the display surface, not the bitmap selected into it.
        internal static ulong GetDcSelectedBitmap(BinaryEmulator Instance, ulong Hdc)
        {
            Win32kState State = GetState(Instance);
            if (!State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return 0;

            return GetDcSurface(Instance, State, Dc);
        }

        private static ulong GetDcSurface(BinaryEmulator Instance, Win32kState State, Win32kDeviceContext Dc)
            => Dc.Foreign != null ? Dc.Foreign.Bitmap : Dc.Display ? EnsureDisplaySurfaceBitmap(Instance, State) : Dc.SelectedBitmap;

        private static ulong EnsureDisplaySurfaceBitmap(BinaryEmulator Instance, Win32kState State)
        {
            if (State.DisplaySurfaceBitmap == 0)
                State.DisplaySurfaceBitmap = CreateBitmap(Instance, HostDisplayMetrics.ScreenWidth, HostDisplayMetrics.ScreenHeight, 1, DisplayBitsPerPixel, false, false);

            return State.DisplaySurfaceBitmap;
        }

        internal static ulong GetDcSelectedFont(BinaryEmulator Instance, ulong Hdc)
        {
            return GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) ? Dc.SelectedFont : 0;
        }

        // gdi32 asks twice, once for the size and once for the data.
        internal static IReadOnlyList<FontFamilyData> GetFontFamilies(BinaryEmulator Instance, string FaceName, byte CharSet)
        {
            Win32kState State = GetState(Instance);
            string Key = CharSet.ToString(CultureInfo.InvariantCulture) + "|" + (FaceName ?? string.Empty);

            if (State.FontFamilies.TryGetValue(Key, out IReadOnlyList<FontFamilyData> Cached))
                return Cached;

            IReadOnlyList<FontFamilyData> Faces = Instance.WinHelper.EnumerateFontFamilies(FaceName, CharSet) ?? Array.Empty<FontFamilyData>();
            State.FontFamilies[Key] = Faces;
            return Faces;
        }

        internal static ulong GetDcSelectedPalette(BinaryEmulator Instance, ulong Hdc)
        {
            return GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) ? Dc.SelectedPalette : 0;
        }

        // A window DC draws through the host window, so only a screen context resolves to the display surface.
        internal static bool TryGetDcBitmap(BinaryEmulator Instance, ulong Hdc, out Win32kBitmap Bitmap)
        {
            Bitmap = default;
            return GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) && TryGetDcBitmap(Instance, Dc, out Bitmap);
        }

        private static bool TryGetDcBitmap(BinaryEmulator Instance, Win32kDeviceContext Dc, out Win32kBitmap Bitmap)
        {
            // NT: a window DC draws to the window. The stock bitmap it carries is not its surface.
            Bitmap = default;
            if (Dc.Hwnd != 0)
                return false;

            Win32kState State = GetState(Instance);
            ulong Handle = GetDcSurface(Instance, State, Dc);
            return Handle != 0 && State.Bitmaps.TryGetValue(Handle, out Bitmap);
        }

        internal static bool CanBlitBitmap(in Win32kBitmap Bitmap)
        {
            return Bitmap.Planes == 1
                && (Bitmap.BitsPerPixel is 1 or 24 or 32 || Bitmap.Colors != null || Bitmap.HasMasks)
                && Bitmap.BitsAddress != 0
                && Bitmap.Width > 0
                && Bitmap.Height > 0;
        }

        // Flipping the term changes the result for at least one of the other four combinations.
        internal static bool RopUsesSource(uint Rop)
        {
            uint Index = (Rop >> 16) & 0xFF;
            return ((Index >> 2) & 0x33) != (Index & 0x33);
        }

        internal static bool RopUsesDestination(uint Rop)
        {
            uint Index = (Rop >> 16) & 0xFF;
            return ((Index >> 1) & 0x55) != (Index & 0x55);
        }

        internal static bool RopUsesPattern(uint Rop)
        {
            uint Index = (Rop >> 16) & 0xFF;
            return (Index >> 4) != (Index & 0x0F);
        }

        // NT skips pattern ROPs with a null brush (bGetRealizedBrush).
        private static bool DrawsNothing(in Win32kPenBrush Pattern, uint Rop) => Pattern.IsNull && RopUsesPattern(Rop);

        // NT applies the ROP to all four bytes of a 32 bpp pixel.
        internal static uint ApplyRop(uint Index, uint Pattern, uint Source, uint Destination)
        {
            uint Result = 0;

            if ((Index & 0x01) != 0) Result |= ~Pattern & ~Source & ~Destination;
            if ((Index & 0x02) != 0) Result |= ~Pattern & ~Source & Destination;
            if ((Index & 0x04) != 0) Result |= ~Pattern & Source & ~Destination;
            if ((Index & 0x08) != 0) Result |= ~Pattern & Source & Destination;
            if ((Index & 0x10) != 0) Result |= Pattern & ~Source & ~Destination;
            if ((Index & 0x20) != 0) Result |= Pattern & ~Source & Destination;
            if ((Index & 0x40) != 0) Result |= Pattern & Source & ~Destination;
            if ((Index & 0x80) != 0) Result |= Pattern & Source & Destination;

            return Result;
        }

        internal const byte BlendOpSourceOver = 0;
        internal const byte AlphaFormatSourceAlpha = (byte)HostColor.AlphaFormatSourceAlpha;

        private static bool IsOpaqueBlend(uint Function, ReadOnlySpan<uint> Source)
        {
            if ((Function >> 16 & 0xFF) != 255)
                return false;

            if ((Function >> 24 & AlphaFormatSourceAlpha) == 0)
                return true;

            return !Source.ContainsAnyInRange(0u, 0xFF000000u - 1);
        }

        private static ulong BitmapRowAddress(in Win32kBitmap Bitmap, int Row)
        {
            int Line = Bitmap.TopDown ? Row : Bitmap.Height - 1 - Row;
            return Bitmap.BitsAddress + (ulong)((long)Line * Bitmap.Stride);
        }

        // The leftmost pixel is the high bit. Stored gives the values in memory instead of their colours.
        private static bool TryReadPackedRow(BinaryEmulator Instance, in Win32kBitmap Bitmap, int Row, int X, int Width, Span<uint> Destination,
            bool Stored = false)
        {
            int Bpp = Bitmap.BitsPerPixel;
            long FirstBit = (long)X * Bpp;
            int FirstByte = (int)(FirstBit >> 3);
            int Bytes = (int)((FirstBit + (long)Width * Bpp + 7) >> 3) - FirstByte;
            byte[] Rented = Bytes > PackedRowStackBytes ? ArrayPool<byte>.Shared.Rent(Bytes) : null;
            Span<byte> Line = Rented != null ? Rented.AsSpan(0, Bytes) : stackalloc byte[PackedRowStackBytes].Slice(0, Bytes);
            try
            {
                if (!Instance.ReadMemory(BitmapRowAddress(Bitmap, Row) + (ulong)FirstByte, Line, (uint)Bytes))
                    return false;

                Span<uint> Pixels = Destination.Slice(0, Width);
                if (Bpp <= 8)
                    DibRows.WidenIndexed(Line, (int)(FirstBit & 7), Bpp, Pixels, Stored ? IndexTable : Bitmap.Colors != null ? Bitmap.Colors : MonoColors);
                else if (Stored)
                    DibRows.WidenStored(Line, Bpp / 8, Pixels);
                else
                    DibRows.WidenMasked(Line, Bpp / 8, Pixels, Bitmap.RedMask, Bitmap.GreenMask, Bitmap.BlueMask);

                return true;
            }
            finally
            {
                if (Rented != null)
                    ArrayPool<byte>.Shared.Return(Rented);
            }
        }

        private const int PackedRowStackBytes = 512;

        private static readonly uint[] MonoColors = [0, MonoWhite];

        // Each index as its own colour, so a blit through it moves indexes.
        private static readonly uint[] IndexTable = CreateIndexTable();

        private static uint[] CreateIndexTable()
        {
            uint[] Table = new uint[MaxDibColors];
            for (int Index = 0; Index < Table.Length; Index++)
                Table[Index] = (uint)Index;

            return Table;
        }

        private static bool TryWriteStoredRow(BinaryEmulator Instance, in Win32kBitmap Bitmap, int Row, int X, int Width, ReadOnlySpan<uint> Values, Span<byte> Packed)
        {
            int Bpp = Bitmap.BitsPerPixel;
            long FirstBit = (long)X * Bpp;
            int FirstByte = (int)(FirstBit >> 3);
            int Bytes = (int)((FirstBit + (long)Width * Bpp + 7) >> 3) - FirstByte;
            ulong Address = BitmapRowAddress(Bitmap, Row) + (ulong)FirstByte;
            Span<byte> Line = Packed.Slice(0, Bytes);
            if (Bpp < 8 && !Instance.ReadMemory(Address, Line, (uint)Bytes))
                return false;

            DibRows.PackStored(Values.Slice(0, Width), (int)(FirstBit & 7), Bpp, Line);
            return Instance.WriteMemory(Address, Line);
        }

        private const int ColorMemoSlots = 256;

        // Memo keeps the entries found for the last colours, two values a slot.
        private static void ToStored(in Win32kBitmap Bitmap, ReadOnlySpan<uint> Pixels, Span<uint> Values, Span<uint> Memo)
        {
            if (Bitmap.Colors == null)
            {
                for (int Column = 0; Column < Pixels.Length; Column++)
                {
                    uint Pixel = Pixels[Column];
                    Values[Column] = DibRows.NarrowChannel((Pixel >> 16) & 0xFF, Bitmap.RedMask) | DibRows.NarrowChannel((Pixel >> 8) & 0xFF, Bitmap.GreenMask)
                        | DibRows.NarrowChannel(Pixel & 0xFF, Bitmap.BlueMask);
                }

                return;
            }

            for (int Column = 0; Column < Pixels.Length; Column++)
            {
                uint Key = (Pixels[Column] & 0x00FFFFFF) | 0x01000000;
                int Slot = (int)((Key ^ (Key >> 7) ^ (Key >> 13)) % ColorMemoSlots) * 2;
                if (Memo[Slot] != Key)
                {
                    Memo[Slot] = Key;
                    Memo[Slot + 1] = (uint)DibRows.NearestColor(Bitmap.Colors, Key);
                }

                Values[Column] = Memo[Slot + 1];
            }
        }

        private static bool TryWriteMonoRow(BinaryEmulator Instance, in Win32kBitmap Bitmap, int Row, int X, int Width, ReadOnlySpan<uint> Source, Span<byte> Packed)
        {
            int FirstByte = X >> 3;
            int Bytes = ((X + Width - 1) >> 3) - FirstByte + 1;
            ulong Address = BitmapRowAddress(Bitmap, Row) + (ulong)FirstByte;
            Span<byte> Line = Packed.Slice(0, Bytes);
            if (!Instance.ReadMemory(Address, Line, (uint)Bytes))
                return false;

            ShapeRows.PackMono(Source.Slice(0, Width), X & 7, Line);
            return Instance.WriteMemory(Address, Line);
        }

        // NT realizes a colour on a monochrome surface as the nearer of black and white.
        private static uint ToMono(uint Pixel)
        {
            uint Sum = (Pixel & 0xFF) + ((Pixel >> 8) & 0xFF) + ((Pixel >> 16) & 0xFF);
            return Sum > MonoThreshold ? MonoWhite : 0;
        }

        internal const int MonoThreshold = 382;
        private const uint MonoWhite = 0x00FFFFFF;

        private static bool IsMonoBitmap(in Win32kBitmap Bitmap) => Bitmap.BitsPerPixel == 1 && Bitmap.Colors == null;

        // NT: a monochrome source takes the destination's text colour for black and its background colour for white.
        // A colour source written to a monochrome destination is white where it matches the source background colour.
        internal static void TranslateBlitSource(BinaryEmulator Instance, ulong SourceDc, ulong DestDc, Span<uint> Block)
        {
            bool SourceMono = TryGetDcBitmap(Instance, SourceDc, out Win32kBitmap Source) && IsMonoBitmap(Source);
            bool DestMono = TryGetDcBitmap(Instance, DestDc, out Win32kBitmap Dest) && IsMonoBitmap(Dest);
            if (SourceMono == DestMono)
                return;

            if (SourceMono)
            {
                Instance.WinHelper.ReadDcTextColors(DestDc, out uint TextColor, out uint BackColor, out _);
                uint Black = HostColor.FromColorRef(TextColor);
                uint White = HostColor.FromColorRef(BackColor);
                BlitRows.SelectZero(Block, Black, White);
                return;
            }

            Instance.WinHelper.ReadDcTextColors(SourceDc, out _, out uint SourceBack, out _);
            uint Key = HostColor.FromColorRef(SourceBack);
            BlitRows.SelectKey(Block, Key, MonoWhite);
        }

        private static bool TryReadBitmapRow(BinaryEmulator Instance, in Win32kBitmap Bitmap, int Row, int X, int Width, Span<uint> Destination, bool Stored = false)
        {
            if (IsMonoBitmap(Bitmap) || Bitmap.IsConverted)
                return TryReadPackedRow(Instance, Bitmap, Row, X, Width, Destination, Stored);

            int BytesPerPixel = Bitmap.BitsPerPixel / 8;
            int Bytes = Width * BytesPerPixel;
            ulong Address = BitmapRowAddress(Bitmap, Row) + (ulong)(X * BytesPerPixel);

            Span<byte> Line = MemoryMarshal.AsBytes(Destination.Slice(0, Width));
            if (BytesPerPixel == 4)
                return Instance.ReadMemory(Address, Line, (uint)Bytes);

            // The packed bytes go at the end of Destination and widen forward from its start.
            Span<byte> Packed = Line.Slice(Width, Bytes);
            if (!Instance.ReadMemory(Address, Packed, (uint)Bytes))
                return false;

            DibRows.Widen24(Packed, Destination.Slice(0, Width));
            return true;
        }

        private static bool TryWriteBitmapRow(BinaryEmulator Instance, in Win32kBitmap Bitmap, int Row, int X, int Width, ReadOnlySpan<uint> Source, Span<byte> Packed)
        {
            if (IsMonoBitmap(Bitmap))
                return TryWriteMonoRow(Instance, Bitmap, Row, X, Width, Source, Packed);

            int BytesPerPixel = Bitmap.BitsPerPixel / 8;
            int Bytes = Width * BytesPerPixel;
            ulong Address = BitmapRowAddress(Bitmap, Row) + (ulong)(X * BytesPerPixel);

            if (BytesPerPixel == 4)
                return Instance.WriteMemory(Address, MemoryMarshal.AsBytes(Source.Slice(0, Width)));

            Span<byte> Line = Packed.Slice(0, Bytes);
            DibRows.Narrow24(Source.Slice(0, Width), Line);
            return Instance.WriteMemory(Address, Line);
        }

        internal static bool TryReadBitmapBlock(BinaryEmulator Instance, in Win32kBitmap Bitmap, int X, int Y, int Width, int Height, Span<uint> Destination,
            bool Stored = false)
        {
            if (!CanBlitBitmap(Bitmap) || Width <= 0 || Height <= 0)
                return false;

            if (!Instance.IsRegionMapped(Bitmap.BitsAddress, Bitmap.BitsSize))
                return false;

            for (int Row = 0; Row < Height; Row++)
            {
                Span<uint> Line = Destination.Slice(Row * Width, Width);
                int SourceRow = Y + Row;

                if ((uint)SourceRow >= (uint)Bitmap.Height)
                {
                    Line.Clear();
                    continue;
                }

                int Left = Math.Max(X, 0);
                int Right = Math.Min(X + Width, Bitmap.Width);
                if (Right <= Left)
                {
                    Line.Clear();
                    continue;
                }

                if (Left != X || Right != X + Width)
                    Line.Clear();

                if (!TryReadBitmapRow(Instance, Bitmap, SourceRow, Left, Right - Left, Line.Slice(Left - X), Stored))
                    return false;
            }

            return true;
        }

        internal static bool TryBlitBlockIntoBitmap(BinaryEmulator Instance, in Win32kBitmap Bitmap, int X, int Y, int Width, int Height,
            ReadOnlySpan<uint> Source, int SourceWidth, int SourceHeight, uint Rop, uint PatternPixel, GdiClipRect[] Clip = null, uint? Blend = null,
            bool Stored = false)
        {
            if (!CanBlitBitmap(Bitmap) || Width <= 0 || Height <= 0 || SourceWidth <= 0 || SourceHeight <= 0)
                return false;

            if (!Instance.IsRegionMapped(Bitmap.BitsAddress, Bitmap.BitsSize))
                return false;

            int Left = Math.Max(X, 0);
            int Top = Math.Max(Y, 0);
            int Right = Math.Min(X + Width, Bitmap.Width);
            int Bottom = Math.Min(Y + Height, Bitmap.Height);
            if (Right <= Left || Bottom <= Top)
                return true;

            if (Clip == null)
                return BlitRowsIntoBitmap(Instance, Bitmap, X, Y, Width, Height, Source, SourceWidth, SourceHeight, Rop, PatternPixel, Left, Top, Right, Bottom, Blend, Stored);

            foreach (GdiClipRect Rect in Clip)
            {
                int ClipLeft = Math.Max(Left, Rect.Left);
                int ClipTop = Math.Max(Top, Rect.Top);
                int ClipRight = Math.Min(Right, Rect.Right);
                int ClipBottom = Math.Min(Bottom, Rect.Bottom);
                if (ClipRight <= ClipLeft || ClipBottom <= ClipTop)
                    continue;

                if (!BlitRowsIntoBitmap(Instance, Bitmap, X, Y, Width, Height, Source, SourceWidth, SourceHeight, Rop, PatternPixel, ClipLeft, ClipTop, ClipRight, ClipBottom, Blend, Stored))
                    return false;
            }

            return true;
        }

        private static bool BlitRowsIntoBitmap(BinaryEmulator Instance, in Win32kBitmap Bitmap, int X, int Y, int Width, int Height,
            ReadOnlySpan<uint> Source, int SourceWidth, int SourceHeight, uint Rop, uint PatternPixel, int Left, int Top, int Right, int Bottom,
            uint? Blend, bool Stored)
        {
            if (Bitmap.IsConverted)
                return BlitRowsIntoConverted(Instance, Bitmap, X, Y, Width, Height, Source, SourceWidth, SourceHeight, Rop, PatternPixel, Left, Top, Right,
                    Bottom, Blend, Stored);

            if (Bitmap.Foreign != null)
                Instance.WinHelper.ForeignWindows.AddDamage(Instance, Bitmap.Foreign, new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom });

            int Span = Right - Left;
            uint Index = (Rop >> 16) & 0xFF;
            bool Blending = Blend.HasValue;
            uint Function = Blend.GetValueOrDefault();
            bool Copy = !Blending && Rop == SrcCopyRop;
            bool ReadDestination = Blending || (!Copy && RopUsesDestination(Rop));

            bool Solid = SourceWidth == 1 && SourceHeight == 1;
            bool Unscaled = SourceWidth == Width;

            if (IsMonoBitmap(Bitmap))
                PatternPixel = ToMono(PatternPixel);

            uint[] Rented = ArrayPool<uint>.Shared.Rent(Span);
            uint[] RentedSource = null;
            int[] RentedMap = null;
            byte[] Packed = Bitmap.BitsPerPixel == 24 ? ArrayPool<byte>.Shared.Rent(Span * 3)
                : IsMonoBitmap(Bitmap) ? ArrayPool<byte>.Shared.Rent((Span >> 3) + 2) : null;
            try
            {
                System.Span<uint> Line = Rented.AsSpan(0, Span);

                if (Solid && !ReadDestination)
                {
                    Line.Fill(Copy ? Source[0] : ApplyRop(Index, PatternPixel, Source[0], 0));

                    if (Bitmap.BitsPerPixel == 24)
                    {
                        System.Span<byte> Bytes = Packed.AsSpan(0, Span * 3);
                        DibRows.Narrow24(Line, Bytes);
                        for (int Row = Top; Row < Bottom; Row++)
                        {
                            if (!Instance.WriteMemory(BitmapRowAddress(Bitmap, Row) + (ulong)(Left * 3), Bytes))
                                return false;
                        }

                        return true;
                    }

                    for (int Row = Top; Row < Bottom; Row++)
                    {
                        if (!TryWriteBitmapRow(Instance, Bitmap, Row, Left, Span, Line, Packed))
                            return false;
                    }

                    return true;
                }

                System.Span<uint> Gathered = default;
                System.Span<int> Map = default;
                if (Solid || !Unscaled)
                {
                    RentedSource = ArrayPool<uint>.Shared.Rent(Span);
                    Gathered = RentedSource.AsSpan(0, Span);
                    if (Solid)
                    {
                        Gathered.Fill(Source[0]);
                    }
                    else
                    {
                        RentedMap = ArrayPool<int>.Shared.Rent(Span);
                        Map = RentedMap.AsSpan(0, Span);
                        BlitRows.FillColumnMap(Map, Left - X, Width, SourceWidth);
                    }
                }

                int GatheredRow = -1;
                for (int Row = Top; Row < Bottom; Row++)
                {
                    ReadOnlySpan<uint> Pixels = Gathered;
                    if (!Solid)
                    {
                        int SourceRow = BlitRows.SampleAt(Row - Y, Height, SourceHeight);
                        ReadOnlySpan<uint> SourceLine = Source.Slice(SourceRow * SourceWidth, SourceWidth);
                        if (Unscaled)
                        {
                            Pixels = SourceLine.Slice(Left - X, Span);
                        }
                        else if (SourceRow != GatheredRow)
                        {
                            BlitRows.Gather(SourceLine, Map, Gathered);
                            GatheredRow = SourceRow;
                        }
                    }

                    if (Copy)
                    {
                        if (!TryWriteBitmapRow(Instance, Bitmap, Row, Left, Span, Pixels, Packed))
                            return false;

                        continue;
                    }

                    if (ReadDestination && !TryReadBitmapRow(Instance, Bitmap, Row, Left, Span, Line))
                        return false;

                    if (Blending)
                    {
                        HostColor.BlendRow(Function, Pixels, Line, Line);
                    }
                    else if (ReadDestination)
                    {
                        BlitRows.ApplyRop(Index, PatternPixel, Pixels, Line);
                    }
                    else
                    {
                        BlitRows.ApplyRopOverBlack(Index, PatternPixel, Pixels, Line);
                    }

                    if (!TryWriteBitmapRow(Instance, Bitmap, Row, Left, Span, Line, Packed))
                        return false;
                }

                return true;
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
                if (RentedSource != null)
                    ArrayPool<uint>.Shared.Return(RentedSource);
                if (RentedMap != null)
                    ArrayPool<int>.Shared.Return(RentedMap);
                if (Packed != null)
                    ArrayPool<byte>.Shared.Return(Packed);
            }
        }

        // NT: a rop works on the stored values, and a blend on the colours. Stored says that Source has stored values already.
        private static bool BlitRowsIntoConverted(BinaryEmulator Instance, in Win32kBitmap Bitmap, int X, int Y, int Width, int Height,
            ReadOnlySpan<uint> Source, int SourceWidth, int SourceHeight, uint Rop, uint PatternPixel, int Left, int Top, int Right, int Bottom,
            uint? Blend, bool Stored)
        {
            int Columns = Right - Left;
            uint Index = (Rop >> 16) & 0xFF;
            bool Copy = Rop == SrcCopyRop;
            bool ReadDestination = !Copy && RopUsesDestination(Rop);
            Span<uint> Memo = stackalloc uint[2 * ColorMemoSlots];
            Span<uint> Pattern = stackalloc uint[] { PatternPixel };
            ToStored(Bitmap, Pattern, Pattern, Memo);

            uint[] Rented = ArrayPool<uint>.Shared.Rent(2 * Columns);
            int[] RentedMap = ArrayPool<int>.Shared.Rent(Columns);
            byte[] Packed = ArrayPool<byte>.Shared.Rent((int)(((long)Columns * Bitmap.BitsPerPixel + 7) >> 3) + 1);
            try
            {
                Span<uint> Pixels = Rented.AsSpan(0, Columns);
                Span<uint> Line = Rented.AsSpan(Columns, Columns);
                Span<int> Map = RentedMap.AsSpan(0, Columns);
                BlitRows.FillColumnMap(Map, Left - X, Width, SourceWidth);

                int GatheredRow = -1;
                for (int Row = Top; Row < Bottom; Row++)
                {
                    int SourceRow = BlitRows.SampleAt(Row - Y, Height, SourceHeight);
                    if (SourceRow != GatheredRow)
                    {
                        BlitRows.Gather(Source.Slice(SourceRow * SourceWidth, SourceWidth), Map, Pixels);
                        GatheredRow = SourceRow;
                        if (!Stored && Blend == null)
                            ToStored(Bitmap, Pixels, Pixels, Memo);
                    }

                    if (Blend is uint Function)
                    {
                        if (!TryReadPackedRow(Instance, Bitmap, Row, Left, Columns, Line))
                            return false;

                        HostColor.BlendRow(Function, Pixels, Line, Line);
                        ToStored(Bitmap, Line, Line, Memo);
                    }
                    else if (ReadDestination)
                    {
                        if (!TryReadPackedRow(Instance, Bitmap, Row, Left, Columns, Line, true))
                            return false;

                        BlitRows.ApplyRop(Index, Pattern[0], Pixels, Line);
                    }
                    else if (!Copy)
                    {
                        BlitRows.ApplyRopOverBlack(Index, Pattern[0], Pixels, Line);
                    }

                    if (!TryWriteStoredRow(Instance, Bitmap, Row, Left, Columns, Copy && Blend == null ? Pixels : Line, Packed))
                        return false;
                }

                return true;
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
                ArrayPool<int>.Shared.Return(RentedMap);
                ArrayPool<byte>.Shared.Return(Packed);
            }
        }

        internal static bool BlitBlockToDcPixels(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height,
            ReadOnlySpan<uint> Source, int SourceWidth, int SourceHeight, uint Rop, uint? Blend = null)
        {
            return BlitBlockToDcPixels(Instance, Hdc, X, Y, Width, Height, Source, null, false, SourceWidth, SourceHeight, Rop, Blend, false, out _);
        }

        // Takes ownership of Owned, which comes from RentGuiPixels.
        internal static bool BlitOwnedBlockToDcPixels(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height,
            uint[] Owned, bool Pooled, int SourceWidth, int SourceHeight, uint Rop, uint? Blend = null)
        {
            bool Taken = false;
            try
            {
                return BlitBlockToDcPixels(Instance, Hdc, X, Y, Width, Height, Owned, Owned, Pooled, SourceWidth, SourceHeight, Rop, Blend, false, out Taken);
            }
            finally
            {
                if (!Taken && Pooled)
                    ArrayPool<uint>.Shared.Return(Owned);
            }
        }

        // NT: a negative extent covers Start + Extent + 1 through Start.
        internal static bool OrderExtent(ref int Start, ref int Extent)
        {
            long Moved = Start;
            if (!OrderExtent(ref Moved, ref Extent) || Moved < int.MinValue)
                return false;

            Start = (int)Moved;
            return true;
        }

        internal static bool OrderExtent(ref long Start, ref int Extent)
        {
            if (Extent >= 0)
                return true;

            if (Extent == int.MinValue)
                return false;

            Start += Extent + 1;
            Extent = -Extent;
            return true;
        }

        internal static bool TryLocateBlitSource(BinaryEmulator Instance, ulong Hdc, ref int X, ref int Y, int Width, int Height,
            out Win32kBitmap Source, out GdiClipRect Inside)
        {
            Inside = default;
            if (!TryGetDcBitmap(Instance, Hdc, out Source) || !CanBlitBitmap(Source))
                return false;

            Instance.WinHelper.ReadDcOrigin(Hdc, out int OffsetX, out int OffsetY);
            X += OffsetX;
            Y += OffsetY;
            Inside.Left = (int)Math.Clamp(-(long)X, 0, Width);
            Inside.Top = (int)Math.Clamp(-(long)Y, 0, Height);
            Inside.Right = (int)Math.Clamp((long)Source.Width - X, Inside.Left, Width);
            Inside.Bottom = (int)Math.Clamp((long)Source.Height - Y, Inside.Top, Height);
            return true;
        }

        // NT moves the stored values between equal formats, so equal colours of a table keep their places and a spare bit stays.
        internal static bool SharesFormat(BinaryEmulator Instance, ulong DestDc, in Win32kBitmap Source)
        {
            if (!Source.IsConverted || !TryGetDcBitmap(Instance, DestDc, out Win32kBitmap Dest) || !Dest.IsConverted || Source.BitsPerPixel != Dest.BitsPerPixel)
                return false;

            // Only tables of 256 colours are compared.
            return Source.Colors != null
                ? Source.BitsPerPixel == 8 && Dest.Colors != null && Source.Colors.AsSpan().SequenceEqual(Dest.Colors)
                : Dest.Colors == null && Source.RedMask == Dest.RedMask && Source.GreenMask == Dest.GreenMask && Source.BlueMask == Dest.BlueMask;
        }

        internal static uint GetNearestColor(BinaryEmulator Instance, ulong Hdc, uint Color)
        {
            uint Kind = Color >> 24;
            if (Kind == PaletteIndexColor)
            {
                TryGetPalette(Instance, GetDcSelectedPalette(Instance, Hdc), out uint[] Palette);
                Color = Palette[(Color & 0xFFFF) < Palette.Length ? Color & 0xFFFF : 0];
            }

            Color &= 0x00FFFFFF;
            if (!TryGetDcBitmap(Instance, Hdc, out Win32kBitmap Bitmap))
                return Color;

            uint Pixel = HostColor.FromColorRef(Color);
            if (GetBitmapColors(Bitmap) is uint[] Colors)
                return HostColor.FromColorRef(Colors[DibRows.NearestColor(Colors, Pixel)]);

            if (!Bitmap.IsConverted)
                return Color;

            Span<uint> Value = stackalloc uint[] { Pixel };
            ToStored(Bitmap, Value, Value, default);
            return HostColor.FromColorRef((DibRows.ExpandMaskedChannel(Value[0], Bitmap.RedMask) << 16)
                | (DibRows.ExpandMaskedChannel(Value[0], Bitmap.GreenMask) << 8) | DibRows.ExpandMaskedChannel(Value[0], Bitmap.BlueMask));
        }

        private const uint PaletteIndexColor = 1;

        internal static uint[] GetBitmapColors(in Win32kBitmap Bitmap) => IsMonoBitmap(Bitmap) ? MonoColors : Bitmap.Colors;

        // NT: the tables GetDIBits gives a bitmap that has none of that size.
        internal static uint[] GetDefaultDibColors(int BitsPerPixel) => BitsPerPixel switch
        {
            1 => MonoColors,
            4 => VgaColors,
            _ => RainbowColors,
        };

        private static readonly uint[] VgaColors =
        [
            0x000000, 0x800000, 0x008000, 0x808000, 0x000080, 0x800080, 0x008080, 0x808080,
            0xC0C0C0, 0xFF0000, 0x00FF00, 0xFFFF00, 0x0000FF, 0xFF00FF, 0x00FFFF, 0xFFFFFF,
        ];

        private static readonly uint[] RainbowColors = CreateRainbowColors();

        // NT: XEPALOBJ::vInit256Rainbow, three bits of red and of green and two of blue between the halves of the default palette.
        private static uint[] CreateRainbowColors()
        {
            uint[] Table = new uint[MaxDibColors];
            for (int Index = 0; Index < Table.Length; Index++)
                Table[Index] = (uint)(((Index & 7) << 21) | ((Index & 0x38) << 10) | (Index & 0xC0));

            int Half = DefaultPaletteEntries.Length / 2;
            for (int Index = 0; Index < Half; Index++)
            {
                Table[Index] = HostColor.FromColorRef(DefaultPaletteEntries[Index]);
                Table[Table.Length - Half + Index] = HostColor.FromColorRef(DefaultPaletteEntries[Half + Index]);
            }

            return Table;
        }

        // NT: the key is the nearest colour that the source can store, and a pixel is compared as it is stored.
        internal static bool TryReadTransparentBlock(BinaryEmulator Instance, in Win32kBitmap Source, int X, int Y, int Width, int Height, uint Key,
            Span<uint> Pixels, Span<uint> Mask)
        {
            Span<uint> Wanted = stackalloc uint[] { HostColor.FromColorRef(Key & 0x00FFFFFF) };
            bool Compact = Source.IsConverted || IsMonoBitmap(Source);
            uint Compared = Compact ? uint.MaxValue : 0x00FFFFFF;
            if (GetBitmapColors(Source) is uint[] Colors)
                Wanted[0] = (uint)DibRows.NearestColor(Colors, Wanted[0]);
            else if (Compact)
                ToStored(Source, Wanted, Wanted, default);

            if (!TryReadBitmapBlock(Instance, Source, X, Y, Width, Height, Mask, Compact) || !TryReadBitmapBlock(Instance, Source, X, Y, Width, Height, Pixels))
                return false;

            uint Transparent = Wanted[0] & Compared;
            for (int Index = 0; Index < Mask.Length; Index++)
                Mask[Index] = (Mask[Index] & Compared) == Transparent ? uint.MaxValue : 0;

            return true;
        }

        private const uint SourceAndRop = 0x008800C6;
        private const uint SourcePaintRop = 0x00EE0086;

        // The AND clears what the OR fills. Both work on the values that the target stores.
        internal static bool TransparentBlitToBitmap(BinaryEmulator Instance, ulong Hdc, in Win32kBitmap Target, int X, int Y, int Width, int Height,
            Span<uint> Pixels, Span<uint> Mask, int SourceWidth, int SourceHeight)
        {
            bool Stored = Target.IsConverted;
            if (Stored)
                ToStored(Target, Pixels, Pixels, stackalloc uint[2 * ColorMemoSlots]);

            // NT clears the fourth byte of a pixel with 32 bits.
            uint Kept = Stored ? uint.MaxValue : 0x00FFFFFF;
            for (int Index = 0; Index < Pixels.Length; Index++)
                Pixels[Index] &= Kept & ~Mask[Index];

            return BlitBlockToDcPixels(Instance, Hdc, X, Y, Width, Height, Mask, null, false, SourceWidth, SourceHeight, SourceAndRop, null, Stored, out _)
                && BlitBlockToDcPixels(Instance, Hdc, X, Y, Width, Height, Pixels, null, false, SourceWidth, SourceHeight, SourcePaintRop, null, Stored, out _);
        }

        internal static bool IsPaintingBrush(BinaryEmulator Instance, ulong Handle)
            => TryGetPenBrush(Instance, Handle, out Win32kPenBrush Found) && !Found.IsNull;

        internal static bool PaintRegion(BinaryEmulator Instance, ulong Hdc, List<GdiClipRect> Rects, uint Rop, ulong Brush)
        {
            Win32kPenBrush Paint = ResolveDcPenBrush(Instance, Hdc, Brush, false);
            if (DrawsNothing(Paint, Rop))
                return true;

            bool Keeps = KeepsGround(Instance, Hdc, Paint);
            foreach (GdiClipRect Rect in Rects)
            {
                if (!FillDcBox(Instance, Hdc, Rect.Left, Rect.Top, Rect.Right - Rect.Left, Rect.Bottom - Rect.Top, Rop, Paint, Keeps))
                    return false;
            }

            return true;
        }

        internal static bool TryFrameRegion(BinaryEmulator Instance, ulong Region, int Width, int Height, List<GdiClipRect> Frame)
        {
            GetRegionScratch(Instance, out List<GdiClipRect> Inside, out List<GdiClipRect> Outside, out _);
            if (!TryReadRegion(Instance, Region, Inside))
                return false;

            Frame.Clear();
            if (Inside.Count == 0)
                return true;

            GetRegionBounds(Inside, out GdiClipRect Bounds);
            RegionPath Near = new RegionPath { Visible = Bounds };
            Bounds.Left--;
            Bounds.Top--;
            Bounds.Right++;
            Bounds.Bottom++;
            List<GdiClipRect> Parts = new() { Bounds };
            if (!CombineRegions(Parts, Inside, RgnDiff, Outside))
                return false;

            foreach (GdiClipRect Rect in Outside)
            {
                Near.AddBox(Math.Max((long)Rect.Left - Width, int.MinValue) * 16, Math.Max((long)Rect.Top - Height, int.MinValue) * 16,
                    Math.Min((long)Rect.Right + Width, int.MaxValue) * 16, Math.Min((long)Rect.Bottom + Height, int.MaxValue) * 16);
            }

            return Near.TryFill(true, Parts, MaxCombinedRects) && CombineRegions(Parts, Inside, RgnAnd, Frame);
        }

        // NT draws nothing for the part of a source rectangle that is outside the source. Pixels holds the part Inside.
        internal static bool DrawSourcePart(BinaryEmulator Instance, ulong Hdc, in Win32kBitmap Target, int X, int Y, int Width, int Height,
            uint[] Pixels, bool ForWindow, bool Pooled, in GdiClipRect Inside, int SourceWidth, int SourceHeight, bool Near, StretchJoin Join,
            uint Rop, bool Stored, out bool Handed)
        {
            Handed = false;
            int BlockWidth = Inside.Right - Inside.Left;
            int BlockHeight = Inside.Bottom - Inside.Top;
            if (Width >= SourceWidth && Height >= SourceHeight)
                Join = StretchJoin.None;

            if (Width == SourceWidth && Height == SourceHeight)
            {
                X += Inside.Left;
                Y += Inside.Top;
                Width = BlockWidth;
                Height = BlockHeight;
            }
            else if (Near || Join != StretchJoin.None || BlockWidth != SourceWidth || BlockHeight != SourceHeight)
            {
                GdiClipRect Surface = GetTargetExtent(Instance, Hdc, Target);
                GdiClipRect Drawn = IntersectClamped(BlitRows.StretchedPart(Inside, Width, Height, SourceWidth, SourceHeight, Near), Surface, X, Y);
                int Columns = Drawn.Right - Drawn.Left;
                int Rows = Drawn.Bottom - Drawn.Top;
                if (Columns <= 0 || Rows <= 0)
                    return true;

                // NT joins the values that the target stores.
                Win32kBitmap Format = Target;
                if (Join != StretchJoin.None && !Stored && (Format.BitsAddress != 0 || TryGetDcBitmap(Instance, Hdc, out Format)) && Format.IsConverted)
                {
                    Span<uint> Part = Pixels.AsSpan(0, BlockWidth * BlockHeight);
                    ToStored(Format, Part, Part, stackalloc uint[2 * ColorMemoSlots]);
                    Stored = true;
                }

                bool StretchedPooled = true;
                uint[] Stretched = ForWindow ? RentGuiPixels(Columns * Rows, out StretchedPooled) : ArrayPool<uint>.Shared.Rent(Columns * Rows);
                bool Taken = false;
                try
                {
                    BlitRows.Stretch(Pixels.AsSpan(0, BlockWidth * BlockHeight), Inside, SourceWidth, SourceHeight, Width, Height, Drawn, Near,
                        Join, Stretched.AsSpan(0, Columns * Rows));
                    GdiClipRect All = new() { Right = Columns, Bottom = Rows };
                    return DrawSourcePart(Instance, Hdc, Target, X + Drawn.Left, Y + Drawn.Top, Columns, Rows, Stretched, ForWindow,
                        StretchedPooled, All, Columns, Rows, false, StretchJoin.None, Rop, Stored, out Taken);
                }
                finally
                {
                    if (!Taken && StretchedPooled)
                        ArrayPool<uint>.Shared.Return(Stretched);
                }
            }

            ReadOnlySpan<uint> Block = Pixels.AsSpan(0, BlockWidth * BlockHeight);
            if (Target.BitsAddress != 0)
                return TryBlitBlockIntoBitmap(Instance, Target, X, Y, Width, Height, Block, BlockWidth, BlockHeight, Rop, 0, null, null, Stored);

            if (!ForWindow)
                return BlitBlockToDcPixels(Instance, Hdc, X, Y, Width, Height, Block, null, false, BlockWidth, BlockHeight, Rop, null, Stored, out _);

            Handed = true;
            return BlitOwnedBlockToDcPixels(Instance, Hdc, X, Y, Width, Height, Pixels, Pooled, BlockWidth, BlockHeight, Rop);
        }

        private static GdiClipRect GetTargetExtent(BinaryEmulator Instance, ulong Hdc, in Win32kBitmap Target)
        {
            if (Target.BitsAddress != 0)
                return new GdiClipRect { Right = Target.Width, Bottom = Target.Height };

            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return default;

            GetDcDeviceExtent(Instance, Dc, out GdiClipRect Extent);
            Instance.WinHelper.ReadDcOrigin(Hdc, out int OffsetX, out int OffsetY);
            return ShiftRect(Extent, -(long)OffsetX, -(long)OffsetY);
        }

        private static GdiClipRect IntersectClamped(in GdiClipRect Part, in GdiClipRect Extent, int X, int Y) => new()
        {
            Left = (int)Math.Clamp((long)Extent.Left - X, Part.Left, Part.Right),
            Top = (int)Math.Clamp((long)Extent.Top - Y, Part.Top, Part.Bottom),
            Right = (int)Math.Clamp((long)Extent.Right - X, Part.Left, Part.Right),
            Bottom = (int)Math.Clamp((long)Extent.Bottom - Y, Part.Top, Part.Bottom),
        };

        // TryGetDcBitmap is not asked, because it makes the display surface of a screen DC.
        internal static bool DrawsToWindow(BinaryEmulator Instance, ulong Hdc)
        {
            return GetHwndFromDc(Instance, Hdc) != 0;
        }

        internal static bool CutToDrawBox(BinaryEmulator Instance, ulong Hdc, ref int X, ref int Y, ref int Width, ref int Height, ref int SourceX, ref int SourceY)
        {
            long Left = int.MinValue;
            long Top = int.MinValue;
            long Right = int.MaxValue;
            long Bottom = int.MaxValue;
            int OffsetX;
            int OffsetY;
            GdiClipRect[] Clip;
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return true;

            if (Dc.Hwnd != 0)
            {
                Instance.WinHelper.GetDcDrawTarget(Dc.Hwnd, Hdc, out OffsetX, out OffsetY, out _, out Clip);
            }
            else
            {
                if (!TryGetDcBitmap(Instance, Dc, out Win32kBitmap Target))
                    return true;

                DcTransform Transform = GetDcTransform(Instance, Dc, out _);
                (OffsetX, OffsetY) = (Transform.OriginX, Transform.OriginY);
                TryGetDcClip(Instance, Dc, out Clip);
                (Left, Top, Right, Bottom) = (0, 0, Target.Width, Target.Height);
            }

            if (Clip != null)
            {
                if (Clip.Length == 0)
                    return false;

                GdiClipRect Box = GetBoundsOf(Clip);
                (Left, Top) = (Math.Max(Left, Box.Left), Math.Max(Top, Box.Top));
                (Right, Bottom) = (Math.Min(Right, Box.Right), Math.Min(Bottom, Box.Bottom));
            }

            return CutBlit(Left - OffsetX, Top - OffsetY, Right - OffsetX, Bottom - OffsetY, ref X, ref Y, ref Width, ref Height, ref SourceX, ref SourceY);
        }

        // NT: an unscaled blit draws only the part whose source pixels exist.
        internal static bool CutToSource(BinaryEmulator Instance, ulong SourceDc, ref int X, ref int Y, ref int Width, ref int Height, ref int SourceX, ref int SourceY)
        {
            if (!TryGetDcBitmap(Instance, SourceDc, out Win32kBitmap Source) || !CanBlitBitmap(Source))
                return true;

            Instance.WinHelper.ReadDcOrigin(SourceDc, out int OffsetX, out int OffsetY);
            long Left = (long)X - SourceX - OffsetX;
            long Top = (long)Y - SourceY - OffsetY;
            return CutBlit(Left, Top, Left + Source.Width, Top + Source.Height, ref X, ref Y, ref Width, ref Height, ref SourceX, ref SourceY);
        }

        private static bool CutBlit(long Left, long Top, long Right, long Bottom, ref int X, ref int Y, ref int Width, ref int Height, ref int SourceX, ref int SourceY)
        {
            Left = Math.Max(Left, X);
            Top = Math.Max(Top, Y);
            Right = Math.Min(Right, (long)X + Width);
            Bottom = Math.Min(Bottom, (long)Y + Height);
            if (Right <= Left || Bottom <= Top)
                return false;

            SourceX = unchecked(SourceX + (int)(Left - X));
            SourceY = unchecked(SourceY + (int)(Top - Y));
            (X, Y, Width, Height) = ((int)Left, (int)Top, (int)(Right - Left), (int)(Bottom - Top));
            return true;
        }

        // NT has drawn a blit when the call returns.
        // Call it before any output, because a parked call starts again from the top.
        internal static bool WaitsForBlitRoom(BinaryEmulator Instance, ulong Hdc, int Width, int Height)
        {
            WinSysHelper Helper = Instance.WinHelper;
            Task Waited = Helper.TakeRetriedHostWork<Task>();
            return DrawsToWindow(Instance, Hdc) && Helper.GuiManager?.WaitForBlitRoom((long)Width * Height * sizeof(uint), Waited) is { } Room
                && Helper.TryRetrySyscallWhenDone(Room);
        }

        internal static uint[] RentWindowBlock(BinaryEmulator Instance, ulong Hdc, int Count, out bool ForWindow, out bool Pooled)
        {
            ForWindow = DrawsToWindow(Instance, Hdc);
            Pooled = true;
            return ForWindow ? RentGuiPixels(Count, out Pooled) : ArrayPool<uint>.Shared.Rent(Count);
        }

        // Turns the box of a blit into pixels from logical 0,0. A mirrored side gets a negative extent, and a turned box stays logical.
        internal static bool PlaceBlit(BinaryEmulator Instance, ulong Hdc, ref int X, ref int Y, ref int Width, ref int Height)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) || Dc.IsPlain)
                return true;

            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            if (!Transform.KeepsAxes)
                return false;

            (int Right, int Bottom) = Transform.ToPixel(unchecked(X + Width), unchecked(Y + Height));
            (X, Y) = Transform.ToPixel(X, Y);
            Width = unchecked(Right - X);
            Height = unchecked(Bottom - Y);
            return true;
        }

        // In logical units.
        internal static bool BlitBlockToDc(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, ReadOnlySpan<uint> Source,
            int SourceWidth, int SourceHeight, uint Rop, uint? Blend = null)
        {
            GdiClipRect Inside = new GdiClipRect { Right = SourceWidth, Bottom = SourceHeight };
            if (!PlaceBlit(Instance, Hdc, ref X, ref Y, ref Width, ref Height))
                return BlitTurnedBlock(Instance, Hdc, X, Y, Width, Height, Source, default, Inside, SourceWidth, SourceHeight, Rop, Blend, false);

            if (Width == 0 || Height == 0)
                return true;

            bool MirrorX = Width < 0;
            bool MirrorY = Height < 0;
            if (!OrderExtent(ref X, ref Width) || !OrderExtent(ref Y, ref Height) || !IsBlitTargetValid(X, Y, Width, Height))
                return false;

            if (!MirrorX && !MirrorY)
                return BlitBlockToDcPixels(Instance, Hdc, X, Y, Width, Height, Source, SourceWidth, SourceHeight, Rop, Blend);

            int Count = SourceWidth * SourceHeight;
            uint[] Rented = ArrayPool<uint>.Shared.Rent(Count);
            try
            {
                Source.Slice(0, Count).CopyTo(Rented);
                BlitRows.Mirror(Rented.AsSpan(0, Count), ref Inside, SourceWidth, SourceHeight, MirrorX, MirrorY);
                return BlitBlockToDcPixels(Instance, Hdc, X, Y, Width, Height, Rented.AsSpan(0, Count), SourceWidth, SourceHeight, Rop, Blend);
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        // The box is logical. Each device pixel takes the source pixel under it. NT steps along the edges (EngPlgBlt), so a pixel at the border of
        // two source pixels can differ. The source has the pixels of Inside, and a pixel with a mask stays as it is.
        internal static bool BlitTurnedBlock(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, ReadOnlySpan<uint> Source,
            ReadOnlySpan<uint> Mask, in GdiClipRect Inside, int SourceWidth, int SourceHeight, uint Rop, uint? Blend, bool Stored)
        {
            if (!GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            DcTransform Transform = GetDcTransform(Instance, Dc, out _);
            GdiClipRect Box = new GdiClipRect { Left = X, Top = Y, Right = unchecked(X + Width), Bottom = unchecked(Y + Height) };
            (long X, long Y) Corner = Transform.ToFix(Box.Left, Box.Top);
            (long X, long Y) Across = Transform.ToFix(Box.Right, Box.Top);
            (long X, long Y) Down = Transform.ToFix(Box.Left, Box.Bottom);
            Across = (Across.X - Corner.X, Across.Y - Corner.Y);
            Down = (Down.X - Corner.X, Down.Y - Corner.Y);
            double Surface = (double)Across.X * Down.Y - (double)Across.Y * Down.X;
            GetDcDeviceExtent(Instance, Dc, out GdiClipRect Extent);
            List<GdiClipRect> Area = new List<GdiClipRect>();
            if (Surface == 0)
                return true;
            if (!TryGetTurnedBox(Transform, Box, Extent, Area))
                return false;

            const double EdgeNudge = 1.0 / 1024;
            int BlockWidth = Inside.Right - Inside.Left;
            uint[] Rented = ArrayPool<uint>.Shared.Rent(Math.Max(1, Extent.Right - Extent.Left));
            try
            {
                foreach (GdiClipRect Part in Area)
                {
                    for (int Row = Part.Top; Row < Part.Bottom; Row++)
                    {
                        int Count = 0;
                        for (int Column = Part.Left; Column <= Part.Right; Column++)
                        {
                            bool Taken = false;
                            if (Column < Part.Right)
                            {
                                // NT: a pixel on an edge belongs to what lies right of it or below.
                                double FromX = Column * 16.0 - Corner.X + EdgeNudge;
                                double FromY = Row * 16.0 - Corner.Y + EdgeNudge;
                                int SourceX = SampleAt((FromX * Down.Y - FromY * Down.X) / Surface, SourceWidth);
                                int SourceY = SampleAt((Across.X * FromY - Across.Y * FromX) / Surface, SourceHeight);
                                Taken = SourceX >= Inside.Left && SourceX < Inside.Right && SourceY >= Inside.Top && SourceY < Inside.Bottom;
                                int Index = Taken ? (SourceY - Inside.Top) * BlockWidth + SourceX - Inside.Left : 0;
                                Taken = Taken && (Mask.IsEmpty || Mask[Index] == 0);
                                if (Taken)
                                    Rented[Count++] = Source[Index];
                            }

                            if (Taken || Count == 0)
                                continue;

                            if (!BlitBlockToDcPixels(Instance, Hdc, Column - Count - Transform.OriginX, Row - Transform.OriginY, Count, 1, Rented.AsSpan(0, Count), null, false,
                                    Count, 1, Rop, Blend, Stored, out _))
                                return false;

                            Count = 0;
                        }
                    }
                }

                return true;
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }

            static int SampleAt(double Share, int Length) => (int)Math.Clamp(Math.Floor(Share * Length), 0, Length - 1);
        }

        // With Owned set, Source is its pixels. Taken says the window's queue has them.
        private static bool BlitBlockToDcPixels(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height,
            ReadOnlySpan<uint> Source, uint[] Owned, bool Pooled, int SourceWidth, int SourceHeight, uint Rop, uint? Blend, bool Stored, out bool Taken)
        {
            Taken = false;
            if (Width <= 0 || Height <= 0 || SourceWidth <= 0 || SourceHeight <= 0
                || !GetState(Instance).DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc))
                return false;

            int Count = SourceWidth * SourceHeight;
            if (Source.Length < Count)
                return false;

            Win32kPenBrush Brush = ResolveDcPenBrush(Instance, Hdc, Instance.WinHelper.ReadDcSelectedBrush(Hdc), false);
            if (DrawsNothing(Brush, Rop))
                return true;

            if (Brush.Pattern != null && RopUsesPattern(Rop))
                return BlitWithPattern(Instance, Dc, X, Y, Width, Height, Source, SourceWidth, SourceHeight, Rop, Brush, Stored);

            return BlitPixelsToDc(Instance, Dc, X, Y, Width, Height, Source, Owned, Pooled, SourceWidth, SourceHeight, Rop, Blend, Stored,
                HostColor.FromColorRef(Brush.ColorRef), out Taken);
        }

        private static bool BlitPixelsToDc(BinaryEmulator Instance, Win32kDeviceContext Dc, int X, int Y, int Width, int Height, ReadOnlySpan<uint> Source, uint[] Owned,
            bool Pooled, int SourceWidth, int SourceHeight, uint Rop, uint? Blend, bool Stored, uint PatternPixel, out bool Taken)
        {
            Taken = false;
            int Count = SourceWidth * SourceHeight;
            if (TryGetDcBitmap(Instance, Dc, out Win32kBitmap Target) && CanBlitBitmap(Target))
            {
                DcTransform Transform = GetDcTransform(Instance, Dc, out _);
                TryGetDcClip(Instance, Dc, out GdiClipRect[] Clip);
                return TryBlitBlockIntoBitmap(Instance, Target, X + Transform.OriginX, Y + Transform.OriginY, Width, Height, Source, SourceWidth, SourceHeight,
                    Rop, PatternPixel, Clip, Blend, Stored);
            }

            ulong Hwnd = Dc.Hwnd;
            if (Hwnd == 0)
                return false;

            // The host composites a blend onto what the window shows.
            uint? WindowBlend = Blend is uint Function && !IsOpaqueBlend(Function, Source.Slice(0, Count)) ? Function : null;

            Owned ??= CopyPixelsForGuiThread(Source, Count, out Pooled);

            // A window has no readable surface, so only a rop that ignores the destination can be resolved.
            if (WindowBlend == null && Rop != SrcCopyRop && !RopUsesDestination(Rop))
            {
                System.Span<uint> Pixels = Owned.AsSpan(0, Count);
                BlitRows.ApplyRopOverBlack((Rop >> 16) & 0xFF, PatternPixel, Pixels, Pixels);
                Rop = SrcCopyRop;
            }
            else if (WindowBlend == null && Rop != SrcCopyRop && TryResolveMaskRop(Rop, PatternPixel, Owned.AsSpan(0, Count)))
            {
                Rop = SrcCopyRop;
                WindowBlend = PremultipliedSourceOver;
            }

            Taken = true;
            Instance.WinHelper.EnqueueGdiBlit(Hwnd, Dc.Handle, X, Y, X + Width, Y + Height, Owned, Pooled, SourceWidth, SourceHeight, Rop, WindowBlend);
            return true;
        }

        internal const uint PremultipliedSourceOver = 0x01FF0000;

        // A rop that leaves each pixel either independent of the destination or equal to it is a mask.
        // The pixels become opaque or fully transparent, so the window blend gives the exact result.
        private static bool TryResolveMaskRop(uint Rop, uint PatternPixel, Span<uint> Pixels) =>
            BlitRows.TryResolveMask((Rop >> 16) & 0xFF, PatternPixel, Pixels);

        // The GUI thread drains the queue later, so it gets pixels of its own.
        private static uint[] CopyPixelsForGuiThread(ReadOnlySpan<uint> Source, int Count, out bool Pooled)
        {
            uint[] Pixels = RentGuiPixels(Count, out Pooled);
            Source.Slice(0, Count).CopyTo(Pixels);
            return Pixels;
        }

        // The GUI thread keeps the pixels until it draws them, so a large block is not pooled.
        internal static uint[] RentGuiPixels(int Count, out bool Pooled)
        {
            Pooled = (ulong)Count * 4 <= MemoryBudget.PooledIoBytes;
            return Pooled ? ArrayPool<uint>.Shared.Rent(Count) : new uint[Count];
        }

        internal static bool BlitBlockToWindow(BinaryEmulator Instance, ulong Hwnd, int X, int Y, int Width, int Height,
            ReadOnlySpan<uint> Source, int SourceWidth, int SourceHeight, uint Rop)
        {
            if (Hwnd == 0 || Width <= 0 || Height <= 0 || SourceWidth <= 0 || SourceHeight <= 0)
                return false;

            if (Source.Length < SourceWidth * SourceHeight)
                return false;

            int Count = SourceWidth * SourceHeight;
            uint[] Owned = CopyPixelsForGuiThread(Source, Count, out bool Pooled);
            Instance.WinHelper.EnqueueGdiBlit(Hwnd, 0, X, Y, X + Width, Y + Height, Owned, Pooled, SourceWidth, SourceHeight, Rop);
            return true;
        }

        internal static bool IsDcReadable(BinaryEmulator Instance, ulong Hdc)
            => TryGetDcBitmap(Instance, Hdc, out Win32kBitmap Source) && CanBlitBitmap(Source) && Instance.IsRegionMapped(Source.BitsAddress, Source.BitsSize);

        internal static NTSTATUS FinishHiddenBlit(BinaryEmulator Instance, ulong SourceDc, uint Rop)
        {
            if (RopUsesSource(Rop) && !IsDcReadable(Instance, SourceDc))
                return FailGdiCall(Instance, ERROR_INVALID_HANDLE);

            SetLastGdiError(Instance, ERROR_SUCCESS);
            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static bool TryReadDcBlock(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, Span<uint> Destination)
        {
            if (!TryGetDcBitmap(Instance, Hdc, out Win32kBitmap Source))
                return false;

            Instance.WinHelper.ReadDcOrigin(Hdc, out int OffsetX, out int OffsetY);
            return TryReadBitmapBlock(Instance, Source, X + OffsetX, Y + OffsetY, Width, Height, Destination);
        }

        // NT: NtGdiGetPixel. CLR_INVALID for a point outside the surface or the clip. A window surface is not read back here.
        internal static uint GetDcPixel(BinaryEmulator Instance, ulong Hdc, int X, int Y)
        {
            if (!TryGetDcBitmap(Instance, Hdc, out Win32kBitmap Source))
                return ColorInvalid;

            (int DeviceX, int DeviceY) = GetDcTransform(Instance, Hdc).ToDevice(X, Y);
            if ((uint)DeviceX >= (uint)Source.Width || (uint)DeviceY >= (uint)Source.Height)
                return ColorInvalid;

            if (TryGetDcClip(Instance, Hdc, out GdiClipRect[] Clip) && Clip != null)
            {
                bool Inside = false;
                foreach (GdiClipRect Rect in Clip)
                {
                    if (DeviceX >= Rect.Left && DeviceX < Rect.Right && DeviceY >= Rect.Top && DeviceY < Rect.Bottom)
                    {
                        Inside = true;
                        break;
                    }
                }

                if (!Inside)
                    return ColorInvalid;
            }

            Span<uint> Pixel = stackalloc uint[1];
            if (!TryReadBitmapBlock(Instance, Source, DeviceX, DeviceY, 1, 1, Pixel))
                return ColorInvalid;

            return HostColor.FromColorRef(Pixel[0]) & 0x00FFFFFF;
        }

        private const uint ColorInvalid = 0xFFFFFFFF;

        internal static bool TryGetBitmap(BinaryEmulator Instance, ulong Handle, out Win32kBitmap Bitmap)
        {
            if (Handle != 0)
                return GetState(Instance).Bitmaps.TryGetValue(Handle, out Bitmap);

            Bitmap = default;
            return false;
        }

        private static bool RemoveBitmap(BinaryEmulator Instance, ulong Handle)
        {
            Win32kState State = GetState(Instance);
            if (!State.Bitmaps.Remove(Handle, out Win32kBitmap Bitmap))
                return false;

            if (Bitmap.ViewBase != 0)
                Instance.WinHelper.UnmapViewOfSection(Bitmap.ViewBase);
            else if (!Bitmap.CallerOwnsBits)
                Instance.UnmapMemoryRegion(Bitmap.BitsAddress);

            return true;
        }

        internal const int TextMetricWSize = 60;

        // NT: TMW_INTERNAL is a TEXTMETRICW and a TMDIFF, whose last DWORD holds the characters of AnsiCharsOf.
        internal const int TextMetricInternalSize = 68;

        private const byte TmpfTrueType = 0x04;

        internal static TextMetricsData DefaultTextMetrics => new TextMetricsData
        {
            Height = 16,
            Ascent = 12,
            Descent = 4,
            AveCharWidth = 8,
            MaxCharWidth = 16,
            Weight = 400,
            DigitizedAspectX = 96,
            DigitizedAspectY = 96,
            FirstChar = 0x20,
            LastChar = 0xFF,
            DefaultChar = 0x20,
            BreakChar = 0x20,
            PitchAndFamily = 0x01,
        };

        // NT: the font driver gives the ANSI first, last, default and break characters. This rule matches it for
        // TrueType fonts of a text charset, and differs for symbol fonts on the last character.
        internal static uint AnsiCharsOf(in TextMetricsData Metrics)
        {
            byte Default = (byte)Math.Min(Metrics.DefaultChar, (ushort)0xFF);
            byte First = (Metrics.PitchAndFamily & TmpfTrueType) != 0 ? (byte)(Default - 1) : (byte)Math.Min(Metrics.FirstChar, (ushort)0xFF);
            byte Last = (byte)Math.Min(Metrics.LastChar, (ushort)0xFF);
            byte Break = (byte)Math.Min(Metrics.BreakChar, (ushort)0xFF);
            return First | (uint)Last << 8 | (uint)Default << 16 | (uint)Break << 24;
        }

        internal static void WriteTextMetricsW(Span<byte> Buffer, in TextMetricsData Metrics)
        {
            Buffer.Slice(0, TextMetricWSize).Clear();
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x00, 4), Metrics.Height);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x04, 4), Metrics.Ascent);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x08, 4), Metrics.Descent);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x0C, 4), Metrics.InternalLeading);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x10, 4), Metrics.ExternalLeading);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x14, 4), Metrics.AveCharWidth);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x18, 4), Metrics.MaxCharWidth);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x1C, 4), Metrics.Weight);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x20, 4), Metrics.Overhang);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x24, 4), Metrics.DigitizedAspectX);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x28, 4), Metrics.DigitizedAspectY);
            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x2C, 2), Metrics.FirstChar);
            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x2E, 2), Metrics.LastChar);
            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x30, 2), Metrics.DefaultChar);
            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x32, 2), Metrics.BreakChar);
            Buffer[0x34] = Metrics.Italic;
            Buffer[0x35] = Metrics.Underlined;
            Buffer[0x36] = Metrics.StruckOut;
            Buffer[0x37] = Metrics.PitchAndFamily;
            Buffer[0x38] = Metrics.CharSet;
        }

        internal static bool PostMessage(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam)
        {
            return PostMessage(Instance, GetState(Instance), Hwnd, Message, WParam, LParam);
        }

        private readonly struct Win32kSentNotification
        {
            public readonly Win32kMessage Message;
            public readonly uint Sender;
            public readonly int Depth;
            public readonly WinSentMessageReply Reply;

            // wParam names the window that the step is for.
            public readonly WinHookedStepKind Step;

            public Win32kSentNotification(in Win32kMessage Message, uint Sender, int Depth, WinSentMessageReply Reply, WinHookedStepKind Step)
            {
                this.Step = Step;
                this.Message = Message;
                this.Sender = Sender;
                this.Depth = Depth;
                this.Reply = Reply;
            }
        }

        // NT posts an event message (PostEventMessageEx), which the owner thread handles when it reads its queue.
        internal static void PostEventNotification(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam)
        {
            PostNotification(Instance, Hwnd, Message, WParam, LParam, WithoutSender: true);
        }

        // NT sends these. One overtaken by the activation or focus state is dropped.
        internal static void PostNotification(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam, bool WithoutSender)
        {
            if (Instance.WinHelper.GetWindow(Hwnd) == null)
                return;

            AddNotification(Instance, GetState(Instance), Hwnd, Message, WParam, LParam, WithoutSender);
            Instance.WakeSignal.Bump();
        }

        // NT: bSyncOnly of MessageTable, as first and last message of each run.
        private static ReadOnlySpan<ushort> SyncOnlyMessages =>
        [
            0x1, 0x1, 0xC, 0xE, 0x14, 0x14, 0x1A, 0x1B, 0x24, 0x24, 0x27, 0x27, 0x2B, 0x2D, 0x31, 0x31, 0x38, 0x39, 0x3C, 0x3C, 0x46, 0x47, 0x49, 0x4A,
            0x53, 0x53, 0x59, 0x5A, 0x70, 0x70, 0x7C, 0x7D, 0x81, 0x81, 0x83, 0x83, 0x85, 0x85, 0x87, 0x87, 0x8B, 0x8C, 0x90, 0x95, 0xB0, 0xB0,
            0xB2, 0xB4, 0xC2, 0xC2, 0xC4, 0xC4, 0xCB, 0xCB, 0xE3, 0xE3, 0xE9, 0xEB, 0x108, 0x108, 0x10A, 0x10A, 0x110, 0x110, 0x11A, 0x11A,
            0x11C, 0x11C, 0x124, 0x124, 0x132, 0x138, 0x140, 0x140, 0x143, 0x143, 0x148, 0x14A, 0x14C, 0x14D, 0x152, 0x152, 0x158, 0x158,
            0x164, 0x164, 0x180, 0x181, 0x189, 0x18A, 0x18C, 0x18C, 0x18F, 0x18F, 0x191, 0x192, 0x196, 0x196, 0x198, 0x198, 0x1A2, 0x1A2,
            0x1AA, 0x1AD, 0x1B2, 0x1B2, 0x1EB, 0x1EB, 0x210, 0x210, 0x213, 0x214, 0x216, 0x216, 0x220, 0x220, 0x229, 0x22B, 0x22D, 0x22F,
            0x24D, 0x24D, 0x281, 0x281, 0x283, 0x283, 0x288, 0x288, 0x2E0, 0x2E6, 0x2FA, 0x2FA, 0x309, 0x309, 0x30B, 0x30C, 0x314, 0x314,
            0x32C, 0x32C, 0x33F, 0x33F, 0x341, 0x341, 0x344, 0x344,
        ];

        private const uint FirstUserMessage = 0x0400;

        // NT: TESTSYNCONLYMESSAGE. Such a message has a pointer that is good only while its sender waits.
        internal static bool IsSyncOnly(uint Message, ulong WParam)
        {
            if (Message >= FirstUserMessage)
                return false;

            if (Message is WM_POWERBROADCAST or WM_DEVICECHANGE)
                return (WParam & 0x8000) != 0;

            return IsInRuns(SyncOnlyMessages, Message);
        }

        // NT: the messages of MessageTable that are only sent and go through SfnDWORD or SfnEMPTY, as first and last message of each run.
        private static ReadOnlySpan<ushort> SyncOnlyValueMessages =>
        [
            0x14, 0x14, 0x27, 0x27, 0x31, 0x31, 0x3C, 0x3C, 0x59, 0x59, 0x70, 0x70, 0x85, 0x85, 0x8C, 0x8C, 0x90, 0x90, 0x108, 0x108, 0x10A, 0x10A,
            0x110, 0x110, 0x132, 0x138, 0x1B2, 0x1B2, 0x210, 0x210, 0x281, 0x281, 0x288, 0x288, 0x2E1, 0x2E3, 0x2E5, 0x2E6, 0x2FA, 0x2FA, 0x314, 0x314,
            0x32C, 0x32C,
        ];

        // NT: the messages of SfnOPTOUTLPDWORDOPTOUTLPDWORD and SfnOUTDWORDINDWORD.
        private static bool HasPointerInWParam(uint Message) => Message is 0xB0 or 0xE3 or 0x140 or 0x1EB or 0x229;

        internal static bool NamesMemory(uint Message, ulong WParam, ulong LParam)
            => (LParam != 0 || (WParam != 0 && HasPointerInWParam(Message))) && IsSyncOnly(Message, WParam) && !IsInRuns(SyncOnlyValueMessages, Message);

        private static bool IsInRuns(ReadOnlySpan<ushort> Runs, uint Message)
        {
            int Index = Runs.BinarySearch((ushort)Message);
            return Index >= 0 || (~Index & 1) != 0;
        }

        internal static NTSTATUS PostSend(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam, bool WithoutSender)
        {
            PostNotification(Instance, Hwnd, Message, WParam, LParam, WithoutSender);
            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT sends broadcast notifications to hidden top-level windows too.
        internal static void BroadcastNotification(BinaryEmulator Instance, uint Message, ulong WParam, ulong LParam, bool WithoutSender)
        {
            WinSysHelper Helper = Instance.WinHelper;
            List<ulong> TopLevel = Helper.TopLevelWindows;
            if (TopLevel.Count == 0)
                return;

            Win32kState State = GetState(Instance);
            for (int i = TopLevel.Count - 1; i >= 0; i--)
            {
                if (Helper.GetWindow(TopLevel[i]) != null)
                    AddNotification(Instance, State, TopLevel[i], Message, WParam, LParam, WithoutSender);
            }

            Instance.WakeSignal.Bump();
        }

        // No thread of this process has this ID, so the procedure sees a send of another thread.
        private const uint ForeignSender = uint.MaxValue;

        internal static void PostForeignNotification(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam)
        {
            AddNotification(Instance, GetState(Instance), Hwnd, Message, WParam, LParam, WithoutSender: false, From: ForeignSender);
            Instance.WakeSignal.Bump();
        }

        private static void AddNotification(BinaryEmulator Instance, Win32kState State, ulong Hwnd, uint Message, ulong WParam, ulong LParam, bool WithoutSender,
            WinSentMessageReply Reply = null, WinHookedStepKind Step = WinHookedStepKind.None, uint? From = null)
        {
            Win32kMessage Notification = new Win32kMessage(Hwnd, Message, WParam, LParam, Instance.WinHelper.KuserSharedData.CurrentTickCount, State.CursorScreenX, State.CursorScreenY, 0, true);

            EmulatedThread Thread = Instance.CurrentThread;
            uint Sender = WithoutSender ? 0 : From ?? Thread?.ThreadId ?? 0;
            QueueSent(State, new Win32kSentNotification(Notification, Sender, GetCallbackDepth(Thread), Reply, Step));
        }

        private static void QueueSent(Win32kState State, in Win32kSentNotification Sent)
        {
            State.SentNotifications.Add(Sent);
            State.LastSent = State.MessageQueue.NoteArrival();
        }

        internal static NTSTATUS SendToOtherThread(BinaryEmulator Instance, WinWindow Target, uint Message, ulong WParam, ulong LParam, bool Ansi, ulong TimeoutParameters,
            SessionWindow? Foreign = null, in SentBlock Block = default)
        {
            if (!IsSendRerun(Instance))
            {
                uint Flags = 0, Timeout = 0;
                if (TimeoutParameters != 0
                    && (!Instance.WinHelper.TryReadUInt32(TimeoutParameters, out Flags) || !Instance.WinHelper.TryReadUInt32(TimeoutParameters + 4, out Timeout)))
                    return FailWithError(Instance, ERROR_NOACCESS);

                WinSentMessageReply Started = AddSend(Instance, Target.Hwnd, Message, Ansi, Flags, Timeout);
                Started.TimeoutParameters = TimeoutParameters;
                if (Foreign is SessionWindow Place)
                    RemoteWindowSend.StartFromGuest(Instance, Place, Message, WParam, LParam, Block, Ansi, Started);
                else
                    QueueSend(Instance, Target.Hwnd, Message, WParam, LParam, Started);
            }

            SendProgress Progress = TakeSend(Instance, out WinSentMessageReply Send, out NTSTATUS Status);
            if (Progress == SendProgress.Running)
                return Status;

            if (Send.TimeoutParameters != 0)
            {
                bool Failed = Send.ReceiverDied && (Send.Flags & SMTO_ERRORONEXIT) != 0;
                if (Failed)
                    Instance.SetLastWinError(ERROR_INVALID_WINDOW_HANDLE);

                WriteTimedSendResult(Instance, Send.TimeoutParameters, Progress == SendProgress.Returned && !Failed && !Send.Refused, Send.Result);
            }

            Instance.SetRawSyscallReturn(Send.Result);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static WinSentMessageReply AddSend(BinaryEmulator Instance, ulong Hwnd, uint Message, bool Ansi, uint Flags, uint Timeout)
        {
            EmulatedThread Thread = Instance.CurrentThread;
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            WinSentMessageReply Send = new WinSentMessageReply(Thread, GetCallbackDepth(Thread), Hwnd, Message, Ansi) { Flags = Flags, Timeout = Timeout };
            if (Timeout != 0)
                Send.Deadline = Instance.EmulatedTickCount64 + Timeout;

            (State.PendingSends ??= new List<WinSentMessageReply>()).Add(Send);
            return Send;
        }

        internal static NTSTATUS SendToOtherProcess(BinaryEmulator Instance, WinWindow Target, uint Message, ulong WParam, ulong LParam, bool Ansi, bool AwaitsReply,
            ulong TimeoutParameters, ulong Callback, ulong Data)
        {
            if (!SessionWindow.TryResolve(Instance, Target.Hwnd, out SessionWindow Place))
                return FailWithError(Instance, ERROR_INVALID_WINDOW_HANDLE);

            if (!SentBlock.TryTake(Instance, Target, Message, ref WParam, LParam, Ansi, out SentBlock Block))
            {
                if (TimeoutParameters != 0)
                    WriteTimedSendResult(Instance, TimeoutParameters, false, 0);

                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (AwaitsReply)
                return SendToOtherThread(Instance, Target, Message, WParam, LParam, Ansi, TimeoutParameters, Place, Block);

            WinCallbackSend Answered = Callback == 0 ? null : new WinCallbackSend(Instance.CurrentThread, Target.Hwnd, Message, Ansi, Callback, Data);
            if (!RemoteWindowSend.StartFromGuest(Instance, Place, Message, WParam, LParam, Block, Ansi, Answered) && Answered == null)
                return FailWithError(Instance, ERROR_NOT_ENOUGH_MEMORY);

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS SendWithCallback(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam, bool Ansi, ulong Callback, ulong Data)
        {
            QueueSend(Instance, Hwnd, Message, WParam, LParam, new WinCallbackSend(Instance.CurrentThread, Hwnd, Message, Ansi, Callback, Data));
            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static void QueueSendCallback(BinaryEmulator Instance, WinCallbackSend Send)
        {
            Win32kMessage Notification = new Win32kMessage(Send.Hwnd, Send.Message, 0, 0, Instance.WinHelper.KuserSharedData.CurrentTickCount, 0, 0, 0, true);
            QueueSent(GetState(Instance), new Win32kSentNotification(Notification, 0, 0, Send, WinHookedStepKind.None));
            Instance.WakeSignal.Bump();
        }

        private static bool IsForThread(BinaryEmulator Instance, in Win32kSentNotification Notification, uint ThreadId)
            => Notification.Reply is WinCallbackSend { Replied: true } Answered ? Answered.Sender.ThreadId == ThreadId : OwnedByThread(Instance, Notification.Message.Hwnd, ThreadId);

        internal static void QueueSend(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam, WinSentMessageReply Send)
        {
            AddNotification(Instance, GetState(Instance), Hwnd, Message, WParam, LParam, WithoutSender: Send.Sender == null, Send);
            Instance.WakeSignal.Bump();
        }

        /// <summary>
        /// Starts a send that win32k makes in the middle of a syscall, to a window of any thread of the session (NT:
        /// xxxSendMessageTimeout). The syscall calls <see cref="TakeSend"/> next, and first of all in each run after that
        /// (<see cref="IsSendRerun"/>).
        /// </summary>
        /// <param name="Timeout">In milliseconds, or 0 to wait until the send ends.</param>
        /// <param name="Context">Comes back on the record that <see cref="TakeSend"/> gives.</param>
        internal static void StartSend(BinaryEmulator Instance, in SessionWindow Target, uint Message, in WindowMessageParameters Parameters,
            uint Timeout, object Context = null)
        {
            WinSentMessageReply Send = AddSend(Instance, Target.Hwnd, Message, false, 0, Timeout);
            Send.Context = Context;
            if (!Target.IsOwn)
            {
                RemoteWindowSend.Start(Instance, Target, Message, Parameters, Send);
                return;
            }

            WinWindow Window = Instance.WinHelper.GetWindow(Target.Hwnd);
            if (Window == null)
            {
                Send.EndDelivery(Instance, 0);
            }
            else if (!IsOwnedByCurrentThread(Instance, Window))
            {
                QueueSend(Instance, Window.Hwnd, Message, Parameters.WParam, Parameters.LParam, Send);
            }
            else if (!InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, Message, Parameters.WParam, Parameters.LParam,
                SyscallRetryRip: Instance.WinHelper.GetSyscallRip(), ReceivedSend: Send))
            {
                Send.EndDelivery(Instance, 0);
            }
        }

        private const int MaxSentStructSize = 0x100;

        internal static void StartDataSend(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, byte[] Data)
        {
            WinSentMessageReply Send = AddSend(Instance, Window.Hwnd, Message, false, 0, 0);
            Send.Data = Data;
            if (!IsOwnedByCurrentThread(Instance, Window))
                QueueSend(Instance, Window.Hwnd, Message, WParam, 0, Send);
            else if (!InvokeWindowProcWithData(Instance, Window, Message, WParam, Send, WindowProcCaller.Send, Instance.WinHelper.GetSyscallRip(), null))
                Send.EndDelivery(Instance, 0);
        }

        // The structure lies above the arguments of the callback.
        private static bool InvokeWindowProcWithData(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, WinSentMessageReply Send,
            WindowProcCaller Caller, ulong SyscallRetryRip, ulong? DeferredSyscallResult)
        {
            if (Send.Data.Length > MaxSentStructSize
                || !TryBeginWindowProcCallback(Instance, Window.WndProc, out ulong Callback, out ulong ArgumentBuffer))
            {
                return false;
            }

            ulong Address = ArgumentBuffer + WindowProcArgumentHeaderSize;
            WindowProcEntry Entry = new WindowProcEntry(Callback, ArgumentBuffer, Window.Hwnd, Window, Window.WndProc, Message, WParam, Address, TextKind.None, false);
            if (!Instance.WriteMemory(Address, Send.Data)
                || !EnterWindowProc(Instance, Entry, Caller, null, new WindowHookFrame(ArgumentBuffer, SyscallRetryRip, DeferredSyscallResult, Send)))
            {
                return false;
            }

            Send.DataAddress = Address;
            return true;
        }

        internal enum SendProgress
        {
            // The syscall returns the status at once and runs again.
            Running,

            Returned,
            TimedOut,
        }

        // While it waits, the sender runs sends addressed to itself, as NT does (xxxInterSendMsgEx).
        // The syscall runs again after each one, and once more to take the result.
        internal static SendProgress TakeSend(BinaryEmulator Instance, out WinSentMessageReply Send, out NTSTATUS Status)
        {
            EmulatedThread Thread = Instance.CurrentThread;
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            Send = State.InnermostSend;
            Status = NTSTATUS.STATUS_SUCCESS;

            // The procedure runs on this thread now.
            if (Send.Depth != GetCallbackDepth(Thread))
                return SendProgress.Running;

            if (Send.Replied)
            {
                State.PendingSends.RemoveAt(State.PendingSends.Count - 1);
                return SendProgress.Returned;
            }

            if (BinaryEmulator.IsDeadlineExpired(Send.Deadline, Instance.EmulatedTickCount64))
            {
                Instance.SetLastWinError(ERROR_TIMEOUT);
                if ((Send.Flags & SMTO_NOTIMEOUTIFNOTHUNG) == 0)
                {
                    AbandonSend(Instance, State, Send);
                    return SendProgress.TimedOut;
                }

                Send.Deadline = Instance.EmulatedTickCount64 + Send.Timeout;
            }

            ulong SyscallRip = Instance.WinHelper.GetSyscallRip();
            if ((Send.Flags & SMTO_BLOCK) == 0 && (ReceiveNotification(Instance, SyscallRip) || TryDeliverWindowPosChanged(Instance, 0, SyscallRip)))
                return SendProgress.Running;

            State.RetrySyscallNumber = Instance.WinHelper.ReadSyscallNumber();
            Status = Instance.WinHelper.ParkUntil(Thread, Send.Deadline, false, WindowsWaitKind.SendReply);
            return SendProgress.Running;
        }

        // NT: a message no thread has received by the time limit is never delivered.
        private static void AbandonSend(BinaryEmulator Instance, WindowsThreadState Sender, WinSentMessageReply Send)
        {
            Sender.PendingSends.RemoveAt(Sender.PendingSends.Count - 1);

            // Another process runs a message it has whatever this one does, and it reads nothing from the sender's stack.
            if (RemoteWindowSend.TryForget(Send))
                return;

            List<Win32kSentNotification> Pending = GetState(Instance).SentNotifications;
            for (int i = 0; i < Pending.Count; i++)
            {
                if (Pending[i].Reply == Send)
                {
                    Pending.RemoveAt(i);
                    return;
                }
            }

            Send.Abandoned = true;
            Sender.PendingSends.Insert(0, Send);
        }

        // SNDMSGTIMEOUT holds the flags and the time limit, then what the call returns and what the procedure returned.
        internal static void WriteTimedSendResult(BinaryEmulator Instance, ulong Parameters, bool Completed, ulong Result)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (Helper.WritePointer(Parameters + 8 + (ulong)Helper.PointerSize, Result))
                Helper.WritePointer(Parameters + 8, Completed ? 1UL : 0UL);
        }

        internal static bool IsSendRerun(BinaryEmulator Instance)
        {
            EmulatedThread Thread = Instance.CurrentThread;
            return WinEmulatedThread.TryGetState(Thread)?.InnermostSend is { } Send && Send.Depth == GetCallbackDepth(Thread);
        }

        internal static bool IsSendReplyReady(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State)
        {
            WinSentMessageReply Send = State.InnermostSend;
            return Send == null || Send.Replied || ((Send.Flags & SMTO_BLOCK) == 0 && HasSentMessageFor(Instance, Thread.ThreadId));
        }

        // NT ends a send that no thread has received with 0 when its window is destroyed.
        internal static void ClearSendMessages(BinaryEmulator Instance, ulong Hwnd)
        {
            List<Win32kSentNotification> Pending = GetState(Instance).SentNotifications;
            for (int i = Pending.Count - 1; i >= 0; i--)
            {
                if (Pending[i].Message.Hwnd != Hwnd)
                    continue;

                WinSentMessageReply Reply = Pending[i].Reply;
                if (Reply is WinCallbackSend { Replied: true })
                    continue;

                Pending.RemoveAt(i);
                Reply?.EndDelivery(Instance, 0);
            }

            // One with a callback ends here even while its procedure runs, and its answer is lost.
            foreach (WinUserCallbackFrame Frame in WinEmulatedThread.TryGetState(Instance.CurrentThread)?.UserCallbackFrames ?? [])
            {
                if (Frame.ReceivedSend is WinCallbackSend Send && Send.Hwnd == Hwnd)
                    Send.EndDelivery(Instance, 0);
            }
        }

        internal static void DropSendsTo(BinaryEmulator Instance, uint ThreadId)
        {
            List<Win32kSentNotification> Pending = GetState(Instance).SentNotifications;
            for (int i = Pending.Count - 1; i >= 0; i--)
            {
                WinSentMessageReply Reply = Pending[i].Reply;
                if (Reply == null || Reply is WinCallbackSend { Replied: true } || !OwnedByThread(Instance, Pending[i].Message.Hwnd, ThreadId))
                    continue;

                Pending.RemoveAt(i);
                Reply.EndDelivery(Instance, 0, ReceiverDied: true);
            }
        }

        // NT never runs a send whose sender died before a thread received it (SenderDied).
        internal static void DropSendsFrom(BinaryEmulator Instance, EmulatedThread Thread)
        {
            List<Win32kSentNotification> Pending = GetState(Instance).SentNotifications;
            for (int i = Pending.Count - 1; i >= 0; i--)
            {
                WinSentMessageReply Reply = Pending[i].Reply;
                if (Reply == null || Reply.Sender != Thread)
                    continue;

                Pending.RemoveAt(i);
                if (Reply is not WinCallbackSend)
                    Reply.EndDelivery(Instance, 0);
            }

            RemoteWindowSend.EndFrom(Instance, Thread);
        }

        private static void QueueNotificationMessage(Win32kState State, in Win32kMessage Notification)
        {
            QueueMessage(State, Notification);
            State.QueuedNotifications++;
        }

        private static int GetCallbackDepth(EmulatedThread Thread)
        {
            return WinEmulatedThread.TryGetState(Thread)?.UserCallbackFrames.Count ?? 0;
        }

        // True while a procedure runs. The syscall returns Result after the last one.
        internal static bool SendNotifications(BinaryEmulator Instance, ulong Result)
        {
            Win32kState State = GetState(Instance);
            while (TryTakeNotification(Instance, State, false, out Win32kSentNotification Notification))
            {
                if (InvokeNotification(Instance, State, Notification, 0, Result))
                    return true;
            }

            return false;
        }

        internal static void ReturnAfterNotifications(BinaryEmulator Instance, ulong Result)
        {
            if (!SendNotifications(Instance, Result))
                Instance.SetRawSyscallReturn(Result);
        }

        private const long HungThreadMilliseconds = 5000;

        // NT: IsThreadHung. A thread that waits for messages is not hung.
        internal static bool IsHungWindow(BinaryEmulator Instance, WinWindow Window)
        {
            if (!Instance.TryGetThread(Window.OwnerThreadId, out EmulatedThread Owner) || WinEmulatedThread.TryGetState(Owner) is not { } State)
                return false;

            return !State.TakesQueuePort && Instance.EmulatedTickCount64 - State.LastQueueRead > HungThreadMilliseconds;
        }

        // NT: xxxReceiveMessages.
        internal static bool ReceiveNotification(BinaryEmulator Instance, ulong SyscallRip, bool Reading = true)
        {
            Win32kState State = GetState(Instance);
            while (TryTakeNotification(Instance, State, Reading, out Win32kSentNotification Notification))
            {
                if (InvokeNotification(Instance, State, Notification, SyscallRip, null))
                    return true;
            }

            return false;
        }

        // A nested procedure never runs an outer send. Other sends wait for the owner to read its queue.
        private static bool TryTakeNotification(BinaryEmulator Instance, Win32kState State, bool Reading, out Win32kSentNotification Notification)
        {
            List<Win32kSentNotification> Pending = State.SentNotifications;
            EmulatedThread Thread = Instance.CurrentThread;
            uint ThreadId = Thread?.ThreadId ?? 0;
            int Depth = GetCallbackDepth(Thread);
            int Last = -1;

            for (int i = 0; i < Pending.Count;)
            {
                Win32kSentNotification Candidate = Pending[i];
                if (!IsDeliverable(Instance, Candidate))
                {
                    Pending.RemoveAt(i);
                    Candidate.Reply?.EndDelivery(Instance, 0);
                    continue;
                }

                bool Eligible = IsOwnSend(Candidate, ThreadId) ? Candidate.Depth >= Depth : Reading;
                if (Eligible && IsForThread(Instance, Candidate, ThreadId))
                {
                    // The top-level window gets the messages of its activation before the focus goes on to its child.
                    if (Candidate.Step != WinHookedStepKind.GiveFocus)
                    {
                        Pending.RemoveAt(i);
                        Notification = Candidate;
                        return true;
                    }

                    if (Last < 0)
                        Last = i;
                }

                i++;
            }

            Notification = Last < 0 ? default : Pending[Last];
            if (Last >= 0)
                Pending.RemoveAt(Last);

            return Last >= 0;
        }

        // A send whose sender waits is never overtaken.
        private static bool IsDeliverable(BinaryEmulator Instance, in Win32kSentNotification Notification)
        {
            return Notification.Reply is WinCallbackSend { Replied: true } || Instance.WinHelper.GetWindow(Notification.Message.Hwnd) != null
                && (Notification.Reply != null || !IsOvertaken(Instance, Notification.Message));
        }

        private static bool IsOwnSend(in Win32kSentNotification Notification, uint ThreadId)
        {
            return Notification.Sender != 0 && Notification.Sender == ThreadId;
        }

        private static bool HasIncomingNotification(BinaryEmulator Instance, Win32kState State, uint ThreadId)
        {
            foreach (Win32kSentNotification Candidate in State.SentNotifications)
            {
                if (!IsOwnSend(Candidate, ThreadId) && IsForThread(Instance, Candidate, ThreadId)
                    && IsDeliverable(Instance, Candidate))
                {
                    return true;
                }
            }

            return false;
        }

        private static bool InvokeNotification(BinaryEmulator Instance, Win32kState State, in Win32kSentNotification Entry, ulong SyscallRetryRip, ulong? Result)
        {
            Win32kMessage Notification = Entry.Message;

            if (Entry.Step != WinHookedStepKind.None)
                return new WinHookedStep(Entry.Step, Notification.Hwnd, Notification.WParam).Begin(Instance, new WindowHookFrame(0, SyscallRetryRip, Result));

            if (Entry.Reply is WinCallbackSend { Replied: true } Answered)
                return InvokeWindowProc(Instance, Answered.Hwnd, Answered.Callback, Answered.Message, Answered.CallbackData, Answered.Result, SyscallRetryRip: SyscallRetryRip,
                    DeferredSyscallResult: Result, Sender: TextKind.None, Caller: WindowProcCaller.Dispatch);

            WinWindow Window = Instance.WinHelper.GetWindow(Notification.Hwnd);
            uint ThreadId = Instance.CurrentThread?.ThreadId ?? 0;
            bool FromOtherThread = Entry.Reply != null ? Entry.Reply.Sender?.ThreadId != ThreadId : Entry.Sender != 0 && Entry.Sender != ThreadId;
            WindowProcCaller Caller = FromOtherThread ? WindowProcCaller.SendOfOtherThread : WindowProcCaller.Send;
            if (Entry.Reply?.TryPrepare(Instance) == false)
            {
                Entry.Reply.EndDelivery(Instance, 0);
                return false;
            }

            if (Entry.Reply is { Data: not null })
            {
                if (InvokeWindowProcWithData(Instance, Window, Notification.Message, Notification.WParam, Entry.Reply, Caller, SyscallRetryRip, Result))
                    return true;

                Entry.Reply.EndDelivery(Instance, 0);
                return false;
            }

            if (InvokeWindowProc(Instance, Notification.Hwnd, Window.WndProc, Notification.Message, Notification.WParam, Notification.LParam,
                SyscallRetryRip: SyscallRetryRip, DeferredSyscallResult: Result, ReceivedSend: Entry.Reply, Caller: Caller,
                Sender: Entry.Reply is { Ansi: true } ? TextKind.Ansi : TextKind.Unicode))
            {
                return true;
            }

            if (Entry.Reply != null)
                Entry.Reply.EndDelivery(Instance, 0);
            else
                QueueNotificationMessage(State, Notification);
            return false;
        }

        private static void DropOvertakenNotifications(BinaryEmulator Instance, Win32kState State)
        {
            Win32kMessageQueue Queue = State.MessageQueue;
            int Remaining = 0;

            for (int Count = Queue.Count; Count > 0; Count--)
            {
                Win32kMessage Message = Queue.Dequeue();
                if (Message.Notification)
                {
                    if (IsOvertaken(Instance, Message))
                        continue;

                    Remaining++;
                }

                Queue.Enqueue(Message);
            }

            State.QueuedNotifications = Remaining;
        }

        private static bool IsOvertaken(BinaryEmulator Instance, in Win32kMessage Message)
        {
            WinSysHelper Helper = Instance.WinHelper;
            bool Active = Helper.ActiveWindow == Message.Hwnd;
            bool Foreground = Helper.GetForegroundWindow() != 0;

            return Message.Message switch
            {
                WM_ACTIVATE => ((Message.WParam & 0xFFFF) != WA_INACTIVE) != Active,
                WM_NCACTIVATE => (Message.WParam != 0) != (Active && Foreground),
                WM_SETFOCUS => Helper.FocusWindow != Message.Hwnd,
                WM_KILLFOCUS => Helper.FocusWindow == Message.Hwnd,
                WM_ACTIVATEAPP => (Message.WParam != 0) != (Foreground || Helper.ActiveWindow != 0),
                _ => false,
            };
        }

        // NT: TransformMessageBetweenCoordinateSpaces. A message that leaves the calling thread, or is posted, gets its point in the pixels
        // of the window. Messages that point to a structure are not converted.
        internal static void ConvertMessagePoint(BinaryEmulator Instance, WinWindow Window, uint Message, ref ulong LParam)
        {
            uint From = Win32kDpi.GetThreadContext(Instance);
            if (!CarriesPoint(Message, LParam) || Win32kDpi.HaveSamePixels(From, Window.DpiContext))
                return;

            int X = (short)(LParam & 0xFFFF);
            int Y = (short)((LParam >> 16) & 0xFFFF);
            Win32kDpi.ConvertPoint(ref X, ref Y, From, Window.DpiContext);
            LParam = unchecked((ulong)(int)HostEventQueue.MakeLParam(X, Y));
        }

        private static bool CarriesPoint(uint Message, ulong LParam) => Message switch
        {
            WM_MOVE or WM_CONTEXTMENU or WM_NCHITTEST => true,
            WM_SYSCOMMAND => (LParam >> 16 & 0xFFFF) != 0,
            MouseTrack.WM_MOUSEHOVER or MouseTrack.WM_NCMOUSEHOVER => true,
            _ => IsNonClientMouse(Message) || (Message >= WM_MOUSEMOVE && Message <= WM_MOUSEHWHEEL),
        };

        internal static bool PostThreadMessage(BinaryEmulator Instance, uint TargetThreadId, uint Message, ulong WParam, ulong LParam)
        {
            return PostMessage(Instance, GetState(Instance), 0, Message, WParam, LParam, TargetThreadId);
        }

        private static void PostInput(BinaryEmulator Instance, Win32kState State, ulong Hwnd, uint Message, ulong WParam, ulong LParam, in HostEventQueue.HostEvent Event,
            bool AsksHit)
        {
            if (Instance.WinHelper.GetWindow(Hwnd) == null || Instance.WinHelper.IsDesktopWindow(Hwnd))
                return;

            long Age = Math.Max(Environment.TickCount64 - Event.Tick, 0);
            uint Time = Event.Time != 0 ? Event.Time : unchecked(Instance.WinHelper.KuserSharedData.CurrentTickCount - (uint)Age);
            Win32kInputMerge Merge = Event.NeverMerges ? Win32kInputMerge.Never : Event.Injected ? Win32kInputMerge.Injected : Win32kInputMerge.Hardware;
            int Earlier = FindInputToMerge(Instance, State.MessageQueue, Hwnd, Message, Merge, ref WParam);
            Win32kMessage Input = new Win32kMessage(Hwnd, Message, WParam, LParam, Time, State.CursorScreenX, State.CursorScreenY,
                IsInput: true, AsksHit: AsksHit, Serial: ++State.LastInputSerial, Outside: Event.Outside, ExtraInfo: Event.ExtraInfo, Merge: Merge);

            if (Earlier >= 0 && Message != WM_MOUSEMOVE)
            {
                RemoveMessageAt(State, Earlier, Input);
            }
            else
            {
                if (Earlier >= 0)
                    RemoveMessageAt(State, Earlier);
                QueueMessage(State, Input);
            }

            State.HasOutsideInput |= Event.Outside;
            Instance.WakeSignal.Bump();
        }

        // NT holds one mouse move apart from the queue until it is read or a button comes (CMouseProcessor::PostPendingMouseMove), so
        // a newer move replaces it also behind keys and wheel turns. A wheel turn is added to the one right before it
        // (GetCoalesceableMouseMessage). Raw input counts for neither.
        internal static int FindInputToMerge(BinaryEmulator Instance, Win32kMessageQueue Queue, ulong Hwnd, uint Message, Win32kInputMerge Merge, ref ulong WParam)
        {
            bool Moves = Message == WM_MOUSEMOVE;
            if (Merge == Win32kInputMerge.Never || !Moves && !IsWheel(Message))
                return -1;

            int Left = Queue.InputCount;
            for (int i = Queue.Count - 1; i >= 0 && Left > 0; i--)
            {
                ref readonly Win32kMessage Queued = ref Queue[i];
                Left -= Queued.IsInputQueued ? 1 : 0;
                if (!Queued.IsInput || Queued.Hwnd != Hwnd && !SharesInputQueue(Instance, Queued.Hwnd, Hwnd))
                    continue;

                if (Queued.Message != Message || Queued.Merge != Merge)
                {
                    if (!Moves || IsQueuedPointerInput(Queued))
                        return -1;

                    continue;
                }

                if (Moves)
                    return i;

                short Delta = unchecked((short)((ushort)(Queued.WParam >> 16) + (ushort)(WParam >> 16)));
                if (Delta == short.MinValue)
                    return -1;

                WParam = (ulong)(ushort)Delta << 16 | (ushort)WParam;
                return i;
            }

            return -1;
        }

        private static bool SharesInputQueue(BinaryEmulator Instance, ulong Hwnd, ulong Other)
            => Instance.WinHelper.GetWindow(Hwnd) is { } Window && Instance.WinHelper.GetWindow(Other) is { } Second
                && SharesInputQueue(Instance, Window, Second.OwnerThreadId);

        // NT: gUserPostMessageLimit.
        internal const int PostLimit = 10000;

        internal static int CountPosted(BinaryEmulator Instance)
        {
            Win32kMessageQueue Queue = GetState(Instance).MessageQueue;
            return Queue.Count - Queue.InputCount;
        }

        internal static bool HoldsPostLimit(BinaryEmulator Instance, uint ThreadId)
        {
            if (CountPosted(Instance) < PostLimit)
                return false;

            int Held = 0;
            foreach (Win32kMessage Queued in GetState(Instance).MessageQueue)
            {
                if (!Queued.IsInputQueued && !Queued.Notification
                    && (Queued.TargetThreadId == ThreadId || (Queued.TargetThreadId == 0 && OwnedByThread(Instance, Queued.Hwnd, ThreadId))))
                    Held++;
            }

            return Held >= PostLimit;
        }

        private static bool PostMessage(BinaryEmulator Instance, Win32kState State, ulong Hwnd, uint Message, ulong WParam, ulong LParam, uint TargetThreadId = 0)
        {
            uint Time = Instance.WinHelper.KuserSharedData.CurrentTickCount;
            int X = State.CursorScreenX;
            int Y = State.CursorScreenY;

            if (Hwnd == HWND_BROADCAST)
            {
                foreach (ulong TargetHwnd in Instance.WinHelper.TopLevelWindows)
                {
                    if (Instance.WinHelper.GetWindow(TargetHwnd) == null)
                        continue;

                    QueueMessage(State, new Win32kMessage(TargetHwnd, Message, WParam, LParam, Time, X, Y));
                }

                Instance.WakeSignal.Bump();
                return true;
            }

            if (Instance.WinHelper.IsDesktopWindow(Hwnd) || Instance.WinHelper.IsTaskbarWindow(Hwnd))
                return true;

            if (Hwnd != 0 && Instance.WinHelper.GetWindow(Hwnd) == null)
                return false;

            // Outside a broadcast, a window holds at most one posted WM_PAINT.
            if (Message == WM_PAINT && IsQueued(State, Hwnd, WM_PAINT))
                return true;

            QueueMessage(State, new Win32kMessage(Hwnd, Message, WParam, LParam, Time, X, Y, TargetThreadId));
            Instance.WakeSignal.Bump();
            return true;
        }

        private static bool IsQueued(Win32kState State, ulong Hwnd, uint Message)
        {
            foreach (Win32kMessage Queued in State.MessageQueue)
            {
                if (Queued.Message == Message && Queued.Hwnd == Hwnd)
                    return true;
            }

            return false;
        }

        private static void QueueMessage(Win32kState State, in Win32kMessage Message)
        {
            State.MessageQueue.Enqueue(Message);
            if (State.QueuedWakeBitsValid)
                State.QueuedWakeBits |= GetQueuedMessageWakeBits(Message);
        }

        internal static void PostQuitMessage(BinaryEmulator Instance, uint ExitCode)
        {
            WindowsThreadState Thread = WinEmulatedThread.GetState(Instance.CurrentThread);
            if (Thread == null)
                return;

            Thread.QuitExitCode = ExitCode;
            Thread.QuitPosted = true;
            Thread.QuitArrival = GetState(Instance).MessageQueue.NoteArrival();
            Instance.WakeSignal.Bump();
        }

        private static WindowsThreadState GetQuittingThread(BinaryEmulator Instance, uint ThreadId)
        {
            return Instance.TryGetThread(ThreadId, out EmulatedThread Thread) && WinEmulatedThread.TryGetState(Thread) is { QuitPosted: true } State ? State : null;
        }

        // NT: no filter applies to WM_QUIT.
        private static bool TryTakeQuit(BinaryEmulator Instance, Win32kState State, uint ThreadId, bool Remove, out Win32kMessage Message)
        {
            Message = default;
            WindowsThreadState Thread = GetQuittingThread(Instance, ThreadId);
            if (Thread == null)
                return false;

            foreach (Win32kMessage Queued in State.MessageQueue)
            {
                if (!Queued.IsInputQueued && !Queued.Notification && OwnedByThread(Instance, Queued, ThreadId))
                    return false;
            }

            Message = SynthesizeMessage(Instance, State, 0, WM_QUIT, Thread.QuitExitCode, 0);
            if (Remove)
                Thread.QuitPosted = false;

            return true;
        }

        internal static ulong SetTimer(BinaryEmulator Instance, ulong Hwnd, ulong Id, uint Elapse, ulong Proc)
        {
            Win32kState State = GetState(Instance);

            Elapse = Math.Clamp(Elapse, USER_TIMER_MINIMUM, USER_TIMER_MAXIMUM);
            if (Hwnd == 0)
                Id = State.NextWindowlessTimerId++;

            Win32kTimer Timer = null;
            foreach (Win32kTimer Candidate in State.Timers)
            {
                if (Candidate.Hwnd == Hwnd && Candidate.Id == Id && !Candidate.IsSystem)
                {
                    Timer = Candidate;
                    break;
                }
            }

            if (Timer == null)
            {
                Timer = new Win32kTimer { Hwnd = Hwnd, Id = Id, ThreadId = Instance.CurrentThread?.ThreadId ?? 0 };
                State.Timers.Add(Timer);
            }

            Timer.Proc = Proc;
            Timer.Elapse = Elapse;
            Timer.Due = Instance.EmulatedTickCount64 + Elapse;

            WakeMessageWaiters(Instance);
            return Id;
        }

        internal static bool KillTimer(BinaryEmulator Instance, ulong Hwnd, ulong Id)
        {
            Win32kState State = GetState(Instance);
            uint ThreadId = Instance.CurrentThread?.ThreadId ?? 0;

            for (int i = 0; i < State.Timers.Count; i++)
            {
                if (State.Timers[i].Hwnd != Hwnd || State.Timers[i].Id != Id || State.Timers[i].IsSystem)
                    continue;

                if (!TimerOwnedByThread(Instance, State.Timers[i], ThreadId))
                    return false;

                State.Timers.RemoveAt(i);
                return true;
            }

            return false;
        }

        // user32 hands a WM_SYSTIMER to win32k only when its lParam is not zero.
        internal static Win32kTimer StartSystemTimer(BinaryEmulator Instance, ulong Hwnd, ulong Id, uint Elapse)
        {
            Win32kTimer Timer = new Win32kTimer { Hwnd = Hwnd, Id = Id, Proc = Id, Elapse = Math.Clamp(Elapse, USER_TIMER_MINIMUM, USER_TIMER_MAXIMUM), IsSystem = true };
            RestartSystemTimer(Instance, Timer);
            GetState(Instance).Timers.Add(Timer);
            WakeMessageWaiters(Instance);
            return Timer;
        }

        internal static void RestartSystemTimer(BinaryEmulator Instance, Win32kTimer Timer)
        {
            Timer.Due = Instance.EmulatedTickCount64 + Timer.Elapse;
        }

        internal static void StopSystemTimer(BinaryEmulator Instance, Win32kTimer Timer)
        {
            if (Timer != null && GetState(Instance).Timers.Remove(Timer))
                WakeMessageWaiters(Instance);
        }

        // A windowless timer belongs to the thread that set it, one on a window to the thread that owns it.
        private static bool TimerOwnedByThread(BinaryEmulator Instance, Win32kTimer Timer, uint ThreadId)
        {
            return Timer.Hwnd != 0
                ? OwnedByThread(Instance, Timer.Hwnd, ThreadId)
                : ThreadId == 0 || Timer.ThreadId == 0 || Timer.ThreadId == ThreadId;
        }

        // A deadline for a timer the caller cannot consume parks it on an expiry it never clears.
        internal static long GetNextTimerDue(BinaryEmulator Instance, ulong HwndFilter, uint ThreadId, uint MinMessage, uint MaxMessage)
        {
            if (HwndFilter == NoWindowFilter)
                return -1;

            return GetNextTimerDue(GetState(Instance).Timers, Instance.WinHelper.WinWindows, HwndFilter, ThreadId, MinMessage, MaxMessage);
        }

        internal static long GetNextTimerDue(List<Win32kTimer> Timers, Dictionary<ulong, WinWindow> Windows, ulong HwndFilter, uint ThreadId,
            uint MinMessage = 0, uint MaxMessage = 0, long After = long.MinValue)
        {
            long Earliest = -1;
            for (int i = 0; i < Timers.Count;)
            {
                Win32kTimer Timer = Timers[i];
                WinWindow Window = null;
                if (Timer.Hwnd != 0 && (!Windows.TryGetValue(Timer.Hwnd, out Window) || Window == null))
                {
                    Timers.RemoveAt(i);
                    continue;
                }

                i++;
                if (!PassesWindowFilter(Windows, Timer.Hwnd, HwndFilter) || !MessageInFilter(Timer.Message, MinMessage, MaxMessage))
                    continue;

                if (!TimerOwnedByThread(Timer, Window, ThreadId))
                    continue;

                if (Timer.Due > After && (Earliest == -1 || Timer.Due < Earliest))
                    Earliest = Timer.Due;
            }

            return Earliest;
        }

        private static bool TimerOwnedByThread(Win32kTimer Timer, WinWindow Window, uint ThreadId)
        {
            return Window != null
                ? OwnedByThread(Window, ThreadId)
                : ThreadId == 0 || Timer.ThreadId == 0 || Timer.ThreadId == ThreadId;
        }

        // A timer that is already due counts as a ready message, so only a later one sets the deadline.
        internal static long GetMsgWaitDeadline(BinaryEmulator Instance, uint ThreadId, uint WakeMask, long Timeout)
        {
            long TimerDue = (WakeMask & QS_TIMER) == 0 ? -1
                : GetNextTimerDue(GetState(Instance).Timers, Instance.WinHelper.WinWindows, 0, ThreadId, After: LookOf(Instance, WakeMask, ThreadId)?.TimerTime ?? long.MinValue);
            if (TimerDue == -1 || Instance.IsEmulatedDeadlineExpired(TimerDue) || (Timeout != -1 && Timeout <= TimerDue))
                return Timeout;

            return TimerDue;
        }

        // A parked thread carries the deadline it was given, so each one is re-armed on the timer it can take.
        internal static void WakeMessageWaiters(BinaryEmulator Instance)
        {
            foreach (EmulatedThread Thread in Instance.Threads.Values)
            {
                if (Thread == null || !Thread.WaitActive || Thread.State != EmulatedThreadState.Waiting)
                    continue;

                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State == null || !State.TakesQueuePort)
                    continue;

                if (State.IoRequest is SharedWait { WakeMask: uint WakeMask })
                    Thread.WaitDeadline = GetMsgWaitDeadline(Instance, Thread.ThreadId, WakeMask, -1);
                else if (State.WaitKind == WindowsWaitKind.MessageObjects)
                    Thread.WaitDeadline = GetMsgWaitDeadline(Instance, Thread.ThreadId, State.MsgWaitMask, State.MsgWaitTimeout);
                else if (State.WaitKind == WindowsWaitKind.GetMessage)
                    Thread.WaitDeadline = GetNextTimerDue(Instance, State.GetMessageHwndFilter, Thread.ThreadId, State.GetMessageMinMessage, State.GetMessageMaxMessage);
                else
                    Thread.WaitDeadline = GetMsgWaitDeadline(Instance, Thread.ThreadId, QS_ALLINPUT, -1);
            }

            Instance.WakeSignal.Bump();
        }

        private static Win32kTimer FindDueTimer(BinaryEmulator Instance, Win32kState State, ulong HwndFilter, uint ThreadId,
            uint MinMessage = 0, uint MaxMessage = 0, long After = long.MinValue)
        {
            if (State.Timers.Count == 0 || HwndFilter == NoWindowFilter)
                return null;

            return FindDueTimer(State.Timers, Instance.WinHelper.WinWindows, HwndFilter, ThreadId, Instance.EmulatedTickCount64, MinMessage, MaxMessage, After);
        }

        internal static Win32kTimer FindDueTimer(List<Win32kTimer> Timers, Dictionary<ulong, WinWindow> Windows, ulong HwndFilter, uint ThreadId, long Now,
            uint MinMessage = 0, uint MaxMessage = 0, long After = long.MinValue)
        {
            Win32kTimer Earliest = null;
            for (int i = 0; i < Timers.Count;)
            {
                Win32kTimer Timer = Timers[i];
                WinWindow Window = null;
                if (Timer.Hwnd != 0 && (!Windows.TryGetValue(Timer.Hwnd, out Window) || Window == null))
                {
                    Timers.RemoveAt(i);
                    continue;
                }

                i++;
                if (Timer.Due > Now || Timer.Due <= After)
                    continue;

                if (!PassesWindowFilter(Windows, Timer.Hwnd, HwndFilter) || !MessageInFilter(Timer.Message, MinMessage, MaxMessage))
                    continue;

                if (!TimerOwnedByThread(Timer, Window, ThreadId))
                    continue;

                if (Earliest == null || Timer.Due < Earliest.Due)
                    Earliest = Timer;
            }

            return Earliest;
        }

        // The caller drains host events first.
        internal static bool TryGetMessage(BinaryEmulator Instance, ulong HwndFilter, uint MinMessage, uint MaxMessage, uint WakeMask, bool Remove, uint ThreadId, out Win32kMessage Message)
        {
            Win32kQueuePort.DrainForMessages(Instance, ThreadId, WakeMask);
            Win32kState State = GetState(Instance);
            uint Asked = QueueLook.AskedByRead(WakeMask, MinMessage, MaxMessage);
            NoteLook(Instance, State, ThreadId, Asked);
            if (State.QueuedNotifications != 0)
                DropOvertakenNotifications(Instance, State);

            if (State.HasOutsideInput)
                SettleOutsideInput(Instance, State, ThreadId);

            // NT reads posted messages before input (xxxRealInternalGetMessage).
            int Index = -1;
            int Position = 0;
            Win32kMessage Found = default;
            Message = default;
            bool OnlyInput = State.MessageQueue.InputCount == State.MessageQueue.Count;
            foreach (Win32kMessage Candidate in State.MessageQueue)
            {
                if ((!Candidate.IsInputQueued || Index < 0) && (GetQueuedMessageWakeBits(Candidate) & WakeMask) != 0)
                {
                    Win32kMessage Read = Candidate.IsInput ? AsRead(Instance, State, Candidate, Remove) : Candidate;
                    if (MatchesFilter(Instance, Read, HwndFilter, MinMessage, MaxMessage, ThreadId))
                    {
                        (Index, Found, Message) = (Position, Candidate, Read);
                        if (OnlyInput || !Candidate.IsInputQueued)
                            break;
                    }
                }

                Position++;
            }

            if ((WakeMask & QS_POSTMESSAGE) != 0 && !Found.Notification && TryTakeQuit(Instance, State, ThreadId, Remove, out Win32kMessage Quit))
            {
                Message = Quit;
                return true;
            }

            if (Index >= 0)
            {
                // NT: a mouse hook runs while its input is still in the queue. A key or a wheel turn leaves it before its hook runs.
                if (!Remove || !StaysQueuedForHook(Message) || !Instance.WinHelper.Hooks.Watches(ThreadId, WindowHookKind.Mouse))
                    TakeMessage(Instance, State, Index, Found, Message, Remove);
                return true;
            }

            // NT hands out WM_PAINT only when the queue is empty.
            if ((WakeMask & QS_PAINT) != 0 && MessageInFilter(WM_PAINT, MinMessage, MaxMessage))
            {
                WinWindow Dirty = FindDirtyWindow(Instance, HwndFilter, ThreadId);
                if (Dirty != null)
                {
                    // NT: xxxDoPaint clears WFUPDATEDIRTY.
                    Message = SynthesizeMessage(Instance, State, Dirty.Hwnd, WM_PAINT, 0, 0);
                    Dirty.UpdateDirty = false;
                    if (Remove)
                        Dirty.Dirty = false;

                    return true;
                }
            }

            // WM_TIMER is the lowest priority message and is synthesized, not queued.
            if ((WakeMask & QS_TIMER) != 0)
            {
                Win32kTimer Timer = FindDueTimer(Instance, State, HwndFilter, ThreadId, MinMessage, MaxMessage);
                if (Timer is { IsSystem: true, Id: MouseTrack.HoverTimer })
                {
                    State.Track.HoverDue(Instance);
                    return TryGetMessage(Instance, HwndFilter, MinMessage, MaxMessage, WakeMask, Remove, ThreadId, out Message);
                }

                if (Timer != null)
                {
                    Message = SynthesizeMessage(Instance, State, Timer.Hwnd, Timer.Message, Timer.Id, Timer.Proc);
                    Timer.Due = Instance.EmulatedTickCount64 + Timer.Elapse;
                    if (!Remove)
                    {
                        // NT: DoTimer posts the message, and the timer runs on.
                        Message = new Win32kMessage(Message.Hwnd, Message.Message, Message.WParam, Message.LParam, Message.Time, Message.X, Message.Y,
                            Timer.Hwnd == 0 ? ThreadId : 0);
                        QueueMessage(State, Message);
                        NoteLook(Instance, State, ThreadId, Asked);
                    }

                    return true;
                }
            }

            Message = default;
            return false;
        }

        private static void TakeMessage(BinaryEmulator Instance, Win32kState State, int Index, in Win32kMessage Queued, in Win32kMessage Read, bool Remove)
        {
            if (Read.AsksHit)
                return;

            if (Remove)
            {
                RemoveMessageAt(State, Index);
                if (Queued.IsInput)
                {
                    ReadKey(State, Queued);
                    if (Read.Message == WM_KEYUP && (byte)Read.WParam == VkApps && MenuLoop.Of(Instance.CurrentThread) == null)
                        PostMessage(Instance, Read.Hwnd, WM_CONTEXTMENU, Read.Hwnd, ContextMenu.ByKeyboard);
                    NoteClick(State, Queued, Read);
                    if (GetPress(Read) != 0 || IsKeyMessage(Read.Message))
                        State.LastInputIsKey = IsKeyMessage(Read.Message);
                }

                if (Queued.Message == WM_INPUT)
                    Win32kRawInput.NoteInputDelivered(Instance, (uint)Queued.LParam);
                else if (Queued.Message == WM_CLOSE)
                    HostEventQueue.AnswerClose(Queued.Hwnd);
            }

            if (!IsQueuedPointerInput(Queued))
                return;

            State.Track.MessageRead(Instance, Read, IsNonClientMouse(Read.Message) ? (ushort)Read.WParam : HtClient,
                Moves: Queued.Message is WM_MOUSEMOVE or WM_MOUSEMOVE - NonClientMouseDelta);
            if (Remove)
                State.Track.Settle(Instance);
        }

        // NT holds the pointer for a capture only, and input that is read before can start or end one. So the first input that waits
        // for the reader is settled when it reads. Without a capture it goes to the window under the point or to none.
        private static void SettleOutsideInput(BinaryEmulator Instance, Win32kState State, uint ThreadId)
        {
            while (true)
            {
                int Index = -1;
                int Position = 0;
                bool Outside = false;
                Win32kMessage Input = default;
                foreach (Win32kMessage Queued in State.MessageQueue)
                {
                    if (IsQueuedPointerInput(Queued))
                    {
                        Outside |= Queued.Outside;
                        if (Index < 0 && Instance.WinHelper.GetWindow(Queued.Hwnd) is { } Owner && SharesInputQueue(Instance, Owner, ThreadId))
                            (Index, Input) = (Position, Queued);
                    }

                    Position++;
                }

                State.HasOutsideInput = Outside;
                if (!Input.Outside || GetCaptureOfThread(Instance, ThreadId) != 0)
                    return;

                WinWindow Under = TopLevelFromPoint(Instance, Input.X, Input.Y);
                (int X, int Y) = PointIn(Under, Input.X, Input.Y);
                uint Hit = Under is { OwnFrame: null } ? FindNCHit(Instance, Under, X, Y) : HtClient;
                bool Disabled = Under == null || (Under.Style & WindowStyleDisabled) != 0;
                if (!Disabled && IsServedFramePart(Hit, Input.Message))
                {
                    RemoveMessageAt(State, Index, ApplyHit(Instance, Input, Under.Hwnd, Hit));
                    Instance.NoteScanPost();
                    Instance.WakeSignal.Bump();
                    continue;
                }

                if (Disabled || Hit != HtClient || !IsInGuestFrame(Instance, Under, X, Y))
                {
                    RemoveMessageAt(State, Index);
                    State.Track.PointerLeft(Instance, Instance.WinHelper.GetRootWindow(Instance.WinHelper.GetWindow(Input.Hwnd))?.Hwnd ?? 0);
                    continue;
                }

                GetClientScreenOrigin(Instance, Under.Hwnd, out int Left, out int Top);
                ulong LParam = HostEventQueue.MakeLParam(X - Left, Y - Top);
                ulong Target = ResolveInputTarget(Instance, Under.Hwnd, Input.Message, Input.X, Input.Y, true, ref LParam);
                bool AsksHit = AsksForHit(Instance, Target, Input.Message);
                RemoveMessageAt(State, Index, new Win32kMessage(Target, Input.Message, Input.WParam, LParam, Input.Time, Input.X, Input.Y, IsInput: true,
                    AsksHit: AsksHit, Serial: ++State.LastInputSerial, ExtraInfo: Input.ExtraInfo));
                Instance.NoteScanPost();
                Instance.WakeSignal.Bump();
            }
        }

        private const uint DoubleClickDelta = 2;

        internal static bool IsNonClientMouse(uint Message) => Message >= WM_MOUSEMOVE - NonClientMouseDelta && Message <= WM_XBUTTONUP - NonClientMouseDelta;

        private static bool IsButtonDown(uint Message, out uint Down)
        {
            Down = IsNonClientMouse(Message) ? Message + NonClientMouseDelta : Message;
            return Down is WM_LBUTTONDOWN or WM_RBUTTONDOWN or WM_MBUTTONDOWN or WM_XBUTTONDOWN;
        }

        // NT: xxxScanSysQueue. The hit test, the double click and the filter are settled when the input is read.
        private static Win32kMessage AsRead(BinaryEmulator Instance, Win32kState State, in Win32kMessage Input, bool Remove)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Input.Hwnd);
            ulong Capture = GetInputCapture(Instance, Input, Window);
            if (Input.AsksHit && Capture == 0 && Window is { WndProc: not 0 })
                return Input;

            // NT: a read under a capture asks for no hit, so all pointer input is client input then.
            Win32kMessage Read = Capture != 0 && (Capture != Input.Hwnd || IsNonClientMouse(Input.Message)) ? ApplyHit(Instance, Input, Capture, HtClient) : Input;
            uint Message = IsDoubleClick(Instance, State, Read) ? Read.Message + DoubleClickDelta : Read.Message;

            // NT: a message for the right Shift key loses its extended bit when it is removed (UpdateKeyStateForMessage).
            ulong LParam = Remove && IsKeyMessage(Message) && (byte)Read.WParam == VkShift ? Read.LParam & ~(ulong)KeyLParamExtended : Read.LParam;
            return new Win32kMessage(Read.Hwnd, Message, Read.WParam, LParam, Read.Time, Read.X, Read.Y, IsInput: true, Serial: Read.Serial, ExtraInfo: Read.ExtraInfo);
        }

        private static ulong GetInputCapture(BinaryEmulator Instance, in Win32kMessage Input, WinWindow Window)
            => Window != null && IsQueuedPointerInput(Input) ? GetCaptureOfThread(Instance, Window.OwnerThreadId) : 0;

        private static bool IsWheel(uint Message) => Message is WM_MOUSEWHEEL or WM_MOUSEHWHEEL;

        private static bool IsPointerInput(uint Message) => Message >= WM_MOUSEMOVE && Message <= WM_XBUTTONUP && Message != WM_MOUSEWHEEL;

        internal static bool IsQueuedPointerInput(in Win32kMessage Message)
            => Message.IsInput && (IsPointerInput(Message.Message) || IsNonClientMouse(Message.Message));

        internal static bool HasUnreadPointerInput(BinaryEmulator Instance)
        {
            foreach (Win32kMessage Queued in GetState(Instance).MessageQueue)
            {
                if (IsQueuedPointerInput(Queued))
                    return true;
            }

            return false;
        }

        // NT: GetMouseKeyFlags.
        internal static uint GetMouseKeys(BinaryEmulator Instance)
        {
            byte[] Keys = GetState(Instance).KeyState;
            uint Held = 0;
            foreach ((byte Vk, uint Flag) in MouseKeyFlags)
                Held |= (Keys[Vk] & KeyStateDown) != 0 ? Flag : 0;

            return Held;
        }

        private const uint MouseButtonKeys = 0x01 | 0x02 | 0x10 | 0x20 | 0x40;

        private static readonly (byte Vk, uint Flag)[] MouseKeyFlags =
        {
            (VkLButton, 0x01), (VkRButton, 0x02), (VkShift, 0x04), (VkControl, 0x08), (VkMButton, 0x10), (VkXButton1, 0x20), (VkXButton1 + 1, 0x40),
        };

        internal static void TrackMouse(BinaryEmulator Instance, ulong Hwnd, uint Flags, uint HoverTime)
            => GetState(Instance).Track.Track(Instance, Hwnd, Flags, HoverTime);

        internal static void QueryMouseTrack(BinaryEmulator Instance, out uint Flags, out ulong Hwnd, out uint HoverTime)
            => GetState(Instance).Track.Query(Instance, Instance.CurrentThread?.ThreadId ?? 0, out Flags, out Hwnd, out HoverTime);

        internal static void GetLastCursorPosition(BinaryEmulator Instance, out int X, out int Y)
        {
            Win32kState State = GetState(Instance);
            X = State.CursorScreenX;
            Y = State.CursorScreenY;
        }

        private static bool IsDoubleClick(BinaryEmulator Instance, Win32kState State, in Win32kMessage Input)
        {
            const uint CS_DBLCLKS = 0x0008;
            const int Reach = DoubleClickSize / 2;

            Win32kClick First = State.LastClick;
            if (!First.Valid || !IsButtonDown(Input.Message, out uint Down) || Down != First.Message || Input.Hwnd != First.Hwnd
                || unchecked((int)(Input.Time - First.Time)) > DoubleClickTime || (Down == WM_XBUTTONDOWN && Input.WParam >> 16 != First.XButton))
                return false;

            if (!IsNonClientMouse(Input.Message)
                && ((Instance.WinHelper.GetWindowClass(Instance.WinHelper.GetWindow(Input.Hwnd)?.ClassAtom ?? 0)?.Style ?? 0) & CS_DBLCLKS) == 0)
                return false;

            return Input.X >= First.X - Reach && Input.X < First.X + Reach && Input.Y >= First.Y - Reach && Input.Y < First.Y + Reach;
        }

        private static void NoteClick(Win32kState State, in Win32kMessage Input, in Win32kMessage Read)
        {
            if (Read.Message == WM_LBUTTONUP)
                State.PressedFrameButton = default;

            if (!IsButtonDown(Input.Message, out uint Down))
                return;

            State.LastClick = Read.Message != Input.Message ? default
                : new Win32kClick(true, Down, Input.WParam >> 16, Read.Hwnd, Input.Time, Input.X, Input.Y);
        }

        private const ulong SentPostedFlag = 0x80000000;

        // DispatchMessage is the one message whose MessageTable entry makes a removing read run the window procedure first.
        // The reader then gets it with bit 31 of wParam set (xxxSendPostedMessage).
        internal static bool IsSentWhenRemoved(BinaryEmulator Instance, in Win32kMessage Message, out WinWindow Window)
        {
            Window = null;
            if (Message.Message != Win32kQueuePort.DispatchMessage || Message.Notification)
                return false;

            Window = Instance.WinHelper.GetWindow(Message.Hwnd);
            return Window is { WndProc: not 0 };
        }

        // The flags of PeekMessage, or null for GetMessage.
        internal static bool TryCompleteRead(BinaryEmulator Instance, ulong MessagePtr, in Win32kMessage Message, WindowsThreadState Reader, uint? PeekFlags,
            bool Approved, out bool CallbackEntered)
        {
            bool Removed = PeekFlags is not uint Flags || RemoveFlagSet(Flags);
            CallbackEntered = false;
            if (Message.AsksHit)
            {
                if (!IsMessageWritable(Instance, MessagePtr))
                    return false;

                // A read from inside the hit test takes the message as a client message.
                AnswerHit(Instance, Message, Message.Hwnd, HtClient);
                if (!new WinHitTestRead(Message, Instance.WinHelper.GetSyscallRip()).Ask(Instance))
                    Instance.WinHelper.RestartSyscall();

                CallbackEntered = true;
                return true;
            }

            if (!Approved && IsInputHooked(Instance, Message))
            {
                if (!IsMessageWritable(Instance, MessagePtr))
                    return false;

                CallbackEntered = new WinHookedInput(Message, Removed, Instance.WinHelper.GetSyscallRip()).Begin(Instance);
                if (CallbackEntered)
                    return true;
            }

            if (!Approved && Removed && MouseActivation.Applies(Instance, Message))
            {
                if (!IsMessageWritable(Instance, MessagePtr))
                    return false;

                CallbackEntered = new MouseActivation(Message, Instance.WinHelper.GetSyscallRip()).Begin(Instance);
                if (CallbackEntered)
                    return true;
            }

            WinWindow Window = null;
            bool SendFirst = Removed && IsSentWhenRemoved(Instance, Message, out Window);
            if (!SendFirst)
            {
                if (!GiveMessage(Instance, MessagePtr, Message, Reader, PeekFlags, out CallbackEntered))
                    return false;

                Instance.SetLastWinError(0);
                return true;
            }

            // NT copies the message out only after the window procedure returns (NtUserPeekMessage).
            if (!IsMessageWritable(Instance, MessagePtr))
                return false;

            Instance.SetLastWinError(0);
            WinPostedMessageRead CopyOut = new WinPostedMessageRead(MessagePtr, AsSentPosted(Message), Reader, PeekFlags);
            CallbackEntered = InvokeWindowProc(Instance, Message.Hwnd, Window.WndProc, Message.Message, Message.WParam, Message.LParam, CopyOut,
                DeferredSyscallResult: 1);
            if (CallbackEntered)
                return true;

            Utils.LogError($"[-] win32k: the window procedure of 0x{Message.Hwnd:X} cannot run for a posted 0x{Message.Message:X}, so the reader gets it as posted.");
            return GiveMessage(Instance, MessagePtr, Message, Reader, PeekFlags, out CallbackEntered);
        }

        private static WindowHookKind? InputHookKind(in Win32kMessage Message)
        {
            if (!Message.IsInput)
                return null;

            return IsKeyMessage(Message.Message) ? WindowHookKind.Keyboard
                : IsWheel(Message.Message) || IsQueuedPointerInput(Message) ? WindowHookKind.Mouse
                : null;
        }

        internal static bool StaysQueuedForHook(in Win32kMessage Message) => InputHookKind(Message) == WindowHookKind.Mouse && !IsWheel(Message.Message);

        private static bool IsInputHooked(BinaryEmulator Instance, in Win32kMessage Message)
        {
            return InputHookKind(Message) is WindowHookKind Kind && Instance.WinHelper.Hooks.Watches(Kind);
        }

        internal static WindowHookEvent MakeInputEvent(BinaryEmulator Instance, in Win32kMessage Input, bool Removed, bool Skipped)
        {
            const int HcNoRemove = 3;

            bool Key = InputHookKind(Input) == WindowHookKind.Keyboard;
            WindowHookEvent Event = new WindowHookEvent
            {
                Kind = Skipped ? WindowHookKind.Cbt : Key ? WindowHookKind.Keyboard : WindowHookKind.Mouse,
                Code = Skipped ? Key ? WindowHooks.HcbtKeySkipped : WindowHooks.HcbtClickSkipped : Removed ? 0 : HcNoRemove,
                WParam = Key ? (byte)Input.WParam : Input.Message,
                LParam = Key ? Input.LParam : 0,
            };
            if (Key)
                return Event;

            // MOUSEHOOKSTRUCTEX.
            bool Wide = Is64(Instance);
            uint PointerSize = Wide ? 8u : 4u;
            int X = Input.X;
            int Y = Input.Y;
            Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.ContextPerMonitor, Win32kDpi.GetThreadContext(Instance));
            bool NonClient = IsNonClientMouse(Input.Message);
            bool HasData = IsWheel(Input.Message) || IsButtonOfX(Input.Message);
            Event.Data = new byte[WindowHooks.MouseStructSize(Wide)];
            Span<byte> Data = Event.Data;
            BinaryPrimitives.WriteInt32LittleEndian(Data, X);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(4), Y);
            WinSysHelper.WritePointerField(Data.Slice(8), 0, PointerSize, Input.Hwnd);
            Span<byte> Rest = Data.Slice(8 + (int)PointerSize);
            BinaryPrimitives.WriteUInt32LittleEndian(Rest, NonClient ? (ushort)Input.WParam : IsWheel(Input.Message) ? HtNowhere : HtClient);
            WinSysHelper.WritePointerField(Rest, 1, PointerSize, Input.ExtraInfo);
            BinaryPrimitives.WriteUInt32LittleEndian(Rest.Slice(2 * (int)PointerSize), HasData ? (uint)Input.WParam & 0xFFFF0000 : 0);
            return Event;
        }

        // NT: the queue holds a double click as two presses, and a press on the frame as one in the client area.
        internal static uint GetPress(in Win32kMessage Message)
            => IsButtonDown(Message.Message, out uint Down) || IsButtonDown(Message.Message - DoubleClickDelta, out Down) ? Down : 0;

        // NT: the message in it is the one that was queued, before the hit and the double click.
        internal static bool AskCursor(BinaryEmulator Instance, in Win32kMessage Input, ulong Hwnd, uint Hit, WinCallbackContinuation Then, ulong RetryRip)
        {
            uint Queued = GetPress(Input) is uint Press and not 0 ? Press : IsNonClientMouse(Input.Message) ? Input.Message + NonClientMouseDelta : Input.Message;
            return Instance.WinHelper.GetWindow(Hwnd) is { WndProc: not 0 } Window
                && InvokeWindowProc(Instance, Hwnd, Window.WndProc, WM_SETCURSOR, Hwnd, Queued << 16 | (ushort)Hit, Then, RetryRip);
        }

        internal static bool TellPress(BinaryEmulator Instance, WinWindow Window, in Win32kMessage Input, uint Press, WinCallbackContinuation Then, ulong RetryRip)
        {
            (int X, int Y) = PointIn(Window, Input.X, Input.Y);
            GetScreenRects(Instance, Window, out _, out GdiClipRect Client);
            ulong WParam = (Press == WM_XBUTTONDOWN ? Input.WParam & 0xFFFF0000 : 0) | Press;
            ulong LParam = HostEventQueue.MakeLParam(X - Client.Left, Y - Client.Top);
            if (IsOwnedByCurrentThread(Instance, Window))
                return InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_PARENTNOTIFY, WParam, LParam, Then, RetryRip);

            PostNotification(Instance, Window.Hwnd, WM_PARENTNOTIFY, WParam, LParam, WithoutSender: false);
            return false;
        }

        private static bool IsButtonOfX(uint Message)
        {
            uint Client = IsNonClientMouse(Message) ? Message + NonClientMouseDelta : Message;
            return Client is WM_XBUTTONDOWN or WM_XBUTTONUP or WM_XBUTTONDOWN + DoubleClickDelta;
        }

        // The read goes on with this input after its hook, so a newer one must not take its place.
        internal static void HoldInput(BinaryEmulator Instance, in Win32kMessage Input)
        {
            Win32kMessageQueue Queue = GetState(Instance).MessageQueue;
            for (int i = 0; i < Queue.Count; i++)
            {
                if (!Queue[i].IsInput || Queue[i].Serial != Input.Serial)
                    continue;

                Queue.Replace(i, Queue[i].WithoutMerge());
                return;
            }
        }

        internal static bool TakeInput(BinaryEmulator Instance, in Win32kMessage Input, bool Remove)
        {
            Win32kState State = GetState(Instance);
            int Index = 0;
            foreach (Win32kMessage Queued in State.MessageQueue)
            {
                if (Queued.IsInput && Queued.Serial == Input.Serial)
                {
                    if (Remove)
                        TakeMessage(Instance, State, Index, Queued, Input, Remove);
                    return true;
                }

                Index++;
            }

            return false;
        }

        // A read that removes keeps input in the queue for a mouse hook.
        internal static void TakeRead(BinaryEmulator Instance, ref Win32kMessage Message, uint ThreadId)
        {
            if (Message.AsksHit)
            {
                AnswerHit(Instance, Message, Message.Hwnd, HtClient);
                Message = ApplyHit(Instance, Message, Message.Hwnd, HtClient);
            }

            if (Message.IsInput)
                TakeInput(Instance, Message, true);
            else if (TryGetMessage(Instance, 0, Message.Message, Message.Message, QS_ALLINPUT, true, ThreadId, out Win32kMessage Taken))
                Message = Taken;
        }

        internal static bool LastInputIsKey(BinaryEmulator Instance) => GetState(Instance).LastInputIsKey;

        internal static void NoteMenuInput(BinaryEmulator Instance, bool Key) => GetState(Instance).LastInputIsKey = Key;

        internal static bool TryTakeApprovedInput(WindowsThreadState Reader, out Win32kMessage Input)
        {
            Input = default;
            if (Reader?.ApprovedInput is not Win32kMessage Approved)
                return false;

            Input = Approved;
            Reader.ApprovedInput = null;
            return true;
        }

        // NT: the WH_GETMESSAGE hooks come last, and the program gets what they leave of the message.
        internal static bool GiveMessage(BinaryEmulator Instance, ulong MessagePtr, in Win32kMessage Message, WindowsThreadState Reader, uint? PeekFlags,
            out bool HookEntered)
        {
            const uint PM_REMOVE = 1;

            HookEntered = false;
            if (!Instance.WinHelper.Hooks.Watches(WindowHookKind.GetMessage))
                return WriteMessage(Instance, MessagePtr, Message, Reader);

            if (!IsMessageWritable(Instance, MessagePtr))
                return false;

            WindowHookEvent Event = new WindowHookEvent
            {
                Kind = WindowHookKind.GetMessage,
                WParam = PeekFlags ?? PM_REMOVE,
                Data = new byte[MessageSize(Is64(Instance))],
            };
            FormatMessage(Instance, Message, Reader, Event.Data);
            NoteRead(Reader, Message);
            HookEntered = Instance.WinHelper.Hooks.Call(Event, new WinHookedRead(MessagePtr, Event, PeekFlags == null));
            return HookEntered || Instance.WriteMemory(MessagePtr, Event.Data);
        }

        // The window behind one that answered HTTRANSPARENT.
        internal static bool TryGetWindowBelow(BinaryEmulator Instance, ulong Hwnd, int X, int Y, out ulong Below)
        {
            Below = 0;
            if (Instance.WinHelper.GetWindow(Instance.WinHelper.GetWindow(Hwnd)?.ParentHwnd ?? 0) is not { } Parent)
                return false;

            (X, Y) = PointIn(Parent, X, Y);
            Instance.WinHelper.GetSurfaceOrigin(Parent.Hwnd, out _, out _, out ulong Root);
            GetContentOrigin(Instance, Instance.WinHelper.GetWindow(Root), out int Left, out int Top);
            Below = ChildFromPoint(Instance, Parent.Hwnd, X - Left, Y - Top, 0, true, Parent.Children.IndexOf(Hwnd) + 1);
            return Instance.WinHelper.GetWindow(Below) != null;
        }

        // NT: the thread of the window asks it when it reads the input.
        internal static void HandInputOver(BinaryEmulator Instance, in Win32kMessage Input, ulong Hwnd)
        {
            GetState(Instance).QueuedWakeBitsValid = false;
            ReplaceInput(Instance, Input, new Win32kMessage(Hwnd, Input.Message, Input.WParam, Input.LParam, Input.Time, Input.X, Input.Y, IsInput: true, AsksHit: true,
                Serial: Input.Serial, ExtraInfo: Input.ExtraInfo));
            Instance.NoteScanPost();
            Instance.WakeSignal.Bump();
        }

        // Null takes the input away.
        private static void ReplaceInput(BinaryEmulator Instance, in Win32kMessage Input, Win32kMessage? Replacement)
        {
            Win32kMessageQueue Queue = GetState(Instance).MessageQueue;
            int Count = Queue.Count;
            for (int i = 0; i < Count; i++)
            {
                Win32kMessage Message = Queue.Dequeue();
                if (Message.Serial != Input.Serial)
                    Queue.Enqueue(Message);
                else if (Replacement is { } Changed)
                    Queue.Enqueue(Changed);
            }
        }

        // NT: SizeBoxHwnd. The grip in the corner of a window belongs to the frame that it sizes.
        internal static ulong GetGripOwner(BinaryEmulator Instance, ulong Hwnd, uint Hit)
            => Hit is HtBottomLeft or HtBottomRight && Instance.WinHelper.GetWindow(Hwnd) is { } Window
                && Hit == ((Window.ExStyle & WindowExStyleLayoutRtl) != 0 ? HtBottomLeft : HtBottomRight) ? GetSizedFrame(Instance, Window)?.Hwnd ?? Hwnd : Hwnd;

        // The queued input becomes what its hit makes of it. NT skips input that hit nothing.
        internal static void AnswerHit(BinaryEmulator Instance, in Win32kMessage Input, ulong Hwnd, uint Hit)
        {
            Win32kState State = GetState(Instance);
            State.QueuedWakeBitsValid = false;
            ulong Owner = GetGripOwner(Instance, Hwnd, Hit);
            if (Owner != Hwnd)
            {
                Hwnd = Owner;
                Instance.NoteScanPost();
                Instance.WakeSignal.Bump();
            }

            ReplaceInput(Instance, Input, Hit is HtNowhere or HtError ? null : ApplyHit(Instance, Input, Hwnd, Hit));
            State.Track.Settle(Instance);
        }

        internal static bool IsMessageWritable(BinaryEmulator Instance, ulong MessagePtr)
            => MessagePtr != 0 && Instance.IsAccessible(MessagePtr, (ulong)(Is64(Instance) ? MSG64_SIZE : MSG32_SIZE), Write: true);

        private static Win32kMessage ApplyHit(BinaryEmulator Instance, in Win32kMessage Message, ulong Hwnd, uint Hit)
        {
            (int X, int Y) = PointIn(Instance.WinHelper.GetWindow(Hwnd), Message.X, Message.Y);
            if (Hit == HtClient)
            {
                GetClientScreenOrigin(Instance, Hwnd, out int Left, out int Top);
                bool NonClient = IsNonClientMouse(Message.Message);
                return new Win32kMessage(Hwnd, NonClient ? Message.Message + NonClientMouseDelta : Message.Message,
                    NonClient ? Message.WParam & 0xFFFF0000 | GetMouseKeys(Instance) : Message.WParam, HostEventQueue.MakeLParam(X - Left, Y - Top), Message.Time,
                    Message.X, Message.Y, IsInput: true, Serial: Message.Serial, ExtraInfo: Message.ExtraInfo);
            }

            // The high word of an X button message names the button.
            bool NamesButton = Message.Message is WM_XBUTTONDOWN or WM_XBUTTONUP;
            return new Win32kMessage(Hwnd, Message.Message - NonClientMouseDelta, (NamesButton ? Message.WParam & 0xFFFF0000 : 0) | (ushort)Hit,
                HostEventQueue.MakeLParam(X, Y), Message.Time, Message.X, Message.Y, IsInput: true, Serial: Message.Serial,
                ExtraInfo: Message.ExtraInfo);
        }

        private static Win32kMessage AsSentPosted(in Win32kMessage Message)
        {
            return new Win32kMessage(Message.Hwnd, Message.Message, Message.WParam | SentPostedFlag, Message.LParam, Message.Time, Message.X, Message.Y,
                Message.TargetThreadId);
        }

        private static Win32kMessage SynthesizeMessage(BinaryEmulator Instance, Win32kState State, ulong Hwnd, uint Message, ulong WParam, ulong LParam)
        {
            return new Win32kMessage(Hwnd, Message, WParam, LParam, Instance.WinHelper.KuserSharedData.CurrentTickCount, State.CursorScreenX, State.CursorScreenY);
        }

        private static bool MessageInFilter(uint Message, uint MinMessage, uint MaxMessage)
        {
            return (MinMessage == 0 && MaxMessage == 0) || (Message >= MinMessage && Message <= MaxMessage);
        }

        // win32kfull!xxxDoPaint. Only the first dirty window found is painted, and only when the filter accepts it.
        private static WinWindow FindDirtyWindow(BinaryEmulator Instance, ulong HwndFilter, uint ThreadId)
        {
            if (!Instance.WinHelper.PaintCandidates.Any)
                return null;

            ulong Locked = GetState(Instance).UpdateLockWindow;
            WinWindow Found = FindDirtyWindowAmong(Instance, Instance.WinHelper.TopLevelWindows, true, ThreadId, Locked, 0);
            if (Found == null && Instance.WinHelper.HasForeignParents)
            {
                foreach ((ulong ParentHwnd, List<ulong> Children) in Instance.WinHelper.ForeignRows)
                {
                    if (Found == null && IsWindowShown(Instance, Instance.WinHelper.GetSessionWindow(ParentHwnd)))
                        Found = FindDirtyWindowAmong(Instance, Children, false, ThreadId, Locked, 0);
                }
            }

            return Found != null && PassesWindowFilter(Instance.WinHelper.WinWindows, Found.Hwnd, HwndFilter) ? Found : null;
        }

        // win32kfull!xxxInternalDoPaint. Another thread's window is skipped but not its children, and a transparent
        // window yields to a sibling below it.
        private static WinWindow FindDirtyWindowAmong(BinaryEmulator Instance, List<ulong> Siblings, bool EndIsTop, uint ThreadId, ulong Locked, int Depth)
        {
            if (Depth >= MaxWindowTreeDepth)
                return null;

            int Count = Siblings.Count;

            for (int n = 0; n < Count; n++)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Siblings[EndIsTop ? Count - 1 - n : n]);
                if (Window == null || Window.Destroyed || !Window.Visible)
                    continue;

                if (NeedsPaint(Window, ThreadId, Locked))
                {
                    if ((Window.ExStyle & WindowExStyleTransparent) == 0)
                        return Window;

                    for (int k = n + 1; k < Count; k++)
                    {
                        WinWindow Below = Instance.WinHelper.GetWindow(Siblings[EndIsTop ? Count - 1 - k : k]);
                        if (Below != null && !Below.Destroyed && Below.Visible && NeedsPaint(Below, ThreadId, Locked) && (Below.ExStyle & WindowExStyleTransparent) == 0)
                            return Below;
                    }

                    return Window;
                }

                WinWindow Child = FindDirtyWindowAmong(Instance, Window.Children, false, ThreadId, Locked, Depth + 1);
                if (Child != null)
                    return Child;
            }

            return null;
        }

        private static bool NeedsPaint(WinWindow Window, uint ThreadId, ulong Locked)
        {
            return Window.Dirty && Window.Hwnd != Locked
                && OwnedByThread(Window, ThreadId);
        }

        internal static bool HasQueuedInputEvent(BinaryEmulator Instance, uint WakeMask, uint ThreadId, bool DrainHost = true)
        {
            return GetQueuedWakeBits(Instance, (ushort)WakeMask, ThreadId, DrainHost, LookOf(Instance, WakeMask, ThreadId)) != 0;
        }

        // Null when everything that is there counts.
        private static QueueLook LookOf(BinaryEmulator Instance, uint WakeMask, uint ThreadId)
            => (WakeMask & QueueLook.CountsSeen) == 0 && Instance.TryGetThread(ThreadId, out EmulatedThread Thread) ? WinEmulatedThread.TryGetState(Thread)?.QueueLook : null;

        private static void NoteLook(BinaryEmulator Instance, Win32kState State, uint ThreadId, uint Asked)
        {
            if (!Instance.TryGetThread(ThreadId, out EmulatedThread Thread) || WinEmulatedThread.TryGetState(Thread) is not { } Reader)
                return;

            Reader.QueueLook ??= new QueueLook();
            Reader.QueueLook.Note(Asked, State.MessageQueue.LastArrival, Instance.EmulatedTickCount64, (Asked & QS_PAINT) != 0 && FindDirtyWindow(Instance, 0, ThreadId) != null,
                Instance.WinHelper.PaintCandidates.Arrivals, (Asked & QS_SENDMESSAGE) != 0 && HasSentMessageFor(Instance, ThreadId));
        }

        // For a layout that is not a substitute, both halves of the HKL are the language the KLID ends with.
        internal static uint KeyboardLayoutFromKlid(uint Klid)
        {
            uint Language = Klid & 0xFFFF;
            uint Variant = Klid >> 16;
            return Variant == 0 ? (Language << 16) | Language : ((0xF000u | Variant) << 16) | Language;
        }

        internal static bool TryParseKlid(string Klid, out uint Value)
        {
            return uint.TryParse(Klid, NumberStyles.HexNumber, CultureInfo.InvariantCulture, out Value);
        }

        internal static bool IsInstalledKeyboardLayout(BinaryEmulator Instance, string Klid)
        {
            return !string.IsNullOrEmpty(Klid) && Instance.WinHelper.ResolveRegistryKey(KeyboardLayoutsKey + "\\" + Klid) != null;
        }

        /// <summary>
        /// The layouts loaded for the current user, in the order the Preload list gives them. Held until a
        /// registry change could have rewritten that list.
        /// </summary>
        internal static IReadOnlyList<uint> GetKeyboardLayouts(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            uint Generation = Instance.WinHelper.RegistryGeneration;

            if (State.KeyboardLayouts != null && State.KeyboardLayoutsGeneration == Generation)
                return State.KeyboardLayouts;

            List<uint> Layouts = BuildKeyboardLayouts(Instance);
            State.KeyboardLayouts = Layouts;
            State.KeyboardLayoutsGeneration = Generation;
            return Layouts;
        }

        private static List<uint> BuildKeyboardLayouts(BinaryEmulator Instance)
        {
            List<uint> Layouts = new List<uint>();
            WinRegKey Preload = Instance.WinHelper.ResolveRegistryKey(@"\Registry\User\" + Instance.WinHelper.CurrentUserSid + KeyboardPreloadKey);

            for (int Index = 0; Preload != null; Index++)
            {
                if (!Instance.WinHelper.TryEnumerateRegistryValueFull(Preload, Index, out _, out int Type, out byte[] Data))
                    break;

                if (Type != 1 || Data == null || Data.Length < 2)
                    continue;

                string Klid = Encoding.Unicode.GetString(Data).TrimEnd('\0');
                if (!TryParseKlid(Klid, out uint Value))
                    continue;

                uint Layout = KeyboardLayoutFromKlid(Value);
                if (!Layouts.Contains(Layout))
                    Layouts.Add(Layout);
            }

            return Layouts;
        }

        // NT loads this once at logon: the leading bytes of the user's value over the session default.
        internal static ulong GetUserPreferencesMask(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            if (State.UserPreferencesMask is ulong Loaded)
                return Loaded;

            Span<byte> Mask = stackalloc byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64LittleEndian(Mask, DefaultUserPreferencesMask);
            string DesktopKey = @"\Registry\User\" + Instance.WinHelper.CurrentUserSid + DesktopSettingsKey;
            if (Instance.WinHelper.TryReadNativeRegistryValue(DesktopKey, UserPreferencesMaskValue, out ValueNode Value) && Value.Data != null)
                Value.Data.AsSpan(0, Math.Min(Value.Data.Length, Mask.Length)).CopyTo(Mask);

            // Brovan models a machine with client area animation off.
            ulong Result = BinaryPrimitives.ReadUInt64LittleEndian(Mask) & ~ClientAreaAnimationBit;
            State.UserPreferencesMask = Result;
            return Result;
        }

        /// <summary>
        /// Backs <see cref="GetCharAdvanceWidth"/>. Fetched once by a caller that measures a run of characters,
        /// so the per-character path costs an array read.
        /// </summary>
        internal static int[] GetCharAdvanceWidthCache(BinaryEmulator Instance, IntPtr Font)
        {
            Dictionary<IntPtr, int[]> Caches = GetState(Instance).CharAdvanceWidthsByFont;
            if (!Caches.TryGetValue(Font, out int[] Cache))
            {
                Cache = new int[char.MaxValue + 1];
                Caches[Font] = Cache;
            }

            return Cache;
        }

        internal static int GetCharAdvanceWidth(BinaryEmulator Instance, IntPtr Font, int[] Cache, char Character, int FallbackWidth)
        {
            int Cached = Cache[Character];
            if (Cached != 0)
                return Cached - 1;

            if (!Instance.WinHelper.MeasureText(Font, Character.ToString(), out int Measured, out _) || Measured <= 0)
                return FallbackWidth;

            Cache[Character] = Measured + 1;
            return Measured;
        }

        internal static uint GetQueueStatus(BinaryEmulator Instance, uint Flags, bool Looks)
        {
            const uint KnownKinds = 0x5DFF;
            uint ThreadId = Instance.CurrentThread?.ThreadId ?? 0;
            uint Asked = Flags & KnownKinds;
            uint There = GetQueuedWakeBits(Instance, Asked, ThreadId);
            uint New = GetQueuedWakeBits(Instance, Asked, ThreadId, DrainHost: false, LookOf(Instance, Asked, ThreadId));
            if (Looks)
                NoteLook(Instance, GetState(Instance), ThreadId, Asked);

            return (There << 16) | New;
        }

        // A thread told about work it may not dequeue wakes, finds nothing, and parks again at once.
        // The wake scan passes DrainHost false: the pass drains host input for blocked waiters before it.
        internal static uint GetQueuedWakeBits(BinaryEmulator Instance, uint WakeMask, uint ThreadId, bool DrainHost = true, QueueLook Look = null)
        {
            if (DrainHost)
                DrainHostEvents(Instance);

            if (WakeMask == 0)
                return 0;

            Win32kState State = GetState(Instance);
            uint Queued;

            if (ThreadId != 0)
            {
                Queued = 0;
                for (int i = 0; i < State.MessageQueue.Count; i++)
                {
                    ref readonly Win32kMessage Candidate = ref State.MessageQueue[i];
                    ulong Capture = State.CaptureWindow == 0 ? 0 : GetInputCapture(Instance, Candidate, Instance.WinHelper.GetWindow(Candidate.Hwnd));
                    if (Capture != 0 ? OwnedByThread(Instance, Capture, ThreadId) : OwnedByThread(Instance, Candidate, ThreadId))
                        Queued |= NewOf(GetQueuedMessageWakeBits(Candidate), State.MessageQueue.ArrivalOf(i));
                }
            }
            else
            {
                if (!State.QueuedWakeBitsValid)
                {
                    uint All = 0;
                    foreach (Win32kMessage Candidate in State.MessageQueue)
                        All |= GetQueuedMessageWakeBits(Candidate);

                    State.QueuedWakeBits = All;
                    State.QueuedWakeBitsValid = true;
                }

                Queued = NewOf(State.QueuedWakeBits, State.MessageQueue.LastArrival);
            }

            uint Bits = GetQuittingThread(Instance, ThreadId) is { } Quitting ? Queued | NewOf(QS_POSTMESSAGE, Quitting.QuitArrival) : Queued;
            if ((WakeMask & QS_SENDMESSAGE) != 0 && (Look == null || Look.IsSentNew(State.LastSent)) && HasSentMessageFor(Instance, ThreadId))
                Bits |= QS_SENDMESSAGE;

            if ((WakeMask & QS_PAINT) != 0 && (Look == null || Look.IsPaintNew(Instance.WinHelper.PaintCandidates.Arrivals)) && FindDirtyWindow(Instance, 0, ThreadId) != null)
                Bits |= QS_PAINT;

            if ((WakeMask & QS_TIMER) != 0 && FindDueTimer(Instance, State, 0, ThreadId, After: Look?.TimerTime ?? long.MinValue) != null)
                Bits |= QS_TIMER;

            return Bits & WakeMask;

            uint NewOf(uint Kinds, ulong Arrival)
            {
                if ((Kinds & QS_POSTMESSAGE) != 0)
                    Kinds |= QS_ALLPOSTMESSAGE;
                return Look == null ? Kinds : Look.NewOf(Kinds, Arrival);
            }
        }

        private static uint GetMessageWakeBits(uint Message)
        {
            if (Message >= WM_LBUTTONDOWN && Message <= WM_MOUSEHWHEEL)
                return QS_MOUSEBUTTON;

            switch (Message)
            {
                case WM_INPUT:
                    return QS_RAWINPUT;
                case WM_MOUSEMOVE:
                    return QS_MOUSEMOVE;
                case WM_KEYDOWN:
                case WM_KEYUP:
                case WM_CHAR:
                case WM_SYSKEYDOWN:
                case WM_SYSKEYUP:
                case WM_SYSCHAR:
                    return QS_KEY;
                default:
                    return QS_POSTMESSAGE;
            }
        }

        private static bool Is64(BinaryEmulator Instance) => Instance.WinHelper.PointerSize == 8;

        internal static int MessageSize(bool Wide) => Wide ? MSG64_SIZE : MSG32_SIZE;

        internal static bool WriteMessage(BinaryEmulator Instance, ulong Address, Win32kMessage Message, WindowsThreadState Reader)
        {
            int Size = MessageSize(Is64(Instance));
            if (Address == 0 || !Instance.IsRegionMapped(Address, (uint)Size))
                return false;

            Span<byte> Buffer = stackalloc byte[MSG64_SIZE].Slice(0, Size);
            FormatMessage(Instance, Message, Reader, Buffer);
            if (!Instance.WriteMemory(Address, Buffer))
                return false;

            NoteRead(Reader, Message);
            return true;
        }

        internal static void FormatMessage(BinaryEmulator Instance, in Win32kMessage Message, WindowsThreadState Reader, Span<byte> Buffer)
        {
            // NT: the thread keeps the character of a packet key for TranslateMessage, and the program sees only the key.
            ulong WParam = Message.WParam;
            if (Message.IsInput && Message.Message is >= WM_KEYDOWN and <= WM_SYSKEYUP && (byte)WParam == VkPacket)
            {
                if (Reader != null)
                    Reader.PacketCharacter = (char)(WParam >> 16);
                WParam = VkPacket;
            }

            int X = Message.X;
            int Y = Message.Y;
            Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.ContextPerMonitor, Win32kDpi.GetThreadContext(Instance, Reader));

            Buffer.Clear();
            if (Is64(Instance))
            {
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x00, 8), Message.Hwnd);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x08, 4), Message.Message);
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x10, 8), WParam);
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x18, 8), Message.LParam);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x20, 4), Message.Time);
                BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x24, 4), X);
                BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x28, 4), Y);
            }
            else
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x00, 4), (uint)Message.Hwnd);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x04, 4), Message.Message);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x08, 4), (uint)WParam);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x0C, 4), (uint)Message.LParam);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x10, 4), Message.Time);
                BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x14, 4), X);
                BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x18, 4), Y);
            }
        }

        private static void NoteRead(WindowsThreadState Reader, in Win32kMessage Message)
        {
            if (Reader == null)
                return;

            Reader.LastMessageX = Message.X;
            Reader.LastMessageY = Message.Y;
            Reader.LastMessageTime = Message.Time;
            Reader.MessageExtraInfo = Message.ExtraInfo;
        }

        internal static bool TryReadMessage(BinaryEmulator Instance, ulong Address, out Win32kMessage Message)
        {
            bool Wide = Is64(Instance);
            int Size = Wide ? MSG64_SIZE : MSG32_SIZE;
            Message = default;
            if (Address == 0 || !Instance.IsRegionMapped(Address, (uint)Size))
                return false;

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan((ulong)Size);
            if (!Instance.ReadMemory(Address, Buffer.Slice(0, Size), (uint)Size))
                return false;

            Message = Wide
                ? new Win32kMessage(
                    BinaryPrimitives.ReadUInt64LittleEndian(Buffer.Slice(0x00, 8)),
                    BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x08, 4)),
                    BinaryPrimitives.ReadUInt64LittleEndian(Buffer.Slice(0x10, 8)),
                    BinaryPrimitives.ReadUInt64LittleEndian(Buffer.Slice(0x18, 8)),
                    BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x20, 4)),
                    BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x24, 4)),
                    BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x28, 4)))
                : new Win32kMessage(
                    BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x00, 4)),
                    BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x04, 4)),
                    BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x08, 4)),
                    BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x0C, 4)),
                    BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(0x10, 4)),
                    BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x14, 4)),
                    BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(0x18, 4)));
            return true;
        }

        // Scratch list. Do not hold it across a guest call.
        internal static List<GdiClipRect> GetPaintArea(BinaryEmulator Instance, WinWindow Window, out GdiClipRect Bounds)
        {
            Win32kState State = GetState(Instance);
            List<GdiClipRect> Area = State.PaintArea;
            GetUpdateRegion(Instance, Window, Area);

            GdiClipRect[] Visible = Instance.WinHelper.GetWindowClip(Window.Hwnd);
            if (Visible != null)
            {
                List<GdiClipRect> Shown = State.DcArea;
                Shown.Clear();
                AddSurfaceRectsAsClient(Instance, Window.Hwnd, Visible, Shown);
                IntersectRegion(Instance, Area, CollectionsMarshal.AsSpan(Shown));
            }

            GetRegionBounds(Area, out Bounds);
            return Area;
        }

        private static int PaintStructEraseOffset(bool Wide) => Wide ? 0x08 : 0x04;

        internal static bool WritePaintStruct(BinaryEmulator Instance, ulong PaintStructPtr, ulong Hdc, in GdiClipRect Area, bool Erase)
        {
            bool Wide = Is64(Instance);
            int Size = Wide ? PAINTSTRUCT64_SIZE : PAINTSTRUCT32_SIZE;
            if (PaintStructPtr == 0 || !Instance.IsRegionMapped(PaintStructPtr, (uint)Size))
                return false;

            int RectOffset = PaintStructEraseOffset(Wide) + 4;
            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan((ulong)Size);
            Buffer.Clear();
            if (Wide)
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x00, 8), Hdc);
            else
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x00, 4), (uint)Hdc);

            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(RectOffset - 4, 4), Erase ? 1 : 0);
            WriteGuestRect(Buffer.Slice(RectOffset), Area);
            return Instance.WriteMemory(PaintStructPtr, Buffer.Slice(0, Size));
        }

        // NT: xxxBeginPaint. A PaintStructPtr of zero is the kernel's own paint, which has no PAINTSTRUCT.
        internal static ulong BeginPaint(BinaryEmulator Instance, WinWindow Window, ulong PaintStructPtr, out bool SendErase, out uint Error)
        {
            SendErase = false;
            Error = 0;

            ulong Hdc = GetClientDc(Instance, Window);
            if (Hdc == 0)
                return 0;

            List<GdiClipRect> PaintArea = GetPaintArea(Instance, Window, out GdiClipRect Bounds);

            bool Owed = Window.PaintPending;
            bool Erase = Window.SendEraseBackground;
            if (Erase)
            {
                Window.SendEraseBackground = false;
                Window.BackgroundUnerased = false;
            }

            if (PaintStructPtr != 0 && !WritePaintStruct(Instance, PaintStructPtr, Hdc, Bounds, Window.BackgroundUnerased))
            {
                ReleaseDeviceContext(Instance, Hdc);
                Error = ERROR_INVALID_PARAMETER;
                return 0;
            }

            Window.UpdateDirty = false;
            SetDcPaintArea(Instance, Hdc, PaintArea);
            ClearUpdateArea(Instance, Window);
            SendErase = Erase && Owed && !Window.Minimized && PaintArea.Count != 0;
            return Hdc;
        }

        // NT: xxxBeginPaint sends WM_NCPAINT, then WM_ERASEBKGND, then WM_NCPAINT to each child that owes only its
        // frame (xxxSendChildNCPaint). The kernel's own paint (xxxDWP_Paint) ends with EndPaint and answers zero.
        // True when a window procedure was entered.
        internal static bool ContinuePaint(BinaryEmulator Instance, WinPaintBegin Paint, ulong Answer, out ulong Result)
        {
            if (Paint.Step == WinPaintStep.Erase)
            {
                RecordPaintErase(Instance, Paint, Answer != 0);
                Paint.Step = WinPaintStep.Children;
            }

            WinWindow Window = Instance.WinHelper.GetWindow(Paint.Hwnd);
            if (Paint.Step == WinPaintStep.Start)
            {
                Paint.Step = WinPaintStep.NonClient;
                if (Window != null && Window.SendNcPaint && SendNcPaint(Instance, Window, Paint))
                {
                    Result = 0;
                    return true;
                }
            }

            if (Paint.Step == WinPaintStep.NonClient)
            {
                bool SendErase = false;
                Paint.Hdc = Window == null ? 0 : BeginPaint(Instance, Window, Paint.PaintStruct, out SendErase, out Paint.Error);
                if (Paint.Hdc == 0)
                    return FinishPaint(Instance, Paint, out Result);

                Paint.Step = WinPaintStep.Erase;
                if (SendErase && IsOwnedByCurrentThread(Instance, Window)
                    && InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_ERASEBKGND, Paint.Hdc, 0, Paint))
                {
                    Result = 0;
                    return true;
                }

                if (SendErase)
                    RecordPaintErase(Instance, Paint, false);

                Paint.Step = WinPaintStep.Children;
            }

            if (Window != null && Paint.Children == null)
            {
                foreach (ulong ChildHwnd in Window.Children)
                {
                    WinWindow Child = Instance.WinHelper.GetWindow(ChildHwnd);
                    if (Child != null && Child.SendNcPaint && !Child.PaintPending)
                    {
                        Paint.Children = new List<ulong>(Window.Children);
                        break;
                    }
                }
            }

            while (Paint.Children != null && Paint.NextChild < Paint.Children.Count)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(Paint.Children[Paint.NextChild++]);
                if (Child != null && Child.SendNcPaint && !Child.PaintPending && SendNcPaint(Instance, Child, Paint))
                {
                    Result = 0;
                    return true;
                }
            }

            return FinishPaint(Instance, Paint, out Result);
        }

        // NT: xxxSendNCPaint. The flag clears even when the procedure cannot be called.
        private static bool SendNcPaint(BinaryEmulator Instance, WinWindow Window, WinPaintBegin Paint)
        {
            Window.SendNcPaint = false;
            return IsOwnedByCurrentThread(Instance, Window)
                && InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_NCPAINT, NcPaintWholeFrame, 0, Paint);
        }

        // NT: a zero WM_ERASEBKGND answer leaves the erase to the paint, and PAINTSTRUCT.fErase says so.
        private static void RecordPaintErase(BinaryEmulator Instance, WinPaintBegin Paint, bool Erased)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Paint.Hwnd);
            if (Window != null)
                Window.BackgroundUnerased = !Erased;

            if (Paint.PaintStruct != 0)
                WritePaintErase(Instance, Paint.PaintStruct, !Erased);
        }

        private static bool FinishPaint(BinaryEmulator Instance, WinPaintBegin Paint, out ulong Result)
        {
            Result = 0;
            if (Paint.PaintStruct == 0)
            {
                if (!Paint.KeepsDc)
                    ReleaseDeviceContext(Instance, Paint.Hdc, EndsPaint: true);
                return false;
            }

            if (Paint.Hdc == 0)
            {
                if (Paint.Error != 0)
                    Instance.SetLastWinError(Paint.Error);

                return false;
            }

            Instance.SetLastWinError(0);
            Result = Paint.Hdc;
            return false;
        }

        private const ulong NcPaintWholeFrame = 1;

        internal static void WritePaintErase(BinaryEmulator Instance, ulong PaintStructPtr, bool Erase)
        {
            Span<byte> Value = stackalloc byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(Value, Erase ? 1 : 0);
            Instance.WriteMemory(PaintStructPtr + (ulong)PaintStructEraseOffset(Is64(Instance)), Value);
        }

        /// <summary>
        /// Reads a UNICODE_STRING in the layout of the guest architecture.
        /// </summary>
        internal static string ReadUnicodeString(BinaryEmulator Instance, ulong Address)
        {
            if (Address == 0)
                return null;

            return Instance.WinHelper.TryReadUnicodeString(Address, out string Value, out _) ? Value : null;
        }

        // NT: user32 passes an atom class as a UNICODE_STRING whose Buffer holds the atom itself.
        internal static WinWindowClass ResolveWindowClass(BinaryEmulator Instance, ulong InstanceHandle, ulong ClassNamePtr)
        {
            if (!Instance.WinHelper.TryReadPointer(ClassNamePtr + (ulong)Instance.WinHelper.PointerSize, out ulong Buffer))
                return null;

            WinWindowClass WindowClass;
            if (Buffer != 0 && Buffer <= 0xFFFF)
            {
                WindowClass = Instance.WinHelper.GetWindowClass((ushort)Buffer);
            }
            else
            {
                string Name = ReadUnicodeString(Instance, ClassNamePtr);
                WindowClass = string.IsNullOrEmpty(Name) ? null : Instance.WinHelper.GetWindowClass(InstanceHandle, Name, string.Empty);
            }

            return WindowClass != null && ClassAnswersModule(WindowClass, InstanceHandle) ? WindowClass : null;
        }

        private const uint ClassStyleGlobal = 0x4000;

        // NT: a private class answers only its module (bits 16 to 31 of the handle), a global class any module.
        private static bool ClassAnswersModule(WinWindowClass WindowClass, ulong Module)
        {
            return Module == 0 || (WindowClass.Style & ClassStyleGlobal) != 0
                || (ushort)(WindowClass.InstanceHandle >> 16) == (ushort)(Module >> 16);
        }

        /// <summary>
        /// Reads a LARGE_STRING in the layout of the guest architecture. The high bit of MaximumLength selects ANSI.
        /// </summary>
        internal static string ReadLargeString(BinaryEmulator Instance, ulong Address)
        {
            if (Address == 0 || Address <= 0xFFFF)
                return null;

            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            if (!Instance.IsRegionMapped(Address, 8 + PointerSize))
                return null;

            uint Length = Instance._emulator.ReadMemoryUInt(Address) & 0x7FFFFFFF;
            uint MaximumLength = Instance._emulator.ReadMemoryUInt(Address + 4);
            ulong Buffer = Instance.WinHelper.ReadPointer(Address + 8);

            if (Buffer == 0 || Length == 0)
                return string.Empty;

            if (!Instance.IsRegionMapped(Buffer, Length))
                return null;

            return ReadText(Instance, Buffer, (int)Length, Ansi: (MaximumLength & 0x80000000u) != 0);
        }

        private static string ReadText(BinaryEmulator Instance, ulong Address, int MaxBytes, bool Ansi)
        {
            string Text = Instance._emulator.ReadMemoryString(Address, MaxBytes, Ansi ? Encoding.Latin1 : Encoding.Unicode)?.TrimEnd('\0');
            return Ansi && Text != null ? Instance.WinHelper.FromAnsiBytes(Encoding.Latin1.GetBytes(Text)) : Text;
        }

        internal static uint WindowClassSize(BinaryEmulator Instance) => 16 + 8 * (uint)Instance.WinHelper.PointerSize;

        /// <summary>
        /// Reads a WNDCLASSEXW in the layout of the guest architecture.
        /// </summary>
        internal static bool TryReadWindowClass(BinaryEmulator Instance, ulong Address, out Win32kWindowClassDefinition Class)
        {
            Class = default;
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            if (Address == 0 || !Instance.IsRegionMapped(Address, WindowClassSize(Instance)))
                return false;

            Class.cbSize = Instance._emulator.ReadMemoryUInt(Address + 0);
            Class.style = Instance._emulator.ReadMemoryUInt(Address + 4);
            Class.lpfnWndProc = Instance.WinHelper.ReadPointer(Address + 8);
            Class.cbClsExtra = (int)Instance._emulator.ReadMemoryUInt(Address + 8 + PointerSize);
            Class.cbWndExtra = (int)Instance._emulator.ReadMemoryUInt(Address + 12 + PointerSize);
            Class.hInstance = Instance.WinHelper.ReadPointer(Address + 16 + PointerSize);
            Class.hIcon = Instance.WinHelper.ReadPointer(Address + 16 + PointerSize * 2);
            Class.hCursor = Instance.WinHelper.ReadPointer(Address + 16 + PointerSize * 3);
            Class.hbrBackground = Instance.WinHelper.ReadPointer(Address + 16 + PointerSize * 4);
            Class.lpszMenuName = Instance.WinHelper.ReadPointer(Address + 16 + PointerSize * 5);
            Class.lpszClassName = Instance.WinHelper.ReadPointer(Address + 16 + PointerSize * 6);
            Class.hIconSm = Instance.WinHelper.ReadPointer(Address + 16 + PointerSize * 7);
            return true;
        }

        /// <summary>
        /// Writes a WNDCLASSEXW in the layout of the guest architecture.
        /// </summary>
        internal static bool TryWriteWindowClass(BinaryEmulator Instance, ulong Address, WinWindowClass Class, ulong Procedure)
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            if (Address == 0 || Class == null || !Instance.IsRegionMapped(Address, WindowClassSize(Instance)))
                return false;

            return Instance._emulator.WriteMemory(Address + 0, WindowClassSize(Instance))
                && Instance._emulator.WriteMemory(Address + 4, Class.Style)
                && Instance.WinHelper.WritePointer(Address + 8, Procedure)
                && Instance._emulator.WriteMemory(Address + 8 + PointerSize, (uint)Class.ClassExtraBytes)
                && Instance._emulator.WriteMemory(Address + 12 + PointerSize, (uint)Class.WindowExtraBytes)
                && Instance.WinHelper.WritePointer(Address + 16 + PointerSize, Class.InstanceHandle)
                && Instance.WinHelper.WritePointer(Address + 16 + PointerSize * 2, Class.IconHandle)
                && Instance.WinHelper.WritePointer(Address + 16 + PointerSize * 3, Class.CursorHandle)
                && Instance.WinHelper.WritePointer(Address + 16 + PointerSize * 4, Class.BackgroundBrush)
                && Instance.WinHelper.WritePointer(Address + 16 + PointerSize * 5, 0)
                && Instance.WinHelper.WritePointer(Address + 16 + PointerSize * 6, Class.Atom)
                && Instance.WinHelper.WritePointer(Address + 16 + PointerSize * 7, Class.SmallIconHandle);
        }

        internal static ulong DispatchMessage(BinaryEmulator Instance, Win32kMessage Message, out bool Deferred)
        {
            Deferred = false;

            WinWindow Window = Message.Hwnd == 0 ? null : Instance.WinHelper.GetWindow(Message.Hwnd);
            if (Message.Hwnd != 0 && Window == null)
            {
                Instance.SetLastWinError(ERROR_INVALID_WINDOW_HANDLE);
                return 0;
            }

            if (Window == null)
                return 0;

            return DefaultWindowProc(Instance, Window, Message.Message, Message.WParam, Message.LParam, false, out Deferred);
        }

        private const int MaxHostInputEventsPerDrain = 64;

        private static readonly AnnouncedWork HostInput = new("host input");

        internal static bool IsHostInputAwaited(BinaryEmulator Instance) => HostEventQueue.HasPending && Instance.HasActiveGetMessageWait();

        internal static int HostInputDelayMs(BinaryEmulator Instance) => IsHostInputAwaited(Instance) ? HostInput.DelayMs(Instance.WakeSignal) : HostWorkDelay.Quiet;

        internal static void DrainHostEvents(BinaryEmulator Instance)
        {
            if (!HostEventQueue.HasPending)
                return;

            HostInput.BeginTry(Instance.WakeSignal);
            TakeHostEvents(Instance, out bool MoreQueued);
            if (MoreQueued)
                HostInput.TryAgain();
            HostInput.EndTry(Instance);
        }

        private static void TakeHostEvents(BinaryEmulator Instance, out bool MoreQueued)
        {
            MoreQueued = false;
            Instance.WinHelper.Taskbar.DeliverHostEvents();

            // Nothing can be delivered before the guest makes a window visible, and the host queue must survive
            // until then: consuming the repaint flag (or draining input) here would discard the only events a
            // thread parked in MsgWaitForMultipleObjectsEx can ever be woken by.
            ulong TopVisible = Instance.WinHelper.GetTopVisibleWindow();
            if (TopVisible == 0)
                return;

            ulong Presented = Instance.WinHelper.PresentedWindow;
            if (Presented == 0)
                Presented = Instance.WinHelper.GetForegroundWindow();
            if (Presented == 0)
                Presented = TopVisible;

            Win32kDpi.DrainHostDpiChange(Instance);

            // A host repaint the backing store could not serve has erased every control with it.
            bool Present = false;
            if (HostEventQueue.ConsumeRepaint())
            {
                if (Instance.WinHelper.UsesTopLevelHost)
                {
                    foreach (ulong TopLevel in Instance.WinHelper.TopLevelWindows)
                    {
                        WinWindow Shown = Instance.WinHelper.GetWindow(TopLevel);
                        if (Shown != null && Shown.Visible && !Shown.Destroyed)
                            InvalidateWholeWindow(Instance, Shown, RdwForOwner);
                    }
                }
                else
                {
                    InvalidateWholeWindow(Instance, Instance.WinHelper.GetWindow(Presented), RdwForOwner);
                }

                Present = true;
            }

            // The erase took the compositor's frames too.
            if (Present)
            {
                Instance.WinHelper.Composition.Compositor.RedrawAll(Instance);
                Instance.WinHelper.ForeignFrames.Redraw(0);
            }

            while (HostEventQueue.TryTakeRepaint(out ulong RepaintWindow))
            {
                WinWindow Repainted = Instance.WinHelper.GetWindow(RepaintWindow);
                if (Repainted != null)
                {
                    InvalidateWholeWindow(Instance, Repainted, RdwForOwner);
                    Instance.WinHelper.Composition.Compositor.Redraw(Instance, RepaintWindow);
                    Instance.WinHelper.ForeignFrames.Redraw(RepaintWindow);
                    Present = true;
                }
            }

            Win32kState State = GetState(Instance);
            int Taken = 0;
            while (Taken < MaxHostInputEventsPerDrain && HostEventQueue.TryDequeue(out HostEventQueue.HostEvent Event))
            {
                Taken++;
                SettleKeyState(State);
                DeliverHostEvent(Instance, State, in Event, Presented, ref Present);
            }

            if (Present)
                Instance.WinHelper.PresentDesktop();

            MoreQueued = Taken == MaxHostInputEventsPerDrain;
        }

        private static void DeliverHostEvent(BinaryEmulator Instance, Win32kState State, in HostEventQueue.HostEvent Event, ulong Presented, ref bool Present)
        {
            uint Message = Event.Message;
            ulong WParam = Event.WParam;
            ulong LParam = Event.LParam;
            ulong Source = Event.Window;
            bool SourceGone = Source != 0 && Instance.WinHelper.GetWindow(Source) == null;

            // Host focus belongs to the application, so it counts even when its window is gone.
            if (Message == WM_SETFOCUS || Message == WM_KILLFOCUS)
            {
                if (SourceGone && Source == State.PopupInFront && Message == WM_KILLFOCUS)
                {
                    ForgetPopupInFront(Instance, State);
                    return;
                }

                ApplyHostFocus(Instance, State, SourceGone ? 0 : Source, Message == WM_SETFOCUS, Event.Tick);
                return;
            }

            if ((State.FocusYielded || State.StartForegroundRightUntil != 0) && (IsKeyMessage(Message) || IsButtonDown(Message, out _)))
            {
                // The host never moved its focus away, so it does not report it again.
                if (State.FocusYielded)
                    ApplyHostFocus(Instance, State, SourceGone ? 0 : Source, true, Event.Tick);

                State.StartForegroundRightUntil = 0;
                PublishForegroundRight(Instance, State);
            }

            // The host has cleared the extended bit of its right Shift key.
            if (IsKeyMessage(Message) && (byte)WParam == VkShift && (byte)(LParam >> 16) == RightShiftScanCode)
                LParam |= KeyLParamExtended;

            // NT: the state of a key belongs to the desktop, whatever becomes of its message.
            TrackKeyState(State, Message, WParam, LParam);

            if (SourceGone)
                return;

            if (Event.Answers != 0 && Instance.WinHelper.GetWindow(Source) is { } Asker
                && Event.Answers < (Message == WM_SIZE ? Asker.SizeRevision : Asker.MoveRevision))
            {
                // The host can hold what it refused, so it is told the place of the guest again.
                Present = true;
                return;
            }

            ulong Root = Source != 0 ? Source : Presented;
            if (Event.ScreenPoint && !TryRouteScreenPointer(Instance, in Event, ref Root))
                return;

            if (Message == HostEventQueue.PressElsewhere)
            {
                MenuLoop.EndAll(Instance);
                return;
            }

            if (Message == HostEventQueue.PointerLeft)
            {
                State.Track.PointerLeft(Instance, Root);
                return;
            }

            if (Message == WM_SYSCOMMAND)
            {
                PostMessage(Instance, Root, Message, WParam, LParam);
                return;
            }

            if (Message == HostEventQueue.RawMouseMotion)
            {
                ulong RawTarget = Instance.WinHelper.GetForegroundWindow();
                Win32kRawInput.DeliverHostRawMouse(Instance, RawTarget != 0 ? RawTarget : Root, unchecked((int)(uint)WParam), unchecked((int)(uint)LParam));
                return;
            }

            if (Message == WM_MOUSEMOVE && !Event.Injected && TakeWarpEcho(Instance, State, Root, in Event))
                return;

            if (IsPointerInput(Message))
            {
                State.Track.PointerIn(Root);
                LParam = TrackHostPointer(Instance, State, Root, in Event);

                if (State.CursorHiddenWhileTyping)
                {
                    State.CursorHiddenWhileTyping = false;
                    ApplyCursor(Instance, State);
                }
            }
            else if (Message == WM_SIZE || Message == WM_MOVE)
            {
                bool Changed = Message == WM_SIZE
                    ? ApplyHostResize(Instance, Root, WParam, LParam)
                    : ApplyHostMove(Instance, Root, WParam, LParam);

                // NT delivers WM_SIZE and WM_MOVE from DefWindowProc's answer to WM_WINDOWPOSCHANGED.
                if (Changed)
                    QueueWindowPosChanged(Instance, State, Root, Message == WM_SIZE ? SwpNoMove | SwpNoClientMove : SwpNoSize | SwpNoClientSize);

                Present = true;
                return;
            }

            if (Win32kRawInput.DeliverHostEvent(Instance, Root, Message, WParam, LParam))
            {
                if (!Event.Outside && TryRouteNonClient(Instance, State, Root, Message, WParam, LParam, in Event))
                    return;

                (int X, int Y) = IsWheel(Message) ? HostPointOnScreen(Instance, Root, in Event) : (State.CursorScreenX, State.CursorScreenY);
                ulong Target = ResolveInputTarget(Instance, Root, Message, X, Y, !State.MouseInPointer, ref LParam);
                bool WaitsForReader = Event.Outside || IsPointerInput(Message) && GetCaptureWindow(Instance) != 0;
                PostInput(Instance, State, Target, Message, WParam, LParam, Event with { Outside = WaitsForReader }, !WaitsForReader && AsksForHit(Instance, Target, Message));

                if (State.MouseInPointer && (!Event.Outside || GetCaptureWindow(Instance) != 0))
                    PostPointerMessage(Instance, State, Target, Message, WParam, in Event);
            }
        }

        // NT gives pointer input to the capture window wherever the point is, but wheel input to the window under the
        // point (CMouseProcessor::ProcessMouseWheel). A disabled window under the point takes none.
        private static bool TryRouteScreenPointer(BinaryEmulator Instance, in HostEventQueue.HostEvent Event, ref ulong Root)
        {
            ulong Capture = IsWheel(Event.Message) ? 0 : GetCaptureWindow(Instance);
            if (Capture != 0 && Instance.WinHelper.GetRootWindow(Instance.WinHelper.GetWindow(Capture)) is WinWindow CaptureRoot)
            {
                Root = CaptureRoot.Hwnd;
                return true;
            }

            (int X, int Y) = HostPointOnScreen(Instance, Root, in Event);
            WinWindow Hit = TopLevelFromPoint(Instance, X, Y);
            if (Hit == null)
            {
                ulong Foreground = Instance.WinHelper.GetForegroundWindow();
                if (Foreground != 0)
                    Root = Foreground;

                return true;
            }

            if ((Hit.Style & WindowStyleDisabled) != 0)
                return false;

            Root = Hit.Hwnd;
            return true;
        }

        // The host window can lag behind a guest move, so the point goes through the screen. The host reports points in
        // the area it shows, the client area and the non-client area the guest draws.
        private static ulong TrackHostPointer(BinaryEmulator Instance, Win32kState State, ulong Root, in HostEventQueue.HostEvent Event)
        {
            (State.CursorScreenX, State.CursorScreenY) = HostPointOnScreen(Instance, Root, in Event);
            (int X, int Y) = PointInClient(Instance, Instance.WinHelper.GetWindow(Root), State.CursorScreenX, State.CursorScreenY);
            return HostEventQueue.MakeLParam(X, Y);
        }

        // The host gives a point in the pixels of the window it came through. Injected input has real pixels.
        private static (int X, int Y) HostPointOnScreen(BinaryEmulator Instance, ulong Root, in HostEventQueue.HostEvent Event)
        {
            int OriginX = Event.OriginX;
            int OriginY = Event.OriginY;

            // A wheel message has the point on the screen.
            if (!Event.HasOrigin && !IsWheel(Event.Message))
                GetContentOrigin(Instance, Instance.WinHelper.GetWindow(Root), out OriginX, out OriginY);

            int X = (short)(Event.LParam & 0xFFFF) + OriginX;
            int Y = (short)((Event.LParam >> 16) & 0xFFFF) + OriginY;
            WinWindow Through = Event.Injected ? null : Instance.WinHelper.GetWindow(Event.Window != 0 ? Event.Window : Root);

            // The host window reaches up to one guest pixel further than the window of the guest.
            if (Through != null && GuestDisplay.Scaled && Event.HasOrigin && !Event.Outside)
            {
                GetClientRect(Instance, Through, out _, out _, out int Width, out int Height);
                GetContentInsets(Instance, Through, out int InsetLeft, out int InsetTop, out int InsetRight, out int InsetBottom);
                X = Math.Min(X, OriginX + Math.Max(InsetLeft + Width + InsetRight - 1, 0));
                Y = Math.Min(Y, OriginY + Math.Max(InsetTop + Height + InsetBottom - 1, 0));
            }

            if (Through != null)
                Win32kDpi.ConvertPoint(ref X, ref Y, Through.DpiContext, Win32kDpi.ContextPerMonitor);
            return (X, Y);
        }

        // NT posts non-client mouse messages with the hit code and the screen point.
        private static bool TryRouteNonClient(BinaryEmulator Instance, Win32kState State, ulong Root, uint Message, ulong WParam, ulong LParam, in HostEventQueue.HostEvent Event)
        {
            if (!IsPointerInput(Message) || GetCaptureWindow(Instance) != 0)
                return false;

            WinWindow Window = Instance.WinHelper.GetWindow(Root);
            if (Window == null || Window.ParentHwnd != 0 || Window.OwnFrame != null)
                return false;

            (int X, int Y) = PointIn(Window, State.CursorScreenX, State.CursorScreenY);
            uint Hit = FindNCHit(Instance, Window, X, Y);
            if (Hit == HtClient || Hit == HtNowhere && !IsInGuestFrame(Instance, Window, X, Y))
                return false;

            // A press that is not read yet can still start a capture, so a drag over the frame waits for the reader too.
            bool Drags = Message is WM_LBUTTONUP or WM_RBUTTONUP or WM_MBUTTONUP or WM_XBUTTONUP
                || Message == WM_MOUSEMOVE && (GetMouseKeys(Instance) & MouseButtonKeys) != 0;
            if (IsServedFramePart(Hit, Message) || Drags)
                PostInput(Instance, State, Root, Message, WParam, LParam, Event with { Outside = true }, false);
            else
                State.Track.PointerLeft(Instance, Root);

            return true;
        }

        private static bool IsServedFramePart(uint Hit, uint Message)
            => Hit is HtMenu or HtVScroll or HtHScroll or HtBottomLeft or HtBottomRight || Hit is HtCaption or HtSysMenu && Message is WM_RBUTTONDOWN or WM_RBUTTONUP;

        // NT asks every window. The host has the frame of a top level window that did not make its own.
        private static bool AsksForHit(BinaryEmulator Instance, ulong Hwnd, uint Message)
            => IsPointerInput(Message) && Instance.WinHelper.GetWindow(Hwnd) is { } Window && (Window.ParentHwnd != 0 || Window.OwnFrame != null);

        private static bool IsInGuestFrame(BinaryEmulator Instance, WinWindow Window, int ScreenX, int ScreenY)
        {
            GetClientRect(Instance, Window, out _, out _, out int Width, out int Height);
            GetContentOrigin(Instance, Window, out int Left, out int Top);
            GetContentInsets(Instance, Window, out int InsetLeft, out int InsetTop, out int InsetRight, out int InsetBottom);
            return RectContains(MakeRect(Left, Top, (uint)(Width + InsetLeft + InsetRight), (uint)(Height + InsetTop + InsetBottom)), ScreenX, ScreenY);
        }

        internal const uint NonClientMouseDelta = WM_MOUSEMOVE - 0x00A0;

        private const uint SwpPositionFlags = SwpNoSize | SwpNoMove | SwpNoClientSize | SwpNoClientMove;

        private static void QueueWindowPosChanged(BinaryEmulator Instance, Win32kState State, ulong Hwnd, uint Flags)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return;

            if (!Window.PendingWindowPosChanged)
            {
                Window.PendingWindowPosChanged = true;
                Window.PendingWindowPosFlags = SwpPositionFlags;
                State.PendingWindowPosChanged.Enqueue(Hwnd);
                State.LastSent = State.MessageQueue.NoteArrival();
                Instance.WakeSignal.Bump();
            }

            Window.PendingWindowPosFlags &= Flags | ~SwpPositionFlags;
        }

        private const byte VkLButton = 0x01;
        private const byte VkRButton = 0x02;
        private const byte VkMButton = 0x04;
        private const byte VkXButton1 = 0x05;
        private const uint KeyLParamExtended = 0x01000000;

        private static bool IsKeyMessage(uint Message) => Message is WM_KEYDOWN or WM_KEYUP or WM_SYSKEYDOWN or WM_SYSKEYUP;

        private static byte ChangedKey(uint Message, ulong WParam, out bool Down)
        {
            if (IsNonClientMouse(Message))
                Message += NonClientMouseDelta;

            Down = Message is WM_KEYDOWN or WM_SYSKEYDOWN or WM_LBUTTONDOWN or WM_RBUTTONDOWN or WM_MBUTTONDOWN or WM_XBUTTONDOWN;
            return Message switch
            {
                WM_KEYDOWN or WM_KEYUP or WM_SYSKEYDOWN or WM_SYSKEYUP => (byte)WParam,
                WM_LBUTTONDOWN or WM_LBUTTONUP => VkLButton,
                WM_RBUTTONDOWN or WM_RBUTTONUP => VkRButton,
                WM_MBUTTONDOWN or WM_MBUTTONUP => VkMButton,
                WM_XBUTTONDOWN or WM_XBUTTONUP => XButtonKey(WParam),
                _ => 0,
            };
        }

        private static void TrackKeyState(Win32kState State, uint Message, ulong WParam, ulong LParam)
        {
            byte Key = ChangedKey(Message, WParam, out bool Down);
            ChangeKey(State, Key, LParam, Down);
            if (!IsKeyMessage(Message))
                return;

            byte Previous = State.KeyDownMessage[Key];
            byte Held = !IsKeyDown(State, Key) ? (byte)0 : !Down ? Previous : Message == WM_SYSKEYDOWN ? (byte)2 : (byte)1;
            State.KeysHeld += (Held != 0 ? 1 : 0) - (Previous != 0 ? 1 : 0);
            State.KeyDownMessage[Key] = Held;
        }

        private static void ChangeKey(Win32kState State, byte Key, ulong LParam, bool Down)
        {
            SetKeyDown(State.KeyState, Key, LParam, Down, State.KeyPressedSinceQuery);
            State.UnreadKeys[Key] = true;
            if (Key is VkShift or VkControl or VkMenu)
                State.UnreadKeys[SideOf(Key, LParam)] = true;
            State.KeyStateUnread = true;
        }

        private static void ReadKey(Win32kState State, in Win32kMessage Message)
        {
            byte Key = ChangedKey(Message.Message, Message.WParam, out bool Down);
            SetKeyDown(State.ReadKeyState, Key, Message.LParam, Down);
        }

        // Some input changes a key and is never read. NT posts such a change to the input queue (PostUpdateKeyStateEvent),
        // here it is taken over once all input before it has been read. Called before the next change and before a read.
        private static void SettleKeyState(Win32kState State)
        {
            if (!State.KeyStateUnread || State.MessageQueue.InputCount != 0)
                return;

            // NT: afUpdateKeyState. A state that SetKeyboardState gave another key stays.
            for (int Key = 0; Key < KeyStateSize; Key++)
            {
                if (State.UnreadKeys[Key])
                    State.ReadKeyState[Key] = State.KeyState[Key];
            }

            State.UnreadKeys.AsSpan().Clear();
            State.KeyStateUnread = false;
        }

        internal static void SetKeyboardState(BinaryEmulator Instance, ReadOnlySpan<byte> Keys)
        {
            DrainHostEvents(Instance);

            Win32kState State = GetState(Instance);
            SettleKeyState(State);
            for (int Key = 0; Key < KeyStateSize; Key++)
                State.ReadKeyState[Key] = (byte)(Keys[Key] & (KeyStateDown | KeyStateToggled));
        }

        private static byte SideOf(byte Key, ulong LParam) =>
            (byte)(VkLShift + (Key - VkShift) * 2 + ((LParam & KeyLParamExtended) != 0 ? 1 : 0));

        private static byte XButtonKey(ulong WParam)
        {
            return (byte)(VkXButton1 + (((WParam >> 16) & 0xFFFF) == 2 ? 1 : 0));
        }

        // The keyboard table gives the right Shift key the extended bit, but its scan code has no prefix.
        internal static bool HasExtendedScanCode(ulong LParam)
            => (LParam & KeyLParamExtended) != 0 && (byte)(LParam >> 16) != RightShiftScanCode;

        // NT: the extended bit names the side of a modifier, and the unsided key stays down while the other side is held
        // (UpdateKeyStateForMessage, xxxUpdateGlobalsAndSendKeyEvent).
        private static void SetKeyDown(byte[] Keys, byte Key, ulong LParam, bool Down, byte[] Pressed = null)
        {
            if (Key is VkShift or VkControl or VkMenu)
            {
                byte Side = SideOf(Key, LParam);
                SetKeyDown(Keys, Side, Down, Pressed);
                if (!Down && (Keys[Side ^ 1] & KeyStateDown) != 0)
                    return;
            }

            SetKeyDown(Keys, Key, Down, Pressed);
        }

        private static void SetKeyDown(byte[] Keys, byte Key, bool Down, byte[] Pressed)
        {
            byte Previous = Keys[Key];
            if (Key == 0 || (Down && (Previous & KeyStateDown) != 0))
                return;

            Keys[Key] = (byte)(Down ? KeyStateDown | ((Previous & KeyStateToggled) ^ KeyStateToggled) : Previous & KeyStateToggled);
            if (Down && Pressed != null)
                Pressed[Key] = 1;
        }

        internal static ulong GetKeyState(BinaryEmulator Instance, byte Vk)
        {
            DrainHostEvents(Instance);

            Win32kState State = GetState(Instance);
            SettleKeyState(State);
            byte Value = State.ReadKeyState[Vk];

            // A held key reads 0xFF80, matching what user32 builds from its own cache.
            return (ulong)(((Value & 0x80) != 0 ? 0xFF80 : 0) | (Value & 0x01));
        }

        internal static ulong GetAsyncKeyState(BinaryEmulator Instance, byte Vk)
        {
            DrainHostEvents(Instance);

            Win32kState State = GetState(Instance);
            ulong Result = (ulong)(((State.KeyState[Vk] & 0x80) != 0 ? 0x8000 : 0) | State.KeyPressedSinceQuery[Vk]);
            State.KeyPressedSinceQuery[Vk] = 0;
            return Result;
        }

        internal static bool GetMouseInPointer(BinaryEmulator Instance)
        {
            return GetState(Instance).MouseInPointer;
        }

        internal const uint PointerIdMouse = 1;
        internal const uint PointerTypeMouse = 4;

        private const uint PointerFlagNew = 0x00000001;
        private const uint PointerFlagInRange = 0x00000002;
        private const uint PointerFlagInContact = 0x00000004;
        private const uint PointerFlagFirstButton = 0x00000010;
        private const uint PointerFlagSecondButton = 0x00000020;
        private const uint PointerFlagThirdButton = 0x00000040;
        private const uint PointerFlagPrimary = 0x00002000;
        private const uint PointerFlagConfidence = 0x00004000;
        private const uint PointerFlagDown = 0x00010000;
        private const uint PointerFlagUpdate = 0x00020000;
        private const uint PointerFlagUp = 0x00040000;

        private const uint PointerChangeNone = 0;
        private const uint PointerChangeFirstDown = 1;
        private const uint PointerChangeFirstUp = 2;
        private const uint PointerChangeSecondDown = 3;
        private const uint PointerChangeSecondUp = 4;
        private const uint PointerChangeThirdDown = 5;
        private const uint PointerChangeThirdUp = 6;

        // While mouse-in-pointer is on, Windows raises both messages.
        private static void PostPointerMessage(BinaryEmulator Instance, Win32kState State, ulong Target, uint Message, ulong WParam, in HostEventQueue.HostEvent Event)
        {
            uint PointerMessage;
            uint Change = PointerChangeNone;
            uint Buttons = (IsKeyDown(State, VkLButton) ? PointerFlagFirstButton : 0) | (IsKeyDown(State, VkRButton) ? PointerFlagSecondButton : 0)
                | (IsKeyDown(State, VkMButton) ? PointerFlagThirdButton : 0);

            switch (Message)
            {
                case WM_MOUSEMOVE:
                    PointerMessage = WM_POINTERUPDATE;
                    break;
                case WM_LBUTTONDOWN:
                    PointerMessage = WM_POINTERDOWN;
                    Change = PointerChangeFirstDown;
                    break;
                case WM_LBUTTONUP:
                    PointerMessage = WM_POINTERUP;
                    Change = PointerChangeFirstUp;
                    break;
                case WM_RBUTTONDOWN:
                    PointerMessage = WM_POINTERUPDATE;
                    Change = PointerChangeSecondDown;
                    break;
                case WM_RBUTTONUP:
                    PointerMessage = WM_POINTERUPDATE;
                    Change = PointerChangeSecondUp;
                    break;
                case WM_MBUTTONDOWN:
                    PointerMessage = WM_POINTERUPDATE;
                    Change = PointerChangeThirdDown;
                    break;
                case WM_MBUTTONUP:
                    PointerMessage = WM_POINTERUPDATE;
                    Change = PointerChangeThirdUp;
                    break;
                default:
                    return;
            }

            if (Instance.WinHelper.GetWindow(Target) == null)
                return;

            State.PointerScreenX = State.CursorScreenX;
            State.PointerScreenY = State.CursorScreenY;
            State.PointerTargetHwnd = Target;
            State.PointerButtonChange = Change;
            State.PointerFrameId++;

            uint Flags = PointerFlagInRange | PointerFlagPrimary | PointerFlagConfidence | Buttons;
            if (Buttons != 0)
                Flags |= PointerFlagInContact;

            Flags |= PointerMessage switch
            {
                WM_POINTERDOWN => PointerFlagDown,
                WM_POINTERUP => PointerFlagUp,
                _ => PointerFlagUpdate,
            };

            if (State.PointerFrameId == 1)
                Flags |= PointerFlagNew;

            State.PointerFlags = Flags;

            ulong PointerWParam = PointerIdMouse | ((ulong)(ushort)(Flags & 0xFFFF) << 16);
            (int X, int Y) = PointIn(Instance.WinHelper.GetWindow(Target), State.PointerScreenX, State.PointerScreenY);
            ulong PointerLParam = HostEventQueue.MakeLParam(X, Y);
            PostInput(Instance, State, Target, PointerMessage, PointerWParam, PointerLParam, in Event, AsksHit: false);
        }

        internal static bool TryWritePointerInfo(BinaryEmulator Instance, uint PointerId, Span<byte> Buffer)
        {
            Win32kState State = GetState(Instance);
            if (PointerId != PointerIdMouse || Buffer.Length < 0x60)
                return false;

            // NT: EditionDoPointerDPITransforms. The point stays in real pixels for a window that is per monitor aware.
            int X = State.PointerScreenX;
            int Y = State.PointerScreenY;
            if (Instance.WinHelper.GetWindow(State.PointerTargetHwnd) is { } Target && Win32kDpi.GetAwareness(Target.DpiContext) != Win32kDpi.AwarenessPerMonitor)
                Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.ContextPerMonitor, Win32kDpi.GetThreadContext(Instance));

            Buffer.Slice(0, 0x60).Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x00, 4), PointerTypeMouse);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x04, 4), PointerIdMouse);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x08, 4), State.PointerFrameId);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x0C, 4), State.PointerFlags);
            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x10, 8), Win32kRawInput.GetDevice(0).Handle);
            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x18, 8), State.PointerTargetHwnd);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x20, 4), X);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x24, 4), Y);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x30, 4), X);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x34, 4), Y);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x40, 4), Instance.WinHelper.KuserSharedData.CurrentTickCount);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x44, 4), 1);
            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x50, 8), Instance.GetEmulatedPerformanceCounter());
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x58, 4), State.PointerButtonChange);
            return true;
        }

        internal static void SetMouseInPointer(BinaryEmulator Instance, bool Enabled)
        {
            GetState(Instance).MouseInPointer = Enabled;
        }

        internal static void CopyKeyboardState(BinaryEmulator Instance, Span<byte> Destination)
        {
            DrainHostEvents(Instance);

            Win32kState State = GetState(Instance);
            SettleKeyState(State);
            State.ReadKeyState.AsSpan().CopyTo(Destination);
        }

        // A key released while the window is not focused reports no key up, so held keys are released here.
        private static void ApplyHostFocus(BinaryEmulator Instance, Win32kState State, ulong Window, bool Focused, long HostTick)
        {
            // A focus change from before the click can wait here until the program shows a window again.
            bool Overtaken = State.ForegroundTakenTick != 0 && HostTick <= State.ForegroundTakenTick;
            if (HostTick > State.ForegroundGrantTick)
                State.ForegroundGrantTick = 0;
            if (!Overtaken)
                State.ForegroundTakenTick = 0;
            State.FocusYielded = false;
            State.StartForegroundRightUntil = 0;
            PublishForegroundRight(Instance, State);

            if (Focused)
            {
                State.HostFocused = true;
                ApplyHostCursorClip(Instance, State);

                WinWindow Target = Instance.WinHelper.GetWindow(Window);
                if (Target?.Popup is { } Popup)
                    Target = Instance.WinHelper.GetWindow(Popup.Loop.NotifyHandle);
                Target ??= Instance.WinHelper.GetWindow(State.LastActiveWindow);
                Target ??= Instance.WinHelper.GetWindow(Instance.WinHelper.PresentedWindow);
                Target ??= Instance.WinHelper.GetWindow(Instance.WinHelper.GetTopVisibleWindow());

                if (Target != null)
                {
                    Instance.WinHelper.HostFocusTick = HostTick;
                    ActivateWindow(Instance, Target, true);
                    Instance.WinHelper.HostFocusTick = 0;
                }

                return;
            }

            if (!State.HostFocused && Instance.WinHelper.ForegroundWindow == 0)
                return;

            State.HostFocused = false;
            ulong Active = Instance.WinHelper.ActiveWindow;
            ReleaseHeldKeys(Instance, State, Active != 0 ? Active : Window);
            if (!Overtaken)
                DeactivateApplication(Instance, true);
        }

        // Between two guest programs the word of the session decides. The host sends its focus change later, or not at all.
        internal static void HearSessionForeground(BinaryEmulator Instance, bool Taken)
        {
            Win32kState State = GetState(Instance);
            if (Taken && Instance.WinHelper.GetForegroundWindow() != 0)
            {
                bool Focused = State.HostFocused;
                ApplyHostFocus(Instance, State, 0, false, Environment.TickCount64);
                State.FocusYielded = Focused;
            }
            else if (!Taken && State.FocusYielded)
            {
                ApplyHostFocus(Instance, State, 0, true, Environment.TickCount64);
            }
        }

        internal static void GrantForeground(BinaryEmulator Instance, long HostTick)
        {
            Win32kState State = GetState(Instance);
            State.ForegroundGrantTick = HostTick;
            PublishForegroundRight(Instance, State);
        }

        internal static void GiveStartForegroundRight(BinaryEmulator Instance)
        {
            const int StartMilliseconds = 30000;

            Win32kState State = GetState(Instance);
            State.StartForegroundRightUntil = Environment.TickCount64 + StartMilliseconds;
            PublishForegroundRight(Instance, State);
        }

        private static void NoteProvidedInput(BinaryEmulator Instance, Win32kState State)
        {
            State.ProvidedInput = true;
            PublishForegroundRight(Instance, State);
        }

        internal static long ForegroundRightUntil(BinaryEmulator Instance) => ForegroundRightUntil(GetState(Instance));

        private static long ForegroundRightUntil(Win32kState State)
            => State.ForegroundGrantTick != 0 || State.ProvidedInput ? long.MaxValue : State.StartForegroundRightUntil;

        // The processes that this one starts ask for it.
        private static void PublishForegroundRight(BinaryEmulator Instance, Win32kState State) => Instance.WinHelper.PublishForegroundRight(ForegroundRightUntil(State));

        // The host gives its focus to no hidden window.
        internal static void BringPopupToFront(BinaryEmulator Instance, WinWindow Popup, ulong Owner)
        {
            if (!HoldsForegroundHidden(Instance, Owner))
                return;

            GetState(Instance).PopupInFront = Popup.Hwnd;
            Instance.WinHelper.RequestHostActivation(Popup.Hwnd, true);
        }

        // NT: the hidden window keeps the foreground after its menu, and the click on an item was the last input.
        internal static void KeepForegroundAfterPopup(BinaryEmulator Instance, ulong Owner)
        {
            if (GetState(Instance).PopupInFront != 0 && HoldsForegroundHidden(Instance, Owner))
                GrantForeground(Instance, Environment.TickCount64);
        }

        private static bool HoldsForegroundHidden(BinaryEmulator Instance, ulong Owner)
            => Instance.WinHelper.GetRootWindow(Instance.WinHelper.GetWindow(Owner)) is { Visible: false } Root && Instance.WinHelper.ForegroundWindow == Root.Hwnd;

        private static void ForgetPopupInFront(BinaryEmulator Instance, Win32kState State)
        {
            State.PopupInFront = 0;
            State.HostFocused = false;
            ReleaseHeldKeys(Instance, State, Instance.WinHelper.ActiveWindow);
        }

        internal static bool CanActivateImplicitly(WinWindow Window)
        {
            return Window != null
                && !Window.Destroyed
                && Window.ParentHwnd == 0
                && Window.Hwnd != Win32kMessageOnlyParent.HwndMessage
                && (Window.Style & (WindowStyleChild | WindowStylePopup)) != WindowStyleChild
                && (Window.Style & WindowStyleDisabled) == 0
                && (Window.ExStyle & WindowExStyleNoActivate) == 0;
        }

        // Another program of the host or of the session holds the foreground, so the guest cannot take it.
        internal static bool IsApplicationInBackground(BinaryEmulator Instance)
        {
            return Instance.WinHelper.GetForegroundWindow() == 0 && (!GetState(Instance).HostFocused || Instance.WinHelper.OtherGuestHasForeground)
                && !MayTakeForeground(Instance);
        }

        // NT: at its start, after a click on its icon in the notification area, after it sent input, or while the thread is attached
        // to the one that has the foreground.
        internal static bool MayTakeForeground(BinaryEmulator Instance)
            => GetState(Instance).StartForegroundRightUntil > Environment.TickCount64 || InsistsOnForeground(Instance);

        // The right at the start does not take the focus from another program of the host, because the input there ends it and is not seen here.
        private static bool InsistsOnForeground(BinaryEmulator Instance)
            => GetState(Instance) is { } State && (State.ForegroundGrantTick != 0 || State.ProvidedInput)
                || Instance.WinHelper.TaskbarHasForeground && SharesInputQueue(Instance, Instance.WinHelper.TaskbarWindow, (uint)Instance.CurrentThreadId);

        private static ulong MinimizedFlag(WinWindow Window) => Window.Minimized ? 0x10000UL : 0;

        /// <summary>
        /// NT: xxxActivateWindow. The messages are queued in the order NT sends them.
        /// </summary>
        internal static void ActivateWindow(BinaryEmulator Instance, WinWindow Window, bool FromHost, WinHookConsent Consent = WinHookConsent.Ask)
        {
            WinSysHelper Helper = Instance.WinHelper;
            Window = Helper.GetRootWindow(Window);
            if (Window == null || Window.Destroyed)
                return;

            ulong Hwnd = Window.Hwnd;
            ulong Previous = Helper.ActiveWindow;
            bool ApplicationActive = Helper.GetForegroundWindow() != 0;

            // NT: in the background the thread still activates its own windows, with inactive captions.
            bool Background = !FromHost && IsApplicationInBackground(Instance);
            bool Insists = !FromHost && InsistsOnForeground(Instance);
            if (Previous == Hwnd && (ApplicationActive || Background))
                return;

            // The host shows its activation already, so a hook only hears of it.
            if (FromHost)
                Consent = WinHookConsent.Tell;

            if (Consent != WinHookConsent.Given && Previous != Hwnd && Helper.Hooks.Watches(Window.OwnerThreadId, WindowHookKind.Cbt))
            {
                bool Asks = Consent == WinHookConsent.Ask;
                QueueHookedStep(Instance, Hwnd, Hwnd, Asks ? WinHookedStepKind.Activate : WinHookedStepKind.TellActivation, FromHost);
                if (Asks)
                    return;
            }

            WinWindow Old = Previous != Hwnd ? Helper.GetWindow(Previous) : null;
            if (Old != null)
            {
                PostNotification(Instance, Previous, WM_NCACTIVATE, 0, 0, FromHost);
                PostNotification(Instance, Previous, WM_ACTIVATE, WA_INACTIVE | MinimizedFlag(Old), Hwnd, FromHost);
            }

            Helper.RaiseActivatedWindow(Window, !Background);

            if (!ApplicationActive && Previous == 0)
                PostActivateApp(Instance, true, FromHost);

            Helper.ActiveWindow = Hwnd;
            Win32kState State = GetState(Instance);
            if (!Background)
            {
                Helper.ForegroundWindow = Hwnd;
                if (State.ForegroundGrantTick != 0)
                    (State.ForegroundTakenTick, State.ForegroundGrantTick) = (State.ForegroundGrantTick, 0);
            }

            State.StartForegroundRightUntil = 0;
            PublishForegroundRight(Instance, State);

            State.LastActiveWindow = Hwnd;

            PostNotification(Instance, Hwnd, WM_NCACTIVATE, Background ? 0UL : 1UL, 0, FromHost);
            PostNotification(Instance, Hwnd, WM_ACTIVATE, WA_ACTIVE | MinimizedFlag(Window), Old != null ? Previous : 0, FromHost);
            RequestFocus(Instance, Window.Minimized ? 0 : Hwnd, FromHost, Consent);

            Helper.SetThreadWindowContext(Window);
            Helper.PublishForegroundWindow();

            // The host drops an activation for a window its frame has not shown yet.
            Helper.PresentDesktop();
            if (!FromHost)
                Helper.RequestHostActivation(Hwnd, Insists);
        }

        internal static void DeactivateApplication(BinaryEmulator Instance, bool FromHost, WinHookConsent Consent = WinHookConsent.Ask)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong Previous = Helper.ActiveWindow;
            if (Previous == 0 && Helper.ForegroundWindow == 0)
                return;

            // NT: xxxDeactivate.
            PostNotification(Instance, GetCaptureWindow(Instance), WM_CANCELMODE, 0, 0, FromHost);

            WinWindow Old = Helper.GetWindow(Previous);
            if (Old != null)
            {
                PostNotification(Instance, Previous, WM_NCACTIVATE, 0, 0, FromHost);
                PostNotification(Instance, Previous, WM_ACTIVATE, WA_INACTIVE | MinimizedFlag(Old), 0, FromHost);
            }

            PostActivateApp(Instance, false, FromHost);
            RequestFocus(Instance, 0, FromHost, Consent);

            Helper.ActiveWindow = 0;
            Helper.ForegroundWindow = 0;
            Helper.PublishFocusState(Helper.FocusWindow, 0);
            Helper.PublishForegroundWindow();
        }

        /// <summary>
        /// NT: activation goes to the owner, else to the next window below that can take it.
        /// </summary>
        internal static void ActivateNextWindow(BinaryEmulator Instance, WinWindow Leaving, WinHookConsent Consent = WinHookConsent.Ask)
        {
            WinSysHelper Helper = Instance.WinHelper;
            WinWindow Next = null;

            WinWindow Owner = Helper.GetWindow(Leaving.OwnerHwnd);
            if (IsActivationCandidate(Owner, Leaving))
            {
                Next = Owner;
            }
            else
            {
                List<ulong> TopLevel = Helper.TopLevelWindows;
                int At = TopLevel.IndexOf(Leaving.Hwnd);
                for (int i = (At < 0 ? TopLevel.Count : At) - 1; i >= 0 && Next == null; i--)
                {
                    WinWindow Candidate = Helper.GetWindow(TopLevel[i]);
                    if (IsActivationCandidate(Candidate, Leaving))
                        Next = Candidate;
                }
            }

            if (Next != null)
                ActivateWindow(Instance, Next, false, Consent);
            else
                DeactivateApplication(Instance, false, Consent);
        }

        private static bool IsActivationCandidate(WinWindow Window, WinWindow Leaving)
        {
            return Window != null
                && Window != Leaving
                && Window.Visible
                && !Window.Minimized
                && (Window.ExStyle & WindowExStyleToolWindow) == 0
                && CanActivateImplicitly(Window);
        }

        private static void PostActivateApp(BinaryEmulator Instance, bool Active, bool FromHost)
        {
            BroadcastNotification(Instance, WM_ACTIVATEAPP, Active ? 1UL : 0UL, 0, FromHost);
        }

        // A step of the kernel that waits for its turn among the sent messages, because a WH_CBT hook is asked first.
        private static void QueueHookedStep(BinaryEmulator Instance, ulong Hwnd, ulong Target, WinHookedStepKind Step, bool FromHost)
        {
            AddNotification(Instance, GetState(Instance), Hwnd, 0, Target, 0, WithoutSender: FromHost, Step: Step);
            Instance.WakeSignal.Bump();
        }

        // NT: xxxSendDestroyMessages goes down the tree, and WM_NCDESTROY comes up.
        internal static void QueueEndWithParent(BinaryEmulator Instance, WinWindow Window)
        {
            QueueForTree(Instance, Window, Window.OwnerThreadId, WM_DESTROY, true, 0);
            QueueForTree(Instance, Window, Window.OwnerThreadId, WM_NCDESTROY, false, 0);
            QueueHookedStep(Instance, Window.Hwnd, Window.Hwnd, WinHookedStepKind.EndWithParent, FromHost: true);
        }

        private static void QueueForTree(BinaryEmulator Instance, WinWindow Window, uint ThreadId, uint Message, bool ParentFirst, int Depth)
        {
            if (Window == null || Depth >= MaxWindowTreeDepth)
                return;

            if (ParentFirst)
                Queue();
            foreach (ulong Hwnd in Window.Children)
                QueueForTree(Instance, Instance.WinHelper.GetWindow(Hwnd), ThreadId, Message, ParentFirst, Depth + 1);
            if (!ParentFirst)
                Queue();

            void Queue()
            {
                // The windows end in the thread of the top one, and the send to another thread ends with its window.
                if (OwnedByThread(Window, ThreadId))
                    PostNotification(Instance, Window.Hwnd, Message, 0, 0, WithoutSender: false);
                else
                    PostMessage(Instance, Window.Hwnd, Message, 0, 0);
            }
        }

        private static void RequestFocus(BinaryEmulator Instance, ulong Focus, bool FromHost, WinHookConsent Consent)
        {
            WinSysHelper Helper = Instance.WinHelper;
            WinWindow Window = Helper.GetWindow(Focus != 0 ? Focus : Helper.FocusWindow);
            if (Focus != Helper.FocusWindow && Window != null && Helper.Hooks.Watches(Window.OwnerThreadId, WindowHookKind.Cbt))
            {
                bool Asks = !FromHost && Consent != WinHookConsent.Tell;
                QueueHookedStep(Instance, Window.Hwnd, Focus, Asks ? WinHookedStepKind.Focus : WinHookedStepKind.TellFocus, FromHost);
                if (Asks)
                    return;
            }

            MoveFocus(Instance, Focus, FromHost);
        }

        internal static bool NeedsActivation(BinaryEmulator Instance, WinWindow Window, out WinWindow Root)
        {
            Root = Window == null ? null : Instance.WinHelper.GetRootWindow(Window);
            return Root != null && Root.Hwnd != Instance.WinHelper.ActiveWindow;
        }

        // NT: xxxSetFocus. Focus in another top-level window activates that window. The result is the window that had the focus.
        internal static ulong TakeFocus(BinaryEmulator Instance, WinWindow Window, bool Asked)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong Focus = Window?.Hwnd ?? 0;
            bool Activates = NeedsActivation(Instance, Window, out WinWindow Root);
            if (Activates)
                ActivateWindow(Instance, Root, false, Asked ? WinHookConsent.Given : WinHookConsent.Ask);

            if (Window != null)
                Helper.SetThreadWindowContext(Window);

            // The activation gives the focus to the top-level window first, and with a hook that waits for its answer.
            ulong Previous = !Activates || !Asked ? Helper.FocusWindow : Root.Minimized ? 0 : Root.Hwnd;
            if (Activates && Asked)
                QueueHookedStep(Instance, Focus, Focus, WinHookedStepKind.GiveFocus, FromHost: false);
            else
                MoveFocus(Instance, Focus, false);

            Instance.SetLastWinError(0);
            return Previous;
        }

        internal static void MoveFocus(BinaryEmulator Instance, ulong Focus, bool FromHost)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong Previous = Helper.FocusWindow;
            if (Previous == Focus)
                return;

            Helper.FocusWindow = Focus;

            if (Previous != 0 && Helper.GetWindow(Previous) != null)
                PostNotification(Instance, Previous, WM_KILLFOCUS, Focus, 0, FromHost);

            if (Focus != 0)
                PostNotification(Instance, Focus, WM_SETFOCUS, Previous, 0, FromHost);

            Helper.PublishFocusState(Focus, Helper.ActiveWindow);
        }

        private const uint WM_ENABLE = 0x000A;
        internal const uint WM_CANCELMODE = 0x001F;

        // NT: xxxEnableWindowWorker. Disabling sends WM_CANCELMODE and takes the focus away, and a change sends WM_ENABLE.
        internal static void PostEnableNotifications(BinaryEmulator Instance, WinWindow Window, bool Enable, bool Changed)
        {
            if (!Enable)
            {
                PostNotification(Instance, Window.Hwnd, WM_CANCELMODE, 0, 0, false);
                if (Instance.WinHelper.FocusWindow == Window.Hwnd)
                    RequestFocus(Instance, 0, false, WinHookConsent.Ask);
            }

            if (Changed)
                PostNotification(Instance, Window.Hwnd, WM_ENABLE, Enable ? 1UL : 0UL, 0, false);
        }

        private static readonly (byte Vk, uint Message)[] MouseButtonReleases =
        {
            (VkLButton, WM_LBUTTONUP),
            (VkRButton, WM_RBUTTONUP),
            (VkMButton, WM_MBUTTONUP),
            (VkXButton1, WM_XBUTTONUP),
            (VkXButton1 + 1, WM_XBUTTONUP),
        };

        private static void ReleaseHeldButtons(BinaryEmulator Instance, Win32kState State, ulong Foreground)
        {
            (int X, int Y) = PointInClient(Instance, Instance.WinHelper.GetWindow(Foreground), State.CursorScreenX, State.CursorScreenY);
            ulong Position = HostEventQueue.MakeLParam(X, Y);

            for (int i = 0; i < MouseButtonReleases.Length; i++)
            {
                (byte Vk, uint Message) = MouseButtonReleases[i];
                if (!IsKeyDown(State, Vk))
                    continue;

                ChangeKey(State, Vk, 0, false);

                ulong WParam = Message == WM_XBUTTONUP ? (ulong)(Vk - VkXButton1 + 1) << 16 : 0;
                ulong LParam = Position;
                if (Win32kRawInput.DeliverHostEvent(Instance, Foreground, Message, WParam, LParam))
                    PostRelease(Instance, State, ResolveInputTarget(Instance, Foreground, Message, State.CursorScreenX, State.CursorScreenY, false, ref LParam), Message, WParam, LParam);
            }
        }

        // The releases go behind the presses that are not read yet.
        private static void PostRelease(BinaryEmulator Instance, Win32kState State, ulong Target, uint Message, ulong WParam, ulong LParam)
        {
            HostEventQueue.HostEvent Event = new HostEventQueue.HostEvent { Tick = Environment.TickCount64 };
            PostInput(Instance, State, Target, Message, WParam, LParam, in Event, AsksHit: false);
        }

        private static void ReleaseHeldKeys(BinaryEmulator Instance, Win32kState State, ulong Foreground)
        {
            ReleaseHeldButtons(Instance, State, Foreground);

            // A deactivated queue holds nothing down, key up posted or not.
            for (int Vk = 0; Vk < State.KeyState.Length; Vk++)
                State.KeyState[Vk] &= KeyStateToggled;
            State.UnreadKeys.AsSpan().Fill(true);
            State.KeyStateUnread = true;

            if (State.KeysHeld == 0)
                return;

            // Repeat count one, previous state down, transition up.
            const ulong ReleaseLParam = 0xC0000001;

            for (int Vk = 0; Vk < State.KeyDownMessage.Length && State.KeysHeld != 0; Vk++)
            {
                if (State.KeyDownMessage[Vk] == 0)
                    continue;

                uint Message = State.KeyDownMessage[Vk] == 2 ? WM_SYSKEYUP : WM_KEYUP;
                State.KeyDownMessage[Vk] = 0;
                State.KeysHeld--;

                ulong LParam = ReleaseLParam;
                if (Win32kRawInput.DeliverHostEvent(Instance, Foreground, Message, (ulong)Vk, LParam))
                    PostRelease(Instance, State, ResolveInputTarget(Instance, Foreground, Message, 0, 0, false, ref LParam), Message, (ulong)Vk, LParam);
            }
        }

        // Wheel coordinates are in screen space. Other mouse coordinates are relative to Root.
        // ScreenX and ScreenY are the pointer in real pixels. LParam has it in the client area of Root, and gets it in the one of the target.
        // Asked says that the reader asks the target for its hit.
        private static ulong ResolveInputTarget(BinaryEmulator Instance, ulong Root, uint Message, int ScreenX, int ScreenY, bool Asked, ref ulong LParam)
        {
            if (Message >= WM_KEYDOWN && Message <= WM_SYSCHAR)
            {
                ulong Focus = Instance.WinHelper.FocusWindow;
                return Focus != 0 && Instance.WinHelper.GetWindow(Focus) != null ? Focus : Root;
            }

            // NT routes wheel input to the hovered window, even during capture.
            if (IsWheel(Message))
            {
                (ScreenX, ScreenY) = PointIn(Instance.WinHelper.GetWindow(Root), ScreenX, ScreenY);
                LParam = HostEventQueue.MakeLParam(ScreenX, ScreenY);
                GetClientScreenOrigin(Instance, Root, out int OriginX, out int OriginY);
                return WindowFromClientPoint(Instance, Root, ScreenX - OriginX, ScreenY - OriginY, false);
            }

            // NT sends every button to the capture window, or else to the window under the point (ProcessMouseButton).
            if (Message < WM_MOUSEMOVE || Message > WM_XBUTTONUP)
                return Root;

            int X = (short)(LParam & 0xFFFF);
            int Y = (short)((LParam >> 16) & 0xFFFF);

            ulong Capture = GetCaptureWindow(Instance);
            ulong Target = Capture != 0 && Instance.WinHelper.GetWindow(Capture) != null
                ? Capture
                : WindowFromClientPoint(Instance, Root, X, Y, Asked);

            if (Target == Root)
                return Root;

            (ScreenX, ScreenY) = PointIn(Instance.WinHelper.GetWindow(Target), ScreenX, ScreenY);
            GetClientScreenOrigin(Instance, Target, out int TargetX, out int TargetY);
            LParam = HostEventQueue.MakeLParam(ScreenX - TargetX, ScreenY - TargetY);
            return Target;
        }

        internal static void GetClientScreenOrigin(BinaryEmulator Instance, ulong Hwnd, out int X, out int Y)
        {
            Instance.WinHelper.GetSurfaceOrigin(Hwnd, out int OffsetX, out int OffsetY, out ulong Root);
            GetContentOrigin(Instance, Instance.WinHelper.GetWindow(Root), out X, out Y);
            X += OffsetX;
            Y += OffsetY;
        }

        private static ulong WindowFromClientPoint(BinaryEmulator Instance, ulong Root, int X, int Y, bool Asked)
        {
            Instance.WinHelper.GetSurfaceOrigin(Root, out int ClientX, out int ClientY);
            return ChildFromPoint(Instance, Root, X + ClientX, Y + ClientY, 0, Asked);
        }

        // X and Y are on the surface of the top level window, which starts above the client area when there is a menu bar.
        private static ulong ChildFromPoint(BinaryEmulator Instance, ulong Hwnd, int X, int Y, int Depth, bool Asked, int First = 0)
        {
            if (Depth >= MaxWindowTreeDepth)
                return Hwnd;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Hwnd;

            for (int i = First; i < Window.Children.Count; i++)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(Window.Children[i]);
                if (Child == null || !Child.Visible || (Child.Style & WindowStyleDisabled) != 0)
                    continue;

                Instance.WinHelper.GetWindowSurfaceOrigin(Child.Hwnd, out int ChildX, out int ChildY, out _);
                if (X < ChildX || Y < ChildY || X >= ChildX + (int)Child.Width || Y >= ChildY + (int)Child.Height || !IsInShape(Child, X - ChildX, Y - ChildY))
                    continue;

                ulong Hit = ChildFromPoint(Instance, Child.Hwnd, X, Y, Depth + 1, Asked);
                if (Hit == Child.Hwnd && !Asked && IsHitTransparent(Instance, Child))
                    continue;

                return Hit;
            }

            return Hwnd;
        }

        private const uint ButtonStyleTypeMask = 0x0F;
        private const uint ButtonStyleGroupBox = 0x07;
        private const uint StaticStyleNotify = 0x0100;

        private static bool IsGroupBox(WinWindow Window)
            => (Window.Fnid == FnidButton || string.Equals(Window.ClassName, "Button", StringComparison.OrdinalIgnoreCase))
                && (Window.Style & ButtonStyleTypeMask) == ButtonStyleGroupBox;

        // NT: the user32 and comctl32 control procedures answer WM_NCHITTEST with HTTRANSPARENT for a group box
        // and for a Static without SS_NOTIFY, so the hit test goes on to the sibling below.
        private static bool IsHitTransparent(BinaryEmulator Instance, WinWindow Window)
        {
            WinWindowClass Class = Instance.WinHelper.GetWindowClass(Window.ClassAtom);
            if (Class == null || Instance.WinHelper.GetProcedureOfKind(Class.WndProc, MaskFunctionId(Class.FunctionId), Window.Ansi) != Window.WndProc)
                return false;

            if (IsGroupBox(Window))
                return true;

            if (Window.Fnid == FnidStatic || string.Equals(Window.ClassName, "Static", StringComparison.OrdinalIgnoreCase))
                return (Window.Style & StaticStyleNotify) == 0;

            return false;
        }

        internal static void DropRawInputMessages(BinaryEmulator Instance, uint LastHandle)
        {
            Win32kState State = GetState(Instance);
            Win32kMessageQueue Queue = State.MessageQueue;
            int Count = Queue.Count;
            if (Count == 0)
                return;

            for (int i = 0; i < Count; i++)
            {
                Win32kMessage Message = Queue.Dequeue();
                if (Message.Message == WM_INPUT && (int)(LastHandle - (uint)Message.LParam) >= 0)
                    continue;

                Queue.Enqueue(Message);
            }
        }

        internal static bool HasSentMessageFor(BinaryEmulator Instance, uint ThreadId)
        {
            Win32kState State = GetState(Instance);
            foreach (ulong Hwnd in State.PendingWindowPosChanged)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
                if (Window != null && Window.PendingWindowPosChanged && Window.WndProc != 0 && OwnedByThread(Window, ThreadId))
                    return true;
            }

            return HasIncomingNotification(Instance, State, ThreadId);
        }

        // Owner thread only. The window procedure runs in its frame.
        internal static bool TryDeliverWindowPosChanged(BinaryEmulator Instance, ulong SyscallResult, ulong SyscallRetryRip = 0)
        {
            Queue<ulong> Pending = GetState(Instance).PendingWindowPosChanged;
            uint ThreadId = Instance.CurrentThread?.ThreadId ?? 0;

            for (int Count = Pending.Count; Count > 0; Count--)
            {
                ulong Hwnd = Pending.Dequeue();
                WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
                if (Window == null || !Window.PendingWindowPosChanged)
                    continue;

                if (Window.WndProc == 0)
                {
                    Window.PendingWindowPosChanged = false;
                    continue;
                }

                if (!OwnedByThread(Window, ThreadId))
                {
                    Pending.Enqueue(Hwnd);
                    continue;
                }

                Win32kDeferredWindowPos Position = new Win32kDeferredWindowPos
                {
                    Hwnd = Hwnd,
                    X = Window.X,
                    Y = Window.Y,
                    Width = (int)Window.Width,
                    Height = (int)Window.Height,
                    Flags = SwpNoZOrder | SwpNoActivate | Window.PendingWindowPosFlags,
                };

                // Dropped when the procedure cannot be called. A queued one would wake every GetMessage wait.
                Window.PendingWindowPosChanged = false;
                if (SendWindowPosMessage(Instance, Window, WM_WINDOWPOSCHANGED, Position, null, SyscallRetryRip, SyscallResult))
                    return true;
            }

            return false;
        }

        // AdjustWindowRectExForDpi metrics at 96 DPI.
        private const int FrameSizeBorder = 1;
        private const int FramePaddedBorder = 4;
        private const int FrameEdge = 2;
        private const int FrameCaption = 23;
        private const int FrameSmallCaption = 23;
        private const int FrameButton = 22;

        internal static bool HasCaption(uint Style) => (Style & WindowStyleCaption) == WindowStyleCaption;

        // Follows AdjustWindowRectEx. Outside in: frame border, caption, menu bar, client edge, scroll bars.
        internal static void GetFrameInsets(BinaryEmulator Instance, WinWindow Window, out int Left, out int Top, out int Right, out int Bottom)
        {
            if (Window.OwnFrame is { } Own)
                (Left, Top, Right, Bottom) = Own;
            else
                GetDefaultFrameInsets(Instance, Window, (int)Window.Width, (int)Window.Height, out Left, out Top, out Right, out Bottom);
        }

        private static void GetDefaultFrameInsets(BinaryEmulator Instance, WinWindow Window, int Width, int Height,
            out int Left, out int Top, out int Right, out int Bottom)
        {
            GetBorderInsets(Instance, Window, out Left, out Top, out Right, out Bottom);
            GetScrollBarSizes(Instance, Window, Width - Left - Right, Height - Top - Bottom, out int Vertical, out int Horizontal);
            if (IsLeftScrollBar(Window))
                Left += Vertical;
            else
                Right += Vertical;

            Bottom += Horizontal;
        }

        internal const uint HtTransparent = uint.MaxValue;
        internal const uint HtNowhere = 0;
        internal const uint HtError = unchecked((uint)-2);
        internal const uint HtClient = 1;
        internal const uint HtCaption = 2;
        internal const uint HtSysMenu = 3;
        internal const uint HtMenu = 5;
        private const uint HtGrowBox = 4;
        private const uint HtMinButton = 8;
        private const uint HtMaxButton = 9;
        private const uint HtClose = 20;
        private const uint HtHelp = 21;
        internal const uint HtHScroll = 6;
        internal const uint HtVScroll = 7;
        internal const uint HtLeft = 10;
        internal const uint HtRight = 11;
        internal const uint HtTop = 12;
        internal const uint HtTopLeft = 13;
        internal const uint HtTopRight = 14;
        internal const uint HtBottom = 15;
        internal const uint HtBottomLeft = 16;
        internal const uint HtBottomRight = 17;
        internal const uint HtBorder = 18;

        private const uint WM_NCLBUTTONDOWN = 0x00A1;
        private const uint WM_NCLBUTTONUP = 0x00A2;
        private const uint WM_NCLBUTTONDBLCLK = 0x00A3;
        private const uint WM_SYSCOMMAND = 0x0112;
        internal const uint ScSize = 0xF000;
        internal const uint ScMove = 0xF010;
        internal const uint ScMinimize = 0xF020;
        internal const uint ScMaximize = 0xF030;
        internal const uint ScClose = 0xF060;
        internal const uint ScRestore = 0xF120;
        private const uint ScScreenSave = 0xF140;
        private const uint ScMonitorPower = 0xF170;

        // NT: xxxDWP_NCMouse. A size command names its edge from 1 in the order of the hit codes.
        private static uint GetFrameCommand(Win32kState State, WinWindow Window, uint Message, uint Hit)
        {
            (ulong Pressed, uint Button) = State.PressedFrameButton;
            State.PressedFrameButton = default;
            if (Message == WM_NCLBUTTONUP)
            {
                // NT: xxxTrackCaptionButton. A button acts when it is released where it was pressed.
                return Pressed != Window.Hwnd || Button != Hit ? 0 : Hit switch
                {
                    HtMinButton => Window.Minimized ? ScRestore : ScMinimize,
                    HtMaxButton => Window.Maximized ? ScRestore : ScMaximize,
                    _ => ScClose,
                };
            }

            if (Hit is HtVScroll or HtHScroll)
                return (Hit == HtVScroll ? ScrollBarTrack.ScVScroll : ScrollBarTrack.ScHScroll) | Hit;

            if (Hit is HtMenu or HtSysMenu)
                return Message == WM_NCLBUTTONDBLCLK && Hit == HtSysMenu ? ScClose : MenuLoop.ScMouseMenu | Hit;

            if (Message == WM_NCLBUTTONDBLCLK && Hit == HtCaption)
                return (Window.Style & WindowStyleMaximizeBox) == 0 ? 0 : Window.Maximized ? ScRestore : ScMaximize;

            if (Hit is HtMinButton or HtMaxButton or HtClose)
            {
                State.PressedFrameButton = (Window.Hwnd, Hit);
                return 0;
            }

            if (Message == WM_NCLBUTTONDBLCLK)
                return 0;

            return Hit == HtCaption ? ScMove | HtCaption : Hit >= HtLeft && Hit <= HtBottomRight ? ScSize | (Hit - HtLeft + 1) : 0;
        }

        // NT: xxxSysCommand asks this before its hook. The three commands are not about the window.
        private static bool TakesSystemCommand(BinaryEmulator Instance, WinWindow Window, uint Command)
            => Command is Win32kMenu.ScTaskList or ScScreenSave or ScMonitorPower
                || GetCaptureOfThread(Instance, Instance.CurrentThread.ThreadId) == 0 && (Window.Style & WindowStyleDisabled) == 0;

        // NT: xxxSysCommand. The host runs the move and size loop, and its moves arrive as those of a host frame do.
        internal static void RunSystemCommand(BinaryEmulator Instance, WinWindow Window, uint Command, ulong LParam, bool Asked, out bool Deferred)
        {
            // NT: the code of an accelerator is no position.
            if (LParam == Win32kHelper.AcceleratorCode)
                LParam = 0;

            Deferred = !Asked && Instance.WinHelper.Hooks.Ask(WindowHooks.HcbtSysCommand, Command & 0xFFF0, LParam, new WinHookedSystemCommand(Window.Hwnd, Command, LParam));
            if (Deferred)
                return;

            uint Detail = Command & 0xF;
            switch (Command & 0xFFF0)
            {
                case ScMove when Detail is 0 or HtCaption:
                case ScSize when Detail <= HtBottomRight - HtLeft + 1:
                    if (Window.ParentHwnd == 0 && !Window.Maximized)
                        Instance.WinHelper.GuiManager?.EnqueueFrameDrag(Window.Hwnd, Command);
                    return;

                case ScMinimize when !Window.Minimized:
                case ScMaximize when Window.Minimized || !Window.Maximized:
                case ScRestore:
                    Deferred = NtUserShowWindow.Show(Instance, Window, (Command & 0xFFF0) switch
                    {
                        ScMinimize => NtUserShowWindow.SW_MINIMIZE,
                        ScMaximize => NtUserShowWindow.SW_SHOWMAXIMIZED,
                        _ => NtUserShowWindow.SW_RESTORE,
                    }, 0);
                    return;

                case ScClose:
                    Deferred = InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_CLOSE, 0, 0, DeferredSyscallResult: 0);
                    return;
            }
        }

        // NT: FindNCHit, in screen coordinates.
        internal static uint FindNCHit(BinaryEmulator Instance, WinWindow Window, int ScreenX, int ScreenY)
        {
            GetScreenRects(Instance, Window, out GdiClipRect WindowRect, out GdiClipRect ClientRect);
            if (!RectContains(WindowRect, ScreenX, ScreenY))
                return HtNowhere;

            int X = ScreenX - WindowRect.Left;
            int Y = ScreenY - WindowRect.Top;
            int Width = WindowRect.Right - WindowRect.Left;
            int Height = WindowRect.Bottom - WindowRect.Top;
            int Button = WinSysHelper.ScaleMetric(FrameButton, Win32kDpi.GetDpi(Window.DpiContext));
            if (Window.Minimized)
            {
                const int Edge = 4;
                bool Inside = X >= Edge && X < Width - Edge && Y >= Edge && Y < Height - Edge;
                return Inside ? FindCaptionHit(Instance, Window, X, Edge, Width, Button) : HtCaption;
            }

            if (RectContains(ClientRect, ScreenX, ScreenY))
                return HtClient;

            GetScrollBarRects(Instance, Window, out GdiClipRect Vertical, out GdiClipRect Horizontal);
            if (RectContains(Vertical, X, Y))
                return HtVScroll;

            if (RectContains(Horizontal, X, Y))
                return HtHScroll;

            if (!IsEmpty(Vertical) && !IsEmpty(Horizontal) && X >= Vertical.Left && X < Vertical.Right && Y >= Horizontal.Top && Y < Horizontal.Bottom)
                return GetSizedFrame(Instance, Window) == null ? HtGrowBox : Vertical.Left < Horizontal.Left ? HtBottomLeft : HtBottomRight;

            GetOuterFrame(Instance, Window, out int Border, out int Caption);
            if (X < Border || Y < Border || X >= Width - Border || Y >= Height - Border)
            {
                if ((Window.Style & WindowStyleThickFrame) == 0)
                    return HtBorder;

                int Corner = Border + Button;
                uint Row = Y < Corner ? 3u : Y >= Height - Corner ? 6u : 0u;
                uint Column = X < Corner ? 1u : X >= Width - Corner ? 2u : 0u;
                return HtLeft - 1 + Row + Column;
            }

            if (Y < Border + Caption)
                return FindCaptionHit(Instance, Window, X, Border, Width, Button);

            if (Y < Border + Caption + Win32kMenu.GetBarHeight(Window))
                return HtMenu;

            return (Window.ExStyle & WindowExStyleClientEdge) != 0 ? HtBorder : HtNowhere;
        }

        // NT: SizeBoxHwnd. The size box of a child in the corner of a frame that can be sized sizes that frame.
        internal static WinWindow GetSizedFrame(BinaryEmulator Instance, WinWindow Window)
        {
            const int Reach = 2;

            WinWindow Framed = Window;
            for (int Depth = 0; (Framed.Style & WindowStyleThickFrame) == 0; Depth++)
            {
                if ((Framed.Style & WindowStyleChild) == 0 || HasCaption(Framed.Style) || Depth >= MaxWindowTreeDepth || Instance.WinHelper.GetWindow(Framed.ParentHwnd) is not { } Parent)
                    return null;
                Framed = Parent;
            }

            if (Framed.Maximized)
                return null;

            GetScreenRects(Instance, Window, out GdiClipRect Outer, out _);
            GetScreenRects(Instance, Framed, out _, out GdiClipRect Client);
            bool Mirrored = (Window.ExStyle & WindowExStyleLayoutRtl) != 0;
            return (Mirrored ? Outer.Left - Reach <= Client.Left : Outer.Right + Reach >= Client.Right) && Outer.Bottom + Reach >= Client.Bottom ? Framed : null;
        }

        private static uint FindCaptionHit(BinaryEmulator Instance, WinWindow Window, int X, int Border, int Width, int Button)
        {
            if ((Window.ExStyle & WindowExStyleLayoutRtl) != 0)
                X = Width - X;

            if ((Window.Style & WindowStyleSysMenu) == 0 || X < Border || X >= Width - Border)
                return HtCaption;

            if (X < Border + Button)
                return HasCaptionIcon(Instance, Window) ? HtSysMenu : HtCaption;

            int FromRight = (Width - Border - 1 - X) / Button;
            if (FromRight == 0)
                return HtClose;

            if (FromRight > 2 || (Window.ExStyle & WindowExStyleToolWindow) != 0)
                return HtCaption;

            if ((Window.Style & (WindowStyleMinimizeBox | WindowStyleMaximizeBox)) != 0)
                return FromRight == 1 ? HtMaxButton : HtMinButton;

            return FromRight == 1 && (Window.ExStyle & WindowExStyleContextHelp) != 0 ? HtHelp : HtCaption;
        }

        // NT: _HasCaptionIcon.
        private static bool HasCaptionIcon(BinaryEmulator Instance, WinWindow Window)
        {
            if ((Window.ExStyle & WindowExStyleToolWindow) != 0)
                return false;

            return ((Window.Style & WindowStyleCaption) != WindowStyleDlgFrame && (Window.ExStyle & WindowExStyleDlgModalFrame) == 0)
                || Instance.WinHelper.GetWindowClass(Window.ClassAtom)?.IconHandle > 0;
        }

        private static bool RectContains(in GdiClipRect Rect, int X, int Y) =>
            X >= Rect.Left && X < Rect.Right && Y >= Rect.Top && Y < Rect.Bottom;

        internal const uint FramePartBits = 0xF;

        // NT: the WFMPRESENT, WFVPRESENT, WFHPRESENT and WFCPRESENT bits that xxxCalcClientRect sets.
        internal static uint GetFrameParts(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window.Minimized)
                return 0;

            GetScrollBarRects(Instance, Window, out GdiClipRect Vertical, out GdiClipRect Horizontal);
            return (Win32kMenu.GetBar(Window) != null ? 1u : 0) | (IsEmpty(Vertical) ? 0 : 2u) | (IsEmpty(Horizontal) ? 0 : 4u) | (HasCaption(Window.Style) ? 8u : 0);
        }

        // Window rect space. An empty rect is a bar that is not there. NT puts a bar beside the client area that the program gave the window.
        internal static void GetScrollBarRects(BinaryEmulator Instance, WinWindow Window, out GdiClipRect Vertical, out GdiClipRect Horizontal)
        {
            GetPresentScrollBars(Instance, Window, out int BarWidth, out int BarHeight);
            GetClientRect(Instance, Window, out int Left, out int Top, out int Width, out int Height);
            Left -= Window.X;
            Top -= Window.Y;
            int BarLeft = IsLeftScrollBar(Window) ? Left - BarWidth : Left + Width;
            Vertical = BarWidth == 0 ? default : new GdiClipRect { Left = BarLeft, Top = Top, Right = BarLeft + BarWidth, Bottom = Top + Height };
            Horizontal = BarHeight == 0 ? default : new GdiClipRect { Left = Left, Top = Top + Height, Right = Left + Width, Bottom = Top + Height + BarHeight };
        }

        // NT: WFVPRESENT and WFHPRESENT.
        internal static void GetPresentScrollBars(BinaryEmulator Instance, WinWindow Window, out int BarWidth, out int BarHeight)
        {
            GetBorderInsets(Instance, Window, out int Left, out int Top, out int Right, out int Bottom);
            GetScrollBarSizes(Instance, Window, (int)Window.Width - Left - Right, (int)Window.Height - Top - Bottom, out BarWidth, out BarHeight);
        }

        private static void GetBorderInsets(BinaryEmulator Instance, WinWindow Window, out int Left, out int Top, out int Right, out int Bottom)
        {
            GetOuterFrame(Instance, Window, out int Border, out int Caption);
            if ((Window.ExStyle & WindowExStyleClientEdge) != 0)
                Border += FrameEdge;

            Left = Border;
            Top = Border + Caption + Win32kMenu.GetBarHeight(Window);
            Right = Border;
            Bottom = Border;
        }

        // The part of the frame a host window draws itself: the frame border and the caption of a top level window.
        internal static void GetHostFrameInsets(BinaryEmulator Instance, WinWindow Window, out int Left, out int Top, out int Right, out int Bottom)
        {
            Left = Top = Right = Bottom = 0;
            if (Window.ParentHwnd != 0 || Window.Popup != null)
                return;

            GetOuterFrame(Instance, Window, out int Border, out int Caption);
            Left = Border;
            Top = Border + Caption;
            Right = Border;
            Bottom = Border;
            if (Window.OwnFrame is { } Own)
            {
                Left = Math.Min(Left, Own.Left);
                Top = Math.Min(Top, Own.Top);
                Right = Math.Min(Right, Own.Right);
                Bottom = Math.Min(Bottom, Own.Bottom);
            }
        }

        // The host draws no frame around a window whose client area covers the caption.
        internal static uint GetHostStyle(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window.Popup != null)
                return Window.Style & ~WindowStyleBorder;

            if (Window.OwnFrame is not { } Own)
                return Window.Style;

            GetOuterFrame(Instance, Window, out int Border, out int Caption);
            return Own.Top >= Border + Caption ? Window.Style : (Window.Style & ~(WindowStyleCaption | WindowStyleThickFrame)) | WindowStylePopup;
        }

        // Where the client area of a top level window sits in what its host window shows: the frame the guest draws. Zero
        // for a child, which has no host window.
        internal static void GetContentInsets(BinaryEmulator Instance, WinWindow Window, out int Left, out int Top, out int Right, out int Bottom)
        {
            Left = Top = Right = Bottom = 0;
            if (Window == null || Window.ParentHwnd != 0)
                return;

            GetFrameInsets(Instance, Window, out int FrameLeft, out int FrameTop, out int FrameRight, out int FrameBottom);
            GetHostFrameInsets(Instance, Window, out int HostLeft, out int HostTop, out int HostRight, out int HostBottom);
            Left = FrameLeft - HostLeft;
            Top = FrameTop - HostTop;

            // NT: a wrapped menu bar can push the client area out of the window. The host shows only the window.
            int ClientWidth = Math.Max((int)Window.Width - FrameLeft - FrameRight, 0);
            int ClientHeight = Math.Max((int)Window.Height - FrameTop - FrameBottom, 0);
            Right = Math.Max((int)Window.Width - HostLeft - HostRight, 0) - Left - ClientWidth;
            Bottom = Math.Max((int)Window.Height - HostTop - HostBottom, 0) - Top - ClientHeight;
        }

        // NT: GetWindowBordersWithDpiAwareness.
        internal static void GetOuterFrame(BinaryEmulator Instance, WinWindow Window, out int Border, out int Caption)
        {
            uint Style = Window.Style;
            uint ExStyle = Window.ExStyle;
            uint Dpi = Win32kDpi.GetDpi(Window.DpiContext);

            Border = (ExStyle & WindowExStyleWindowEdge) != 0 ? 2 : (ExStyle & WindowExStyleStaticEdge) != 0 ? 1 : 0;
            if ((Style & (WindowStyleBorder | WindowStyleDlgFrame)) != 0 || (ExStyle & WindowExStyleDlgModalFrame) != 0)
                Border++;

            Border += GetSizingBorder(Instance, Window);

            Caption = HasCaption(Style)
                ? WinSysHelper.ScaleMetric((ExStyle & WindowExStyleToolWindow) != 0 ? FrameSmallCaption : FrameCaption, Dpi)
                : 0;
        }

        // A program for a Windows before 6.0 gets this border only on a window that can be sized.
        private static int GetSizingBorder(BinaryEmulator Instance, WinWindow Window)
        {
            if ((Window.Style & WindowStyleThickFrame) == 0 && (!HasCaption(Window.Style) || Instance.WinHelper.UsesOldFrameMetrics))
                return 0;

            uint Dpi = Win32kDpi.GetDpi(Window.DpiContext);
            return WinSysHelper.ScaleMetric(FramePaddedBorder, Dpi) + WinSysHelper.ScaleMetric(FrameSizeBorder, Dpi);
        }

        // NT: xxxCalcClientRect. A bar takes its room only when the client is larger than the bar.
        private static void GetScrollBarSizes(BinaryEmulator Instance, WinWindow Window, int Width, int Height, out int Vertical, out int Horizontal)
        {
            Vertical = 0;
            Horizontal = 0;
            if ((Window.Style & (WindowStyleHScroll | WindowStyleVScroll)) == 0)
                return;

            if (Width <= 0 || Height <= 0)
                return;

            uint Dpi = Win32kDpi.GetDpi(Window.DpiContext);
            int BarHeight = WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricHScrollHeight, Dpi);
            if ((Window.Style & WindowStyleHScroll) != 0 && Height > BarHeight)
                Horizontal = BarHeight;

            int BarWidth = WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricVScrollWidth, Dpi);
            if ((Window.Style & WindowStyleVScroll) != 0 && Width >= BarWidth)
                Vertical = BarWidth;
        }

        private static bool IsLeftScrollBar(WinWindow Window)
        {
            return ((Window.ExStyle & WindowExStyleLeftScrollBar) != 0) != ((Window.ExStyle & WindowExStyleLayoutRtl) != 0);
        }

        // NT: xxxDrawWindowFrame, outside in, over the insets GetFrameInsets gives. The border and caption of a top level
        // window are the host's.
        private static void DrawWindowFrame(BinaryEmulator Instance, WinWindow Window)
        {
            if (!Window.Visible || Window.Minimized)
                return;

            if ((Window.Style & WindowStyleChild) == 0)
            {
                GetContentInsets(Instance, Window, out int GuestLeft, out int GuestTop, out int GuestRight, out int GuestBottom);
                if ((GuestLeft | GuestTop | GuestRight | GuestBottom) == 0)
                    return;
            }

            ulong Hdc = CreateDeviceContext(Instance, Window.Hwnd, true);
            if (Hdc == 0)
                return;

            DrawWindowFrame(Instance, Window, Hdc);
            ReleaseDeviceContext(Instance, Hdc);
        }

        // The host draws the outer frame of a top-level window, so only a DC of the program needs it.
        internal static void DrawWindowFrame(BinaryEmulator Instance, WinWindow Window, ulong Hdc, bool Outer = false)
        {
            GdiClipRect Rect = new GdiClipRect { Right = (int)Window.Width, Bottom = (int)Window.Height };
            bool Child = (Window.Style & WindowStyleChild) != 0;
            if (Child || Outer)
                DrawOuterFrame(Instance, Window, Hdc, ref Rect);

            if (!Child)
            {
                GetHostFrameInsets(Instance, Window, out int Left, out int Top, out int Right, out int Bottom);
                Rect = new GdiClipRect { Left = Left, Top = Top, Right = (int)Window.Width - Right, Bottom = (int)Window.Height - Bottom };
                Rect.Top += Win32kMenu.DrawBar(Instance, Window, Hdc, Rect);
            }

            if ((Window.ExStyle & WindowExStyleClientEdge) != 0)
            {
                DrawFrameLine(Instance, Hdc, ref Rect, COLOR_BTNSHADOW, COLOR_BTNHIGHLIGHT);
                DrawFrameLine(Instance, Hdc, ref Rect, COLOR_3DDKSHADOW, COLOR_3DLIGHT);
            }

            ScrollBar.DrawAll(Instance, Window, Hdc);
        }

        private static void DrawOuterFrame(BinaryEmulator Instance, WinWindow Window, ulong Hdc, ref GdiClipRect Rect)
        {
            if ((Window.ExStyle & WindowExStyleWindowEdge) != 0)
            {
                DrawFrameLine(Instance, Hdc, ref Rect, COLOR_3DLIGHT, COLOR_3DDKSHADOW);
                DrawFrameLine(Instance, Hdc, ref Rect, COLOR_BTNHIGHLIGHT, COLOR_BTNSHADOW);
            }
            else if ((Window.ExStyle & WindowExStyleStaticEdge) != 0)
            {
                DrawFrameLine(Instance, Hdc, ref Rect, COLOR_BTNSHADOW, COLOR_BTNHIGHLIGHT);
            }

            int Sizing = GetSizingBorder(Instance, Window);
            for (int i = 0; i < Sizing; i++)
                DrawFrameLine(Instance, Hdc, ref Rect, COLOR_ACTIVEBORDER, COLOR_ACTIVEBORDER);

            if ((Window.Style & (WindowStyleBorder | WindowStyleDlgFrame)) != 0 || (Window.ExStyle & WindowExStyleDlgModalFrame) != 0)
            {
                int Color = GetFrameLineColor(Window);
                DrawFrameLine(Instance, Hdc, ref Rect, Color, Color);
            }
        }

        // NT: the thin line around a window, and the one below its menu bar.
        internal static int GetFrameLineColor(WinWindow Window)
            => (Window.ExStyle & (WindowExStyleWindowEdge | WindowExStyleClientEdge)) == 0 ? COLOR_WINDOWFRAME : COLOR_BTNFACE;

        // NT: one pixel of DrawEdge with BF_RECT. The bottom and right lines go last, so they own the far corners.
        internal static void DrawFrameLine(BinaryEmulator Instance, ulong Hdc, ref GdiClipRect Rect, int TopLeft, int BottomRight)
        {
            int Width = Rect.Right - Rect.Left;
            int Height = Rect.Bottom - Rect.Top;
            if (Width <= 0 || Height <= 0)
                return;

            uint Near = Instance.WinHelper.GetSystemColor(TopLeft);
            uint Far = Instance.WinHelper.GetSystemColor(BottomRight);
            PatBltDcPixels(Instance, Hdc, Rect.Left, Rect.Top, Width, 1, PatCopy, Near);
            PatBltDcPixels(Instance, Hdc, Rect.Left, Rect.Top, 1, Height, PatCopy, Near);
            PatBltDcPixels(Instance, Hdc, Rect.Left, Rect.Bottom - 1, Width, 1, PatCopy, Far);
            PatBltDcPixels(Instance, Hdc, Rect.Right - 1, Rect.Top, 1, Height, PatCopy, Far);
            Rect = new GdiClipRect { Left = Rect.Left + 1, Top = Rect.Top + 1, Right = Rect.Right - 1, Bottom = Rect.Bottom - 1 };
        }

        internal const int SbHorizontal = 0;
        internal const int SbVertical = 1;
        internal const int SbControl = 2;
        internal const int SbBoth = 3;
        internal const uint SifRange = 0x0001;
        internal const uint SifPage = 0x0002;
        internal const uint SifPos = 0x0004;
        internal const uint SifDisableNoScroll = 0x0008;
        internal const uint SifTrackPos = 0x0010;
        internal const uint SifReturnPrevious = 0x1000;
        internal const int ScrollInfoSize = 28;

        // SCROLLINFO. cbSize is not read by the kernel.
        internal struct Win32kScrollInfo
        {
            public uint Mask;
            public int Minimum;
            public int Maximum;
            public uint Page;
            public int Position;
            public int TrackPosition;

            internal static Win32kScrollInfo Read(ReadOnlySpan<byte> Data)
            {
                return new Win32kScrollInfo
                {
                    Mask = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(4)),
                    Minimum = BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(8)),
                    Maximum = BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(12)),
                    Page = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(16)),
                    Position = BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(20)),
                    TrackPosition = BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(24)),
                };
            }

            internal void WriteFields(Span<byte> Data)
            {
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(8), Minimum);
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(12), Maximum);
                BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(16), Page);
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(20), Position);
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(24), TrackPosition);
            }
        }

        // NT: InitPwSB. A new SBINFO has a range of 0 to 100 on both bars.
        internal static void InitScrollInfo(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window.HasScrollInfo)
                return;

            ResetScrollInfo(Window);
            Window.HasScrollInfo = true;
            Instance.WinHelper.PublishScrollInfo(Window);
        }

        private static void ResetScrollInfo(WinWindow Window)
        {
            Window.HasScrollInfo = false;
            Window.HorizontalScroll = WinScrollBarInfo.Default;
            Window.VerticalScroll = WinScrollBarInfo.Default;
            Window.ScrollDisableFlags = 0;
        }

        // NT: SBSetParms. The request is clamped in place. True when the bar changed or the new range is empty.
        private static bool SetScrollParameters(ref WinScrollBarInfo Bar, ref Win32kScrollInfo Info, ref bool Visible, out int Result)
        {
            Result = (Info.Mask & SifReturnPrevious) != 0 ? Bar.Position : 0;
            bool Changed = false;

            if ((Info.Mask & SifRange) != 0)
            {
                Changed = Info.Minimum == Info.Maximum;
                if (Info.Minimum > Info.Maximum)
                    Info.Maximum = Info.Minimum;

                if (Bar.Minimum != Info.Minimum || Bar.Maximum != Info.Maximum)
                {
                    Bar.Minimum = Info.Minimum;
                    Bar.Maximum = Info.Maximum;
                    if ((Info.Mask & SifPage) == 0)
                    {
                        Info.Mask |= SifPage;
                        Info.Page = Bar.Page;
                    }

                    if ((Info.Mask & SifPos) == 0)
                    {
                        Info.Mask |= SifPos;
                        Info.Position = Bar.Position;
                    }

                    Changed = true;
                }
            }

            if ((Info.Mask & SifPage) != 0)
            {
                uint Span = unchecked((uint)((long)Bar.Maximum - Bar.Minimum + 1));
                if (Info.Page > Span)
                    Info.Page = Span;

                if (Bar.Page != Info.Page)
                {
                    Bar.Page = Info.Page;
                    if ((Info.Mask & SifPos) == 0)
                    {
                        Info.Mask |= SifPos;
                        Info.Position = Bar.Position;
                    }

                    Changed = true;
                }
            }

            if ((Info.Mask & SifPos) != 0)
            {
                int Highest = unchecked(Bar.Maximum - (Bar.Page != 0 ? (int)(Bar.Page - 1) : 0));
                if (Info.Position < Bar.Minimum)
                    Info.Position = Bar.Minimum;
                else if (Info.Position > Highest)
                    Info.Position = Highest;

                if (Bar.Position != Info.Position)
                {
                    Bar.Position = Info.Position;
                    Changed = true;
                }
            }

            if ((Info.Mask & SifReturnPrevious) == 0)
                Result = Bar.Position;

            if ((Info.Mask & SifRange) != 0)
                Visible = Bar.Minimum != Bar.Maximum && Bar.Page <= unchecked((uint)(Bar.Maximum - Bar.Minimum));
            else if ((Info.Mask & SifPage) != 0)
                Visible = Bar.Page <= unchecked((uint)(Bar.Maximum - Bar.Minimum));

            return Changed;
        }

        // NT: xxxSetScrollBar. Result is the position, or 0 with ERROR_NO_SCROLLBARS. True while a window procedure runs for
        // the frame change.
        internal static bool SetScrollBar(BinaryEmulator Instance, WinWindow Window, int Bar, ref Win32kScrollInfo Info, bool Redraw, out ulong Result)
        {
            bool Vertical = Bar != SbHorizontal;
            uint StyleBit = Vertical ? WindowStyleVScroll : WindowStyleHScroll;
            bool Present = (Window.Style & StyleBit) != 0;
            Result = 0;
            if ((Info.Mask & SifRange) == 0 && !Present && !Window.HasScrollInfo)
            {
                Instance.SetLastWinError(ERROR_NO_SCROLLBARS);
                return false;
            }

            Redraw = Redraw && IsWindowShown(Instance, Window);
            bool Created = !Window.HasScrollInfo;
            if (Created)
                InitScrollInfo(Instance, Window);

            bool Visible = Present;
            int Position;
            bool Changed = Vertical
                ? SetScrollParameters(ref Window.VerticalScroll, ref Info, ref Visible, out Position)
                : SetScrollParameters(ref Window.HorizontalScroll, ref Info, ref Visible, out Position);
            Result = unchecked((ulong)(long)Position);

            if (!Changed && !Created)
            {
                if (Present && Redraw)
                    RedrawAfterChange(Instance, Window, Vertical);

                return false;
            }

            GetClientRect(Instance, Window, out int OldClientX, out int OldClientY, out int OldClientWidth, out int OldClientHeight);
            Window.Style = Visible ? Window.Style | StyleBit : Window.Style & ~StyleBit;
            if (!Visible && (Window.Style & (WindowStyleHScroll | WindowStyleVScroll)) == 0
                && Window.HorizontalScroll.Minimum == Window.HorizontalScroll.Maximum
                && Window.VerticalScroll.Minimum == Window.VerticalScroll.Maximum)
            {
                ResetScrollInfo(Window);
            }

            bool KeepsBar = (Info.Mask & SifDisableNoScroll) != 0;
            if (KeepsBar && Present)
                Window.Style |= StyleBit;

            Instance.WinHelper.MaterializeUserWindow(Window);
            if (KeepsBar && Present)
                EnableScrollArrows(Instance, Window, Bar, Visible ? 0 : ScrollBar.DisableBoth);
            else if (!KeepsBar && Visible != Present)
            {
                ScrollBarTrack.NoteBarChange(Instance, Window);
                return SendFrameChanged(Instance, Window, OldClientX, OldClientY, OldClientWidth, OldClientHeight, Result);
            }

            if (Visible && Redraw)
                RedrawAfterChange(Instance, Window, Vertical);

            return false;
        }

        // NT leaves a thumb where the pointer holds it.
        private static void RedrawAfterChange(BinaryEmulator Instance, WinWindow Window, bool Vertical)
        {
            if (!ScrollBarTrack.HoldsThumbOf(Instance, Window, Vertical))
                ScrollBar.Redraw(Instance, Window, Vertical);
        }

        // NT: xxxShowScrollBar for SB_HORZ, SB_VERT and SB_BOTH. True while a window procedure runs for the frame change.
        internal static bool ShowScrollBar(BinaryEmulator Instance, WinWindow Window, int Bar, bool Show)
        {
            uint Bits = Bar == SbHorizontal ? WindowStyleHScroll : Bar == SbVertical ? WindowStyleVScroll : WindowStyleHScroll | WindowStyleVScroll;
            GetClientRect(Instance, Window, out int OldClientX, out int OldClientY, out int OldClientWidth, out int OldClientHeight);
            bool Changed;
            if (Show)
            {
                Changed = (Window.Style & Bits) != Bits;
                Window.Style |= Bits;
                InitScrollInfo(Instance, Window);
            }
            else
            {
                Changed = (Window.Style & Bits) != 0;
                Window.Style &= ~Bits;
            }

            if (!Changed)
                return false;

            Instance.WinHelper.MaterializeUserWindow(Window);
            return SendFrameChanged(Instance, Window, OldClientX, OldClientY, OldClientWidth, OldClientHeight, 1);
        }

        internal static bool SendFrameChanged(BinaryEmulator Instance, WinWindow Window, int OldClientX, int OldClientY, int OldClientWidth,
            int OldClientHeight, ulong Result)
        {
            WinWindowPosChange Change = new WinWindowPosChange
            {
                Position = new Win32kDeferredWindowPos
                {
                    Hwnd = Window.Hwnd,
                    X = Window.X,
                    Y = Window.Y,
                    Width = (int)Window.Width,
                    Height = (int)Window.Height,
                    Flags = SwpNoSize | SwpNoMove | SwpNoZOrder | SwpNoActivate | SwpFrameChanged,
                },
                Result = Result,
                HasOldClient = true,
                OldClientX = OldClientX,
                OldClientY = OldClientY,
                OldClientWidth = OldClientWidth,
                OldClientHeight = OldClientHeight,
            };

            return SendWindowPos(Instance, Window, Change);
        }

        // NT: xxxEnableWndSBArrows. A zero flag enables both arrows of the bar. True when a flag changed.
        internal static bool EnableScrollArrows(BinaryEmulator Instance, WinWindow Window, int Bar, uint Flags)
        {
            if (!Window.HasScrollInfo)
            {
                if (Flags == 0)
                    return false;

                InitScrollInfo(Instance, Window);
            }

            bool Changed = false;
            uint Old = Window.ScrollDisableFlags;
            if (Bar == SbHorizontal || Bar == SbBoth)
            {
                uint New = Flags != 0 ? Old | Flags : Old & ~ScrollBar.DisableBoth;
                Window.ScrollDisableFlags = New;
                if (New != Old)
                {
                    Changed = true;
                    Old = New;
                    Instance.WinHelper.PublishScrollInfo(Window);
                    ScrollBar.Redraw(Instance, Window, false);
                }
            }

            if (Bar == SbVertical || Bar == SbBoth)
            {
                uint New = Flags != 0 ? (Flags << 2) | Old : Old & ~(ScrollBar.DisableBoth << 2);
                Window.ScrollDisableFlags = New;
                if (New != Old)
                {
                    Changed = true;
                    Instance.WinHelper.PublishScrollInfo(Window);
                    ScrollBar.Redraw(Instance, Window, true);
                }
            }

            return Changed;
        }

        // NT: the scroll bar calls refuse these two windows and set no error.
        internal static bool IsDesktopOrMessageWindow(WinWindow Window)
        {
            int Fnid = Window.Fnid & 0x2FFF;
            return Fnid == FnidDesktop || Fnid == FnidMessageWnd;
        }

        // NT: SBGetParms. user32 passes the vertical data only for SB_VERT. TRUE when the mask asks for anything this answers.
        internal static bool GetScrollParameters(BinaryEmulator Instance, WinWindow Window, int Bar, ref Win32kScrollInfo Info)
        {
            WinScrollBarInfo Data = Bar == SbVertical ? Window.VerticalScroll : Window.HorizontalScroll;
            if ((Info.Mask & SifRange) != 0)
            {
                Info.Minimum = Data.Minimum;
                Info.Maximum = Data.Maximum;
            }

            if ((Info.Mask & SifPage) != 0)
                Info.Page = Data.Page;

            if ((Info.Mask & SifPos) != 0)
                Info.Position = Data.Position;

            if ((Info.Mask & SifTrackPos) != 0)
                Info.TrackPosition = ScrollBarTrack.GetTrackPosition(Instance, Window, Bar == SbVertical, Data.Position);

            return (Info.Mask & (SifRange | SifPage | SifPos | SifTrackPos)) != 0;
        }

        // NT: EngMulDiv, which rounds half away from zero.
        internal static long MulDiv(long Value, long Numerator, long Denominator)
        {
            if (Denominator == 0)
                return -1;

            Int128 Product = (Int128)Value * Numerator;
            Int128 Divisor = Int128.Abs(Denominator);
            Int128 Quotient = (Int128.Abs(Product) + Divisor / 2) / Divisor;
            if ((Product < 0) != (Denominator < 0))
                Quotient = -Quotient;

            return (long)Int128.Clamp(Quotient, int.MinValue, int.MaxValue);
        }

        // Left and Top are in the window rect's space, not the Win32 client origin.
        internal static void GetClientRect(BinaryEmulator Instance, WinWindow Window, out int Left, out int Top, out int Width, out int Height)
        {
            GetFrameInsets(Instance, Window, out int InsetLeft, out int InsetTop, out int InsetRight, out int InsetBottom);

            Left = Window.X + InsetLeft;
            Top = Window.Y + InsetTop;
            Width = Math.Max((int)Window.Width - InsetLeft - InsetRight, 0);
            Height = Math.Max((int)Window.Height - InsetTop - InsetBottom, 0);
        }

        internal static void GetAbsoluteWindowPosition(BinaryEmulator Instance, WinWindow Window, out int Left, out int Top)
        {
            Left = Window.X;
            Top = Window.Y;

            ulong ParentHwnd = Window.ParentHwnd;
            for (int Depth = 0; ParentHwnd != 0 && Depth < WinSysHelper.MaxWindowNesting; Depth++)
            {
                WinWindow Parent = Instance.WinHelper.GetSessionWindow(ParentHwnd);
                if (Parent == null)
                    break;

                GetClientRect(Instance, Parent, out int ClientLeft, out int ClientTop, out _, out _);
                Left += ClientLeft;
                Top += ClientTop;
                ParentHwnd = Parent.ParentHwnd;
            }
        }

        // NT: xxxWindowHitTest2. Asked gets the windows to ask, in this order. The result comes after them and is not asked.
        internal static ulong CollectFromPoint(BinaryEmulator Instance, int X, int Y, List<ulong> Asked)
            => CollectFromPoint(Instance, 0, X, Y, Asked, 0);

        private static ulong CollectFromPoint(BinaryEmulator Instance, ulong ParentHwnd, int X, int Y, List<ulong> Asked, int Depth)
        {
            List<ulong> Row = new List<ulong>();
            Instance.WinHelper.GetSessionRow(ParentHwnd, Row);
            foreach (ulong Hwnd in Row)
            {
                ulong Last = CollectFromPoint(Instance, Instance.WinHelper.GetSessionWindow(Hwnd), X, Y, Asked, Depth);
                if (Last != 0)
                    return Last;
            }

            return 0;
        }

        private static ulong CollectFromPoint(BinaryEmulator Instance, WinWindow Window, int X, int Y, List<ulong> Asked, int Depth)
        {
            if (Depth >= MaxWindowTreeDepth || !ContainsPoint(Instance, Window, X, Y))
                return 0;

            if ((Window.Style & WindowStyleDisabled) != 0)
                return IsChild(Window) ? 0 : Window.Hwnd;

            (int InWindowX, int InWindowY) = PointIn(Window, X, Y);
            GetScreenRects(Instance, Window, out _, out GdiClipRect Client);
            if (RectContains(Client, InWindowX, InWindowY))
            {
                ulong Last = CollectFromPoint(Instance, Window.Hwnd, X, Y, Asked, Depth + 1);
                if (Last != 0)
                    return Last;
            }

            if (!IsOwnedByCurrentThread(Instance, Window))
                return Window.Hwnd;

            Asked.Add(Window.Hwnd);
            return 0;
        }

        internal const uint SkipInvisible = 0x0001;
        internal const uint SkipDisabled = 0x0002;
        internal const uint SkipTransparent = 0x0004;

        // NT: _ChildWindowFromPointEx and _RealChildWindowFromPoint. The second takes a group box only when no other child has the point.
        internal static NTSTATUS AnswerChildFromPoint(BinaryEmulator Instance, uint Skip, bool GroupBoxLast)
        {
            WinWindow Parent = Instance.WinHelper.GetWindow(Instance.WinHelper.GetArg(0));
            if (Parent == null)
                return FailWithError(Instance, ERROR_INVALID_WINDOW_HANDLE);

            ReadPointArg(Instance, 1, out int X, out int Y);
            Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.GetThreadContext(Instance), Parent.DpiContext);
            Instance.SetRawSyscallReturn(ChildFromClientPoint(Instance, Parent, X, Y, Skip, GroupBoxLast));
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static ulong ChildFromClientPoint(BinaryEmulator Instance, WinWindow Parent, int X, int Y, uint Skip, bool GroupBoxLast)
        {
            bool Desktop = Instance.WinHelper.IsDesktopWindow(Parent.Hwnd);
            if (Desktop)
            {
                if (!RectContains(Win32kDpi.GetScreenRect(Parent.DpiContext), X, Y))
                    return 0;
            }
            else
            {
                GetClientRect(Instance, Parent, out int Left, out int Top, out int Width, out int Height);
                if (X < 0 || Y < 0 || X >= Width || Y >= Height || !IsInShape(Parent, X + Left - Parent.X, Y + Top - Parent.Y))
                    return 0;
            }

            List<ulong> Children = new List<ulong>();
            Instance.WinHelper.GetSessionRow(Desktop ? 0 : Parent.Hwnd, Children);
            ulong GroupBox = 0;
            for (int i = 0; i < Children.Count; i++)
            {
                WinWindow Child = Instance.WinHelper.GetSessionWindow(Children[i]);
                if (Child == null || Child.Destroyed || ((Skip & SkipInvisible) != 0 && !Child.Visible)
                    || ((Skip & SkipDisabled) != 0 && (Child.Style & WindowStyleDisabled) != 0)
                    || ((Skip & SkipTransparent) != 0 && (Child.ExStyle & WindowExStyleTransparent) != 0))
                    continue;

                if (!RectContains(MakeRect(Child.X, Child.Y, Child.Width, Child.Height), X, Y) || !IsInShape(Child, X - Child.X, Y - Child.Y))
                    continue;

                if (!GroupBoxLast || !IsGroupBox(Child))
                    return Child.Hwnd;

                GroupBox = Child.Hwnd;
            }

            return GroupBox != 0 ? GroupBox : Parent.Hwnd;
        }

        private static WinWindow TopLevelFromPoint(BinaryEmulator Instance, int X, int Y)
        {
            List<ulong> TopLevel = Instance.WinHelper.TopLevelWindows;
            for (int i = TopLevel.Count - 1; i >= 0; i--)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(TopLevel[i]);
                if (ContainsPoint(Instance, Window, X, Y))
                    return Window;
            }

            return null;
        }

        // X and Y are real pixels. NT parks a minimized window at -32000, so no point is in it.
        private static bool ContainsPoint(BinaryEmulator Instance, WinWindow Window, int X, int Y)
        {
            if (Window == null || Window.Destroyed || !Window.Visible || (Window.Style & WindowStyleMinimize) != 0
                || (Window.ExStyle & WindowExStyleTransparent) != 0)
            {
                return false;
            }

            (X, Y) = PointIn(Window, X, Y);
            GetAbsoluteWindowPosition(Instance, Window, out int Left, out int Top);
            return X >= Left && Y >= Top && X < Left + (int)Window.Width && Y < Top + (int)Window.Height && IsInShape(Window, X - Left, Y - Top);
        }

        internal static void GetClientSize(BinaryEmulator Instance, WinWindow Window, out int Width, out int Height)
        {
            GetClientRect(Instance, Window, out _, out _, out Width, out Height);
        }

        // The screen origin of what the host shows for a top level window: the client area and the frame the guest draws.
        internal static void GetContentOrigin(BinaryEmulator Instance, WinWindow Window, out int Left, out int Top)
        {
            GetClientOrigin(Instance, Window, out Left, out Top);
            GetContentInsets(Instance, Window, out int GuestLeft, out int GuestTop, out _, out _);
            Left -= GuestLeft;
            Top -= GuestTop;
        }

        internal static void GetClientOrigin(BinaryEmulator Instance, WinWindow Window, out int Left, out int Top)
        {
            if (Window == null)
            {
                Left = 0;
                Top = 0;
                return;
            }

            GetClientRect(Instance, Window, out Left, out Top, out _, out _);
        }

        private static bool ApplyHostMove(BinaryEmulator Instance, ulong Hwnd, ulong WParam, ulong LParam)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return false;

            // The host reports the origin of the area it shows, and the rest of the frame hangs off that.
            GetHostFrameInsets(Instance, Window, out int InsetLeft, out int InsetTop, out _, out _);
            int X = (short)(LParam & 0xFFFF) - InsetLeft;
            int Y = (short)((LParam >> 16) & 0xFFFF) - InsetTop;
            if (X == Window.X && Y == Window.Y)
                return false;

            // The size follows, and the place before the move is the normal one.
            if (WParam == SIZE_MAXIMIZED && !Window.Minimized)
                TakeShowState(Window, false, true);

            Window.X = X;
            Window.Y = Y;
            Instance.WinHelper.MaterializeUserWindow(Window);

            // The clip is guest screen coordinates, so a move changes the client origin.
            Win32kState State = GetState(Instance);
            if (State.CursorClipped)
                ApplyHostCursorClip(Instance, State);

            return true;
        }

        private static bool ApplyHostResize(BinaryEmulator Instance, ulong Hwnd, ulong WParam, ulong LParam)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return false;

            uint Width = (uint)(LParam & 0xFFFF);
            uint Height = (uint)((LParam >> 16) & 0xFFFF);

            // NT: a restored window can have an empty client area. Only the client rectangle of an iconic window
            // collapses, so the size and maximized flag keep the values to restore to.
            bool Minimized = WParam == SIZE_MINIMIZED;
            bool Maximized = Window.Maximized;
            uint OuterWidth = Window.Width;
            uint OuterHeight = Window.Height;

            if (!Minimized)
            {
                GetHostFrameInsets(Instance, Window, out int InsetLeft, out int InsetTop, out int InsetRight, out int InsetBottom);

                Maximized = WParam == SIZE_MAXIMIZED;
                OuterWidth = Width + (uint)(InsetLeft + InsetRight);
                OuterHeight = Height + (uint)(InsetTop + InsetBottom);
            }

            // The program hears of a state that it set itself when the host shows it.
            bool Owed = Window.OwesStateMessage && Minimized == Window.Minimized && Maximized == Window.Maximized;
            Window.OwesStateMessage &= !Owed;
            if (Minimized == Window.Minimized && Maximized == Window.Maximized && OuterWidth == Window.Width && OuterHeight == Window.Height)
                return Owed;

            bool Restored = Window.Minimized && !Minimized;
            DropOutdatedFrame(Window);
            TakeShowState(Window, Minimized, Maximized);
            Window.Width = OuterWidth;
            Window.Height = OuterHeight;
            Window.MenuBarStale = true;
            Win32kMenu.UpdateBar(Instance, Window);

            // Nothing in a minimized window was invalidated.
            if (Restored)
                InvalidateWholeWindow(Instance, Window, RdwForOwner);
            else
                MarkWindowDirty(Instance, Window);
            Instance.WinHelper.MaterializeUserWindow(Window);
            return true;
        }

        internal static void SetVisible(WinWindow Window, bool Visible)
        {
            Window.Visible = Visible;
            Window.RedrawDisabled = false;
            Window.Style = Visible ? Window.Style | WindowStyleVisible : Window.Style & ~WindowStyleVisible;
        }

        internal static void SetShowState(WinWindow Window, bool Minimized, bool Maximized)
        {
            if (Minimized != Window.Minimized || (!Minimized && Maximized != Window.Maximized))
            {
                Window.NotePlaceRequest(true, true);
                Window.StateRevision = Window.PlaceRevision;
                Window.OwesStateMessage = Minimized || Maximized;
            }

            TakeShowState(Window, Minimized, Maximized);
        }

        // user32 answers IsIconic and IsZoomed from the style bits.
        private static void TakeShowState(WinWindow Window, bool Minimized, bool Maximized)
        {
            if (!Minimized && !Maximized)
                Window.NormalPlace = null;
            else if (!Window.Minimized && !Window.Maximized)
                Window.NormalPlace ??= new WindowPlace(Window.X, Window.Y, Window.Width, Window.Height);

            if (Minimized && !Window.Minimized)
                Window.WasMaximized = Maximized;

            Window.Minimized = Minimized;
            Window.Maximized = Maximized;
            Window.Style = (Window.Style & ~(WindowStyleMinimize | WindowStyleMaximize))
                | (Minimized ? WindowStyleMinimize : 0)
                | (Maximized && !Minimized ? WindowStyleMaximize : 0);
        }

        internal static void SetExStyle(WinWindow Window, uint ExStyle)
        {
            if ((ExStyle & WindowExStyleLayered) == 0)
            {
                Window.LayeredByAttributes = false;
                Window.LayeredByUpdate = false;
            }

            // NT: only SetWindowPos changes WS_EX_TOPMOST.
            Window.ExStyle = (ExStyle & ~WindowExStyleTopmost) | (Window.ExStyle & WindowExStyleTopmost);
        }

        // NT: xxxSetWindowStyle masks a new extended style, which also drops the client-side visible state bit.
        internal const uint SetWindowLongExStyleMask = 0x0A7F77FF;

        // NT computes the frame again when one of these changes.
        internal const uint MirrorExStyles = 0x00407000;

        internal static uint GetChangedExStyle(WinWindow Window, uint New)
            => (New & SetWindowLongExStyleMask & ~WindowExStyleTopmost) | (Window.ExStyle & WindowExStyleTopmost);

        internal static bool CanChangeExStyle(WinWindow Window, uint New)
            => ((Window.ExStyle ^ New) & WindowExStyleNoRedirectionBitmap) == 0
                && ((New & WindowExStyleNoRedirectionBitmap) == 0 || (New & WindowExStyleComposited) == 0);

        internal static void SetWindowLongStyle(BinaryEmulator Instance, WinWindow Window, uint Style)
        {
            WindowInsets Before = GetFrameInsets(Instance, Window);
            Window.Style = Style;
            Window.Visible = (Style & WindowStyleVisible) != 0;
            UpdateWindowEdge(Window);
            KeepFrame(Instance, Window, Before);
        }

        internal static void SetWindowLongExStyle(BinaryEmulator Instance, WinWindow Window, uint ExStyle)
        {
            WindowInsets Before = GetFrameInsets(Instance, Window);
            SetExStyle(Window, ExStyle);
            KeepFrame(Instance, Window, Before);
        }

        internal static void RestoreWindowEdge(BinaryEmulator Instance, WinWindow Window)
        {
            WindowInsets Before = GetFrameInsets(Instance, Window);
            UpdateWindowEdge(Window);
            KeepFrame(Instance, Window, Before);
        }

        private static void KeepFrame(BinaryEmulator Instance, WinWindow Window, in WindowInsets Before)
        {
            if (GetFrameInsets(Instance, Window) == Before)
                return;

            Window.OwnFrame = Before;
            Window.FrameOutdated = true;
        }

        private static WindowInsets GetFrameInsets(BinaryEmulator Instance, WinWindow Window)
        {
            GetFrameInsets(Instance, Window, out int Left, out int Top, out int Right, out int Bottom);
            return new WindowInsets(Left, Top, Right, Bottom);
        }

        private static void DropOutdatedFrame(WinWindow Window)
        {
            if (!Window.FrameOutdated)
                return;

            Window.OwnFrame = null;
            Window.FrameOutdated = false;
        }

        // NT: xxxSetWindowStyle runs NeedsWindowEdge after every change, as for a 4.0 image.
        private static void UpdateWindowEdge(WinWindow Window)
        {
            Window.ExStyle = NeedsWindowEdge(Window.Style, Window.ExStyle, true)
                ? Window.ExStyle | WindowExStyleWindowEdge
                : Window.ExStyle & ~WindowExStyleWindowEdge;
        }

        internal static bool NeedsWindowEdge(uint Style, uint ExStyle, bool Version4)
        {
            if ((ExStyle & WindowExStyleDlgModalFrame) != 0)
                return true;

            if ((ExStyle & WindowExStyleStaticEdge) != 0)
                return false;

            uint Frame = Style & WindowStyleCaption;
            return (Style & WindowStyleThickFrame) != 0 || Frame == WindowStyleDlgFrame || (Frame == WindowStyleCaption && Version4);
        }

        private static bool IsUseDefault(int Value) => Value == UseDefault || Value == UseDefault16;

        // NT xxxCreateWindowEx and SetTiledRect. Overlapped windows cascade over 3/4 of the work area, others get 0.
        internal static void ResolveDefaultPlacement(BinaryEmulator Instance, uint Style, uint Context, ref int X, ref int Y, ref int Cx, ref int Cy)
        {
            bool DefaultPosition = IsUseDefault(X);
            bool DefaultSize = IsUseDefault(Cx);

            if ((Style & (WindowStyleChild | WindowStylePopup)) != 0)
            {
                if (DefaultPosition)
                    X = Y = 0;
                if (DefaultSize)
                    Cx = Cy = 0;
                return;
            }

            GdiClipRect Work = Win32kDpi.GetWorkArea(Context);

            // NT: the arrange setting is ARW_BOTTOMLEFT | ARW_HIDE, so the minimized row is kept free at the bottom.
            Work.Bottom -= WinSysHelper.MinimizedHeight(HostDisplayMetrics.SystemDpi);

            uint Dpi = Win32kDpi.GetDpi(Context);
            int StepX = WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricCaptionWidth, Dpi)
                + WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricFrameWidth, Dpi);
            int StepY = WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricCaptionHeight, Dpi)
                + WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricFrameHeight, Dpi);

            int Width = Work.Right - Work.Left;
            int Height = Work.Bottom - Work.Top;
            int Tile = ++Instance.WinHelper.TiledWindowCount;
            int OffsetX = StepX * Tile;
            int OffsetY = StepY * Tile;
            if (OffsetX > Width / 4 || OffsetY > Height / 4)
            {
                Instance.WinHelper.TiledWindowCount = 0;
                OffsetX = StepX;
                OffsetY = StepY;
            }

            int TileLeft = Work.Left + OffsetX;
            int TileTop = Work.Top + OffsetY;
            int TileRight = TileLeft + (3 * Width + 2) / 4;
            int TileBottom = TileTop + (3 * Height + 2) / 4;

            if (DefaultPosition)
            {
                X = TileLeft;
                Y = TileTop;
            }
            else if (Instance.WinHelper.TiledWindowCount != 0)
            {
                Instance.WinHelper.TiledWindowCount--;
            }

            if (DefaultSize)
            {
                Cx = TileRight - X;
                Cy = TileBottom - Y;
                return;
            }

            if (!DefaultPosition)
                return;

            GdiClipRect Screen = Win32kDpi.GetScreenRect(Context);
            int Over = X + Cx - Screen.Right;
            if (Over > 0)
                X = Math.Max(X - Over, 0);
            Over = Y + Cy - Screen.Bottom;
            if (Over > 0)
                Y = Math.Max(Y - Over, 0);
        }

        /// <summary>
        /// Screen position of the pointer, from the host cursor where the host reports it, or else tracked from
        /// the client-relative coordinates the host window manager reports for the foreground window.
        /// </summary>
        internal static void GetCursorPosition(BinaryEmulator Instance, out int X, out int Y)
        {
            DrainHostEvents(Instance);

            // NT: one system cursor, which also moves over other programs.
            Win32kState State = GetState(Instance);
            if (!HasPointerWarp(State) && HostDisplayMetrics.TryGetCursorPosition(out int HostX, out int HostY))
            {
                State.CursorScreenX = HostX;
                State.CursorScreenY = HostY;
            }

            X = State.CursorScreenX;
            Y = State.CursorScreenY;
        }

        internal static void SetCursorClip(BinaryEmulator Instance, uint Context, in GdiClipRect Rect)
        {
            Win32kState State = GetState(Instance);
            State.CursorClipped = true;
            State.CursorClip = Win32kDpi.ConvertRect(OrderRect(Rect.Left, Rect.Top, Rect.Right, Rect.Bottom), Context, Win32kDpi.ContextPerMonitor);
            ApplyHostCursorClip(Instance, State);
        }

        internal static void ClearCursorClip(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            State.CursorClipped = false;
            ApplyHostCursorClip(Instance, State);
        }

        // A pointer that has left the window reports no motion, so the host has to hold the clip.
        private static void ApplyHostCursorClip(BinaryEmulator Instance, Win32kState State)
        {
            WinWindow Foreground = Instance.WinHelper.GetForegroundOrTopVisibleWindow();
            ulong Hwnd = Foreground?.Hwnd ?? 0;

            if (!State.CursorClipped)
            {
                Instance.WinHelper.SetHostCursorClip(Hwnd, false, 0, 0, 0, 0);
                return;
            }

            GdiClipRect Clip = Foreground == null ? State.CursorClip
                : Win32kDpi.ConvertRect(State.CursorClip, Win32kDpi.ContextPerMonitor, Foreground.DpiContext);
            GetClientOrigin(Instance, Foreground, out int OriginX, out int OriginY);
            Instance.WinHelper.SetHostCursorClip(Hwnd, true, Clip.Left - OriginX, Clip.Top - OriginY, Clip.Right - OriginX, Clip.Bottom - OriginY);
        }

        // The pointer in the pixels of a window. Without a window it stays in real pixels.
        internal static (int X, int Y) PointIn(WinWindow Window, int X, int Y)
        {
            if (Window != null)
                Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.ContextPerMonitor, Window.DpiContext);
            return (X, Y);
        }

        internal static (int X, int Y) PointInClient(BinaryEmulator Instance, WinWindow Window, int X, int Y)
        {
            (X, Y) = PointIn(Window, X, Y);
            GetClientOrigin(Instance, Window, out int OriginX, out int OriginY);
            return (X - OriginX, Y - OriginY);
        }

        internal static bool TryGetCursorClip(BinaryEmulator Instance, uint Context, out GdiClipRect Clip)
        {
            Win32kState State = GetState(Instance);
            Clip = Win32kDpi.ConvertRect(State.CursorClip, Win32kDpi.ContextPerMonitor, Context);
            return State.CursorClipped;
        }

        internal static void SetCursorPosition(BinaryEmulator Instance, int X, int Y)
        {
            DrainHostEvents(Instance);
            WarpPointer(Instance, X, Y, Injected: false);
        }

        private static void WarpPointer(BinaryEmulator Instance, int X, int Y, bool Injected)
        {
            WinWindow Foreground = Instance.WinHelper.GetForegroundOrTopVisibleWindow();
            (int ClientX, int ClientY) = PointInClient(Instance, Foreground, X, Y);

            Win32kState State = GetState(Instance);
            State.CursorScreenX = X;
            State.CursorScreenY = Y;

            // A host without a pointer moves nothing and reports nothing.
            if (HostDisplayMetrics.TryGetCursorPosition(out _, out _))
                NotePointerWarp(State, X, Y, Injected);

            Instance.WinHelper.WarpHostCursor(Foreground?.Hwnd ?? 0, ClientX, ClientY);
            Win32kRawInput.ResetPointerBaseline(Instance, ClientX, ClientY);
        }

        internal const ushort ResourceTypeCursor = 1;
        internal const ushort ResourceTypeIcon = 3;
        internal const uint CursorAnimated = 0x0008;
        internal const uint CursorFrame = 0x0040;
        internal const uint CursorKnownFlags = 0x104F;
        private const uint CursorShared = 0x0004;
        private const uint CursorUnlisted = 0x1000;

        internal static ulong GetSystemCursor(BinaryEmulator Instance, int Index)
        {
            ref ulong Cursor = ref GetState(Instance).SystemCursors[Index];
            if (Cursor == 0)
                Cursor = Instance.WinHelper.ReserveUserHandle(WinSysHelper.UserHandleTypeCursor);

            return Cursor;
        }

        // The loaded cursor gives its image to the handle that the program may know already.
        internal static ulong KeepSystemCursor(BinaryEmulator Instance, int Index, ulong Loaded)
        {
            Win32kState State = GetState(Instance);
            ulong Cursor = GetSystemCursor(Instance, Index);
            if (Cursor == 0 || State.CursorIcons.ContainsKey(Cursor))
            {
                DestroyCursorIcon(Instance, Loaded);
                return Cursor;
            }

            if (State.CursorIcons.Remove(Loaded, out Win32kCursorIcon Icon))
            {
                State.SharedCursorIcons.Remove(Loaded);
                Instance.WinHelper.ReleaseUserHandle(Loaded);
                (Icon.Module, Icon.Id) = ("USER32", SystemCursors.GetName(Index));
                State.CursorIcons[Cursor] = Icon;
            }

            return Cursor;
        }

        internal static bool IsCursor(BinaryEmulator Instance, ulong Handle)
        {
            Win32kState State = GetState(Instance);
            return State.CursorIcons.ContainsKey(Handle) || Array.IndexOf(State.SystemCursors, Handle) >= 0;
        }

        internal static ulong SetCursorHandle(BinaryEmulator Instance, ulong Handle)
        {
            Win32kState State = GetState(Instance);
            ulong Previous = GetCursorHandle(Instance);

            State.CursorHandle = Handle;
            State.CursorAssigned = true;
            ApplyCursor(Instance, State);
            if (Previous != 0 && Previous != Handle && !IsCursor(Instance, Previous))
                Instance.WinHelper.ReleaseUserHandle(Previous);
            return Previous;
        }

        // A name that is a number stands in the pointer of its string.
        internal static bool TryReadResourceName(BinaryEmulator Instance, ulong UnicodeString, out ulong Id, out string Name)
        {
            Id = 0;
            Name = null;
            if (UnicodeString == 0 || !Instance.WinHelper.TryReadPointer(UnicodeString + (ulong)Instance.WinHelper.PointerSize, out ulong Buffer) || Buffer == 0)
                return false;

            if (Buffer <= ushort.MaxValue)
            {
                Id = Buffer;
                return true;
            }

            return Instance.WinHelper.TryReadUnicodeString(UnicodeString, out Name, out _) && Name.Length != 0;
        }

        internal static ulong FindSharedCursorIcon(BinaryEmulator Instance, string Module, ulong Id, string Name, ushort Type, int Width, int Height, uint BitsPerPixel)
        {
            Win32kState State = GetState(Instance);
            for (int i = State.SharedCursorIcons.Count - 1; i >= 0; i--)
            {
                Win32kCursorIcon Icon = State.CursorIcons[State.SharedCursorIcons[i]];
                if (Icon.ResourceType == Type && Icon.Id == Id && string.Equals(Icon.Name, Name, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(Icon.Module, Module, StringComparison.OrdinalIgnoreCase)
                    && (Icon.Frames != null || (Width == 0 || Icon.Width == Width) && (Height == 0 || Icon.Height / 2 == Height) && (BitsPerPixel == 0 || Icon.BitsPerPixel == BitsPerPixel)))
                {
                    return State.SharedCursorIcons[i];
                }
            }

            return 0;
        }

        internal static void SetCursorIconData(BinaryEmulator Instance, ulong Handle, Win32kCursorIcon Data)
        {
            Win32kState State = GetState(Instance);
            State.CursorIcons[Handle] = Data;
            if ((Data.Flags & (CursorShared | CursorUnlisted)) == CursorShared && Data.Module != null && !State.SharedCursorIcons.Contains(Handle))
                State.SharedCursorIcons.Add(Handle);
        }

        internal static bool TryChargeCursor(BinaryEmulator Instance, Win32kCursorIcon Icon, int Bytes)
        {
            Win32kState State = GetState(Instance);
            if (Bytes > MemoryBudget.CursorBytes - State.CursorBytes)
                return false;

            State.CursorBytes += Bytes;
            Icon.ChargedBytes += Bytes;
            return true;
        }

        internal static bool TryGetCursorObject(BinaryEmulator Instance, ulong Handle, out Win32kCursorIcon Data)
            => GetState(Instance).CursorIcons.TryGetValue(Handle, out Data);

        // An animated one answers with its first frame.
        internal static bool TryGetCursorIcon(BinaryEmulator Instance, ulong Handle, out Win32kCursorIcon Data)
            => TryGetCursorObject(Instance, Handle, out Data) && (Data.Frames == null || TryGetCursorObject(Instance, Data.Frames[0], out Data));

        // The mask and the image of an icon, and whether the image carries alpha. Without a color bitmap the image is the
        // second half of the mask.
        internal static bool TryReadIconBlocks(BinaryEmulator Instance, Win32kCursorIcon Icon, int Width, int Height, Span<uint> Mask, Span<uint> Image, out bool HasAlpha)
        {
            HasAlpha = false;
            if (!TryGetBitmap(Instance, Icon.MaskBitmap, out Win32kBitmap MaskBitmap))
                return false;

            Win32kBitmap Color = default;
            bool HasColor = Icon.ColorBitmap != 0 && TryGetBitmap(Instance, Icon.ColorBitmap, out Color);
            if (!TryReadBitmapBlock(Instance, MaskBitmap, 0, 0, Width, Height, Mask)
                || !(HasColor ? TryReadBitmapBlock(Instance, Color, 0, 0, Width, Height, Image) : TryReadBitmapBlock(Instance, MaskBitmap, 0, Height, Width, Height, Image)))
            {
                return false;
            }

            // NT: ProcessAlphaBitmap takes the alpha only when some pixel has it.
            HasAlpha = HasColor && Color.BitsPerPixel == 32 && Image.ContainsAnyInRange(0x01000000u, 0xFFFFFFFFu);
            return true;
        }

        /// <summary>The pixels of an icon with its mask applied, not premultiplied, or null when there is none to show.</summary>
        internal static uint[] ReadIconImage(BinaryEmulator Instance, ulong Handle, int MaxSide, out int Width, out int Height, bool KeepsInversion = false)
        {
            Width = 0;
            Height = 0;
            if (!TryGetCursorIcon(Instance, Handle, out Win32kCursorIcon Icon) || Icon.Width <= 0 || Icon.Width > MaxSide || Icon.Height < 2 || Icon.Height / 2 > MaxSide)
                return null;

            uint[] Image = new uint[Icon.Width * (Icon.Height / 2)];
            uint[] Mask = ArrayPool<uint>.Shared.Rent(Image.Length);
            try
            {
                if (!TryReadIconBlocks(Instance, Icon, Icon.Width, Icon.Height / 2, Mask.AsSpan(0, Image.Length), Image, out bool HasAlpha))
                    return null;

                // A white mask pixel is clear where the image is black. Elsewhere it inverts the screen, and shows its color to a caller that cannot do that.
                for (int i = 0; !HasAlpha && i < Image.Length; i++)
                    Image[i] = (Mask[i] & 0xFFFFFF) != 0 && ((Image[i] & 0xFFFFFF) == 0 || KeepsInversion) ? Image[i] & 0xFFFFFF : 0xFF000000 | Image[i];
                for (int i = 0; HasAlpha && KeepsInversion && i < Image.Length; i++)
                    Image[i] = Image[i] >> 24 == 0 ? 0 : Image[i];
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Mask);
            }

            Width = Icon.Width;
            Height = Icon.Height / 2;
            return Image;
        }

        internal static ulong GetSystemIcon(BinaryEmulator Instance, int Index) => GetState(Instance).SystemIcons[Index];

        // Another thread can have loaded the same icon in the meantime.
        internal static ulong KeepSystemIcon(BinaryEmulator Instance, int Index, ulong Loaded)
        {
            ref ulong Icon = ref GetState(Instance).SystemIcons[Index];
            if (Icon == 0 && TryGetCursorIcon(Instance, Loaded, out _))
                Icon = Loaded;
            else if (Loaded != Icon)
                DestroyCursorIcon(Instance, Loaded);

            return Icon;
        }

        internal static bool DestroyCursorIcon(BinaryEmulator Instance, ulong Handle)
        {
            Win32kState State = GetState(Instance);

            // NT: a program does not own these, and its call succeeds.
            if (Handle != 0 && (Array.IndexOf(State.SystemIcons, Handle) >= 0 || Array.IndexOf(State.SystemCursors, Handle) >= 0))
                return true;

            if (!State.CursorIcons.TryGetValue(Handle, out Win32kCursorIcon Icon))
                return false;

            if ((Icon.Flags & CursorShared) != 0)
                return true;

            State.CursorIcons.Remove(Handle);
            State.CursorBytes -= Icon.ChargedBytes;
            foreach (ulong Frame in Icon.Frames ?? [])
                DestroyCursorIcon(Instance, Frame);

            if (Icon.MaskBitmap != 0)
                DeleteGdiObject(Instance, Icon.MaskBitmap);
            if (Icon.ColorBitmap != 0)
                DeleteGdiObject(Instance, Icon.ColorBitmap);

            // SetCursor releases the handle of the current one.
            if (Handle != State.CursorHandle)
                Instance.WinHelper.ReleaseUserHandle(Handle);

            return true;
        }

        internal static ulong GetCursorHandle(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            return State.CursorAssigned ? State.CursorHandle : GetSystemCursor(Instance, SystemCursors.Wait);
        }

        internal static bool IsCursorShowing(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            return State.CursorShowCount >= 0 && !State.CursorHiddenWhileTyping;
        }

        internal static bool LockWindowUpdate(BinaryEmulator Instance, ulong Hwnd)
        {
            Win32kState State = GetState(Instance);

            if (Hwnd == 0)
            {
                ulong Locked = State.UpdateLockWindow;
                State.UpdateLockWindow = 0;

                WinWindow Window = Locked != 0 ? Instance.WinHelper.GetWindow(Locked) : null;
                if (Window != null && Window.Visible)
                    MarkWindowDirty(Instance, Window);

                return true;
            }

            if (State.UpdateLockWindow != 0 && State.UpdateLockWindow != Hwnd)
                return false;

            if (Instance.WinHelper.GetWindow(Hwnd) == null)
                return false;

            State.UpdateLockWindow = Hwnd;
            return true;
        }

        internal static int ShowCursor(BinaryEmulator Instance, bool Show)
        {
            Win32kState State = GetState(Instance);
            State.CursorShowCount += Show ? 1 : -1;
            ApplyCursor(Instance, State);
            return State.CursorShowCount;
        }

        // Separate from the ShowCursor count, so the two cannot cancel each other out.
        internal static void HideCursorWhileTyping(BinaryEmulator Instance)
        {
            Win32kState State = GetState(Instance);
            State.CursorHiddenWhileTyping = true;
            ApplyCursor(Instance, State);
        }

        private static void ApplyCursor(BinaryEmulator Instance, Win32kState State)
        {
            bool Hidden = State.CursorShowCount < 0 || State.CursorHiddenWhileTyping || (State.CursorAssigned && State.CursorHandle == 0);
            HostCursor Cursor = Hidden ? null : GetHostCursor(Instance, State);
            if (ReferenceEquals(State.HostCursor, Cursor))
                return;

            State.HostCursor = Cursor;
            Instance.WinHelper.SetHostCursor(Cursor);
        }

        // The host shows its own cursor for each of the system. One without a readable image shows as the arrow.
        private static HostCursor GetHostCursor(BinaryEmulator Instance, Win32kState State)
        {
            int Index = State.CursorAssigned ? Array.IndexOf(State.SystemCursors, State.CursorHandle) : SystemCursors.Arrow;
            if (Index >= 0)
                return HostCursor.Get(Index < (int)HostCursorShape.Image ? (HostCursorShape)Index : HostCursorShape.Arrow);

            if (!TryGetCursorIcon(Instance, State.CursorHandle, out Win32kCursorIcon Icon))
                return HostCursor.Get(HostCursorShape.Arrow);

            if (Icon.Host != null)
                return Icon.Host;

            if (ReadIconImage(Instance, State.CursorHandle, HostCursor.MaxSide, out int Width, out int Height, KeepsInversion: true) is not { } Pixels)
                return Icon.Host = HostCursor.Get(HostCursorShape.Arrow);

            HostCursor Image = new HostCursor(Pixels, Width, Height, Icon.HotspotX, Icon.HotspotY);
            if (TryChargeCursor(Instance, Icon, Pixels.Length * sizeof(uint)))
                Icon.Host = Image;
            return Image;
        }

        // WM_PAINT is not queued. The message fetch reports one while the flag stands.
        internal static void MarkWindowDirty(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window == null || Window.Destroyed)
                return;

            GetScreenRects(Instance, Window, out GdiClipRect Whole, out GdiClipRect Client);
            AddUpdateRegion(Instance, Window, null, Whole, Client);
        }

        internal const uint RDW_INVALIDATE = 0x0001;
        internal const uint RDW_ERASE = 0x0004;
        internal const uint RDW_VALIDATE = 0x0008;
        internal const uint RDW_NOERASE = 0x0020;
        internal const uint RDW_NOCHILDREN = 0x0040;
        internal const uint RDW_ALLCHILDREN = 0x0080;
        internal const uint RDW_UPDATENOW = 0x0100;
        internal const uint RDW_FRAME = 0x0400;
        internal const uint RDW_NOFRAME = 0x0800;

        // NT: NtUserRedrawWindow refuses these.
        internal const uint RDW_RESERVED = 0xFFFFF000;

        // NT: InternalInvalidate2 sets this on flags passed to a child.
        private const uint RdwChild = 0x2000;

        // The window or one above it has a shape.
        private const uint RdwShaped = 0x8000;

        // NT: lets an invalidation reach layered children.
        private const uint RdwReachLayered = 0x10000;

        // The host repaints for the thread that owns the window.
        private const uint RdwForOwner = 0x20000;

        // NT: zzzBltValidBits flags.
        private const uint RdwUncovered = RDW_INVALIDATE | RDW_ERASE | RDW_ALLCHILDREN;
        private const uint RdwWholeWindow = RdwUncovered | RDW_FRAME;

        internal const int MaxUpdateRects = 32;

        internal static List<GdiClipRect> GetRedrawArea(BinaryEmulator Instance)
        {
            List<GdiClipRect> Area = GetState(Instance).RedrawArea;
            Area.Clear();
            return Area;
        }

        // NT: with no window, InvalidateRect and ValidateRect answer TRUE and change no window.
        // NT: the desktop window has WS_CLIPCHILDREN, so its own area is outside every top-level window.
        internal static NTSTATUS RedrawFromRect(BinaryEmulator Instance, ulong Hwnd, ulong RectPtr, uint Flags)
        {
            if (Hwnd != 0 && !Instance.WinHelper.IsDesktopWindow(Hwnd))
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
                if (Window == null)
                    return FailWithError(Instance, ERROR_INVALID_WINDOW_HANDLE);

                List<GdiClipRect> Area = GetRedrawArea(Instance);
                if (RectPtr != 0 && !TryReadGuestRect(Instance, RectPtr, Area))
                    return FailWithError(Instance, ERROR_NOACCESS);

                RedrawWindow(Instance, Window, RectPtr != 0 ? Area : null, Flags);
            }

            Instance.SetLastWinError(0);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS RedrawFromRegion(BinaryEmulator Instance, ulong Hwnd, ulong Region, uint Flags)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return FailWithError(Instance, ERROR_INVALID_WINDOW_HANDLE);

            // NT: a region it cannot read redraws nothing.
            List<GdiClipRect> Area = GetRedrawArea(Instance);
            bool BadRegion = Region != 0 && !TryReadRegion(Instance, Region, Area);
            RedrawWindow(Instance, Window, Region != 0 ? Area : null, Flags);

            Instance.SetLastWinError(BadRegion ? ERROR_INVALID_HANDLE : 0);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: xxxRedrawWindow. Area is in client coordinates, null for the whole window.
        internal static void RedrawWindow(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Area, uint Flags)
        {
            if (Window == null)
            {
                RedrawDesktop(Instance, Area, Flags);
                return;
            }

            if ((Flags & (RDW_INVALIDATE | RDW_VALIDATE)) == 0 || !IsWindowShown(Instance, Window))
                return;

            List<GdiClipRect> ScreenArea = null;
            if (Area != null)
            {
                GetScreenRects(Instance, Window, out _, out GdiClipRect Client);
                ScreenArea = GetState(Instance).InvalidateArea;
                ScreenArea.Clear();
                foreach (GdiClipRect Rect in Area)
                {
                    GdiClipRect Shifted = ShiftRect(Rect, Client.Left, Client.Top);
                    if (!IsEmpty(Shifted))
                        ScreenArea.Add(Shifted);
                }
            }

            InternalInvalidate(Instance, Window, ScreenArea, Flags);
            if ((Flags & RDW_INVALIDATE) != 0)
                Instance.WinHelper.PresentInvalidation();
        }

        // NT: only RDW_ALLCHILDREN reaches the top-level windows, layered ones included. Screen coordinates.
        private static void RedrawDesktop(BinaryEmulator Instance, List<GdiClipRect> Area, uint Flags)
        {
            if ((Flags & (RDW_INVALIDATE | RDW_VALIDATE)) == 0 || (Flags & RDW_ALLCHILDREN) == 0)
                return;

            uint ChildFlags = Flags | RdwChild | RdwReachLayered;
            if ((Flags & RDW_INVALIDATE) != 0)
                ChildFlags |= RDW_ERASE | RDW_FRAME;

            Win32kState State = GetState(Instance);
            List<GdiClipRect> Subtract = Area ?? State.InvalidateSubtract;
            GdiClipRect Screen = new GdiClipRect { Left = int.MinValue, Top = int.MinValue, Right = int.MaxValue, Bottom = int.MaxValue };
            if (Area == null)
            {
                Subtract.Clear();
                Subtract.Add(Screen);
            }

            GdiClipRect[] Whole = Subtract.ToArray();
            List<ulong> TopLevel = Instance.WinHelper.TopLevelWindows;
            for (int i = TopLevel.Count - 1; i >= 0; i--)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(TopLevel[i]);
                if (Window == null || Window.Destroyed || !Window.Visible)
                    continue;

                GetScreenRects(Instance, Window, out GdiClipRect WindowRect, out GdiClipRect ClientRect);
                InvalidateTree(Instance, Window, Area, Subtract, Screen, WindowRect, ClientRect, ChildFlags, 1);
                Subtract.Clear();
                Subtract.AddRange(Whole);
            }

            if ((Flags & RDW_INVALIDATE) != 0)
                Instance.WinHelper.PresentInvalidation();
        }

        internal static bool IsChild(WinWindow Window) => (Window.Style & (WindowStyleChild | WindowStylePopup)) == WindowStyleChild;

        // A POINT by value is one argument on x64 and two on x86.
        internal static void ReadPointArg(BinaryEmulator Instance, int Index, out int X, out int Y)
        {
            ulong Point = Instance.WinHelper.PointerSize == 8 ? Instance.WinHelper.GetArg(Index) : Instance.WinHelper.GetWideArg(Index);
            X = (int)(uint)Point;
            Y = (int)(uint)(Point >> 32);
        }

        // NT: GetTopLevelWindow walks up while the window is WS_CHILD without WS_POPUP.
        internal static WinWindow GetTopLevelWindow(BinaryEmulator Instance, WinWindow Window)
        {
            for (int Depth = 0; Window != null && IsChild(Window) && Depth < MaxWindowTreeDepth; Depth++)
                Window = Instance.WinHelper.GetSessionWindow(Window.ParentHwnd);

            return Window;
        }

        // NT: a top-level window has a DWM redirection surface unless it has WS_EX_NOREDIRECTIONBITMAP.
        internal static bool HasRedirectionBitmap(WinWindow TopLevel) => (TopLevel.ExStyle & WindowExStyleNoRedirectionBitmap) == 0;

        // NT: DWM marks a top-level window redirected while it is shown, with or without a redirection bitmap.
        internal static bool IsRedirected(WinWindow TopLevel) => TopLevel.Visible;

        internal static bool IsInTree(BinaryEmulator Instance, WinWindow Root, ulong Hwnd)
        {
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            for (int Depth = 0; Window != null && Window != Root && Depth < MaxWindowTreeDepth; Depth++)
                Window = Window.ParentHwnd != 0 ? Instance.WinHelper.GetWindow(Window.ParentHwnd) : null;

            return Window == Root;
        }

        internal static bool IsWindowShown(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window == null || Window.Destroyed || !Window.Visible)
                return false;

            for (int Depth = 0; Window.ParentHwnd != 0 && Depth < MaxWindowTreeDepth; Depth++)
            {
                Window = Instance.WinHelper.GetSessionWindow(Window.ParentHwnd);
                if (Window == null)
                    return true;

                if (!Window.Visible || Window.Minimized)
                    return false;
            }

            return true;
        }

        internal static void InvalidateWholeWindow(BinaryEmulator Instance, WinWindow Window, uint Origin = 0)
        {
            if (Window != null && !Window.Destroyed && Window.Visible)
                InternalInvalidate(Instance, Window, null, RdwWholeWindow | Origin);
        }

        // NT: xxxInternalInvalidate. Area is in screen coordinates, null for the whole window.
        private static void InternalInvalidate(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Area, uint Flags)
        {
            Win32kState State = GetState(Instance);
            bool Invalidate = (Flags & RDW_INVALIDATE) != 0;

            // An update region of this many pieces becomes its bounds, and a child has to be invalidated with all its parent erases.
            if (Invalidate && Area != null && Area.Count > MaxUpdateRects)
            {
                GetRegionBounds(Area, out GdiClipRect Bounds);
                Area.Clear();
                Area.Add(Bounds);
            }

            WinWindow Composited = Invalidate ? FindCompositedAncestor(Instance, Window) : null;
            if (Composited != null)
            {
                // NT: the whole window here, with or without RDW_FRAME.
                if (Area == null)
                {
                    GetScreenRects(Instance, Window, out GdiClipRect Whole, out _);
                    Area = State.InvalidateArea;
                    Area.Clear();
                    Area.Add(Whole);
                }

                Flags |= RDW_ALLCHILDREN;
                Window = Composited;
            }

            GetScreenRects(Instance, Window, out GdiClipRect WindowRect, out GdiClipRect ClientRect);
            GdiClipRect Bound = (Flags & RDW_FRAME) != 0 ? WindowRect : ClientRect;

            List<GdiClipRect> Subtract = Area;
            if (Area == null)
            {
                Subtract = State.InvalidateSubtract;
                Subtract.Clear();
                if (!IsEmpty(Bound))
                    Subtract.Add(Bound);
                IntersectShape(Subtract, Window.Shape, WindowRect.Left, WindowRect.Top);
            }

            if (Invalidate && (IsEmpty(Bound) || !IntersectWithParents(Instance, Window, ref Bound)))
                return;

            InvalidateTree(Instance, Window, Area, Subtract, Bound, WindowRect, ClientRect, Flags, 0);
        }

        private static WinWindow FindCompositedAncestor(BinaryEmulator Instance, WinWindow Window)
        {
            for (int Depth = 0; Window != null && Depth < MaxWindowTreeDepth; Depth++)
            {
                if ((Window.ExStyle & WindowExStyleComposited) != 0)
                    return Window;

                Window = Window.ParentHwnd != 0 ? Instance.WinHelper.GetWindow(Window.ParentHwnd) : null;
            }

            return null;
        }

        // NT: an area that only touches what the shapes cut off does not reach the window. One that reaches it is not cut.
        private static bool ReachesShape(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Area, in GdiClipRect Share)
        {
            List<GdiClipRect> Reached = new List<GdiClipRect>(Area);
            IntersectClip(Reached, Share);
            IntersectShapes(Instance, Window, Reached);
            return Reached.Count != 0;
        }

        // The rectangles are in screen coordinates. The shape of a window also cuts the windows in it.
        private static void IntersectShapes(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Rects)
        {
            for (int Depth = 0; Window != null && Depth < MaxWindowTreeDepth; Depth++)
            {
                if (Window.Shape != null)
                {
                    GetAbsoluteWindowPosition(Instance, Window, out int Left, out int Top);
                    IntersectShape(Rects, Window.Shape, Left, Top);
                }

                Window = Window.ParentHwnd == 0 ? null : Instance.WinHelper.GetWindow(Window.ParentHwnd);
            }
        }

        // NT: InternalInvalidate2. False once a child that clips its siblings has used up the area.
        private static bool InvalidateTree(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Area, List<GdiClipRect> Subtract,
            in GdiClipRect Parents, in GdiClipRect WindowRect, in GdiClipRect ClientRect, uint Flags, int Depth)
        {
            if (Depth >= MaxWindowTreeDepth)
                return true;

            if (Window.Shape != null)
                Flags |= RdwShaped;

            bool Invalidate = (Flags & RDW_INVALIDATE) != 0;
            GdiClipRect Share = WindowRect;
            if (Invalidate)
            {
                if ((Window.ExStyle & WindowExStyleLayered) == 0)
                    Share = Intersect(WindowRect, Parents);

                if (IsEmpty(Share))
                    return true;

                if (Area != null)
                {
                    ulong Covered = GetCoveredArea(Area, Share);
                    if (Covered == 0)
                        return true;

                    // NT: an area that covers all the window shows is the whole window.
                    if (Covered == GetRectArea(Share))
                        Area = null;
                    else if ((Flags & RdwShaped) != 0 && !ReachesShape(Instance, Window, Area, Share))
                        return true;
                }
            }

            bool ClipChildren = (Window.Style & WindowStyleClipChildren) != 0;
            if (!ClipChildren)
                ApplyUpdate(Instance, Window, Area, WindowRect, ClientRect, Flags);

            if (Window.Children.Count != 0 && (Flags & RDW_NOCHILDREN) == 0 && !Window.Minimized
                && ((Flags & RDW_ALLCHILDREN) != 0 || !ClipChildren))
            {
                // NT: a child an invalidation reaches is always owed WM_NCPAINT and WM_ERASEBKGND.
                uint ChildFlags = Flags | RdwChild;
                if (Invalidate)
                    ChildFlags |= RDW_ERASE | RDW_FRAME;

                GdiClipRect ChildParents = Intersect(Share, ClientRect);
                int ChildCount = IsEmpty(ChildParents) ? 0 : Window.Children.Count;
                for (int i = 0; i < ChildCount; i++)
                {
                    WinWindow Child = Instance.WinHelper.GetWindow(Window.Children[i]);
                    if (Child == null || Child.Destroyed || !Child.Visible)
                        continue;

                    // NT: skips a layered child, and a layered child takes no share from its siblings and parent.
                    bool Layered = (Child.ExStyle & WindowExStyleLayered) != 0;
                    if (Layered && Invalidate && (Flags & RdwReachLayered) == 0)
                        continue;

                    GetScreenRects(Instance, Child, SaturatingAdd(ClientRect.Left, Child.X), SaturatingAdd(ClientRect.Top, Child.Y),
                        out GdiClipRect ChildWindow, out GdiClipRect ChildClient);

                    GdiClipRect[] Saved = Layered ? Subtract.ToArray() : null;
                    bool Remaining = InvalidateTree(Instance, Child, Area, Subtract, ChildParents, ChildWindow, ChildClient, ChildFlags, Depth + 1);
                    if (Saved != null)
                    {
                        Subtract.Clear();
                        Subtract.AddRange(Saved);
                    }
                    else if (!Remaining)
                    {
                        return false;
                    }
                }
            }

            if (ClipChildren)
                ApplyUpdate(Instance, Window, Area, WindowRect, ClientRect, Flags);

            if ((Flags & RdwChild) == 0 || (Window.ExStyle & (WindowExStyleTransparent | WindowExStyleLayered)) != 0
                || (Window.Style & WindowStyleClipSiblings) == 0)
            {
                return true;
            }

            if ((Flags & RDW_VALIDATE) == 0)
            {
                WinWindow Parent = Instance.WinHelper.GetWindow(Window.ParentHwnd);
                if (Parent == null || (Parent.Style & WindowStyleClipChildren) == 0)
                    return true;
            }

            if ((Flags & RdwShaped) == 0)
            {
                SubtractRect(Subtract, Share);
            }
            else
            {
                List<GdiClipRect> Shown = new List<GdiClipRect> { Share };
                IntersectShapes(Instance, Window, Shown);
                if (GetCoveredArea(Shown, Share) == GetRectArea(Share))
                    SubtractRect(Subtract, Share);
                else
                    TrySubtractRects(Subtract, CollectionsMarshal.AsSpan(Shown));
            }

            return Subtract.Count != 0;
        }

        // Area holds disjoint rectangles.
        private static ulong GetCoveredArea(List<GdiClipRect> Area, in GdiClipRect Rect)
        {
            ulong Covered = 0;
            foreach (GdiClipRect Part in Area)
            {
                GdiClipRect Overlap = Intersect(Part, Rect);
                if (!IsEmpty(Overlap))
                    Covered += GetRectArea(Overlap);
            }

            return Covered;
        }

        private static ulong GetRectArea(in GdiClipRect Rect)
        {
            return (ulong)((long)Rect.Right - Rect.Left) * (ulong)((long)Rect.Bottom - Rect.Top);
        }

        // NT: InternalInvalidate3. The update region is in client coordinates and not cut to the window.
        private static void ApplyUpdate(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Area, in GdiClipRect WindowRect,
            in GdiClipRect ClientRect, uint Flags)
        {
            if ((Flags & RDW_INVALIDATE) != 0)
            {
                // NT: once another thread has invalidated the window, validation waits for the next BeginPaint.
                if ((Flags & RdwForOwner) == 0 && !IsOwnedByCurrentThread(Instance, Window))
                    Window.UpdateDirty = true;

                if ((Flags & RDW_ERASE) != 0)
                    Window.SendEraseBackground = true;

                if ((Flags & RDW_FRAME) != 0)
                    Window.SendNcPaint = true;

                AddUpdateRegion(Instance, Window, Area, WindowRect, ClientRect);
                return;
            }

            if ((Flags & RDW_VALIDATE) == 0 || Window.UpdateDirty)
                return;

            if ((Flags & RDW_NOERASE) != 0)
                Window.SendEraseBackground = false;

            if ((Flags & RDW_NOFRAME) != 0)
                Window.SendNcPaint = false;

            if (!Window.PaintPending)
                return;

            if (Area != null)
            {
                foreach (GdiClipRect Rect in Area)
                    SubtractRect(Window.UpdateRegion, ShiftRect(Rect, -(long)ClientRect.Left, -(long)ClientRect.Top));
            }

            if (Area == null || Window.UpdateRegion.Count == 0)
            {
                Window.SendEraseBackground = false;
                ClearUpdateArea(Instance, Window);
            }
        }

        private static void AddUpdateRegion(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Area, in GdiClipRect WindowRect,
            in GdiClipRect ClientRect)
        {
            List<GdiClipRect> Region = Window.UpdateRegion ??= new List<GdiClipRect>();
            bool WasPending = Region.Count > 0;

            if (Area == null)
            {
                // NT: a window that is all frame owes a WM_PAINT too.
                GdiClipRect Whole = ToClientRect(ClientRect);
                if (IsEmpty(Whole) && !Window.Minimized)
                    Whole = ShiftRect(WindowRect, -(long)ClientRect.Left, -(long)ClientRect.Top);

                Region.Clear();
                if (!IsEmpty(Whole))
                    Region.Add(Whole);
            }
            else
            {
                foreach (GdiClipRect Rect in Area)
                    UnionRect(Instance, Region, ShiftRect(Rect, -(long)ClientRect.Left, -(long)ClientRect.Top));
            }

            if (Region.Count == 0)
            {
                if (WasPending)
                    ClearUpdateArea(Instance, Window);

                return;
            }

            Window.Dirty = true;
            Instance.WinHelper.PublishWindowPaintState(Window);
            Instance.WakeSignal.Bump();
        }

        internal static void UnionRect(BinaryEmulator Instance, List<GdiClipRect> Region, in GdiClipRect Rect, int Limit = MaxUpdateRects)
        {
            if (IsEmpty(Rect))
                return;

            List<GdiClipRect> Pieces = GetState(Instance).UnionPieces;
            Pieces.Clear();
            Pieces.Add(Rect);
            for (int i = 0; i < Region.Count && Pieces.Count != 0; i++)
                SubtractRect(Pieces, Region[i]);

            Region.AddRange(Pieces);
            if (Region.Count > Limit)
            {
                GetRegionBounds(Region, out GdiClipRect Bounds);
                Region.Clear();
                Region.Add(Bounds);
            }
        }

        internal static void SubtractRect(List<GdiClipRect> Rects, in GdiClipRect Cut)
        {
            if (IsEmpty(Cut))
                return;

            for (int i = Rects.Count - 1; i >= 0; i--)
            {
                GdiClipRect Rect = Rects[i];
                if (Cut.Left >= Rect.Right || Cut.Right <= Rect.Left || Cut.Top >= Rect.Bottom || Cut.Bottom <= Rect.Top)
                    continue;

                Rects.RemoveAt(i);
                if (Rect.Top < Cut.Top)
                    Rects.Add(new GdiClipRect { Left = Rect.Left, Top = Rect.Top, Right = Rect.Right, Bottom = Cut.Top });
                if (Cut.Bottom < Rect.Bottom)
                    Rects.Add(new GdiClipRect { Left = Rect.Left, Top = Cut.Bottom, Right = Rect.Right, Bottom = Rect.Bottom });

                int MiddleTop = Math.Max(Rect.Top, Cut.Top);
                int MiddleBottom = Math.Min(Rect.Bottom, Cut.Bottom);
                if (Rect.Left < Cut.Left)
                    Rects.Add(new GdiClipRect { Left = Rect.Left, Top = MiddleTop, Right = Cut.Left, Bottom = MiddleBottom });
                if (Cut.Right < Rect.Right)
                    Rects.Add(new GdiClipRect { Left = Cut.Right, Top = MiddleTop, Right = Rect.Right, Bottom = MiddleBottom });
            }
        }

        internal static void IntersectClip(List<GdiClipRect> Rects, in GdiClipRect Bounds)
        {
            for (int i = Rects.Count - 1; i >= 0; i--)
            {
                GdiClipRect Rect = Intersect(Rects[i], Bounds);
                if (IsEmpty(Rect))
                    Rects.RemoveAt(i);
                else
                    Rects[i] = Rect;
            }
        }

        internal static void ClearUpdateArea(BinaryEmulator Instance, WinWindow Window)
        {
            Window.UpdateRegion?.Clear();
            Window.Dirty = false;
            Instance.WinHelper.PublishWindowPaintState(Window);
        }

        // NT: ClrFTrueVis.
        internal static void ClearUpdateTree(BinaryEmulator Instance, WinWindow Window)
        {
            ClearUpdateTree(Instance, Window, 0);
        }

        private static void ClearUpdateTree(BinaryEmulator Instance, WinWindow Window, int Depth)
        {
            if (Depth >= MaxWindowTreeDepth)
                return;

            ClearUpdateArea(Instance, Window);
            for (int i = 0; i < Window.Children.Count; i++)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(Window.Children[i]);
                if (Child != null && Child.Visible)
                    ClearUpdateTree(Instance, Child, Depth + 1);
            }
        }

        // NT: xxxMinMaximizeEx.
        internal static void ClearChildUpdateTrees(BinaryEmulator Instance, WinWindow Window)
        {
            for (int i = 0; i < Window.Children.Count; i++)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(Window.Children[i]);
                if (Child != null)
                    ClearUpdateTree(Instance, Child, 1);
            }
        }

        // No update region means the whole client area.
        internal static void GetUpdateRegion(BinaryEmulator Instance, WinWindow Window, List<GdiClipRect> Rects)
        {
            Rects.Clear();
            GetClientSize(Instance, Window, out int Width, out int Height);
            GdiClipRect Client = new GdiClipRect { Right = Width, Bottom = Height };

            if (!Window.PaintPending)
            {
                if (!IsEmpty(Client))
                    Rects.Add(Client);

                return;
            }

            foreach (GdiClipRect Rect in Window.UpdateRegion)
            {
                GdiClipRect Part = Intersect(Rect, Client);
                if (!IsEmpty(Part))
                    Rects.Add(Part);
            }
        }

        // NT: xxxGetUpdateRect. True while there is an update region, even when the rectangle is empty.
        internal static bool GetUpdateRect(BinaryEmulator Instance, WinWindow Window, out GdiClipRect Rect)
        {
            Rect = default;
            Window.UpdateDirty = false;
            if (!Window.PaintPending)
                return false;

            GetScreenRects(Instance, Window, out _, out GdiClipRect ClientRect);
            GetRegionBounds(Window.UpdateRegion, out GdiClipRect Bounds);
            GdiClipRect Shown = Intersect(ShiftRect(Bounds, ClientRect.Left, ClientRect.Top), ClientRect);
            if (!IsEmpty(Shown) && IntersectWithParents(Instance, Window, ref Shown))
                Rect = ShiftRect(Shown, -(long)ClientRect.Left, -(long)ClientRect.Top);

            return true;
        }

        // NT: IntersectWithParents.
        private static bool IntersectWithParents(BinaryEmulator Instance, WinWindow Window, ref GdiClipRect Rect)
        {
            for (int Depth = 0; Window.ParentHwnd != 0 && Depth < MaxWindowTreeDepth; Depth++)
            {
                WinWindow Parent = Instance.WinHelper.GetSessionWindow(Window.ParentHwnd);
                if (Parent == null)
                    break;

                if (!Parent.Visible || Parent.Minimized)
                    return false;

                GetScreenRects(Instance, Parent, out _, out GdiClipRect ParentClient);
                Rect = Intersect(Rect, ParentClient);
                if (IsEmpty(Rect))
                    return false;

                Window = Parent;
            }

            return true;
        }

        private const uint SwScrollChildren = 0x0001;
        private const uint SwInvalidate = 0x0002;
        private const uint SwErase = 0x0004;

        // NT: xxxScrollWindowEx. Scroll and Clip are in client coordinates.
        internal static int ScrollWindow(BinaryEmulator Instance, WinWindow Window, int Dx, int Dy, GdiClipRect? Scroll, GdiClipRect? Clip,
            ulong Region, bool WantsRect, uint Flags, out GdiClipRect UpdateRect, out WinScrollChildMoves Moves)
        {
            Win32kState State = GetState(Instance);
            bool ScrollChildren = (Flags & SwScrollChildren) != 0;
            UpdateRect = default;
            Moves = null;

            if ((Dx | Dy) == 0 || !IsWindowShown(Instance, Window))
            {
                if (Region != 0)
                {
                    State.ScrollExposed.Clear();
                    WriteRegion(Instance, Region, State.ScrollExposed);
                }

                // NT: a hidden window still moves its children when no scroll rectangle limits them.
                if ((Dx | Dy) != 0 && ScrollChildren && !Window.Minimized && Scroll == null)
                    Moves = MoveScrolledChildren(Instance, Window, Dx, Dy, null);

                return RegionNull;
            }

            GetClientSize(Instance, Window, out int Width, out int Height);
            GdiClipRect Client = new GdiClipRect { Right = Width, Bottom = Height };

            // NT: with SW_SCROLLCHILDREN the DC does not clip the children.
            List<GdiClipRect> Visible = State.ScrollClip;
            Visible.Clear();
            if (!Window.Minimized && !IsEmpty(Client))
            {
                GdiClipRect[] WindowClip = ScrollChildren
                    ? Instance.WinHelper.GetWindowClipWithChildren(Window.Hwnd)
                    : Instance.WinHelper.GetWindowClip(Window.Hwnd);
                AddClientVisibleArea(Instance, Window.Hwnd, WindowClip, Client, Visible);
            }

            // NT keeps an update region that covers the client area as HRGN_FULL.
            List<GdiClipRect> Update = Window.PaintPending ? Window.UpdateRegion : null;
            bool UpdateWhole = Update != null && !IsEmpty(Client) && GetCoveredArea(Update, Client) == GetRectArea(Client);

            bool WantsExposed = Region != 0 || WantsRect || (Flags & SwInvalidate) != 0;
            int Result = ScrollArea(Instance, Visible, Scroll ?? Client, Clip, Dx, Dy, UpdateWhole ? null : Update, UpdateWhole,
                Region, WantsExposed, 0, 0, out UpdateRect);

            if (State.ScrollValid.Count != 0)
                Instance.WinHelper.EnqueueGdiCopy(Window.Hwnd, State.ScrollValid, Dx, Dy);

            if (ScrollChildren)
            {
                Win32kCaret Caret = GetOwnedCaret(Instance, Window.Hwnd);
                if (Caret != null)
                {
                    GdiClipRect CaretRect = new GdiClipRect
                    {
                        Left = Caret.X,
                        Top = Caret.Y,
                        Right = SaturatingAdd(Caret.X, Caret.Width),
                        Bottom = SaturatingAdd(Caret.Y, Caret.Height),
                    };

                    if (Scroll == null || !IsEmpty(Intersect(CaretRect, Scroll.Value)))
                    {
                        Caret.X = unchecked(Caret.X + Dx);
                        Caret.Y = unchecked(Caret.Y + Dy);
                    }
                }

                Moves = MoveScrolledChildren(Instance, Window, Dx, Dy, Scroll);
            }

            if (Result != RegionError && (Flags & SwInvalidate) != 0)
                RedrawWindow(Instance, Window, State.ScrollExposed, RDW_INVALIDATE | RDW_ALLCHILDREN | ((Flags & SwErase) != 0 ? RDW_ERASE : 0));

            return Result;
        }

        // NT: _ScrollDC. Scroll and Clip are logical. The region comes back in device coordinates, UpdateRect logical.
        internal static int ScrollDc(BinaryEmulator Instance, ulong Hdc, int Dx, int Dy, GdiClipRect? Scroll, GdiClipRect? Clip, ulong Region,
            bool WantsRect, out GdiClipRect UpdateRect)
        {
            UpdateRect = default;
            Win32kState State = GetState(Instance);
            if (!State.DeviceContexts.TryGetValue(Hdc, out Win32kDeviceContext Dc) || !Dc.IsPlain)
                return RegionError;

            List<GdiClipRect> Visible = State.ScrollClip;
            GetDcEffectiveArea(Instance, Dc, Visible);
            GetRegionBounds(Visible, out GdiClipRect ClipBox);
            Instance.WinHelper.ReadDcOrigin(Hdc, out int OffsetX, out int OffsetY);

            GdiClipRect Source = Scroll != null ? ShiftRect(Scroll.Value, OffsetX, OffsetY) : ClipBox;
            GdiClipRect? DeviceClip = Clip != null ? ShiftRect(Clip.Value, OffsetX, OffsetY) : null;

            // NT: FastWindowFromDC finds no window for a DC on the composed desktop, so no update region is left out.
            int Result = ScrollArea(Instance, Visible, Source, DeviceClip, Dx, Dy, null, false, Region, Region != 0 || WantsRect,
                OffsetX, OffsetY, out UpdateRect);

            if (State.ScrollValid.Count != 0 && (Dx | Dy) != 0)
                MoveDcBits(Instance, Dc, Hdc, State.ScrollValid, Dx, Dy);

            return Result;
        }

        // NT: InternalScrollDC. Device coordinates. Fills ScrollValid and ScrollExposed.
        private static int ScrollArea(BinaryEmulator Instance, List<GdiClipRect> Visible, in GdiClipRect Source, GdiClipRect? Clip,
            int Dx, int Dy, List<GdiClipRect> Update, bool UpdateWhole, ulong Region, bool WantsExposed, int OffsetX, int OffsetY,
            out GdiClipRect UpdateRect)
        {
            Win32kState State = GetState(Instance);
            List<GdiClipRect> Valid = State.ScrollValid;
            List<GdiClipRect> Exposed = State.ScrollExposed;
            Valid.Clear();
            Exposed.Clear();
            UpdateRect = default;

            if (Clip != null)
                IntersectClip(Visible, Clip.Value);

            if (Visible.Count == 0)
                return Region != 0 && WriteRegion(Instance, Region, Exposed) == RegionError ? RegionError : RegionNull;

            GetRegionBounds(Visible, out GdiClipRect ClipBox);
            bool ClipSimple = GetCoveredArea(Visible, ClipBox) == GetRectArea(ClipBox);
            GdiClipRect Target = ShiftRect(Source, Dx, Dy);

            bool Direct = false;
            bool SourceOnly = false;
            GdiClipRect SourceBox = Intersect(Source, ClipBox);
            if (ClipSimple && Update == null)
            {
                GdiClipRect Overlap = Intersect(SourceBox, Intersect(Target, ClipBox));
                if (IsEmpty(SourceBox))
                    Direct = true;
                else if (!IsEmpty(Overlap))
                    Direct = Dx == 0 || Dy == 0;
                else
                    Direct = SourceOnly = SourceBox.Left == Source.Left && SourceBox.Top == Source.Top
                        && SourceBox.Right == Source.Right && SourceBox.Bottom == Source.Bottom;
            }

            List<GdiClipRect> SourceArea = State.ScrollSource;
            SourceArea.Clear();
            SourceArea.AddRange(Visible);
            IntersectClip(SourceArea, Source);

            List<GdiClipRect> TargetArea = State.ScrollTarget;
            TargetArea.Clear();
            TargetArea.AddRange(Visible);
            IntersectClip(TargetArea, Target);

            // NT: the update region does not move.
            List<GdiClipRect> Work = State.ScrollWork;
            if (!UpdateWhole)
            {
                Work.Clear();
                foreach (GdiClipRect Rect in SourceArea)
                    Work.Add(ShiftRect(Rect, Dx, Dy));

                CombineRegions(Work, TargetArea, RgnAnd, Valid);
                if (Update != null)
                {
                    foreach (GdiClipRect Rect in Update)
                    {
                        SubtractRect(Valid, Rect);
                        SubtractRect(Valid, ShiftRect(Rect, Dx, Dy));
                    }
                }
            }

            if (SourceOnly)
            {
                Exposed.Add(SourceBox);
            }
            else
            {
                CombineRegions(SourceArea, TargetArea, RgnOr, Work);
                CombineRegions(Work, Valid, RgnDiff, Exposed);
            }

            GetRegionBounds(Exposed, out GdiClipRect ExposedBox);
            if (Exposed.Count > 1 && GetCoveredArea(Exposed, ExposedBox) == GetRectArea(ExposedBox))
            {
                Exposed.Clear();
                Exposed.Add(ExposedBox);
            }

            if (!Direct && !WantsExposed)
                return ClipSimple ? RegionSimple : RegionComplex;

            // NT: a direct rectangle reaches prcUpdate even when hrgnUpdate cannot take it.
            if (Direct)
                UpdateRect = ExposedBox;

            if (Region != 0 && WriteRegion(Instance, Region, Exposed) == RegionError)
            {
                Valid.Clear();
                Exposed.Clear();
                return RegionError;
            }

            UpdateRect = ShiftRect(ExposedBox, -(long)OffsetX, -(long)OffsetY);
            return GetRegionType(Exposed);
        }

        // NT: OffsetChildren. Scroll is in client coordinates.
        private static WinScrollChildMoves MoveScrolledChildren(BinaryEmulator Instance, WinWindow Window, int Dx, int Dy, GdiClipRect? Scroll)
        {
            GetScreenRects(Instance, Window, out _, out GdiClipRect Client);
            GdiClipRect? ScreenScroll = Scroll != null ? ShiftRect(Scroll.Value, Client.Left, Client.Top) : null;
            OffsetChildren(Instance, Window, Client.Left, Client.Top, false, Dx, Dy, ScreenScroll, 0);

            // NT: the test offsets the scroll rectangle by the parent's client origin, none for a top-level window.
            GdiClipRect? Moved = null;
            if (Scroll != null)
            {
                long OriginX = 0;
                long OriginY = 0;
                WinWindow Parent = Window.ParentHwnd != 0 ? Instance.WinHelper.GetSessionWindow(Window.ParentHwnd) : null;
                if (Parent != null)
                {
                    GetScreenRects(Instance, Parent, out _, out GdiClipRect ParentClient);
                    OriginX = ParentClient.Left;
                    OriginY = ParentClient.Top;
                }

                Moved = ShiftRect(Scroll.Value, OriginX + Dx, OriginY + Dy);
            }

            WinScrollChildMoves Moves = null;
            foreach (ulong ChildHwnd in Window.Children)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(ChildHwnd);
                if (Child == null || Child.Destroyed)
                    continue;

                if (Moved != null)
                {
                    GetScreenRects(Instance, Child, out GdiClipRect ChildRect, out _);
                    if (IsEmpty(Intersect(ChildRect, Moved.Value)))
                        continue;
                }

                Moves ??= new WinScrollChildMoves();
                Moves.Children.Add(ChildHwnd);
            }

            return Moves;
        }

        // NT: OffsetChildren. A child the scroll rectangle misses keeps its screen position, with its subtree.
        // ParentX and ParentY are the parent's screen client origin before the move.
        private static void OffsetChildren(BinaryEmulator Instance, WinWindow Parent, int ParentX, int ParentY, bool ParentMoved,
            int Dx, int Dy, GdiClipRect? Scroll, int Depth)
        {
            if (Depth >= MaxWindowTreeDepth)
                return;

            foreach (ulong ChildHwnd in Parent.Children)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(ChildHwnd);
                if (Child == null || Child.Destroyed)
                    continue;

                GetScreenRects(Instance, Child, SaturatingAdd(ParentX, Child.X), SaturatingAdd(ParentY, Child.Y),
                    out GdiClipRect WindowRect, out GdiClipRect ClientRect);

                bool Moves = Scroll == null || !IsEmpty(Intersect(WindowRect, Scroll.Value));
                if (Moves != ParentMoved)
                {
                    Child.X = Moves ? unchecked(Child.X + Dx) : unchecked(Child.X - Dx);
                    Child.Y = Moves ? unchecked(Child.Y + Dy) : unchecked(Child.Y - Dy);
                    Instance.WinHelper.MaterializeUserWindow(Child);
                }

                if (Moves)
                    OffsetChildren(Instance, Child, ClientRect.Left, ClientRect.Top, true, Dx, Dy, Scroll, Depth + 1);
            }
        }

        // NT: WM_MOVE to each child after the scroll. True while a window procedure runs.
        internal static bool SendScrollChildMoves(BinaryEmulator Instance, WinScrollChildMoves Moves)
        {
            while (Moves.Next < Moves.Children.Count)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(Moves.Children[Moves.Next++]);
                if (Child == null || Child.Destroyed)
                    continue;

                GetClientRect(Instance, Child, out int Left, out int Top, out _, out _);
                ulong LParam = HostEventQueue.MakeLParam(Left, Top);

                if (IsOwnedByCurrentThread(Instance, Child)
                    && InvokeWindowProc(Instance, Child.Hwnd, Child.WndProc, WM_MOVE, 0, LParam, Moves))
                {
                    return true;
                }

                PostMessage(Instance, Child.Hwnd, WM_MOVE, 0, LParam);
            }

            return false;
        }

        // NT: prcUpdate is written after WM_MOVE, and a fault there fails the call.
        internal static ulong FinishScrollWindow(BinaryEmulator Instance, ulong UpdateAddress, in GdiClipRect UpdateRect, int Result)
        {
            if (UpdateAddress != 0 && !TryWriteGuestRect(Instance, UpdateAddress, UpdateRect))
            {
                Instance.SetLastWinError(ERROR_NOACCESS);
                return 0;
            }

            return (uint)Result;
        }

        private static void MoveDcBits(BinaryEmulator Instance, Win32kDeviceContext Dc, ulong Hdc, List<GdiClipRect> Area, int Dx, int Dy)
        {
            if (!TryGetDcBitmap(Instance, Hdc, out Win32kBitmap Bitmap) || !CanBlitBitmap(Bitmap))
            {
                if (Dc.Hwnd != 0)
                    Instance.WinHelper.EnqueueGdiCopy(Dc.Hwnd, Area, Dx, Dy);

                return;
            }

            GetRegionBounds(Area, out GdiClipRect Box);
            int Width = Box.Right - Box.Left;
            int Height = Box.Bottom - Box.Top;
            if (!IsBlitExtentValid(Width, Height))
                return;

            // The source is read whole before any write, so an overlap reads no copied pixels.
            uint[] Rented = RentGuiPixels(Width * Height, out bool Pooled);
            try
            {
                Span<uint> Block = Rented.AsSpan(0, Width * Height);
                if (TryReadBitmapBlock(Instance, Bitmap, Box.Left - Dx, Box.Top - Dy, Width, Height, Block))
                    TryBlitBlockIntoBitmap(Instance, Bitmap, Box.Left, Box.Top, Width, Height, Block, Width, Height, SrcCopyRop, 0, Area.ToArray());
            }
            finally
            {
                if (Pooled)
                    ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        // NT: a faulting RECT probe fails the call with ERROR_NOACCESS.
        internal static bool TryReadOptionalRect(BinaryEmulator Instance, ulong Address, out GdiClipRect? Rect)
        {
            Rect = null;
            if (Address == 0)
                return true;

            if (!TryReadGuestRect(Instance, Address, out GdiClipRect Value))
                return false;

            Rect = Value;
            return true;
        }

        internal static bool TryReadGuestRect(BinaryEmulator Instance, ulong Address, out GdiClipRect Rect)
        {
            Rect = default;

            Span<byte> Buffer = stackalloc byte[GuestRectSize];
            if (Address == 0 || !Instance.ReadMemory(Address, Buffer))
                return false;

            Rect = ReadGuestRect(Buffer);
            return true;
        }

        internal static GdiClipRect ReadGuestRect(ReadOnlySpan<byte> Buffer)
        {
            return new GdiClipRect
            {
                Left = BinaryPrimitives.ReadInt32LittleEndian(Buffer),
                Top = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(4)),
                Right = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(8)),
                Bottom = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(12)),
            };
        }

        internal static bool TryReadGuestRect(BinaryEmulator Instance, ulong Address, List<GdiClipRect> Area)
        {
            if (!TryReadGuestRect(Instance, Address, out GdiClipRect Rect))
                return false;

            Area.Add(Rect);
            return true;
        }

        internal const int GuestRectSize = 16;

        internal static void WriteGuestRect(Span<byte> Buffer, in GdiClipRect Rect)
        {
            BinaryPrimitives.WriteInt32LittleEndian(Buffer, Rect.Left);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(4), Rect.Top);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(8), Rect.Right);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(12), Rect.Bottom);
        }

        internal static bool TryWriteGuestRect(BinaryEmulator Instance, ulong Address, in GdiClipRect Rect)
        {
            Span<byte> Buffer = stackalloc byte[GuestRectSize];
            WriteGuestRect(Buffer, Rect);
            return Instance.WriteMemory(Address, Buffer);
        }

        // Screen coordinates.
        internal static void GetScreenRects(BinaryEmulator Instance, WinWindow Window, out GdiClipRect WindowRect, out GdiClipRect ClientRect)
        {
            GetAbsoluteWindowPosition(Instance, Window, out int Left, out int Top);
            GetScreenRects(Instance, Window, Left, Top, out WindowRect, out ClientRect);
        }

        private static void GetScreenRects(BinaryEmulator Instance, WinWindow Window, int Left, int Top, out GdiClipRect WindowRect, out GdiClipRect ClientRect)
        {
            GetFrameInsets(Instance, Window, out int InsetLeft, out int InsetTop, out int InsetRight, out int InsetBottom);
            WindowRect = MakeRect(Left, Top, Window.Width, Window.Height);
            ClientRect = new GdiClipRect
            {
                Left = SaturatingAdd(WindowRect.Left, InsetLeft),
                Top = SaturatingAdd(WindowRect.Top, InsetTop),
                Right = Math.Max(SaturatingAdd(WindowRect.Right, -InsetRight), SaturatingAdd(WindowRect.Left, InsetLeft)),
                Bottom = Math.Max(SaturatingAdd(WindowRect.Bottom, -InsetBottom), SaturatingAdd(WindowRect.Top, InsetTop)),
            };
        }

        private static GdiClipRect ToClientRect(in GdiClipRect ClientRect)
        {
            return new GdiClipRect
            {
                Right = (int)Math.Min((long)ClientRect.Right - ClientRect.Left, int.MaxValue),
                Bottom = (int)Math.Min((long)ClientRect.Bottom - ClientRect.Top, int.MaxValue),
            };
        }

        internal static GdiClipRect MakeRect(int Left, int Top, uint Width, uint Height)
        {
            return new GdiClipRect { Left = Left, Top = Top, Right = SaturatingAdd(Left, Width), Bottom = SaturatingAdd(Top, Height) };
        }

        internal static GdiClipRect ShiftRect(in GdiClipRect Rect, long X, long Y)
        {
            return new GdiClipRect
            {
                Left = SaturatingAdd(Rect.Left, X),
                Top = SaturatingAdd(Rect.Top, Y),
                Right = SaturatingAdd(Rect.Right, X),
                Bottom = SaturatingAdd(Rect.Bottom, Y),
            };
        }

        internal static int SaturatingAdd(int Value, long Offset)
        {
            return (int)Math.Clamp(Value + Offset, int.MinValue, int.MaxValue);
        }

        internal static GdiClipRect Intersect(in GdiClipRect A, in GdiClipRect B)
        {
            return new GdiClipRect
            {
                Left = Math.Max(A.Left, B.Left),
                Top = Math.Max(A.Top, B.Top),
                Right = Math.Min(A.Right, B.Right),
                Bottom = Math.Min(A.Bottom, B.Bottom),
            };
        }

        internal static bool IsEmpty(in GdiClipRect Rect)
        {
            return Rect.Right <= Rect.Left || Rect.Bottom <= Rect.Top;
        }

        internal const int MaxWindowTreeDepth = 64;

        // The plain callback shape passes hwnd, message, wParam and lParam unchanged. The
        // DispatchMessage-shaped entry beside it carries no lParam, only a pointer to the MSG.
        internal const uint WindowProcCallbackIndex = 2;
        private const ulong WindowProcArgumentReserve = 0x400;
        internal const int WindowProcArgumentHeaderSize = 0x30;
        internal const int WindowProcTextRoom = (int)WindowProcArgumentReserve - WindowProcArgumentHeaderSize;
        private const int WindowProcArgumentBlockSize = 0x40;
        private const int CreateStructSize = 0x50;
        private const int CreateStructSize32 = 0x30;

        // The syscall in progress does not answer. The procedure's result becomes its return value.
        internal static bool InvokeWindowProc(BinaryEmulator Instance, ulong Hwnd, ulong WndProc, uint Message, ulong WParam, ulong LParam,
            WinCallbackContinuation Continuation = null, ulong SyscallRetryRip = 0, ulong? DeferredSyscallResult = null,
            WinSentMessageReply ReceivedSend = null, WindowProcCaller Caller = WindowProcCaller.Send, TextKind Sender = TextKind.Unicode, bool? ToAnsi = null)
        {
            if (!TryBeginWindowProcCallback(Instance, WndProc, out ulong Callback, out ulong ArgumentBuffer))
                return false;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            WindowProcEntry Entry = new WindowProcEntry(Callback, ArgumentBuffer, Hwnd, Window, WndProc, Message, WParam, LParam, Sender, ToAnsi ?? Window is { Ansi: true });
            return EnterWindowProc(Instance, Entry, Caller, Continuation, new WindowHookFrame(ArgumentBuffer, SyscallRetryRip, DeferredSyscallResult, ReceivedSend));
        }

        internal enum WindowProcCaller
        {
            Send,
            SendOfOtherThread,

            // DispatchMessage, or a program that names the procedure. NT runs no hook for these.
            Dispatch,
        }

        // For a message with a structure that win32k has made for the procedure.
        private static bool EnterWindowProc(BinaryEmulator Instance, ulong Callback, ulong ArgumentBuffer, WinWindow Window, uint Message, ulong WParam, ulong LParam,
            WinCallbackContinuation Continuation, ulong SyscallRetryRip = 0, ulong? DeferredSyscallResult = null)
        {
            WindowProcEntry Entry = new WindowProcEntry(Callback, ArgumentBuffer, Window.Hwnd, Window, Window.WndProc, Message, WParam, LParam, TextKind.None, false);
            return EnterWindowProc(Instance, Entry, WindowProcCaller.Send, Continuation, new WindowHookFrame(ArgumentBuffer, SyscallRetryRip, DeferredSyscallResult));
        }

        private static bool EnterWindowProc(BinaryEmulator Instance, in WindowProcEntry Entry, WindowProcCaller Caller, WinCallbackContinuation Continuation,
            in WindowHookFrame Frame)
        {
            if (Caller != WindowProcCaller.Dispatch && Instance.WinHelper.Hooks.WatchesSends && Entry.Window is { ClientWindowAddress: not 0 })
            {
                WindowHookEvent Event = new WindowHookEvent
                {
                    Kind = WindowHookKind.CallWindowProc,
                    WParam = Entry.WParam,
                    LParam = Entry.LParam,
                    Sender = Entry.Sender,
                    Window = Entry.Window,
                    Message = Entry.Message,
                    FromOtherThread = Caller == WindowProcCaller.SendOfOtherThread,
                };
                return new WindowHookedSend(Entry, Frame, Event, Continuation).Begin(Instance);
            }

            return MessageText.Enter(Instance, Entry, Frame, Continuation);
        }

        // NT: xxxUpdateWindow2. A window paints before its children, top of the z-order first. A null window is the desktop.
        // Windows of other threads paint from their own queue. True while a window procedure runs.
        internal static bool UpdateWindow(BinaryEmulator Instance, WinWindow Window, bool Children, ulong Result, out ulong Value)
        {
            Value = Result;
            List<ulong> TopLevel = Instance.WinHelper.TopLevelWindows;
            if (Window != null)
            {
                if (!HasOwnDirtyWindow(Instance, Window, Children, 0))
                    return false;
            }
            else
            {
                bool Any = false;
                for (int i = 0; Children && !Any && i < TopLevel.Count; i++)
                {
                    WinWindow Top = Instance.WinHelper.GetWindow(TopLevel[i]);
                    Any = Top != null && HasOwnDirtyWindow(Instance, Top, true, 0);
                }

                if (!Any)
                    return false;
            }

            WinUpdateWindow Update = new WinUpdateWindow { Result = Result };
            if (Window != null)
            {
                CollectUpdateOrder(Instance, Window, Children, Update.Windows, 0);
            }
            else
            {
                for (int i = TopLevel.Count - 1; i >= 0; i--)
                {
                    WinWindow Top = Instance.WinHelper.GetWindow(TopLevel[i]);
                    if (Top != null)
                        CollectUpdateOrder(Instance, Top, true, Update.Windows, 0);
                }
            }

            return ContinueUpdateWindow(Instance, Update, out Value);
        }

        private static bool HasOwnDirtyWindow(BinaryEmulator Instance, WinWindow Window, bool Children, int Depth)
        {
            if (Window.Dirty && !Window.Destroyed && IsOwnedByCurrentThread(Instance, Window))
                return true;

            if (!Children || Depth >= MaxWindowTreeDepth)
                return false;

            foreach (ulong ChildHwnd in Window.Children)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(ChildHwnd);
                if (Child != null && HasOwnDirtyWindow(Instance, Child, true, Depth + 1))
                    return true;
            }

            return false;
        }

        private static void CollectUpdateOrder(BinaryEmulator Instance, WinWindow Window, bool Children, List<ulong> Order, int Depth)
        {
            Order.Add(Window.Hwnd);
            if (!Children || Depth >= MaxWindowTreeDepth)
                return;

            foreach (ulong ChildHwnd in Window.Children)
            {
                WinWindow Child = Instance.WinHelper.GetWindow(ChildHwnd);
                if (Child != null)
                    CollectUpdateOrder(Instance, Child, true, Order, Depth + 1);
            }
        }

        // NT: ValidateParents, which ends at the first parent that clips its children.
        private static void ValidateParents(BinaryEmulator Instance, WinWindow Window)
        {
            GetScreenRects(Instance, Window, out GdiClipRect Drawn, out _);
            if (IsEmpty(Drawn) || !IntersectWithParents(Instance, Window, ref Drawn))
                return;

            WinWindow Parent = Window;
            for (int Depth = 0; Depth < MaxWindowTreeDepth; Depth++)
            {
                Parent = Parent.ParentHwnd == 0 ? null : Instance.WinHelper.GetWindow(Parent.ParentHwnd);
                if (Parent == null || (Parent.Style & WindowStyleClipChildren) != 0)
                    return;

                if (!Parent.PaintPending)
                    continue;

                List<GdiClipRect> Hole = new List<GdiClipRect> { Drawn };
                IntersectShapes(Instance, Window, Hole);
                if (Hole.Count == 0)
                    return;

                InternalInvalidate(Instance, Parent, Hole, RDW_VALIDATE | RDW_NOCHILDREN);
            }
        }

        internal static bool ContinueUpdateWindow(BinaryEmulator Instance, WinUpdateWindow Update, out ulong Value)
        {
            Value = Update.Result;
            while (Update.Next < Update.Windows.Count)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Update.Windows[Update.Next++]);
                if (Window == null || Window.Destroyed || !Window.Dirty || !IsOwnedByCurrentThread(Instance, Window)
                    || !IsWindowShown(Instance, Window) || FindCompositedAncestor(Instance, Window) != null)
                {
                    continue;
                }

                if (Window.PaintPending)
                    ValidateParents(Instance, Window);

                Window.Dirty = false;
                if (InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_PAINT, 0, 0, Update))
                    return true;

                Window.Dirty = true;
            }

            return false;
        }

        internal static int CreateStructSizeOf(bool Wide) => Wide ? CreateStructSize : CreateStructSize32;

        // In pointers. The height, the width, y and x lie together, and the class follows the name.
        internal const int CreateStructPlaceField = 4;
        internal const int CreateStructPlaceSize = 16;

        internal static int CreateStructNameField(bool Wide) => Wide ? 7 : 9;

        private static void WriteCreateStruct(Span<byte> Data, bool Wide, WinWindow Window, ulong Menu, ulong Parent, int X, int Y, int Width, int Height, uint Style,
            ulong Name, ulong ClassName)
        {
            uint PointerSize = Wide ? 8u : 4u;
            Data.Clear();
            WinSysHelper.WritePointerField(Data, 0, PointerSize, Window.CreateParam);
            WinSysHelper.WritePointerField(Data, 1, PointerSize, Window.InstanceHandle);
            WinSysHelper.WritePointerField(Data, 2, PointerSize, Menu);
            WinSysHelper.WritePointerField(Data, 3, PointerSize, Parent);

            Span<byte> Place = Data.Slice(CreateStructPlaceField * (int)PointerSize);
            BinaryPrimitives.WriteInt32LittleEndian(Place, Height);
            BinaryPrimitives.WriteInt32LittleEndian(Place.Slice(4), Width);
            BinaryPrimitives.WriteInt32LittleEndian(Place.Slice(8), Y);
            BinaryPrimitives.WriteInt32LittleEndian(Place.Slice(12), X);
            BinaryPrimitives.WriteUInt32LittleEndian(Place.Slice(CreateStructPlaceSize), Style);

            int NameField = CreateStructNameField(Wide);
            WinSysHelper.WritePointerField(Data, NameField, PointerSize, Name);
            WinSysHelper.WritePointerField(Data, NameField + 1, PointerSize, ClassName);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice((NameField + 2) * (int)PointerSize), Window.ExStyle);
        }

        // NT: the hook sees the place that the caller gave, before the default place is chosen.
        internal static bool AskWindowCreation(BinaryEmulator Instance, WinWindow Window, WinWindowCreation Creation)
        {
            bool Wide = Is64(Instance);
            byte[] Data = new byte[CreateStructSizeOf(Wide)];
            WriteCreateStruct(Data, Wide, Window, Creation.Menu, Creation.Parent, Creation.X, Creation.Y, Creation.Width, Creation.Height,
                Creation.Style, 0, Creation.ClassAtom);
            Creation.Question = new WindowHookEvent
            {
                Kind = WindowHookKind.Cbt,
                Code = WindowHooks.HcbtCreateWindow,
                WParam = Window.Hwnd,
                Data = Data,
                Name = Creation.Named ? Window.Title : null,
                ClassName = Creation.ClassAtom != 0 ? null : Window.ClassName,
            };
            Creation.Step = WinWindowCreationStep.Hook;
            if (Instance.WinHelper.Hooks.Call(Creation.Question, Creation))
                return true;

            Creation.Step = WinWindowCreationStep.SizeLimits;
            Creation.Question = null;
            return false;
        }

        internal static void TakeHookedPlace(WinWindowCreation Creation, int PointerSize)
        {
            ReadOnlySpan<byte> Place = Creation.Question.Data.AsSpan(CreateStructPlaceField * PointerSize);
            Creation.Height = BinaryPrimitives.ReadInt32LittleEndian(Place);
            Creation.Width = BinaryPrimitives.ReadInt32LittleEndian(Place.Slice(4));
            Creation.Y = BinaryPrimitives.ReadInt32LittleEndian(Place.Slice(8));
            Creation.X = BinaryPrimitives.ReadInt32LittleEndian(Place.Slice(12));
        }

        internal static bool SendWindowCreateMessage(BinaryEmulator Instance, WinWindow Window, uint Message, WinWindowCreation Creation)
        {
            if (Window == null)
                return false;

            string Name = Creation.Named ? Window.Title : null;
            string ClassName = Creation.ClassAtom != 0 ? null : Window.ClassName;
            byte[] NameText = Instance.WinHelper.EncodeText(Name, Window.Ansi);
            byte[] ClassText = Instance.WinHelper.EncodeText(ClassName, Window.Ansi);
            ulong Reserve = WindowProcArgumentReserve + (ulong)((NameText?.Length ?? 0) + (ClassText?.Length ?? 0) + sizeof(char));
            if (!TryBeginWindowProcCallback(Instance, Window.WndProc, out ulong Callback, out ulong ArgumentBuffer, Reserve))
                return false;

            ulong CreateStruct = ArgumentBuffer + WindowProcArgumentHeaderSize;
            ulong NameAddress = CreateStruct + CreateStructSize;
            ulong ClassAddress = (NameAddress + (ulong)(NameText?.Length ?? 0) + 1) & ~1UL;
            if ((NameText != null && !Instance.WriteMemory(NameAddress, NameText)) || (ClassText != null && !Instance.WriteMemory(ClassAddress, ClassText)))
                return false;

            if (Name == null)
                NameAddress = 0;
            if (ClassName == null)
                ClassAddress = Creation.ClassAtom;

            bool Wide = Is64(Instance);
            Span<byte> Data = stackalloc byte[CreateStructSize].Slice(0, CreateStructSizeOf(Wide));

            // NT: hMenu is a child's id and a top level window's menu.
            ulong Menu = IsChild(Window) ? Window.MenuHandle : Win32kMenu.GetBar(Window)?.Handle ?? 0;
            WriteCreateStruct(Data, Wide, Window, Menu, Creation.Parent, Creation.X, Creation.Y, Creation.Width, Creation.Height, Creation.Style, NameAddress, ClassAddress);
            if (!Instance.WriteMemory(CreateStruct, Data))
                return false;

            return EnterWindowProc(Instance, Callback, ArgumentBuffer, Window, Message, 0, CreateStruct, Creation);
        }

        internal static bool SendWindowDestroyMessage(BinaryEmulator Instance, WinWindow Window, uint Message, WinWindowDestruction Destruction)
        {
            if (Window == null || !TryBeginWindowProcCallback(Instance, Window.WndProc, out ulong Callback, out ulong ArgumentBuffer))
                return false;

            return EnterWindowProc(Instance, Callback, ArgumentBuffer, Window, Message, 0, 0, Destruction);
        }

        internal static bool NotifyParent(BinaryEmulator Instance, WinWindow Window, uint Event, WinCallbackContinuation Continuation)
        {
            WinWindow Parent = (Window.ExStyle & WindowExStyleNoParentNotify) == 0 ? Instance.WinHelper.GetWindow(Window.ParentHwnd) : null;
            if (Parent is not { WndProc: not 0 })
                return false;

            ulong WParam = (ulong)(ushort)Window.MenuHandle << 16 | Event;
            if (OwnedByThread(Parent, Instance.CurrentThread?.ThreadId ?? 0))
                return InvokeWindowProc(Instance, Parent.Hwnd, Parent.WndProc, WM_PARENTNOTIFY, WParam, Window.Hwnd, Continuation);

            // NT waits for the thread of the parent.
            PostNotification(Instance, Parent.Hwnd, WM_PARENTNOTIFY, WParam, Window.Hwnd, WithoutSender: false);
            return false;
        }

        private static bool TryBeginWindowProcCallback(BinaryEmulator Instance, ulong WndProc, out ulong Callback, out ulong ArgumentBuffer,
            ulong Reserve = WindowProcArgumentReserve)
        {
            Callback = 0;
            ArgumentBuffer = 0;
            if (WndProc == 0 || !TryBeginUserCallback(Instance, WindowProcCallbackIndex, Reserve, out Callback, out ArgumentBuffer))
                return false;

            Instance.WinHelper.WriteZeroMemory(ArgumentBuffer, WindowProcArgumentBlockSize);
            return true;
        }

        // The callback's arguments go below the stack pointer, Reserve bytes down.
        internal static bool TryBeginUserCallback(BinaryEmulator Instance, uint CallbackIndex, ulong Reserve, out ulong Callback, out ulong ArgumentBuffer)
        {
            ArgumentBuffer = 0;
            Callback = Instance.WinHelper.GetKernelCallbackEntry(CallbackIndex);
            if (Callback == 0)
                return false;

            ulong CurrentSp = Instance.WinHelper.ReadStackPointer();
            if (!Instance.IsRegionMapped(CurrentSp, (ulong)Instance.WinHelper.PointerSize))
                return false;

            ArgumentBuffer = (CurrentSp - Reserve) & ~0xFUL;
            return Instance.WinHelper.TryMapUserCallbackFrame(ArgumentBuffer, CurrentSp);
        }

        // The 32-bit __fnDWORD calls the procedure at +0x18 with the six DWORDs before it.
        internal static void WriteWindowProcCallbackArguments(BinaryEmulator Instance, ulong ArgumentBuffer,
            ulong Hwnd, ulong WndProc, uint Message, ulong WParam, ulong LParam)
        {
            if (!Is64(Instance))
            {
                Span<byte> Header = stackalloc byte[0x1C];
                Header.Clear();
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x00), (uint)Hwnd);
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x04), Message);
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x08), (uint)WParam);
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x0C), (uint)LParam);
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x18), (uint)WndProc);
                Instance._emulator.WriteMemory(ArgumentBuffer, Header);
                return;
            }

            Instance._emulator.WriteMemory(ArgumentBuffer + 0x00, Hwnd, 8);
            Instance._emulator.WriteMemory(ArgumentBuffer + 0x08, (ulong)Message, 8);
            Instance._emulator.WriteMemory(ArgumentBuffer + 0x10, WParam, 8);
            Instance._emulator.WriteMemory(ArgumentBuffer + 0x18, LParam, 8);
            Instance._emulator.WriteMemory(ArgumentBuffer + 0x20, 0UL, 8);
            Instance._emulator.WriteMemory(ArgumentBuffer + 0x28, WndProc, 8);
        }

        // The messages whose default does more than one call to the program.
        internal static bool TryRunMessage(BinaryEmulator Instance, WinWindow Window, ushort FunctionId, uint Message, ulong WParam, ulong LParam, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (FunctionId == FnidMenu && Window.Popup != null)
                return MenuWindow.TryHandle(Instance, Window, Message, WParam, LParam, out Status);

            if (Message == WM_CANCELMODE && MenuLoop.IsNotifiedBy(Instance.CurrentThread, Window.Hwnd))
            {
                Status = Win32kRoutine.Start(Instance, Routine => MenuLoop.CancelFromWindow(Instance, Routine));
                return true;
            }

            if (Message == WM_NCACTIVATE)
            {
                bool Redraw = LParam != (Instance.WinHelper.PointerSize == 8 ? ulong.MaxValue : uint.MaxValue);
                Status = Win32kRoutine.Start(Instance, Routine => Win32kMenu.ActivateFrame(Instance, Routine, Window, (WParam & 1) != 0, Redraw));
                return true;
            }

            if (Message is WM_NCPAINT or WM_NCCALCSIZE && Win32kMenu.AsksOwner(Window))
            {
                Status = Win32kRoutine.Start(Instance, _ => Message == WM_NCPAINT ? PaintFrame(Instance, Window) : AnswerClientRect(Instance, Window, LParam));
                return true;
            }

            if (Message == WindowPrint.WM_PRINT)
            {
                Status = Win32kRoutine.Start(Instance, Routine => WindowPrint.Print(Instance, Routine, Window, WParam, LParam));
                return true;
            }

            if (Message == WM_SYSCOMMAND && !TakesSystemCommand(Instance, Window, (uint)WParam & 0xFFF0))
            {
                Instance.SetRawSyscallReturn(0);
                return true;
            }

            return CursorMessage.TryHandle(Instance, Window, Message, WParam, LParam, out Status)
                || ScrollBarTrack.TryHandle(Instance, Window, Message, WParam, LParam, out Status)
                || ContextMenu.TryHandle(Instance, Window, Message, LParam, out Status) || MenuKeys.TryHandle(Instance, Window, Message, WParam, LParam, out Status);
        }

        private static IEnumerator<RoutineStep> PaintFrame(BinaryEmulator Instance, WinWindow Window)
        {
            yield return RoutineStep.Call(Win32kMenu.MeasureBar(Instance, Window));
            DrawWindowFrame(Instance, Window);
            ulong Hdc = !Window.Visible || Window.Minimized ? 0 : CreateDeviceContext(Instance, Window.Hwnd, true);
            if (Hdc == 0)
                yield break;

            try
            {
                yield return RoutineStep.Call(Win32kMenu.DrawOwnerItems(Instance, Window, Hdc));
            }
            finally
            {
                ReleaseDeviceContext(Instance, Hdc);
            }
        }

        private static IEnumerator<RoutineStep> AnswerClientRect(BinaryEmulator Instance, WinWindow Window, ulong Address)
        {
            yield return RoutineStep.Call(Win32kMenu.MeasureBar(Instance, Window));
            WriteClientRect(Instance, Window, Address);
        }

        private static void WriteClientRect(BinaryEmulator Instance, WinWindow Window, ulong Address)
        {
            if (TryReadGuestRect(Instance, Address, out GdiClipRect WindowRect))
                TryWriteGuestRect(Instance, Address, CalculateClientRect(Instance, Window, WindowRect));
        }

        internal static ulong HandleMessageCall(BinaryEmulator Instance, ulong Hwnd, uint Message, ulong WParam, ulong LParam, bool Ansi, out bool Deferred)
        {
            Deferred = false;

            if (Instance.WinHelper.IsDesktopWindow(Hwnd))
                return DesktopWindowProc(Instance, Message, WParam, LParam, Ansi);

            if (Instance.WinHelper.IsTaskbarWindow(Hwnd))
                return Instance.WinHelper.Taskbar.Receive(Message, LParam);

            if (Hwnd != 0 && Instance.WinHelper.GetWindow(Hwnd) == null)
            {
                Instance.SetLastWinError(ERROR_INVALID_WINDOW_HANDLE);
                return 0;
            }

            WinWindow Window = Hwnd == 0 ? null : Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return 0;

            return DefaultWindowProc(Instance, Window, Message, WParam, LParam, Ansi, out Deferred);
        }

        // Its procedure runs in csrss. It keeps a text and draws nothing here.
        private static ulong DesktopWindowProc(BinaryEmulator Instance, uint Message, ulong WParam, ulong LParam, bool Ansi)
        {
            WinWindow Desktop = Instance.WinHelper.GetWindowOrDesktop(Instance.WinHelper.DesktopWindowHandle);
            switch (Message)
            {
                case WM_SETTEXT:
                    Desktop.Title = ReadWindowTextPointer(Instance, LParam, Ansi) ?? string.Empty;
                    return 1;

                case WM_GETTEXT:
                    return WriteWindowText(Instance, Desktop.Title, LParam, WParam, Ansi);

                case WM_GETTEXTLENGTH:
                    return WindowTextLength(Instance, Desktop.Title, Ansi);

                default:
                    return 0;
            }
        }

        internal static ulong ReadWindowText(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, ulong LParam, bool Ansi) => Message switch
        {
            WM_GETTEXT => WriteWindowText(Instance, Window.Title ?? string.Empty, LParam, WParam, Ansi),
            WM_GETTEXTLENGTH => WindowTextLength(Instance, Window.Title ?? string.Empty, Ansi),
            _ => 0,
        };

        private static ulong DefaultWindowProc(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, ulong LParam, bool Ansi, out bool Deferred)
        {
            Deferred = false;

            switch (Message)
            {
                // NT: nothing is invalidated.
                case WM_SETTEXT:
                    Window.Title = ReadWindowTextPointer(Instance, LParam, Ansi) ?? string.Empty;
                    Instance.WinHelper.MaterializeUserWindow(Window);
                    if (Window.ParentHwnd == 0)
                        Instance.WinHelper.PresentDesktop();

                    return 1;

                case WM_SETREDRAW:
                    SetRedraw(Instance, Window, WParam != 0);
                    return 0;

                case WM_GETTEXT:
                case WM_GETTEXTLENGTH:
                    return ReadWindowText(Instance, Window, Message, WParam, LParam, Ansi);

                case WM_NOTIFYFORMAT:
                    return LParam != NfQuery ? 0 : Window.CreatedByAnsi ? NfrAnsi : NfrUnicode;

                case WM_NCLBUTTONDOWN:
                case WM_NCLBUTTONUP:
                case WM_NCLBUTTONDBLCLK:
                {
                    uint Command = GetFrameCommand(GetState(Instance), Window, Message, (uint)WParam);
                    Deferred = Command != 0 && InvokeWindowProc(Instance, Window.Hwnd, Window.WndProc, WM_SYSCOMMAND, Command, LParam, DeferredSyscallResult: 0);
                    return 0;
                }

                case WM_SYSCOMMAND:
                    RunSystemCommand(Instance, Window, (uint)WParam, LParam, Asked: false, out Deferred);
                    return 0;

                case WM_NCCALCSIZE:
                    WriteClientRect(Instance, Window, LParam);
                    return 0;

                case WM_NCHITTEST:
                    return FindNCHit(Instance, Window, (short)(LParam & 0xFFFF), (short)((LParam >> 16) & 0xFFFF));

                // DefWindowProc accepts the window. Answering zero here would refuse every creation.
                case WM_NCCREATE:
                    if ((Window.Style & (WindowStyleHScroll | WindowStyleVScroll)) != 0)
                        InitScrollInfo(Instance, Window);

                    return 1;

                case WM_WINDOWPOSCHANGING:
                    Deferred = LimitChangingSize(Instance, Window, LParam);
                    return 0;

                case WM_MOUSEACTIVATE:
                    Deferred = IsChild(Window) && Instance.WinHelper.GetWindow(Window.ParentHwnd) is { } Above && IsOwnedByCurrentThread(Instance, Above)
                        && InvokeWindowProc(Instance, Above.Hwnd, Above.WndProc, Message, WParam, LParam, new MouseActivationDefault(LParam));
                    return MouseActivationDefault.Answer(LParam);

                case WM_NCACTIVATE:
                case WM_QUERYENDSESSION:
                case WM_QUERYOPEN:
                case WM_POWERBROADCAST:
                case WM_DEVICECHANGE:
                    return 1;

                // NT: no key was handled.
                case WM_VKEYTOITEM:
                case WM_CHARTOITEM:
                    return ulong.MaxValue;

                case WM_PAINT:
                    Deferred = ContinuePaint(Instance, new WinPaintBegin { Hwnd = Window.Hwnd }, 0, out _);
                    return 0;

                case WM_NCPAINT:
                    DrawWindowFrame(Instance, Window);
                    return 0;

                case WM_ERASEBKGND:
                    return EraseWindowBackground(Instance, Window, WParam) ? 1ul : 0ul;

                case WM_CLOSE:
                    Instance.WinHelper.DestroyWindow(Window.Hwnd, 0, out Deferred);
                    return 0;

                // NT: xxxDWP_DoCancelMode.
                case WM_CANCELMODE:
                    Deferred = GetCaptureOfThread(Instance, Window.OwnerThreadId) == Window.Hwnd && MoveCapture(Instance, 0, 0);
                    return 0;

                case WM_MOUSEWHEEL:
                case WM_MOUSEHWHEEL:
                    if (IsChild(Window))
                    {
                        WinWindow Parent = Instance.WinHelper.GetWindow(Window.ParentHwnd);
                        if (Parent != null && OwnedByThread(Parent, Instance.CurrentThread?.ThreadId ?? 0))
                            Deferred = InvokeWindowProc(Instance, Parent.Hwnd, Parent.WndProc, Message, WParam, LParam, DeferredSyscallResult: 0);
                    }

                    return 0;

                default:
                    if (Message >= WM_CTLCOLORMSGBOX && Message <= WM_CTLCOLORSTATIC)
                        return DefaultControlColor(Instance, WParam, Message);

                    return 0;
            }
        }

        // NT: xxxDWP_SetRedraw. TRUE shows the window with nothing to paint.
        private static void SetRedraw(BinaryEmulator Instance, WinWindow Window, bool Redraw)
        {
            if (Redraw == Window.Visible)
                return;

            if (!Redraw)
                ClearUpdateTree(Instance, Window);

            SetVisible(Window, Redraw);
            Window.RedrawDisabled = !Redraw;
            Instance.WinHelper.MaterializeUserWindow(Window);
            Instance.WinHelper.PresentDesktop();
        }

        private static bool EraseWindowBackground(BinaryEmulator Instance, WinWindow Window, ulong Hdc)
        {
            WinWindowClass Class = Window.ClassAtom == 0 ? null : Instance.WinHelper.GetWindowClass(Window.ClassAtom);
            ulong Background = Class?.BackgroundBrush ?? 0;
            if (Background == 0)
                return false;

            // NT: xxxDWP_EraseBkgnd. A colour index plus one is the system brush, so the fill never asks for a control colour.
            if (Background <= SystemColorCount)
                Background = Instance.WinHelper.GetSystemColorBrush((int)Background - 1);

            BeginFillWindow(Instance, Window, Window, Hdc, Background);
            return true;
        }

        // NT: xxxFillWindow fills the clip box of the DC. A brush below CTLCOLOR_MAX is a WM_CTLCOLOR* question to the brush window.
        internal static bool BeginFillWindow(BinaryEmulator Instance, WinWindow BrushWindow, WinWindow Paint, ulong Hdc, ulong Brush)
        {
            if (GetDcClipBox(Instance, Hdc, out GdiClipRect Box) == RegionNull)
                return false;

            if (DrawsInParentDc(Instance, Paint))
            {
                GetClientSize(Instance, Paint, out int ClientWidth, out int ClientHeight);
                Box = Intersect(Box, new GdiClipRect { Right = ClientWidth, Bottom = ClientHeight });
                if (IsEmpty(Box))
                    return false;
            }

            if (Brush >= ControlColorTypeCount)
            {
                FillRectWithBrush(Instance, Hdc, Box, Brush);
                return false;
            }

            uint Message = WM_CTLCOLORMSGBOX + (uint)Brush;
            WinFillWindow Fill = new WinFillWindow { Hdc = Hdc, Box = Box, Message = Message };
            if (IsOwnedByCurrentThread(Instance, BrushWindow)
                && InvokeWindowProc(Instance, BrushWindow.Hwnd, BrushWindow.WndProc, Message, Hdc, Paint.Hwnd, Fill))
                return true;

            FinishFillWindow(Instance, Fill, 0);
            return false;
        }

        // NT: an answer that is not a brush falls back to the DefWindowProc brush.
        internal static ulong FinishFillWindow(BinaryEmulator Instance, WinFillWindow Fill, ulong Brush)
        {
            if (!TryGetPenBrush(Instance, Brush, out Win32kPenBrush Found) || Found.IsPen)
                Brush = DefaultControlColor(Instance, Fill.Hdc, Fill.Message);

            FillRectWithBrush(Instance, Fill.Hdc, Fill.Box, Brush);
            return 1;
        }

        // NT: FillRect takes a system colour index plus one in place of a brush.
        private static void FillRectWithBrush(BinaryEmulator Instance, ulong Hdc, in GdiClipRect Rect, ulong Brush)
        {
            if (Brush - 1 < SystemColorCount)
                Brush = Instance.WinHelper.GetSystemColorBrush((int)Brush - 1);

            PatBltDc(Instance, Hdc, Rect.Left, Rect.Top, Rect.Right - Rect.Left, Rect.Bottom - Rect.Top, PatCopy, Brush);
        }

        private static uint GetWindowClassStyle(BinaryEmulator Instance, WinWindow Window)
        {
            WinWindowClass Class = Window.ClassAtom == 0 ? null : Instance.WinHelper.GetWindowClass(Window.ClassAtom);
            return Class?.Style ?? 0;
        }

        internal static bool DrawsInParentDc(BinaryEmulator Instance, WinWindow Window) => (GetWindowClassStyle(Instance, Window) & ClassStyleParentDc) != 0;

        private const uint ClassStyleParentDc = 0x0080;
        private const ulong ControlColorTypeCount = 7;
        private const uint SystemColorCount = 31;
        internal const uint PatCopy = 0x00F00021;

        // NT: xxxRealDefWindowProc answers WM_CTLCOLOR* with a system brush and sets the DC colours that go with it.
        internal static ulong DefaultControlColor(BinaryEmulator Instance, ulong Hdc, uint Message)
        {
            int Back = COLOR_BTNFACE;
            int Text = COLOR_WINDOWTEXT;
            int Brush = COLOR_BTNFACE;
            switch (Message)
            {
                case WM_CTLCOLOREDIT:
                case WM_CTLCOLORLISTBOX:
                    Back = Brush = COLOR_WINDOW;
                    break;

                case WM_CTLCOLORBTN:
                    Text = COLOR_BTNTEXT;
                    break;

                case WM_CTLCOLORSCROLLBAR:
                    uint Highlight = Instance.WinHelper.GetSystemColor(COLOR_BTNHIGHLIGHT);
                    Back = COLOR_BTNHIGHLIGHT;
                    if (Highlight == Instance.WinHelper.GetSystemColor(COLOR_SCROLLBAR) && Highlight != Instance.WinHelper.GetSystemColor(COLOR_WINDOW))
                    {
                        Text = COLOR_BTNTEXT;
                        Brush = COLOR_BTNHIGHLIGHT;
                    }
                    else
                    {
                        // NT answers with its 50% gray pattern brush here, which Brovan does not create.
                        Text = COLOR_BTNFACE;
                        Brush = COLOR_SCROLLBAR;
                    }

                    break;
            }

            Instance.WinHelper.SetDcColors(Hdc, Instance.WinHelper.GetSystemColor(Text), Instance.WinHelper.GetSystemColor(Back));
            return Instance.WinHelper.GetSystemColorBrush(Brush);
        }

        internal static bool RemoveFlagSet(uint Flags)
        {
            return (Flags & PM_REMOVE) != 0;
        }

        // win32kfull!CalcWakeMask. Any input bit wakes on all input. Posted, timer and hotkey wake together.
        internal static uint WakeMaskFromPeekFlags(uint Flags)
        {
            uint Filter = Flags >> 16;
            if (Filter == 0)
                return QS_ALLREAD;

            if ((Filter & QS_INPUT) != 0)
                Filter |= QS_INPUT;

            if ((Filter & (QS_POSTMESSAGE | QS_TIMER | QS_HOTKEY)) != 0)
                Filter |= QS_POSTMESSAGE | QS_TIMER | QS_HOTKEY;

            return Filter;
        }

        // Stands in for a sent message, so only a reader of sent messages gets it.
        private static uint GetQueuedMessageWakeBits(in Win32kMessage Message)
        {
            if (Message.Notification)
                return QS_SENDMESSAGE;

            // NT: a post is a posted message, also when it names a key or a button.
            return !Message.IsInputQueued ? QS_POSTMESSAGE
                : GetMessageWakeBits(Message.IsInput && IsNonClientMouse(Message.Message) ? Message.Message + NonClientMouseDelta : Message.Message);
        }

        private static bool MatchesFilter(BinaryEmulator Instance, Win32kMessage Message, ulong HwndFilter, uint MinMessage, uint MaxMessage, uint ThreadId)
        {
            if (!PassesWindowFilter(Instance.WinHelper.WinWindows, Message.Hwnd, HwndFilter))
                return false;

            if (!OwnedByThread(Instance, Message, ThreadId))
                return false;

            if (MinMessage == 0 && MaxMessage == 0)
                return true;

            // NT filters what the hit makes of the input, which is not known yet.
            return MessageInFilter(Message.Message, MinMessage, MaxMessage)
                || (Message.AsksHit && MessageInFilter(Message.Message - NonClientMouseDelta, MinMessage, MaxMessage));
        }

        // A thread message names its reader outright, a window message is read by the thread that owns it.
        private static bool OwnedByThread(BinaryEmulator Instance, in Win32kMessage Message, uint ThreadId)
        {
            if (Message.TargetThreadId != 0)
                return ThreadId == 0 || Message.TargetThreadId == ThreadId;

            return OwnedByThread(Instance, Message.Hwnd, ThreadId);
        }

        // Only the creating thread may run a window procedure, so another thread's message stays queued.
        private static bool OwnedByThread(BinaryEmulator Instance, ulong Hwnd, uint ThreadId)
        {
            if (Hwnd == 0 || ThreadId == 0)
                return true;

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            return Window == null || OwnedByThread(Window, ThreadId);
        }

        internal static bool OwnedByThread(WinWindow Window, uint ThreadId)
        {
            return ThreadId == 0 || Window.OwnerThreadId == 0 || Window.OwnerThreadId == ThreadId;
        }

        private sealed class Win32kInputAttachment
        {
            public uint First;
            public uint Second;
            public int Count;
        }

        // NT: zzzAttachThreadInput. A pair counts its attaches, and a detach of a pair that is not attached fails.
        internal static bool AttachThreadInput(BinaryEmulator Instance, uint ThreadId, uint TargetThreadId, bool Attach)
        {
            List<Win32kInputAttachment> Attachments = GetState(Instance).InputAttachments;
            for (int i = 0; i < Attachments.Count; i++)
            {
                Win32kInputAttachment Pair = Attachments[i];
                if ((Pair.First != ThreadId || Pair.Second != TargetThreadId) && (Pair.First != TargetThreadId || Pair.Second != ThreadId))
                    continue;

                if (Attach)
                {
                    if (Pair.Count == int.MaxValue)
                        return false;

                    Pair.Count++;
                }
                else if (--Pair.Count == 0)
                {
                    Attachments.RemoveAt(i);
                }

                return true;
            }

            if (!Attach)
                return false;

            Attachments.Add(new Win32kInputAttachment { First = ThreadId, Second = TargetThreadId, Count = 1 });
            return true;
        }

        // NT drops the attachments of a thread that ends.
        internal static void DetachThreadInput(BinaryEmulator Instance, uint ThreadId)
        {
            if (!States.TryGetValue(Instance, out Win32kState State))
                return;

            List<Win32kInputAttachment> Attachments = State.InputAttachments;
            for (int i = Attachments.Count - 1; i >= 0; i--)
            {
                if (Attachments[i].First == ThreadId || Attachments[i].Second == ThreadId)
                    Attachments.RemoveAt(i);
            }
        }

        internal static void DropThreadMessages(BinaryEmulator Instance, uint ThreadId, List<ulong> Windows)
        {
            if (!States.TryGetValue(Instance, out Win32kState State) || State.MessageQueue.Count == 0)
                return;

            Win32kMessageQueue Queue = State.MessageQueue;
            for (int Count = Queue.Count; Count > 0; Count--)
            {
                Win32kMessage Message = Queue.Dequeue();
                if (Message.TargetThreadId == ThreadId || (Windows != null && Windows.Contains(Message.Hwnd)))
                    continue;

                Queue.Enqueue(Message);
            }

            State.QueuedWakeBitsValid = false;
        }

        // NT: the owner of a window that another thread destroyed still reads its posts.
        internal static void ReleaseWindowPosts(BinaryEmulator Instance, WinWindow Window, bool OwnedHere)
        {
            if (!States.TryGetValue(Instance, out Win32kState State) || State.MessageQueue.Count == State.MessageQueue.InputCount)
                return;

            Win32kMessageQueue Queue = State.MessageQueue;
            for (int Count = Queue.Count; Count > 0; Count--)
            {
                Win32kMessage Message = Queue.Dequeue();
                if (Message.Hwnd != Window.Hwnd || Message.IsInputQueued)
                    Queue.Enqueue(Message);
                else if (!OwnedHere && !Message.Notification)
                    Queue.Enqueue(new Win32kMessage(Message.Hwnd, Message.Message, Message.WParam, Message.LParam, Message.Time, Message.X, Message.Y, Window.OwnerThreadId));
            }

            State.QueuedWakeBitsValid = false;
        }

        // NT compares message queues, and AttachThreadInput joins the queues of every thread it links.
        internal static bool SharesInputQueue(BinaryEmulator Instance, WinWindow Window, uint ThreadId)
        {
            if (OwnedByThread(Window, ThreadId))
                return true;

            List<Win32kInputAttachment> Attachments = GetState(Instance).InputAttachments;
            if (Attachments.Count == 0)
                return false;

            List<uint> Joined = new List<uint> { ThreadId };
            for (int i = 0; i < Joined.Count; i++)
            {
                foreach (Win32kInputAttachment Pair in Attachments)
                {
                    uint Other = Pair.First == Joined[i] ? Pair.Second : Pair.Second == Joined[i] ? Pair.First : 0;
                    if (Other == 0 || Joined.Contains(Other))
                        continue;

                    if (Other == Window.OwnerThreadId)
                        return true;

                    Joined.Add(Other);
                }
            }

            return false;
        }

        // NT: xxxSetFocus refuses a window when it, or a WS_CHILD ancestor up to the top-level, is disabled or minimized.
        internal static bool CanTakeFocus(BinaryEmulator Instance, WinWindow Window)
        {
            for (int Depth = 0; Window != null && Depth < MaxWindowTreeDepth; Depth++)
            {
                if ((Window.Style & (WindowStyleDisabled | WindowStyleMinimize)) != 0)
                    return false;

                if ((Window.Style & (WindowStyleChild | WindowStylePopup)) != WindowStyleChild)
                    break;

                Window = Instance.WinHelper.GetSessionWindow(Window.ParentHwnd);
            }

            return true;
        }

        private static void RemoveMessageAt(Win32kState State, int Index, Win32kMessage? Replacement = null)
        {
            State.QueuedWakeBitsValid = false;
            if (Replacement is { } New)
                State.MessageQueue.Replace(Index, New);
            else if (Index == 0)
                State.MessageQueue.Dequeue();
            else
                State.MessageQueue.RemoveAt(Index);
        }

        private static string ReadWindowTextPointer(BinaryEmulator Instance, ulong Address, bool Ansi)
        {
            return Address != 0 && MessageText.TryReadText(Instance, Address, Ansi, out string Text) ? Text : null;
        }

        internal static ulong WindowTextLength(BinaryEmulator Instance, string Text, bool Ansi)
            => (ulong)(Ansi ? Instance.WinHelper.ToAnsiBytes(Text).Length : Text.Length);

        internal static ulong WriteWindowText(BinaryEmulator Instance, string Text, ulong BufferAddress, ulong CapacityCharacters, bool Ansi)
        {
            if (BufferAddress == 0 || CapacityCharacters == 0)
                return 0;

            byte[] Encoded = Ansi ? Instance.WinHelper.ToAnsiBytes(Text) : Encoding.Unicode.GetBytes(Text);
            int CharacterBytes = Ansi ? 1 : 2;
            int Characters = (int)Math.Min((ulong)(Encoded.Length / CharacterBytes), CapacityCharacters - 1);
            int TextBytes = Characters * CharacterBytes;

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan((ulong)(TextBytes + CharacterBytes)).Slice(0, TextBytes + CharacterBytes);
            Encoded.AsSpan(0, TextBytes).CopyTo(Buffer);
            Buffer.Slice(TextBytes).Clear();
            return Instance.WriteMemory(BufferAddress, Buffer) ? (ulong)Characters : 0;
        }

        internal const ushort FnidFirst = 0x029A;
        internal const ushort FnidScrollBar = 0x029A;
        internal const ushort FnidIconTitle = 0x029B;
        internal const ushort FnidMenu = 0x029C;
        internal const ushort FnidDesktop = 0x029D;
        internal const ushort DesktopClassAtom = 0x8001;
        internal const ushort FnidDefWindowProc = 0x029E;
        internal const ushort FnidMessageWnd = 0x029F;
        internal const ushort FnidSwitch = 0x02A0;
        internal const ushort FnidButton = 0x02A1;
        internal const ushort FnidComboBox = 0x02A2;
        internal const ushort FnidComboLBox = 0x02A3;
        internal const ushort FnidDialog = 0x02A4;
        internal const ushort FnidEdit = 0x02A5;
        internal const ushort FnidListBox = 0x02A6;
        internal const ushort FnidMdiClient = 0x02A7;
        internal const ushort FnidStatic = 0x02A8;
        internal const ushort FnidIme = 0x02A9;
        internal const ushort FnidGhost = 0x02AA;

        // CallNextHookEx of a send names the kind of its hook by one of these.
        internal const ushort FnidHookSend = 0x02AB;
        internal const ushort FnidHookSendResult = 0x02AC;

        internal const ushort FnidSendMessage = 0x02B1;
        private const ushort FnidSendMessageFirst = FnidSendMessage;
        internal const ushort FnidSendMessageTimeout = 0x02B3;
        internal const ushort FnidSendMessageCallProc = 0x02B4;
        internal const ushort FnidSendNotifyMessage = 0x02B7;
        internal const ushort FnidSendMessageCallback = 0x02B8;
        private const ushort FnidSendMessageLast = 0x02B8;
        internal const ushort FnidLast = FnidSendMessageLast;
        internal const int FnidCount = FnidLast - FnidFirst + 1;

        // FNID_DDEML, FNID_DESTROY and FNID_FREED ride above the fnid itself.
        private const uint FnidStatusBits = 0xE000;

        // A dialog template names a standard control by an ordinal into gpsi->atomSysClass.
        private const int IclsButton = 0;
        private const int IclsEdit = 1;
        private const int IclsStatic = 2;
        private const int IclsListBox = 3;
        private const int IclsScrollBar = 4;
        private const int IclsComboBox = 5;
        private const int IclsMdiClient = 6;
        private const int IclsComboLBox = 7;
        private const int IclsDdeEvent = 8;
        private const int IclsIme = 15;
        private const int IclsGhost = 16;
        private const int IclsDesktop = 17;
        private const int IclsDialog = 18;
        private const int IclsMenu = 19;
        private const int IclsSwitch = 20;
        private const int IclsIconTitle = 21;

        internal static bool IsSendMessageFunction(uint FunctionId)
        {
            ushort Fnid = MaskFunctionId(FunctionId);
            return Fnid >= FnidSendMessageFirst && Fnid <= FnidSendMessageLast;
        }

        internal static ushort MaskFunctionId(uint FunctionId)
        {
            return (ushort)(FunctionId & ~FnidStatusBits);
        }

        // A control reads a sibling's class atom out of gpsi->atomSysClass once, so every slot has to answer
        // before user32 registers anything. The five named by an integer atom keep it.
        internal static readonly (ushort FunctionId, int Index, ushort WellKnownAtom, string Name)[] ReservedClasses =
        {
            (FnidButton, IclsButton, (ushort)0, "Button"),
            (FnidEdit, IclsEdit, (ushort)0, "Edit"),
            (FnidStatic, IclsStatic, (ushort)0, "Static"),
            (FnidListBox, IclsListBox, (ushort)0, "ListBox"),
            (FnidScrollBar, IclsScrollBar, (ushort)0, "ScrollBar"),
            (FnidComboBox, IclsComboBox, (ushort)0, "ComboBox"),
            (FnidMdiClient, IclsMdiClient, (ushort)0, "MDIClient"),
            (FnidComboLBox, IclsComboLBox, (ushort)0, "ComboLBox"),
            (FnidIme, IclsIme, (ushort)0, "IME"),
            (FnidGhost, IclsGhost, (ushort)0, "Ghost"),
            (FnidMenu, IclsMenu, (ushort)32768, "#32768"),
            (FnidDesktop, IclsDesktop, DesktopClassAtom, "#32769"),
            (FnidDialog, IclsDialog, (ushort)32770, "#32770"),
            (FnidSwitch, IclsSwitch, (ushort)32771, "#32771"),
            (FnidIconTitle, IclsIconTitle, (ushort)32772, "#32772"),
        };

        // NT: a window of these classes is of the kind of its creator.
        internal static bool FollowsCreator(WinWindowClass Class) => MaskFunctionId(Class.FunctionId)
            is FnidButton or FnidEdit or FnidStatic or FnidListBox or FnidComboBox or FnidMdiClient or FnidComboLBox or FnidIme or FnidDialog;

        internal static ulong GetClassProcedure(BinaryEmulator Instance, WinWindowClass Class, bool Ansi)
        {
            ulong Procedure = Instance.WinHelper.GetProcedureOfKind(Class.WndProc, MaskFunctionId(Class.FunctionId), Ansi);
            return Procedure == Class.WndProc && Ansi != Class.Ansi
                ? Instance.WinHelper.GetForeignProcedure(Class.Atom, Procedure, WinSysHelper.CallProcOfClass, Ansi)
                : Procedure;
        }

        // user32 registers these when a program first uses DDE, and it finds each one by the atom in its slot.
        internal static readonly (int Index, string Name)[] DdeClasses =
        {
            (IclsDdeEvent, DdeInstances.EventClass),
            (9, "DDEMLMom"),
            (10, "DMGClass"),
            (11, "DDEMLAnsiClient"),
            (12, "DDEMLUnicodeClient"),
            (13, "DDEMLAnsiServer"),
            (14, "DDEMLUnicodeServer"),
        };

        internal static bool TryGetSystemClassIndex(uint FunctionId, out int Index)
        {
            switch (MaskFunctionId(FunctionId))
            {
                case FnidButton: Index = IclsButton; return true;
                case FnidEdit: Index = IclsEdit; return true;
                case FnidStatic: Index = IclsStatic; return true;
                case FnidListBox: Index = IclsListBox; return true;
                case FnidScrollBar: Index = IclsScrollBar; return true;
                case FnidComboBox: Index = IclsComboBox; return true;
                case FnidMdiClient: Index = IclsMdiClient; return true;
                case FnidComboLBox: Index = IclsComboLBox; return true;
                case FnidIme: Index = IclsIme; return true;
                case FnidGhost: Index = IclsGhost; return true;
                case FnidDesktop: Index = IclsDesktop; return true;
                case FnidDialog: Index = IclsDialog; return true;
                case FnidMenu: Index = IclsMenu; return true;
                case FnidSwitch: Index = IclsSwitch; return true;
                case FnidIconTitle: Index = IclsIconTitle; return true;
                default: Index = -1; return false;
            }
        }

        private const ulong WindowStateBase = 0x10;
        private const int WindowStateExStyleFirstByte = 0x08;
        private const int WindowStateStyleFirstByte = 0x0C;
        private const int WindowStateFieldBytes = 4;
        private const int WindowStateDialogByte = 0x02;
        private const byte WindowStateDialogMask = 0x01;

        // user32 names the byte with a packed word, the high byte is the offset from tagWND+0x10 and
        // the low byte is the mask.
        internal static bool ApplyWindowState(BinaryEmulator Instance, WinWindow Window, uint Packed, bool Set)
        {
            if (Window == null || Window.ClientWindowAddress == 0)
                return false;

            int Offset = (int)((Packed >> 8) & 0xFF);
            byte Mask = (byte)(Packed & 0xFF);
            ulong Address = Window.ClientWindowAddress + WindowStateBase + (ulong)Offset;

            if (!Instance.IsRegionMapped(Address, 1))
                return false;

            byte Current = (byte)Instance.ReadMemoryUInt(Address);
            byte Updated = Set ? (byte)(Current | Mask) : (byte)(Current & ~Mask);
            Instance._emulator.WriteMemory(Address, Updated, 1);

            // The next refresh of the window writes win32k's own copy back over whatever the guest set here.
            if (Offset >= WindowStateStyleFirstByte && Offset < WindowStateStyleFirstByte + WindowStateFieldBytes)
            {
                Window.Style = ReplaceByte(Window.Style, Offset - WindowStateStyleFirstByte, Updated);
                Window.Visible = (Window.Style & WindowStyleVisible) != 0;
            }
            else if (Offset >= WindowStateExStyleFirstByte && Offset < WindowStateExStyleFirstByte + WindowStateFieldBytes)
            {
                uint Composed = Window.ExStyle | (Window.Visible ? WinSysHelper.UserWindowStateVisible : 0u);
                Composed = ReplaceByte(Composed, Offset - WindowStateExStyleFirstByte, Updated);

                Window.Visible = (Composed & WinSysHelper.UserWindowStateVisible) != 0;
                SetExStyle(Window, Composed & ~WinSysHelper.UserWindowStateVisible);
            }
            else if (Offset == WindowStateDialogByte && (Mask & WindowStateDialogMask) != 0)
            {
                Window.IsDialog = (Updated & WindowStateDialogMask) != 0;
            }

            Instance.WinHelper.NoteWindowLayout(Window);
            return true;
        }

        private static uint ReplaceByte(uint Value, int Index, byte Replacement)
        {
            int Shift = Index * 8;
            return (Value & ~(0xFFu << Shift)) | ((uint)Replacement << Shift);
        }

        // NT: the unsafe_cast_fnid_or_class_to_ functions.
        internal static bool IsControl(BinaryEmulator Instance, WinWindow Window, ushort FunctionId)
            => Window.Fnid == FunctionId || MaskFunctionId(Instance.WinHelper.GetWindowClass(Window.ClassAtom)?.FunctionId ?? 0) == FunctionId;

        // A control of user32 keeps the pointer to its own data at the start of the extra bytes.
        internal static ulong ReadControlData(BinaryEmulator Instance, WinWindow Window)
        {
            ulong Extra = Instance.WinHelper.GetWindowExtraBytesAddress(Window);
            return Extra == 0 || Window.WindowExtraBytes < sizeof(ulong) ? 0 : Instance.ReadMemoryULong(Extra);
        }

        internal static IEnumerator<RoutineStep> AskControl(Win32kRoutine R, ulong Hwnd, uint Message, ulong LParam)
        {
            yield return RoutineStep.Send(Hwnd, Message, 0, LParam);
            R.ReturnValue = R.StepResult;
        }

        internal static bool TryExchangeWindowExtra(BinaryEmulator Instance, WinWindow Window, int Offset, ulong Value, uint Size, out ulong Previous)
        {
            Previous = 0;

            if (Window == null || Offset < 0 || Offset > Window.WindowExtraBytes - (int)Size)
                return false;

            ulong Extra = Instance.WinHelper.GetWindowExtraBytesAddress(Window);
            if (Extra == 0 || !Instance.IsRegionMapped(Extra + (ulong)Offset, Size))
                return false;

            ulong Address = Extra + (ulong)Offset;
            Previous = Instance.WinHelper.ReadPointer(Address, Size);
            return Instance._emulator.WriteMemory(Address, Value, Size);
        }

        private const int OemGlyphSize = 13;
        private const int OemRadioMask = 71;
        private const int OemCheckBoxFirst = 72;
        private const int OemRadioFirst = 77;
        private const int OemThreeStateFirst = 82;
        private const int OemStatesPerGlyph = 5;
        private const int OemLast = OemThreeStateFirst + OemStatesPerGlyph - 1;

        private const int OemStateChecked = 1;
        private const int OemStatePushed = 2;
        private const int OemStateCheckedPushed = 3;
        private const int OemStateCheckedDisabled = 4;

        internal const int COLOR_WINDOWFRAME = 6;
        internal const int COLOR_MENUTEXT = 7;
        internal const int COLOR_WINDOWTEXT = 8;
        internal const int COLOR_ACTIVEBORDER = 10;
        internal const int COLOR_BTNTEXT = 18;
        internal const int COLOR_BTNHIGHLIGHT = 20;
        internal const int COLOR_3DDKSHADOW = 21;
        internal const int COLOR_3DLIGHT = 22;
        internal const int COLOR_BTNSHADOW = 16;
        internal const int COLOR_GRAYTEXT = 17;
        internal const int COLOR_MENUBAR = 30;
        internal const int COLOR_MENU = 4;
        internal const int COLOR_HIGHLIGHT = 13;
        internal const int COLOR_HIGHLIGHTTEXT = 14;
        internal const int COLOR_MENUHILIGHT = 29;
        internal const uint MenuShowDelay = 400;

        internal static bool TryGetOemBitmapSize(int Index, out int Width, out int Height)
        {
            Width = OemGlyphSize;
            Height = OemGlyphSize;
            return Index >= OemRadioMask && Index <= OemLast;
        }

        // A radio arrives as two blits, a mask under SRCAND then the glyph under SRCINVERT. Drawing the
        // circle once on the second is the same picture.
        internal static bool DrawOemBitmap(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Index)
        {
            if (Index < OemRadioMask || Index > OemLast)
                return false;

            ulong Hwnd = Instance.WinHelper.GetHwndFromDc(Hdc);
            if (Hwnd == 0)
                return false;

            if (Index == OemRadioMask)
                return true;

            bool Round = Index >= OemRadioFirst && Index < OemThreeStateFirst;
            int First = Round ? OemRadioFirst : Index >= OemThreeStateFirst ? OemThreeStateFirst : OemCheckBoxFirst;
            int State = Index - First;

            bool Marked = State == OemStateChecked || State == OemStateCheckedPushed || State == OemStateCheckedDisabled;
            bool Sunken = State == OemStatePushed || State == OemStateCheckedPushed || State == OemStateCheckedDisabled ||
                Index >= OemThreeStateFirst;

            uint Interior = Instance.WinHelper.GetSystemColor(Sunken ? COLOR_BTNFACE : COLOR_WINDOW);
            uint Border = Instance.WinHelper.GetSystemColor(COLOR_BTNSHADOW);
            uint Mark = Instance.WinHelper.GetSystemColor(State == OemStateCheckedDisabled ? COLOR_GRAYTEXT : COLOR_WINDOWTEXT);

            Instance.WinHelper.EnqueueGdiShape(Hwnd, Hdc, Round ? GdiPrimitiveKind.Ellipse : GdiPrimitiveKind.Rectangle,
                X, Y, X + OemGlyphSize, Y + OemGlyphSize, Border, 1, Interior);

            if (!Marked)
                return true;

            if (Round)
            {
                Instance.WinHelper.EnqueueGdiShape(Hwnd, Hdc, GdiPrimitiveKind.Ellipse,
                    X + 4, Y + 4, X + OemGlyphSize - 4, Y + OemGlyphSize - 4, Mark, 1, Mark);
                return true;
            }

            Instance.WinHelper.EnqueueGdiLine(Hwnd, Hdc, X + 3, Y + 6, X + 5, Y + 9, Mark, 2);
            Instance.WinHelper.EnqueueGdiLine(Hwnd, Hdc, X + 5, Y + 9, X + 10, Y + 3, Mark, 2);
            return true;
        }
    }

    internal enum StretchJoin
    {
        None,
        And,
        Or,
    }

    internal static class BlitRows
    {
        internal static void ApplyRop(uint Index, uint Pattern, ReadOnlySpan<uint> Source, Span<uint> Row)
        {
            int Count = Row.Length;
            if (Source.Length < Count)
                throw new ArgumentException("The source row is shorter than the destination row.", nameof(Source));

            uint Neither = RopTerm(Index, Pattern, 0);
            uint DestinationOnly = RopTerm(Index, Pattern, 1);
            uint SourceOnly = RopTerm(Index, Pattern, 2);
            uint Both = RopTerm(Index, Pattern, 3);

            int Column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> NeitherWide = Vector128.Create(Neither);
                Vector128<uint> DestinationWide = Vector128.Create(DestinationOnly);
                Vector128<uint> SourceWide = Vector128.Create(SourceOnly);
                Vector128<uint> BothWide = Vector128.Create(Both);

                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                {
                    Vector128<uint> SourcePixels = Vector128.Create(Source.Slice(Column));
                    Vector128<uint> DestinationPixels = Vector128.Create(Row.Slice(Column));
                    Vector128<uint> WithoutSource = Vector128.ConditionalSelect(DestinationPixels, DestinationWide, NeitherWide);
                    Vector128<uint> WithSource = Vector128.ConditionalSelect(DestinationPixels, BothWide, SourceWide);
                    Vector128.ConditionalSelect(SourcePixels, WithSource, WithoutSource).CopyTo(Row.Slice(Column));
                }
            }

            for (; Column < Count; Column++)
            {
                uint SourcePixel = Source[Column];
                uint DestinationPixel = Row[Column];
                uint WithoutSource = (DestinationPixel & DestinationOnly) | (~DestinationPixel & Neither);
                uint WithSource = (DestinationPixel & Both) | (~DestinationPixel & SourceOnly);
                Row[Column] = (SourcePixel & WithSource) | (~SourcePixel & WithoutSource);
            }
        }

        internal static void ApplyRopOverBlack(uint Index, uint Pattern, ReadOnlySpan<uint> Source, Span<uint> Row)
        {
            int Count = Row.Length;
            if (Source.Length < Count)
                throw new ArgumentException("The source row is shorter than the destination row.", nameof(Source));

            uint Neither = RopTerm(Index, Pattern, 0);
            uint SourceOnly = RopTerm(Index, Pattern, 2);

            int Column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> NeitherWide = Vector128.Create(Neither);
                Vector128<uint> SourceWide = Vector128.Create(SourceOnly);
                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                {
                    Vector128<uint> SourcePixels = Vector128.Create(Source.Slice(Column));
                    Vector128.ConditionalSelect(SourcePixels, SourceWide, NeitherWide).CopyTo(Row.Slice(Column));
                }
            }

            for (; Column < Count; Column++)
            {
                uint SourcePixel = Source[Column];
                Row[Column] = (SourcePixel & SourceOnly) | (~SourcePixel & Neither);
            }
        }

        // Two passes: Pixels must stay unchanged when the result is false.
        internal static bool TryResolveMask(uint Index, uint Pattern, Span<uint> Pixels)
        {
            const uint Colour = 0x00FFFFFF;
            uint Neither = RopTerm(Index, Pattern, 0);
            uint DestinationOnly = RopTerm(Index, Pattern, 1);
            uint SourceOnly = RopTerm(Index, Pattern, 2);
            uint Both = RopTerm(Index, Pattern, 3);

            int Count = Pixels.Length;
            int Column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> NeitherWide = Vector128.Create(Neither);
                Vector128<uint> DestinationWide = Vector128.Create(DestinationOnly);
                Vector128<uint> SourceWide = Vector128.Create(SourceOnly);
                Vector128<uint> BothWide = Vector128.Create(Both);
                Vector128<uint> ColourWide = Vector128.Create(Colour);

                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                {
                    Vector128<uint> Pixel = Vector128.Create(Pixels.Slice(Column));
                    Vector128<uint> OverBlack = Vector128.ConditionalSelect(Pixel, SourceWide, NeitherWide) & ColourWide;
                    Vector128<uint> OverWhite = Vector128.ConditionalSelect(Pixel, BothWide, DestinationWide) & ColourWide;
                    Vector128<uint> Keeps = Vector128.Equals(OverBlack, Vector128<uint>.Zero) & Vector128.Equals(OverWhite, ColourWide);
                    if ((Vector128.Equals(OverBlack, OverWhite) | Keeps) != Vector128<uint>.AllBitsSet)
                        return false;
                }
            }

            for (; Column < Count; Column++)
            {
                uint Pixel = Pixels[Column];
                uint OverBlack = ((Pixel & SourceOnly) | (~Pixel & Neither)) & Colour;
                uint OverWhite = ((Pixel & Both) | (~Pixel & DestinationOnly)) & Colour;
                if (OverBlack != OverWhite && (OverBlack != 0 || OverWhite != Colour))
                    return false;
            }

            Column = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> NeitherWide = Vector128.Create(Neither);
                Vector128<uint> DestinationWide = Vector128.Create(DestinationOnly);
                Vector128<uint> SourceWide = Vector128.Create(SourceOnly);
                Vector128<uint> BothWide = Vector128.Create(Both);
                Vector128<uint> ColourWide = Vector128.Create(Colour);
                Vector128<uint> Opaque = Vector128.Create(0xFF000000u);

                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                {
                    Vector128<uint> Pixel = Vector128.Create(Pixels.Slice(Column));
                    Vector128<uint> OverBlack = Vector128.ConditionalSelect(Pixel, SourceWide, NeitherWide) & ColourWide;
                    Vector128<uint> OverWhite = Vector128.ConditionalSelect(Pixel, BothWide, DestinationWide) & ColourWide;
                    (Vector128.Equals(OverBlack, OverWhite) & (OverBlack | Opaque)).CopyTo(Pixels.Slice(Column));
                }
            }

            for (; Column < Count; Column++)
            {
                uint Pixel = Pixels[Column];
                uint OverBlack = ((Pixel & SourceOnly) | (~Pixel & Neither)) & Colour;
                uint OverWhite = ((Pixel & Both) | (~Pixel & DestinationOnly)) & Colour;
                Pixels[Column] = OverBlack == OverWhite ? OverBlack | 0xFF000000 : 0;
            }

            return true;
        }

        // ROP3 index bit Pattern << 2 | Source << 1 | Destination holds the result for those inputs.
        internal static uint RopTerm(uint Index, uint Pattern, int Case)
        {
            uint WithPattern = (Index >> (4 + Case) & 1) != 0 ? Pattern : 0;
            uint WithoutPattern = (Index >> Case & 1) != 0 ? ~Pattern : 0;
            return WithPattern | WithoutPattern;
        }

        // NT StretchDIBDirect: a destination pixel takes the source pixel under its centre.
        internal static int SampleAt(int Index, int Extent, int SourceExtent) =>
            (int)((2L * Index + 1) * SourceExtent / (2L * Extent));

        internal static void FillColumnMap(Span<int> Map, int First, int Width, int SourceWidth)
        {
            for (int Column = 0; Column < Map.Length; Column++)
                Map[Column] = SampleAt(First + Column, Width, SourceWidth);
        }

        internal static void Mirror(Span<uint> Block, ref GdiClipRect Inside, int SourceWidth, int SourceHeight, bool MirrorX, bool MirrorY)
        {
            int Width = Inside.Right - Inside.Left;
            int Height = Inside.Bottom - Inside.Top;
            if (MirrorX)
            {
                for (int Row = 0; Row < Height; Row++)
                    Block.Slice(Row * Width, Width).Reverse();

                (Inside.Left, Inside.Right) = (SourceWidth - Inside.Right, SourceWidth - Inside.Left);
            }

            if (MirrorY)
            {
                for (int Top = 0, Bottom = Height - 1; Top < Bottom; Top++, Bottom--)
                    ShapeRows.Swap(Block.Slice(Top * Width, Width), Block.Slice(Bottom * Width, Width));

                (Inside.Top, Inside.Bottom) = (SourceHeight - Inside.Bottom, SourceHeight - Inside.Top);
            }
        }

        private static int FirstSampleFrom(int Edge, int Extent, int SourceExtent, bool Near)
        {
            if (Edge <= 0)
                return 0;

            if (Near)
                return Edge < SourceExtent ? Math.Min(Edge, Extent) : Extent;

            long Reach = 2L * SourceExtent;
            return (int)Math.Min((2L * Edge * Extent - SourceExtent + Reach - 1) / Reach, Extent);
        }

        internal static GdiClipRect StretchedPart(in GdiClipRect Inside, int Width, int Height, int SourceWidth, int SourceHeight, bool Near) => new()
        {
            Left = FirstSampleFrom(Inside.Left, Width, SourceWidth, Near),
            Top = FirstSampleFrom(Inside.Top, Height, SourceHeight, Near),
            Right = FirstSampleFrom(Inside.Right, Width, SourceWidth, Near),
            Bottom = FirstSampleFrom(Inside.Bottom, Height, SourceHeight, Near),
        };

        private static void FillSpans(Span<int> Firsts, Span<int> Lasts, int First, int Extent, int SourceExtent, int BlockStart, bool Near, bool Joined)
        {
            for (int Index = 0; Index < Lasts.Length; Index++)
            {
                int At = First + Index;
                int Last = (Near ? Math.Min(At, SourceExtent - 1) : SampleAt(At, Extent, SourceExtent)) - BlockStart;
                int Previous = !Joined ? Last - 1 : At == 0 ? -1 : SampleAt(At - 1, Extent, SourceExtent) - BlockStart;
                Lasts[Index] = Last;
                Firsts[Index] = Math.Min(Math.Max(Previous + 1, 0), Last);
            }
        }

        // NT: BLACKONWHITE joins the source pixels that a smaller image skips with AND, WHITEONBLACK with OR.
        internal static void Stretch(ReadOnlySpan<uint> Block, in GdiClipRect Inside, int SourceWidth, int SourceHeight, int Width, int Height,
            in GdiClipRect Drawn, bool Near, StretchJoin Join, Span<uint> Target)
        {
            int BlockWidth = Inside.Right - Inside.Left;
            int Columns = Drawn.Right - Drawn.Left;
            int Rows = Drawn.Bottom - Drawn.Top;
            bool Joins = Join != StretchJoin.None && !Near;
            int[] Rented = ArrayPool<int>.Shared.Rent(2 * (Columns + Rows));
            try
            {
                Span<int> FirstColumns = Rented.AsSpan(0, Columns);
                Span<int> LastColumns = Rented.AsSpan(Columns, Columns);
                Span<int> FirstRows = Rented.AsSpan(2 * Columns, Rows);
                Span<int> LastRows = Rented.AsSpan(2 * Columns + Rows, Rows);
                FillSpans(FirstColumns, LastColumns, Drawn.Left, Width, SourceWidth, Inside.Left, Near, Joins && Width < SourceWidth);
                FillSpans(FirstRows, LastRows, Drawn.Top, Height, SourceHeight, Inside.Top, Near, Joins && Height < SourceHeight);

                for (int Row = 0; Row < Rows; Row++)
                {
                    Span<uint> Line = Target.Slice(Row * Columns, Columns);
                    if (!Joins)
                    {
                        Gather(Block.Slice(LastRows[Row] * BlockWidth, BlockWidth), LastColumns, Line);
                        continue;
                    }

                    Line.Fill(Join == StretchJoin.And ? uint.MaxValue : 0);
                    for (int SourceRow = FirstRows[Row]; SourceRow <= LastRows[Row]; SourceRow++)
                    {
                        ReadOnlySpan<uint> Source = Block.Slice(SourceRow * BlockWidth, BlockWidth);
                        for (int Column = 0; Column < Columns; Column++)
                        {
                            uint Pixel = Line[Column];
                            for (int From = FirstColumns[Column]; From <= LastColumns[Column]; From++)
                                Pixel = Join == StretchJoin.And ? Pixel & Source[From] : Pixel | Source[From];

                            Line[Column] = Pixel;
                        }
                    }
                }
            }
            finally
            {
                ArrayPool<int>.Shared.Return(Rented);
            }
        }

        // Target gets the part only. Smooth suits premultiplied alpha too, but it makes new colours, which a colour key does not allow.
        internal static void Enlarge(ReadOnlySpan<uint> source, int width, int height, Span<uint> target, int targetStride, int targetWidth, int targetHeight,
            in GdiClipRect part, bool smooth)
        {
            int columns = part.Right - part.Left;
            if (columns <= 0 || part.Bottom <= part.Top || width <= 0 || height <= 0)
                return;

            uint[] rows = ArrayPool<uint>.Shared.Rent(columns * 2);
            int[] places = ArrayPool<int>.Shared.Rent(columns);
            try
            {
                for (int i = 0; i < columns; i++)
                    places[i] = SmoothSampleAt(part.Left + i, width, targetWidth, smooth);

                Span<uint> upper = rows.AsSpan(0, columns);
                Span<uint> lower = rows.AsSpan(columns, columns);
                int held = -2;
                for (int y = part.Top; y < part.Bottom; y++)
                {
                    int place = SmoothSampleAt(y, height, targetHeight, smooth);
                    int row = place >> 8;
                    if (row != held)
                    {
                        if (row == held + 1)
                        {
                            Span<uint> reused = upper;
                            upper = lower;
                            lower = reused;
                        }
                        else
                        {
                            EnlargeRow(source.Slice(row * width, width), places.AsSpan(0, columns), upper);
                        }

                        EnlargeRow(source.Slice(Math.Min(row + 1, height - 1) * width, width), places.AsSpan(0, columns), lower);
                        held = row;
                    }

                    Span<uint> line = target.Slice((y - part.Top) * targetStride, columns);
                    uint weight = (uint)(place & 0xFF);
                    if (weight == 0)
                    {
                        upper.CopyTo(line);
                        continue;
                    }

                    Blend(upper, lower, weight, line);
                }
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(rows);
                ArrayPool<int>.Shared.Return(places);
            }
        }

        // The source pixel in the high bits and the weight of the next one in the low 8.
        private static int SmoothSampleAt(int target, int length, int targetLength, bool smooth)
        {
            return smooth ? (int)Math.Max((2L * target + 1) * length * 128 / targetLength - 128, 0) : SampleAt(target, targetLength, length) << 8;
        }

        private static void EnlargeRow(ReadOnlySpan<uint> source, ReadOnlySpan<int> places, Span<uint> target)
        {
            for (int i = 0; i < target.Length; i++)
            {
                int pixel = places[i] >> 8;
                uint weight = (uint)(places[i] & 0xFF);
                target[i] = weight == 0 ? source[pixel] : Blend(source[pixel], source[Math.Min(pixel + 1, source.Length - 1)], weight);
            }
        }

        private static void Blend(ReadOnlySpan<uint> first, ReadOnlySpan<uint> second, uint weight, Span<uint> target)
        {
            int i = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> even = Vector128.Create(0x00FF00FFu);
                for (; i <= target.Length - Vector128<uint>.Count; i += Vector128<uint>.Count)
                {
                    Vector128<uint> a = Vector128.Create(first.Slice(i, Vector128<uint>.Count));
                    Vector128<uint> b = Vector128.Create(second.Slice(i, Vector128<uint>.Count));
                    Vector128<uint> low = Vector128.ShiftRightLogical((a & even) * (256 - weight) + (b & even) * weight, 8) & even;
                    Vector128<uint> high = (Vector128.ShiftRightLogical(a, 8) & even) * (256 - weight) + (Vector128.ShiftRightLogical(b, 8) & even) * weight;
                    (low | Vector128.AndNot(high, even)).CopyTo(target.Slice(i, Vector128<uint>.Count));
                }
            }

            for (; i < target.Length; i++)
                target[i] = Blend(first[i], second[i], weight);
        }

        private static uint Blend(uint first, uint second, uint weight)
        {
            const uint Even = 0x00FF00FF;
            uint even = ((first & Even) * (256 - weight) + (second & Even) * weight) >> 8 & Even;
            uint odd = ((first >> 8 & Even) * (256 - weight) + (second >> 8 & Even) * weight) & ~Even;
            return even | odd;
        }

        internal static void Gather(ReadOnlySpan<uint> SourceLine, ReadOnlySpan<int> Map, Span<uint> Row)
        {
            for (int Column = 0; Column < Row.Length; Column++)
                Row[Column] = SourceLine[Map[Column]];
        }

        internal static void CopyAsOpaque(ReadOnlySpan<uint> Source, Span<uint> Row)
        {
            int Count = Row.Length;
            if (Source.Length < Count)
                throw new ArgumentException("The source row is shorter than the destination row.", nameof(Source));

            int Column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> Opaque = Vector128.Create(0xFF000000u);
                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                    (Vector128.Create(Source.Slice(Column)) | Opaque).CopyTo(Row.Slice(Column));
            }

            for (; Column < Count; Column++)
                Row[Column] = Source[Column] | 0xFF000000u;
        }

        internal static unsafe ReadOnlySpan<uint> RowAt(scoped in GdiPrimitive Blit, int Row)
            => new((void*)(Blit.Rows + (nint)((long)Row * Blit.RowPitch)), Blit.SourceWidth);

        // The caller returns the pixels as it does for any blit.
        internal static GdiPrimitive WithOwnPixels(in GdiPrimitive Blit)
        {
            int Width = Blit.SourceWidth;
            GdiPrimitive Copied = Blit;
            Copied.Rows = IntPtr.Zero;
            Copied.RowPitch = 0;
            Copied.RowsRedFirst = false;
            Copied.Pixels = Win32kHelper.RentGuiPixels(Width * Blit.SourceHeight, out Copied.PixelsPooled);
            for (int Row = 0; Row < Blit.SourceHeight; Row++)
            {
                ReadOnlySpan<uint> Line = RowAt(Blit, Row);
                Span<uint> Into = Copied.Pixels.AsSpan(Row * Width, Width);
                if (Blit.RowsRedFirst)
                    CopySwappingRedBlue(Line, Into);
                else
                    Line.CopyTo(Into);
            }

            return Copied;
        }

        internal static void CopySwappingRedBlue(ReadOnlySpan<uint> Source, Span<uint> Target)
        {
            int Index = 0;
            if (Vector256.IsHardwareAccelerated)
            {
                Vector256<uint> GreenAlpha = Vector256.Create(0xFF00FF00u);
                Vector256<uint> LowByte = Vector256.Create(0xFFu);
                for (; Index <= Source.Length - Vector256<uint>.Count; Index += Vector256<uint>.Count)
                {
                    Vector256<uint> Pixel = Vector256.Create(Source.Slice(Index));
                    Vector256<uint> Swapped = (Pixel & GreenAlpha) | Vector256.ShiftLeft(Pixel & LowByte, 16)
                        | (Vector256.ShiftRightLogical(Pixel, 16) & LowByte);
                    Swapped.CopyTo(Target.Slice(Index));
                }
            }

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> GreenAlpha = Vector128.Create(0xFF00FF00u);
                Vector128<uint> LowByte = Vector128.Create(0xFFu);
                for (; Index <= Source.Length - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                {
                    Vector128<uint> Pixel = Vector128.Create(Source.Slice(Index));
                    Vector128<uint> Swapped = (Pixel & GreenAlpha) | Vector128.ShiftLeft(Pixel & LowByte, 16)
                        | (Vector128.ShiftRightLogical(Pixel, 16) & LowByte);
                    Swapped.CopyTo(Target.Slice(Index));
                }
            }

            for (; Index < Source.Length; Index++)
            {
                uint Pixel = Source[Index];
                Target[Index] = (Pixel & 0xFF00FF00) | ((Pixel & 0xFF) << 16) | ((Pixel >> 16) & 0xFF);
            }
        }

        internal static void CopyAsOpaqueAbgr(ReadOnlySpan<uint> Source, Span<int> Row)
        {
            int Count = Row.Length;
            if (Source.Length < Count)
                throw new ArgumentException("The source row is shorter than the destination row.", nameof(Source));

            Span<uint> Target = MemoryMarshal.Cast<int, uint>(Row);
            int Column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> Green = Vector128.Create(0x0000FF00u);
                Vector128<uint> Low = Vector128.Create(0x000000FFu);
                Vector128<uint> Opaque = Vector128.Create(0xFF000000u);
                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                {
                    Vector128<uint> Pixels = Vector128.Create(Source.Slice(Column));
                    Vector128<uint> Swapped = (Pixels & Green) | ((Pixels >> 16) & Low) | ((Pixels & Low) << 16) | Opaque;
                    Swapped.CopyTo(Target.Slice(Column));
                }
            }

            for (; Column < Count; Column++)
            {
                uint Pixel = Source[Column];
                Target[Column] = (Pixel & 0x0000FF00u) | ((Pixel >> 16) & 0xFF) | ((Pixel & 0xFF) << 16) | 0xFF000000u;
            }
        }

        internal static void SelectZero(Span<uint> Pixels, uint Zero, uint Other)
        {
            int Index = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> Zeros = Vector128.Create(Zero);
                Vector128<uint> Others = Vector128.Create(Other);
                for (; Index <= Pixels.Length - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                {
                    Vector128<uint> Value = Vector128.Create(Pixels.Slice(Index));
                    Vector128.ConditionalSelect(Vector128.Equals(Value, Vector128<uint>.Zero), Zeros, Others).CopyTo(Pixels.Slice(Index));
                }
            }

            for (; Index < Pixels.Length; Index++)
                Pixels[Index] = Pixels[Index] == 0 ? Zero : Other;
        }

        internal static void SelectKey(Span<uint> Pixels, uint Key, uint Match)
        {
            int Index = 0;
            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> Keys = Vector128.Create(Key);
                Vector128<uint> Colour = Vector128.Create(0x00FFFFFFu);
                Vector128<uint> Matches = Vector128.Create(Match);
                for (; Index <= Pixels.Length - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                {
                    Vector128<uint> Value = Vector128.Create(Pixels.Slice(Index));
                    (Vector128.Equals(Value & Colour, Keys) & Matches).CopyTo(Pixels.Slice(Index));
                }
            }

            for (; Index < Pixels.Length; Index++)
                Pixels[Index] = (Pixels[Index] & 0x00FFFFFF) == Key ? Match : 0;
        }
    }

    internal static class DibRows
    {
        private const int PixelsSpannedBy16Bytes = (16 + 2) / 3;

        internal static uint ExpandMaskedChannel(uint Value, uint Mask)
        {
            if (Mask == 0)
                return 0;

            int Bits = BitOperations.PopCount(Mask);
            uint Channel = (Value & Mask) >> BitOperations.TrailingZeroCount(Mask);
            if (Bits >= 8)
                return Channel >> (Bits - 8);

            uint Result = 0;
            for (int Shift = 8 - Bits; Shift > -Bits; Shift -= Bits)
                Result |= Shift >= 0 ? Channel << Shift : Channel >> -Shift;

            return Result & 0xFF;
        }

        // Packed may be the tail of Target's own bytes.
        internal static void Widen24(ReadOnlySpan<byte> Packed, Span<uint> Target)
        {
            int Count = Target.Length;
            if (Packed.Length < (long)Count * 3)
                throw new ArgumentException("The packed row is shorter than its pixels.", nameof(Packed));

            int Column = 0;

            if (Ssse3.IsSupported)
            {
                Vector128<byte> Order = Vector128.Create((byte)0, 1, 2, 3, 3, 4, 5, 6, 6, 7, 8, 9, 9, 10, 11, 12);
                Vector128<uint> Colour = Vector128.Create(0x00FFFFFFu);
                for (; Column <= Count - PixelsSpannedBy16Bytes; Column += Vector128<uint>.Count)
                {
                    Vector128<byte> Bytes = Vector128.Create(Packed.Slice(Column * 3));
                    (Ssse3.Shuffle(Bytes, Order).AsUInt32() & Colour).CopyTo(Target.Slice(Column));
                }
            }

            for (; Column < Count - 1; Column++)
                Target[Column] = BinaryPrimitives.ReadUInt32LittleEndian(Packed.Slice(Column * 3, 4)) & 0x00FFFFFF;

            for (; Column < Count; Column++)
            {
                ReadOnlySpan<byte> Pixel = Packed.Slice(Column * 3, 3);
                Target[Column] = (uint)(Pixel[0] | (Pixel[1] << 8) | (Pixel[2] << 16));
            }
        }

        internal static void Narrow24(ReadOnlySpan<uint> Pixels, Span<byte> Packed)
        {
            int Count = Pixels.Length;
            if (Packed.Length < (long)Count * 3)
                throw new ArgumentException("The packed row is shorter than its pixels.", nameof(Packed));

            int Column = 0;

            if (Ssse3.IsSupported)
            {
                // Each store also writes four bytes that the next pixels overwrite.
                Vector128<byte> Order = Vector128.Create((byte)0, 1, 2, 4, 5, 6, 8, 9, 10, 12, 13, 14, 0x80, 0x80, 0x80, 0x80);
                for (; Column <= Count - PixelsSpannedBy16Bytes; Column += Vector128<uint>.Count)
                    Ssse3.Shuffle(Vector128.Create(Pixels.Slice(Column)).AsByte(), Order).CopyTo(Packed.Slice(Column * 3));
            }

            for (; Column < Count; Column++)
            {
                uint Pixel = Pixels[Column];
                Span<byte> Into = Packed.Slice(Column * 3, 3);
                Into[0] = (byte)Pixel;
                Into[1] = (byte)(Pixel >> 8);
                Into[2] = (byte)(Pixel >> 16);
            }
        }

        internal static void WidenMasked(ReadOnlySpan<byte> Line, int BytesPerPixel, Span<uint> Target, uint RedMask, uint GreenMask, uint BlueMask)
        {
            int Count = Target.Length;
            if (Line.Length < (long)Count * BytesPerPixel)
                throw new ArgumentException("The row is shorter than its pixels.", nameof(Line));

            int First = MaskedRows.Widen(Line, BytesPerPixel, Target, RedMask, GreenMask, BlueMask);
            if (First > 0)
            {
                for (int Column = First; Column < Count; Column++)
                {
                    uint Raw = BytesPerPixel == 4
                        ? BinaryPrimitives.ReadUInt32LittleEndian(Line.Slice(Column * 4, 4))
                        : BinaryPrimitives.ReadUInt16LittleEndian(Line.Slice(Column * 2, 2));
                    Target[Column] = (ExpandMaskedChannel(Raw, RedMask) << 16) | (ExpandMaskedChannel(Raw, GreenMask) << 8)
                        | ExpandMaskedChannel(Raw, BlueMask);
                }

                return;
            }

            Span<byte> Tables = stackalloc byte[3 * ChannelTableSize];
            Span<byte> Red = Tables.Slice(0, ChannelTableSize);
            Span<byte> Green = Tables.Slice(ChannelTableSize, ChannelTableSize);
            Span<byte> Blue = Tables.Slice(2 * ChannelTableSize, ChannelTableSize);
            if (!TryBuildChannelTable(RedMask, Red, out int RedShift)
                || !TryBuildChannelTable(GreenMask, Green, out int GreenShift)
                || !TryBuildChannelTable(BlueMask, Blue, out int BlueShift))
            {
                for (int Column = 0; Column < Count; Column++)
                {
                    uint Raw = BytesPerPixel == 4
                        ? BinaryPrimitives.ReadUInt32LittleEndian(Line.Slice(Column * 4, 4))
                        : BinaryPrimitives.ReadUInt16LittleEndian(Line.Slice(Column * 2, 2));
                    Target[Column] = (ExpandMaskedChannel(Raw, RedMask) << 16) | (ExpandMaskedChannel(Raw, GreenMask) << 8)
                        | ExpandMaskedChannel(Raw, BlueMask);
                }

                return;
            }

            if (BytesPerPixel == 4)
            {
                for (int Column = 0; Column < Count; Column++)
                {
                    uint Raw = BinaryPrimitives.ReadUInt32LittleEndian(Line.Slice(Column * 4, 4));
                    Target[Column] = ((uint)Red[(int)((Raw & RedMask) >> RedShift)] << 16)
                        | ((uint)Green[(int)((Raw & GreenMask) >> GreenShift)] << 8)
                        | Blue[(int)((Raw & BlueMask) >> BlueShift)];
                }

                return;
            }

            for (int Column = 0; Column < Count; Column++)
            {
                uint Raw = BinaryPrimitives.ReadUInt16LittleEndian(Line.Slice(Column * 2, 2));
                Target[Column] = ((uint)Red[(int)((Raw & RedMask) >> RedShift)] << 16)
                    | ((uint)Green[(int)((Raw & GreenMask) >> GreenShift)] << 8)
                    | Blue[(int)((Raw & BlueMask) >> BlueShift)];
            }
        }

        internal static uint NarrowChannel(uint Channel, uint Mask)
        {
            int Bits = BitOperations.PopCount(Mask);
            return Mask == 0 ? 0 : (Bits > 8 ? Channel << (Bits - 8) : Channel >> (8 - Bits)) << BitOperations.TrailingZeroCount(Mask);
        }

        // NT: XEPALOBJ::ulGetNearestFromPalentry, the first of the entries at the smallest distance. To 256 colours NT goes through a
        // table of 5 bits a channel, which can pick another entry. That is not modelled.
        internal static int NearestColor(ReadOnlySpan<uint> Colors, uint Pixel)
        {
            int Best = 0;
            int BestDistance = int.MaxValue;
            for (int Index = 0; Index < Colors.Length && BestDistance != 0; Index++)
            {
                uint Color = Colors[Index];
                int Red = (int)((Color >> 16) & 0xFF) - (int)((Pixel >> 16) & 0xFF);
                int Green = (int)((Color >> 8) & 0xFF) - (int)((Pixel >> 8) & 0xFF);
                int Blue = (int)(Color & 0xFF) - (int)(Pixel & 0xFF);
                int Distance = Red * Red + Green * Green + Blue * Blue;
                if (Distance < BestDistance)
                {
                    BestDistance = Distance;
                    Best = Index;
                }
            }

            return Best;
        }

        internal static void WidenStored(ReadOnlySpan<byte> Line, int BytesPerPixel, Span<uint> Target)
        {
            if (BytesPerPixel == 4)
            {
                Line.CopyTo(MemoryMarshal.AsBytes(Target));
                return;
            }

            for (int Column = 0; Column < Target.Length; Column++)
                Target[Column] = BinaryPrimitives.ReadUInt16LittleEndian(Line.Slice(Column * 2, 2));
        }

        internal static void PackStored(ReadOnlySpan<uint> Values, int FirstBit, int Bpp, Span<byte> Line)
        {
            for (int Column = 0; Column < Values.Length; Column++)
            {
                uint Value = Values[Column];
                switch (Bpp)
                {
                    case 8:
                        Line[Column] = (byte)Value;
                        break;
                    case 16:
                        BinaryPrimitives.WriteUInt16LittleEndian(Line.Slice(Column * 2, 2), (ushort)Value);
                        break;
                    case 32:
                        BinaryPrimitives.WriteUInt32LittleEndian(Line.Slice(Column * 4, 4), Value);
                        break;
                    default:
                        int Bit = FirstBit + Column * Bpp;
                        int Shift = 8 - Bpp - (Bit & 7);
                        uint Mask = (1u << Bpp) - 1;
                        ref byte At = ref Line[Bit >> 3];
                        At = (byte)((At & ~(Mask << Shift)) | ((Value & Mask) << Shift));
                        break;
                }
            }
        }

        private const int ChannelTableSize = 256;

        private static bool TryBuildChannelTable(uint Mask, Span<byte> Table, out int Shift)
        {
            Shift = 0;
            if (Mask == 0)
            {
                Table.Clear();
                return true;
            }

            Shift = BitOperations.TrailingZeroCount(Mask);
            uint Largest = Mask >> Shift;
            if (Largest >= ChannelTableSize || (Largest & (Largest + 1)) != 0)
                return false;

            for (uint Channel = 0; Channel <= Largest; Channel++)
                Table[(int)Channel] = (byte)ExpandMaskedChannel(Channel << Shift, Mask);

            return true;
        }

        internal static void WidenIndexed(ReadOnlySpan<byte> Line, int FirstBit, int Bpp, Span<uint> Target, ReadOnlySpan<uint> Colors)
        {
            int Count = Target.Length;
            if (Colors.Length < 1 << Bpp || Line.Length < (FirstBit + (long)Count * Bpp + 7) >> 3)
                throw new ArgumentException("The row or its colour table is too short.", nameof(Line));

            if (Bpp == 8)
            {
                ReadOnlySpan<byte> Source = Line.Slice(FirstBit >> 3, Count);
                for (int Column = 0; Column < Count; Column++)
                    Target[Column] = Colors[Source[Column]];

                return;
            }

            if (Bpp == 1)
            {
                WidenBits(Line, FirstBit, Target, Colors[0], Colors[1]);
                return;
            }

            int IndexMask = (1 << Bpp) - 1;
            for (int Column = 0; Column < Count; Column++)
            {
                int Bit = FirstBit + Column * Bpp;
                int Index = (Line[Bit >> 3] >> (8 - Bpp - (Bit & 7))) & IndexMask;
                Target[Column] = Colors[Index];
            }
        }

        private static void WidenBits(ReadOnlySpan<byte> Line, int FirstBit, Span<uint> Target, uint Clear, uint Set)
        {
            int Count = Target.Length;
            int Bit = FirstBit;
            int Column = 0;
            for (; Column < Count && (Bit & 7) != 0; Column++, Bit++)
                Target[Column] = (Line[Bit >> 3] & (0x80 >> (Bit & 7))) != 0 ? Set : Clear;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> High = Vector128.Create(0x80u, 0x40u, 0x20u, 0x10u);
                Vector128<uint> Low = Vector128.Create(0x08u, 0x04u, 0x02u, 0x01u);
                Vector128<uint> Sets = Vector128.Create(Set);
                Vector128<uint> Clears = Vector128.Create(Clear);
                for (; Column <= Count - 8; Column += 8, Bit += 8)
                {
                    Vector128<uint> Value = Vector128.Create((uint)Line[Bit >> 3]);
                    Vector128.ConditionalSelect(Vector128.Equals(Value & High, High), Sets, Clears).CopyTo(Target.Slice(Column));
                    Vector128.ConditionalSelect(Vector128.Equals(Value & Low, Low), Sets, Clears).CopyTo(Target.Slice(Column + 4));
                }
            }

            for (; Column < Count; Column++, Bit++)
                Target[Column] = (Line[Bit >> 3] & (0x80 >> (Bit & 7))) != 0 ? Set : Clear;
        }
    }

    internal static class MaskedRows
    {
        private readonly struct Channel
        {
            public readonly uint Field;
            public readonly int Shift;
            public readonly ushort Factor;
            public readonly int Drop;

            public Channel(uint Field, int Shift, ushort Factor, int Drop)
            {
                this.Field = Field;
                this.Shift = Shift;
                this.Factor = Factor;
                this.Drop = Drop;
            }
        }

        private static bool TryPlan(uint Mask, int PixelBits, out Channel Plan)
        {
            Plan = default;
            if (Mask == 0)
                return true;

            int Shift = BitOperations.TrailingZeroCount(Mask);
            uint Largest = Mask >> Shift;
            if ((Largest & unchecked(Largest + 1)) != 0)
                return false;

            int Bits = BitOperations.PopCount(Largest);
            if (Bits > 8)
            {
                Shift += Bits - 8;
                if (Shift < PixelBits)
                    Plan = new Channel(PixelBits == 16 ? Mask & 0xFFFF : Mask, Shift, 1, 0);

                return true;
            }

            if (Shift >= PixelBits)
                return true;

            int Copies = (8 + Bits - 1) / Bits;
            uint Factor = 0;
            for (int Copy = 0; Copy < Copies; Copy++)
                Factor |= 1u << (Copy * Bits);

            Plan = new Channel(PixelBits == 16 ? Mask & 0xFFFF : Mask, Shift, (ushort)Factor, Copies * Bits - 8);
            return true;
        }

        // Count is below the lane width, where the SSE2 shift by Held and >>> agree.
        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<ushort> Right(Vector128<ushort> Value, int Count, Vector128<ushort> Held)
            => Sse2.IsSupported ? Sse2.ShiftRightLogical(Value, Held) : Value >>> Count;

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static Vector128<uint> Right(Vector128<uint> Value, int Count, Vector128<uint> Held)
            => Sse2.IsSupported ? Sse2.ShiftRightLogical(Value, Held) : Value >>> Count;

        private static bool IsWholeByte(uint Mask) => Mask == 0 || Mask == 0xFF || Mask == 0xFF00 || Mask == 0xFF0000 || Mask == 0xFF000000;

        // pshufb writes zero for an index with bit 7 set.
        private static uint ByteOf(uint Mask) => Mask == 0 ? 0x80u : (uint)BitOperations.TrailingZeroCount(Mask) >> 3;

        private static int Reorder(ReadOnlySpan<byte> Line, Span<uint> Target, Vector128<byte> Order)
        {
            int Index = 0;
            for (; Index <= Target.Length - 4; Index += 4)
                Ssse3.Shuffle(Vector128.Create(Line.Slice(Index * 4)), Order).AsUInt32().CopyTo(Target.Slice(Index));

            return Index;
        }

        internal static int Widen(ReadOnlySpan<byte> Line, int BytesPerPixel, Span<uint> Target, uint RedMask, uint GreenMask, uint BlueMask)
        {
            int Count = Target.Length;
            if (!Vector128.IsHardwareAccelerated || !BitConverter.IsLittleEndian || (BytesPerPixel != 2 && BytesPerPixel != 4)
                || Line.Length < (long)Count * BytesPerPixel)
                return 0;

            int PixelBits = BytesPerPixel * 8;
            if (!TryPlan(RedMask, PixelBits, out Channel Red) || !TryPlan(GreenMask, PixelBits, out Channel Green)
                || !TryPlan(BlueMask, PixelBits, out Channel Blue))
                return 0;

            Vector128<ushort> RedFactor = Vector128.Create(Red.Factor);
            Vector128<ushort> GreenFactor = Vector128.Create(Green.Factor);
            Vector128<ushort> BlueFactor = Vector128.Create(Blue.Factor);

            Vector128<ushort> RedShift = Vector128.CreateScalar((ulong)Red.Shift).AsUInt16();
            Vector128<ushort> GreenShift = Vector128.CreateScalar((ulong)Green.Shift).AsUInt16();
            Vector128<ushort> BlueShift = Vector128.CreateScalar((ulong)Blue.Shift).AsUInt16();
            Vector128<ushort> RedDrop = Vector128.CreateScalar((ulong)Red.Drop).AsUInt16();
            Vector128<ushort> GreenDrop = Vector128.CreateScalar((ulong)Green.Drop).AsUInt16();
            Vector128<ushort> BlueDrop = Vector128.CreateScalar((ulong)Blue.Drop).AsUInt16();
            int Index = 0;

            if (BytesPerPixel == 2)
            {
                Vector128<ushort> RedField = Vector128.Create((ushort)Red.Field);
                Vector128<ushort> GreenField = Vector128.Create((ushort)Green.Field);
                Vector128<ushort> BlueField = Vector128.Create((ushort)Blue.Field);
                for (; Index <= Count - 8; Index += 8)
                {
                    Vector128<ushort> Raw = Vector128.Create(Line.Slice(Index * 2)).AsUInt16();
                    Vector128<ushort> R = Right(Right(Raw & RedField, Red.Shift, RedShift) * RedFactor, Red.Drop, RedDrop);
                    Vector128<ushort> G = Right(Right(Raw & GreenField, Green.Shift, GreenShift) * GreenFactor, Green.Drop, GreenDrop);
                    Vector128<ushort> B = Right(Right(Raw & BlueField, Blue.Shift, BlueShift) * BlueFactor, Blue.Drop, BlueDrop);
                    Vector128<ushort> Pair = B | (G << 8);
                    (Vector128.WidenLower(Pair) | (Vector128.WidenLower(R) << 16)).CopyTo(Target.Slice(Index));
                    (Vector128.WidenUpper(Pair) | (Vector128.WidenUpper(R) << 16)).CopyTo(Target.Slice(Index + 4));
                }

                return Index;
            }

            if (Ssse3.IsSupported && IsWholeByte(RedMask) && IsWholeByte(GreenMask) && IsWholeByte(BlueMask))
            {
                uint Pick = ByteOf(BlueMask) | ByteOf(GreenMask) << 8 | ByteOf(RedMask) << 16 | 0x80000000;
                Vector128<byte> Order = (Vector128.Create(Pick) + Vector128.Create(0u, 0x00040404, 0x00080808, 0x000C0C0C)).AsByte();
                return Reorder(Line, Target, Order);
            }

            Vector128<uint> RedWide = Vector128.Create(Red.Field);
            Vector128<uint> GreenWide = Vector128.Create(Green.Field);
            Vector128<uint> BlueWide = Vector128.Create(Blue.Field);
            for (; Index <= Count - 4; Index += 4)
            {
                Vector128<uint> Raw = Vector128.Create(Line.Slice(Index * 4)).AsUInt32();
                Vector128<uint> R = Right(Right(Raw & RedWide, Red.Shift, RedShift.AsUInt32()).AsUInt16() * RedFactor, Red.Drop, RedDrop).AsUInt32();
                Vector128<uint> G = Right(Right(Raw & GreenWide, Green.Shift, GreenShift.AsUInt32()).AsUInt16() * GreenFactor, Green.Drop, GreenDrop).AsUInt32();
                Vector128<uint> B = Right(Right(Raw & BlueWide, Blue.Shift, BlueShift.AsUInt32()).AsUInt16() * BlueFactor, Blue.Drop, BlueDrop).AsUInt32();
                (B | (G << 8) | (R << 16)).CopyTo(Target.Slice(Index));
            }

            return Index;
        }
    }

    internal static class ShapeRows
    {
        private const uint Opaque = 0xFF000000;

        internal static void ApplyMaskedRop(uint Foreground, uint Background, uint Pattern, ReadOnlySpan<uint> Mask,
            ReadOnlySpan<uint> Destination, Span<uint> Row)
        {
            int Count = Row.Length;
            if (Mask.Length < Count || Destination.Length < Count)
                throw new ArgumentException("The mask or the destination is shorter than the row.");

            uint SetNeither = BlitRows.RopTerm(Foreground, Pattern, 0);
            uint SetDestination = BlitRows.RopTerm(Foreground, Pattern, 1);
            uint SetSource = BlitRows.RopTerm(Foreground, Pattern, 2);
            uint SetBoth = BlitRows.RopTerm(Foreground, Pattern, 3);
            uint ClearNeither = BlitRows.RopTerm(Background, Pattern, 0);
            uint ClearDestination = BlitRows.RopTerm(Background, Pattern, 1);
            uint ClearSource = BlitRows.RopTerm(Background, Pattern, 2);
            uint ClearBoth = BlitRows.RopTerm(Background, Pattern, 3);

            int Column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> SetNeitherWide = Vector128.Create(SetNeither);
                Vector128<uint> SetDestinationWide = Vector128.Create(SetDestination);
                Vector128<uint> SetSourceWide = Vector128.Create(SetSource);
                Vector128<uint> SetBothWide = Vector128.Create(SetBoth);
                Vector128<uint> ClearNeitherWide = Vector128.Create(ClearNeither);
                Vector128<uint> ClearDestinationWide = Vector128.Create(ClearDestination);
                Vector128<uint> ClearSourceWide = Vector128.Create(ClearSource);
                Vector128<uint> ClearBothWide = Vector128.Create(ClearBoth);

                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                {
                    Span<uint> Pixels = Row.Slice(Column, Vector128<uint>.Count);
                    Vector128<uint> Unset = Vector128.Equals(Vector128.Create(Mask.Slice(Column, Vector128<uint>.Count)), Vector128<uint>.Zero);
                    Vector128<uint> Neither = Vector128.ConditionalSelect(Unset, ClearNeitherWide, SetNeitherWide);
                    Vector128<uint> DestinationOnly = Vector128.ConditionalSelect(Unset, ClearDestinationWide, SetDestinationWide);
                    Vector128<uint> SourceOnly = Vector128.ConditionalSelect(Unset, ClearSourceWide, SetSourceWide);
                    Vector128<uint> Both = Vector128.ConditionalSelect(Unset, ClearBothWide, SetBothWide);

                    Vector128<uint> SourcePixels = Vector128.Create<uint>(Pixels);
                    Vector128<uint> DestinationPixels = Vector128.Create(Destination.Slice(Column, Vector128<uint>.Count));
                    Vector128<uint> WithoutSource = Vector128.ConditionalSelect(DestinationPixels, DestinationOnly, Neither);
                    Vector128<uint> WithSource = Vector128.ConditionalSelect(DestinationPixels, Both, SourceOnly);
                    Vector128.ConditionalSelect(SourcePixels, WithSource, WithoutSource).CopyTo(Pixels);
                }
            }

            for (; Column < Count; Column++)
            {
                bool Set = Mask[Column] != 0;
                uint SourcePixel = Row[Column];
                uint DestinationPixel = Destination[Column];
                uint WithoutSource = (DestinationPixel & (Set ? SetDestination : ClearDestination)) | (~DestinationPixel & (Set ? SetNeither : ClearNeither));
                uint WithSource = (DestinationPixel & (Set ? SetBoth : ClearBoth)) | (~DestinationPixel & (Set ? SetSource : ClearSource));
                Row[Column] = (SourcePixel & WithSource) | (~SourcePixel & WithoutSource);
            }
        }

        // A pixel whose rop keeps the destination becomes transparent, and every other pixel opaque.
        internal static void ApplyMaskedRopOverBlack(uint Foreground, uint Background, uint Pattern, ReadOnlySpan<uint> Mask, Span<uint> Row)
        {
            int Count = Row.Length;
            if (Mask.Length < Count)
                throw new ArgumentException("The mask is shorter than the row.", nameof(Mask));

            uint SetNeither = BlitRows.RopTerm(Foreground, Pattern, 0);
            uint SetSource = BlitRows.RopTerm(Foreground, Pattern, 2);
            uint SetAlpha = Foreground == NtGdiMaskBlt.DestinationOnly ? 0 : Opaque;
            uint ClearNeither = BlitRows.RopTerm(Background, Pattern, 0);
            uint ClearSource = BlitRows.RopTerm(Background, Pattern, 2);
            uint ClearAlpha = Background == NtGdiMaskBlt.DestinationOnly ? 0 : Opaque;

            int Column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> SetNeitherWide = Vector128.Create(SetNeither);
                Vector128<uint> SetSourceWide = Vector128.Create(SetSource);
                Vector128<uint> SetAlphaWide = Vector128.Create(SetAlpha);
                Vector128<uint> ClearNeitherWide = Vector128.Create(ClearNeither);
                Vector128<uint> ClearSourceWide = Vector128.Create(ClearSource);
                Vector128<uint> ClearAlphaWide = Vector128.Create(ClearAlpha);

                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                {
                    Span<uint> Pixels = Row.Slice(Column, Vector128<uint>.Count);
                    Vector128<uint> Unset = Vector128.Equals(Vector128.Create(Mask.Slice(Column, Vector128<uint>.Count)), Vector128<uint>.Zero);
                    Vector128<uint> Neither = Vector128.ConditionalSelect(Unset, ClearNeitherWide, SetNeitherWide);
                    Vector128<uint> SourceOnly = Vector128.ConditionalSelect(Unset, ClearSourceWide, SetSourceWide);
                    Vector128<uint> Alpha = Vector128.ConditionalSelect(Unset, ClearAlphaWide, SetAlphaWide);

                    Vector128<uint> SourcePixels = Vector128.Create<uint>(Pixels);
                    (Vector128.ConditionalSelect(SourcePixels, SourceOnly, Neither) | Alpha).CopyTo(Pixels);
                }
            }

            for (; Column < Count; Column++)
            {
                bool Set = Mask[Column] != 0;
                uint SourcePixel = Row[Column];
                uint Colour = (SourcePixel & (Set ? SetSource : ClearSource)) | (~SourcePixel & (Set ? SetNeither : ClearNeither));
                Row[Column] = Colour | (Set ? SetAlpha : ClearAlpha);
            }
        }

        internal static void Premultiply(Span<uint> Pixels)
        {
            int Count = Pixels.Length;
            int Index = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> RedBlue = Vector128.Create(0x00FF00FFu);
                Vector128<uint> Channel = Vector128.Create(0xFFu);
                Vector128<uint> AlphaOnly = Vector128.Create(Opaque);
                Vector128<ushort> One = Vector128<ushort>.One;

                for (; Index <= Count - Vector128<uint>.Count; Index += Vector128<uint>.Count)
                {
                    Span<uint> Four = Pixels.Slice(Index, Vector128<uint>.Count);
                    Vector128<uint> Pixel = Vector128.Create<uint>(Four);
                    Vector128<uint> Alpha = Pixel >> 24;
                    Vector128<ushort> Scale = (Alpha | (Alpha << 16)).AsUInt16();

                    // P / 255 is (P + 1 + (P >> 8)) >> 8 for a product P of two bytes.
                    Vector128<ushort> Outer = (Pixel & RedBlue).AsUInt16() * Scale;
                    Outer = (Outer + One + (Outer >> 8)) >> 8;
                    Vector128<ushort> Green = ((Pixel >> 8) & Channel).AsUInt16() * Scale;
                    Green = (Green + One + (Green >> 8)) >> 8;
                    ((Pixel & AlphaOnly) | Outer.AsUInt32() | (Green.AsUInt32() << 8)).CopyTo(Four);
                }
            }

            for (; Index < Count; Index++)
            {
                uint Pixel = Pixels[Index];
                uint A = Pixel >> 24;
                uint R = ((Pixel >> 16) & 0xFF) * A / 255;
                uint G = ((Pixel >> 8) & 0xFF) * A / 255;
                uint B = (Pixel & 0xFF) * A / 255;
                Pixels[Index] = (A << 24) | (R << 16) | (G << 8) | B;
            }
        }

        internal static void Swap(Span<uint> Upper, Span<uint> Lower)
        {
            int Count = Upper.Length;
            if (Lower.Length != Count)
                throw new ArgumentException("The rows differ in length.", nameof(Lower));

            int Column = 0;

            if (Vector128.IsHardwareAccelerated)
            {
                for (; Column <= Count - Vector128<uint>.Count; Column += Vector128<uint>.Count)
                {
                    Span<uint> First = Upper.Slice(Column, Vector128<uint>.Count);
                    Span<uint> Second = Lower.Slice(Column, Vector128<uint>.Count);
                    Vector128<uint> Held = Vector128.Create<uint>(First);
                    Vector128.Create<uint>(Second).CopyTo(First);
                    Held.CopyTo(Second);
                }
            }

            for (; Column < Count; Column++)
                (Upper[Column], Lower[Column]) = (Lower[Column], Upper[Column]);
        }

        internal static void PackMono(ReadOnlySpan<uint> Source, int BitOffset, Span<byte> Line)
        {
            int Count = Source.Length;
            if ((uint)BitOffset > 7 || (Count != 0 && Line.Length < (BitOffset + (long)Count + 7) >> 3))
                throw new ArgumentException("The packed row is shorter than its pixels.", nameof(Line));

            int Column = 0;
            int Bit = BitOffset;

            for (; Column < Count && (Bit & 7) != 0; Column++, Bit++)
                PackMonoBit(Source[Column], ref Line[Bit >> 3], Bit & 7);

            if (Vector128.IsHardwareAccelerated)
            {
                Vector128<uint> Channel = Vector128.Create(0xFFu);
                Vector128<int> Threshold = Vector128.Create(Win32kHelper.MonoThreshold);

                for (; Column <= Count - 8; Column += 8, Bit += 8)
                {
                    Vector128<uint> Left = Vector128.Create(Source.Slice(Column, 4));
                    Vector128<uint> Right = Vector128.Create(Source.Slice(Column + 4, 4));
                    Vector128<uint> LeftSum = (Left & Channel) + ((Left >> 8) & Channel) + ((Left >> 16) & Channel);
                    Vector128<uint> RightSum = (Right & Channel) + ((Right >> 8) & Channel) + ((Right >> 16) & Channel);

                    // The compare puts the leftmost pixel in the lowest bit, and the row wants it in the highest.
                    uint High = Vector128.GreaterThan(LeftSum.AsInt32(), Threshold).ExtractMostSignificantBits();
                    uint Low = Vector128.GreaterThan(RightSum.AsInt32(), Threshold).ExtractMostSignificantBits();
                    Line[Bit >> 3] = (byte)((ReversedNibbles[(int)High] << 4) | ReversedNibbles[(int)Low]);
                }
            }

            for (; Column < Count; Column++, Bit++)
                PackMonoBit(Source[Column], ref Line[Bit >> 3], Bit & 7);
        }

        private static ReadOnlySpan<byte> ReversedNibbles => [0, 8, 4, 12, 2, 10, 6, 14, 1, 9, 5, 13, 3, 11, 7, 15];

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static void PackMonoBit(uint Pixel, ref byte Into, int Bit)
        {
            uint Sum = (Pixel & 0xFF) + ((Pixel >> 8) & 0xFF) + ((Pixel >> 16) & 0xFF);
            byte Mask = (byte)(0x80 >> Bit);
            if (Sum > Win32kHelper.MonoThreshold)
                Into |= Mask;
            else
                Into &= (byte)~Mask;
        }
    }
}
