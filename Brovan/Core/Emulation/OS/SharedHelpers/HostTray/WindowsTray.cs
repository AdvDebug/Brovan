using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Threading;

namespace Brovan.Core.Emulation.OS.SharedHelpers
{
    internal sealed unsafe class WindowsTray : IHostTray
    {
        private const string ClassName = "BrovanTray";
        private const string ShellClassName = "Shell_TrayWnd";
        private const uint CallbackMessage = 0x8001;

        private const uint NimAdd = 0;
        private const uint NimModify = 1;
        private const uint NimDelete = 2;
        private const uint NimSetFocus = 3;
        private const uint NimSetVersion = 4;
        private const uint NifMessage = 0x01;
        private const uint NifIcon = 0x02;
        private const uint NifTip = 0x04;
        private const uint NifState = 0x08;
        private const uint NifInfo = 0x10;
        private const uint NifShowTip = 0x80;
        private const uint NisHidden = 0x1;
        private const uint NotifyIconVersion = 4;

        private const uint IconResourceVersion = 0x00030000;
        private const int BitmapHeaderSize = 40;
        private const uint QsAllInput = 0x4FF;
        private const uint MwmoInputAvailable = 0x4;
        private const uint PmRemove = 1;

        private static readonly WindowProcedure Procedure = WindowProc;
        private static uint _shellRestarted;
        private readonly IntPtr Window;

        internal WindowsTray()
        {
            // Points come in physical pixels, as the pointer position of the guest does.
            HostDisplayMetrics.EnterWindowDpiContext(DpiAwareness.PerMonitor);
            _shellRestarted = RegisterWindowMessageW("TaskbarCreated");
            IntPtr Instance = GetModuleHandleW(null);
            fixed (char* Name = ClassName)
            {
                WindowClass Class = new WindowClass { Size = (uint)sizeof(WindowClass), Procedure = Marshal.GetFunctionPointerForDelegate(Procedure), Instance = Instance, Name = (IntPtr)Name };
                RegisterClassExW(&Class);

                // A broadcast such as TaskbarCreated does not reach a message-only window.
                Window = CreateWindowExW(0, ClassName, string.Empty, 0, 0, 0, 0, 0, IntPtr.Zero, IntPtr.Zero, Instance, IntPtr.Zero);
            }

            if (Window == IntPtr.Zero)
                throw new InvalidOperationException($"its window cannot be made, error {Marshal.GetLastPInvokeError()}.");
        }

        internal static bool TryGetArea(out int Left, out int Top, out int Right, out int Bottom)
        {
            (Left, Top, Right, Bottom) = (0, 0, 0, 0);
            IntPtr Shell = FindWindowW(ShellClassName, null);
            if (Shell == IntPtr.Zero)
                return false;

            int* Rect = stackalloc int[4];
            IntPtr Previous = HostDisplayMetrics.EnterWindowDpiContext(DpiAwareness.PerMonitor);
            bool Found = GetWindowRect(Shell, Rect);
            HostDisplayMetrics.LeaveWindowDpiContext(Previous);
            (Left, Top, Right, Bottom) = (Rect[0], Rect[1], Rect[2], Rect[3]);
            return Found;
        }

        public bool TryShow(uint IconId, HostTrayIcon Icon, bool Known)
        {
            bool Changed = Show(NimModify, IconId, Icon);
            if (Known && Changed)
                return true;

            if (!Changed && !Show(NimAdd, IconId, Icon))
                return false;

            NotifyIconData Data = NewData(IconId);
            Data.VersionOrTimeout = NotifyIconVersion;
            return Shell_NotifyIconW(NimSetVersion, &Data);
        }

        public void Remove(uint IconId)
        {
            NotifyIconData Data = NewData(IconId);
            Shell_NotifyIconW(NimDelete, &Data);
        }

        public void Focus(uint IconId)
        {
            NotifyIconData Data = NewData(IconId);
            Shell_NotifyIconW(NimSetFocus, &Data);
        }

        public void ShowBalloon(uint IconId, HostTrayBalloon Balloon)
        {
            NotifyIconData Data = NewData(IconId);
            Data.Flags = NifInfo;
            Data.InfoFlags = Balloon.Flags;
            Copy(Balloon.Text, Data.Info, 256);
            Copy(Balloon.Title, Data.InfoTitle, 64);
            Shell_NotifyIconW(NimModify, &Data);
        }

        public void Wait(AutoResetEvent Work, int Milliseconds)
        {
            IntPtr Handle = Work.SafeWaitHandle.DangerousGetHandle();
            MsgWaitForMultipleObjectsEx(1, &Handle, unchecked((uint)Milliseconds), QsAllInput, MwmoInputAvailable);
            byte* Message = stackalloc byte[48];
            while (PeekMessageW(Message, IntPtr.Zero, 0, 0, PmRemove))
                DispatchMessageW(Message);
        }

        private bool Show(uint Operation, uint IconId, HostTrayIcon Icon)
        {
            IntPtr Image = CreateIcon(Icon);
            NotifyIconData Data = NewData(IconId);
            Data.Flags = NifMessage | NifIcon | NifTip | NifState | (Icon.ShowsTip ? NifShowTip : 0);
            Data.Callback = CallbackMessage;
            Data.Icon = Image;
            Data.State = Icon.Hidden ? NisHidden : 0;
            Data.StateMask = NisHidden;
            Copy(Icon.Tip, Data.Tip, 128);
            bool Taken = Shell_NotifyIconW(Operation, &Data);
            if (Image != IntPtr.Zero)
                DestroyIcon(Image);
            return Taken;
        }

        private NotifyIconData NewData(uint IconId) => new NotifyIconData { Size = (uint)sizeof(NotifyIconData), Window = Window, Id = IconId };

        private static void Copy(string Text, char* Target, int Capacity)
        {
            int Length = Math.Min(Text.Length, Capacity - 1);
            Text.AsSpan(0, Length).CopyTo(new Span<char>(Target, Capacity));
            Target[Length] = '\0';
        }

        // The resource form of an icon: a bitmap header with twice the height, the rows from the bottom, then an empty mask.
        private static IntPtr CreateIcon(HostTrayIcon Icon)
        {
            if (Icon.Pixels == null)
                return IntPtr.Zero;

            int MaskBytes = (Icon.Width + 31) / 32 * 4 * Icon.Height;
            byte[] Resource = new byte[BitmapHeaderSize + Icon.Width * Icon.Height * 4 + MaskBytes];
            Span<byte> Header = Resource;
            BinaryPrimitives.WriteInt32LittleEndian(Header, BitmapHeaderSize);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x04), Icon.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x08), Icon.Height * 2);
            BinaryPrimitives.WriteInt16LittleEndian(Header.Slice(0x0C), 1);
            BinaryPrimitives.WriteInt16LittleEndian(Header.Slice(0x0E), 32);
            Span<uint> Rows = MemoryMarshal.Cast<byte, uint>(Header.Slice(BitmapHeaderSize, Icon.Width * Icon.Height * 4));
            for (int Row = 0; Row < Icon.Height; Row++)
                Icon.Pixels.AsSpan(Row * Icon.Width, Icon.Width).CopyTo(Rows.Slice((Icon.Height - 1 - Row) * Icon.Width));

            fixed (byte* Bits = Resource)
                return CreateIconFromResourceEx(Bits, (uint)Resource.Length, true, IconResourceVersion, Icon.Width, Icon.Height, 0);
        }

        private static IntPtr WindowProc(IntPtr Window, uint Message, IntPtr WParam, IntPtr LParam)
        {
            if (Message == CallbackMessage)
            {
                uint Point = unchecked((uint)WParam);
                uint What = unchecked((uint)LParam);
                HostEventQueue.EnqueueTray(new HostTrayEvent(What >> 16, What & 0xFFFF, (short)Point, (short)(Point >> 16), Environment.TickCount64));
                return IntPtr.Zero;
            }

            if (Message == _shellRestarted && Message != 0)
                HostTray.HostRestarted();

            return DefWindowProcW(Window, Message, WParam, LParam);
        }

        private delegate IntPtr WindowProcedure(IntPtr Window, uint Message, IntPtr WParam, IntPtr LParam);

        [StructLayout(LayoutKind.Sequential)]
        private struct WindowClass
        {
            public uint Size;
            public uint Style;
            public IntPtr Procedure;
            public int ClassExtra;
            public int WindowExtra;
            public IntPtr Instance;
            public IntPtr Icon;
            public IntPtr Cursor;
            public IntPtr Background;
            public IntPtr MenuName;
            public IntPtr Name;
            public IntPtr SmallIcon;
        }

        // NOTIFYICONDATAW
        [StructLayout(LayoutKind.Sequential)]
        private struct NotifyIconData
        {
            public uint Size;
            public IntPtr Window;
            public uint Id;
            public uint Flags;
            public uint Callback;
            public IntPtr Icon;
            public fixed char Tip[128];
            public uint State;
            public uint StateMask;
            public fixed char Info[256];
            public uint VersionOrTimeout;
            public fixed char InfoTitle[64];
            public uint InfoFlags;
            public Guid Item;
            public IntPtr BalloonIcon;
        }

        [DllImport("shell32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool Shell_NotifyIconW(uint Message, NotifyIconData* Data);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr FindWindowW(string ClassName, string Title);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool GetWindowRect(IntPtr Window, int* Rect);

        [DllImport("user32.dll", CharSet = CharSet.Unicode)]
        private static extern uint RegisterWindowMessageW(string Name);

        [DllImport("user32.dll", SetLastError = true)]
        private static extern ushort RegisterClassExW(WindowClass* Class);

        [DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern IntPtr CreateWindowExW(uint ExStyle, string ClassName, string Title, uint Style, int X, int Y, int Width, int Height, IntPtr Parent, IntPtr Menu,
            IntPtr Instance, IntPtr Parameter);

        [DllImport("user32.dll")]
        private static extern IntPtr DefWindowProcW(IntPtr Window, uint Message, IntPtr WParam, IntPtr LParam);

        [DllImport("user32.dll")]
        private static extern uint MsgWaitForMultipleObjectsEx(uint Count, IntPtr* Handles, uint Milliseconds, uint WakeMask, uint Flags);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool PeekMessageW(byte* Message, IntPtr Window, uint First, uint Last, uint Remove);

        [DllImport("user32.dll")]
        private static extern IntPtr DispatchMessageW(byte* Message);

        [DllImport("user32.dll")]
        private static extern IntPtr CreateIconFromResourceEx(byte* Bits, uint Size, [MarshalAs(UnmanagedType.Bool)] bool IsIcon, uint Version, int Width, int Height, uint Flags);

        [DllImport("user32.dll")]
        [return: MarshalAs(UnmanagedType.Bool)]
        private static extern bool DestroyIcon(IntPtr Icon);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
        private static extern IntPtr GetModuleHandleW(string Name);
    }
}
