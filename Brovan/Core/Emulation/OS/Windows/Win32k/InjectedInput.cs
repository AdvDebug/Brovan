using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal static partial class Win32kHelper
    {
        private const int PointerWarpMilliseconds = 250;
        private const int MaxPointerWarps = 64;

        private const uint MouseFlagMove = 0x0001;
        private const uint MouseFlagXDown = 0x0080;
        private const uint MouseFlagXUp = 0x0100;
        private const uint MouseFlagWheel = 0x0800;
        private const uint MouseFlagHWheel = 0x1000;
        private const uint MouseFlagMoveNoCoalesce = 0x2000;
        private const uint MouseFlagVirtualDesk = 0x4000;
        private const uint MouseFlagAbsolute = 0x8000;

        private const uint KeyFlagExtended = 0x0001;
        private const uint KeyFlagUp = 0x0002;
        private const uint KeyFlagUnicode = 0x0004;
        private const uint KeyFlagScanCode = 0x0008;

        private const byte VkF10 = 0x79;
        private const byte VkPacket = 0xE7;
        internal const byte RightShiftScanCode = 0x36;

        private const uint KeyStrokeAltDown = 0x20000000;
        private const uint KeyStrokeWasDown = 0x40000000;
        private const uint KeyStrokeUp = 0x80000000;

        private static readonly (uint Down, uint Up, uint DownMessage, uint UpMessage, byte Key)[] InjectedButtons =
        {
            (0x0002, 0x0004, WM_LBUTTONDOWN, WM_LBUTTONUP, VkLButton),
            (0x0008, 0x0010, WM_RBUTTONDOWN, WM_RBUTTONUP, VkRButton),
            (0x0020, 0x0040, WM_MBUTTONDOWN, WM_MBUTTONUP, VkMButton),
        };

        private readonly record struct PointerWarp(int X, int Y, long Tick, bool Injected);

        internal readonly record struct InjectedOrigin(uint Time, ulong ExtraInfo);

        // The caller drains host events once before the first input, so none falls between two of them.
        internal static void InjectMouse(BinaryEmulator Instance, int X, int Y, int Data, uint Flags, in InjectedOrigin Origin)
        {
            Win32kState State = GetState(Instance);
            NoteProvidedInput(Instance, State);
            SettleKeyState(State);
            if ((Flags & MouseFlagMove) != 0)
                MoveInjectedPointer(Instance, State, X, Y, Flags, Origin);

            foreach ((uint Down, uint Up, uint DownMessage, uint UpMessage, byte Key) in InjectedButtons)
            {
                if ((Flags & Down) != 0)
                    DeliverInjectedButton(Instance, State, DownMessage, Key, 0, true, Origin);
                if ((Flags & Up) != 0)
                    DeliverInjectedButton(Instance, State, UpMessage, Key, 0, false, Origin);
            }

            // The data belongs to one use. NT drops these flags when they name more than one (xxxMouseEventDirect).
            bool Wheel = (Flags & MouseFlagWheel) != 0;
            bool HWheel = (Flags & MouseFlagHWheel) != 0;
            uint XFlags = Flags & (MouseFlagXDown | MouseFlagXUp);
            if ((Wheel || HWheel) && XFlags != 0 || Wheel && HWheel)
                return;

            if (Wheel || HWheel)
            {
                ulong Delta = (ulong)(ushort)(short)Math.Clamp(Data, short.MinValue, short.MaxValue) << 16;
                DeliverInjected(Instance, State, Wheel ? WM_MOUSEWHEEL : WM_MOUSEHWHEEL, Delta | GetMouseKeys(Instance), 0, Origin);
                return;
            }

            if ((Data & ~3) != 0)
                return;

            for (int Button = 1; Button <= 2; Button++)
            {
                if ((Data & Button) == 0)
                    continue;

                byte Key = (byte)(VkXButton1 + Button - 1);
                if ((XFlags & MouseFlagXDown) != 0)
                    DeliverInjectedButton(Instance, State, WM_XBUTTONDOWN, Key, Button, true, Origin);
                if ((XFlags & MouseFlagXUp) != 0)
                    DeliverInjectedButton(Instance, State, WM_XBUTTONUP, Key, Button, false, Origin);
            }
        }

        // The steps and their order follow xxxInternalKeyEventDirect and xxxUpdateGlobalsAndSendKeyEvent.
        internal static void InjectKey(BinaryEmulator Instance, ushort VirtualKey, ushort ScanCode, uint Flags, in InjectedOrigin Origin)
        {
            Win32kState State = GetState(Instance);
            NoteProvidedInput(Instance, State);
            SettleKeyState(State);
            bool Up = (Flags & KeyFlagUp) != 0;
            bool Extended = (Flags & KeyFlagExtended) != 0;
            bool Character = VirtualKey == 0 && (Flags & KeyFlagUnicode) != 0 && (Flags & ~(KeyFlagUp | KeyFlagUnicode)) == 0;

            byte Sided = (byte)VirtualKey;
            if (Character)
                Sided = VkPacket;
            else if ((Flags & KeyFlagScanCode) != 0)
                Sided = (byte)MapVirtualKey((Extended ? ExtendedScanCodePrefix : 0) | (byte)ScanCode, MapVirtualScanCodeToKeyEx);
            else if (Sided == VkShift)
                Sided = (byte)((ScanCode & 0x7F) == RightShiftScanCode ? VkLShift + 1 : VkLShift);
            else if (Sided is VkControl or VkMenu)
                Sided = (byte)(VkLShift + (Sided - VkShift) * 2 + (Extended ? 1 : 0));

            bool IsSided = Sided is >= VkLShift and < VkLShift + 6;
            byte Key = IsSided ? (byte)(VkShift + (Sided - VkLShift) / 2) : Sided;

            // NT: the keyboard table gives the right Shift key the extended bit.
            Extended |= Sided == VkLShift + 1;

            uint KeyStroke = 1 | (Extended ? KeyLParamExtended : 0);
            if (!Character)
                KeyStroke |= (uint)(byte)ScanCode << 16;
            if (Up)
                KeyStroke |= KeyStrokeUp | KeyStrokeWasDown;
            else if (IsKeyDown(State, Key))
                KeyStroke |= KeyStrokeWasDown;

            ChangeKey(State, Key, KeyStroke, !Up);

            bool System = IsKeyDown(State, VkMenu) && !IsKeyDown(State, VkControl);
            if (System)
                KeyStroke |= KeyStrokeAltDown;

            if (Key == VkMenu && Up)
                System = State.AltAlone;
            else if (System)
                State.AltAlone = Key == VkMenu;

            // NT turns F10 into a system key when the message is read (xxxScanSysQueue).
            System |= Key == VkF10;

            uint Message = (System ? WM_SYSKEYDOWN : WM_KEYDOWN) + (Up ? 1u : 0u);
            DeliverInjected(Instance, State, Message, Character ? (uint)ScanCode << 16 | VkPacket : Key, KeyStroke, Origin);
        }

        private static bool IsKeyDown(Win32kState State, byte Key) => (State.KeyState[Key] & KeyStateDown) != 0;

        private static void DeliverInjectedButton(BinaryEmulator Instance, Win32kState State, uint Message, byte Key, int Button, bool Down, in InjectedOrigin Origin)
        {
            ChangeKey(State, Key, 0, Down);
            DeliverInjected(Instance, State, Message, (ulong)Button << 16 | GetMouseKeys(Instance), 0, Origin);
        }

        private static void NotePointerWarp(Win32kState State, int X, int Y, bool Injected)
        {
            if (State.PointerWarps.Count >= MaxPointerWarps)
                State.PointerWarps.Dequeue();
            State.PointerWarps.Enqueue(new PointerWarp(X, Y, Environment.TickCount64, Injected));
        }

        // The host moves its pointer later, and never when another program is in front.
        private static bool HasPointerWarp(Win32kState State)
        {
            long Oldest = Environment.TickCount64 - PointerWarpMilliseconds;
            while (State.PointerWarps.TryPeek(out PointerWarp Warp) && Warp.Tick < Oldest)
                State.PointerWarps.Dequeue();
            return State.PointerWarps.Count != 0;
        }

        // The host reports the pointer where a warp put it, or only where the last of several did. The guest knows of an
        // injected move already, and a later warp has replaced an earlier one.
        private static bool TakeWarpEcho(BinaryEmulator Instance, Win32kState State, ulong Root, in HostEventQueue.HostEvent Event)
        {
            if (!HasPointerWarp(State))
                return false;

            (int X, int Y) = HostPointOnScreen(Instance, Root, in Event);

            // A scaled host rounds the point to a pixel of the window, which is several real ones.
            int Slack = HostDisplayMetrics.VirtualizesUnawareWindows ? (int)((HostDisplayMetrics.SystemDpi + HostDisplayMetrics.DefaultDpi - 1) / HostDisplayMetrics.DefaultDpi) : 0;
            int Position = 0;
            int Reached = 0;
            PointerWarp Last = default;
            foreach (PointerWarp Warp in State.PointerWarps)
            {
                Position++;
                if (Math.Abs(Warp.X - X) <= Slack && Math.Abs(Warp.Y - Y) <= Slack)
                    (Reached, Last) = (Position, Warp);
            }

            if (Reached == 0)
                return false;

            for (int i = 0; i < Reached; i++)
                State.PointerWarps.Dequeue();
            return Last.Injected || State.PointerWarps.Count != 0;
        }

        private static void MoveInjectedPointer(BinaryEmulator Instance, Win32kState State, int X, int Y, uint Flags, in InjectedOrigin Origin)
        {
            GdiClipRect Screen = Win32kDpi.GetScreenRect(Win32kDpi.ContextPerMonitor);
            int FromX = State.CursorScreenX;
            int FromY = State.CursorScreenY;
            if ((Flags & MouseFlagAbsolute) != 0)
            {
                // NT: CMouseProcessor::GetMouseCoordinateAbsolute, with 32-bit products.
                X = unchecked(X * Screen.Right) / 0x10000;
                Y = unchecked(Y * Screen.Bottom) / 0x10000;
            }
            else
            {
                X = unchecked(FromX + X);
                Y = unchecked(FromY + Y);
            }

            if (State.CursorClipped && !IsEmpty(State.CursorClip))
            {
                X = Math.Clamp(X, State.CursorClip.Left, State.CursorClip.Right - 1);
                Y = Math.Clamp(Y, State.CursorClip.Top, State.CursorClip.Bottom - 1);
            }

            WarpPointer(Instance, Math.Clamp(X, 0, Screen.Right - 1), Math.Clamp(Y, 0, Screen.Bottom - 1), Injected: true);
            if (State.CursorScreenX == FromX && State.CursorScreenY == FromY)
                return;

            ulong Foreground = Instance.WinHelper.GetForegroundWindow();
            if (Foreground != 0)
                Win32kRawInput.DeliverHostRawMouse(Instance, Foreground, State.CursorScreenX - FromX, State.CursorScreenY - FromY);

            DeliverInjected(Instance, State, WM_MOUSEMOVE, GetMouseKeys(Instance), 0, Origin, NeverMerges: (Flags & MouseFlagMoveNoCoalesce) != 0);
        }

        // A key goes to the window in front, pointer input to the window under the pointer. Where this process has no such
        // window only the state of the keys and the pointer changes.
        private static void DeliverInjected(BinaryEmulator Instance, Win32kState State, uint Message, ulong WParam, ulong LParam, in InjectedOrigin Origin,
            bool NeverMerges = false)
        {
            bool Pointer = Message >= WM_MOUSEMOVE;
            ulong Capture = GetCaptureWindow(Instance);
            WinWindow Window = !Pointer ? Instance.WinHelper.GetWindow(Instance.WinHelper.GetForegroundWindow())
                : Capture != 0 ? Instance.WinHelper.GetRootWindow(Instance.WinHelper.GetWindow(Capture))
                : TopLevelFromPoint(Instance, State.CursorScreenX, State.CursorScreenY);

            // The window of a press can take the capture when it reads it, so the rest of the drag waits for that.
            bool Outside = false;
            if (Capture == 0 && IsPointerInput(Message) && Message is not (WM_LBUTTONDOWN or WM_RBUTTONDOWN or WM_MBUTTONDOWN or WM_XBUTTONDOWN)
                && Instance.WinHelper.GetWindow(State.InjectedPressRoot) is { } Pressed)
            {
                Outside = Window != Pressed;
                Window = Pressed;
                if ((GetMouseKeys(Instance) & MouseButtonKeys) == 0)
                    State.InjectedPressRoot = 0;
            }

            if (Window == null)
                return;

            bool Presses = Capture == 0 && Message is WM_LBUTTONDOWN or WM_RBUTTONDOWN or WM_MBUTTONDOWN or WM_XBUTTONDOWN;
            if (Presses && Window.Hwnd != Instance.WinHelper.GetForegroundWindow() && CanActivateImplicitly(Window))
            {
                ActivateWindow(Instance, Window, true);
                Instance.WinHelper.RequestHostActivation(Window.Hwnd, true);
            }

            if (Presses)
                State.InjectedPressRoot = Window.Hwnd;

            // The travel of the move went out as raw input before.
            if (Message == WM_MOUSEMOVE)
            {
                (int X, int Y) = PointInClient(Instance, Window, State.CursorScreenX, State.CursorScreenY);
                Win32kRawInput.ResetPointerBaseline(Instance, X, Y);
            }

            bool Present = false;
            HostEventQueue.HostEvent Event = new HostEventQueue.HostEvent
            {
                Message = Message,
                WParam = WParam,
                LParam = Pointer ? HostEventQueue.MakeLParam(State.CursorScreenX, State.CursorScreenY) : LParam,
                Window = Pointer && !Outside ? 0 : Window.Hwnd,
                HasOrigin = Pointer,
                ScreenPoint = Pointer && !Outside,
                Outside = Outside,
                Tick = Environment.TickCount64,
                Injected = true,
                NeverMerges = NeverMerges,
                Time = Origin.Time,
                ExtraInfo = Origin.ExtraInfo,
            };
            DeliverHostEvent(Instance, State, in Event, Window.Hwnd, ref Present);
            if (Present)
                Instance.WinHelper.PresentDesktop();
        }
    }
}
