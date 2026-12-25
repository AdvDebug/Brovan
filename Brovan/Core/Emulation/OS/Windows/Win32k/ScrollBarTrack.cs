using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // tagSBTRACK with xxxSBTrackInit and the functions around it. Points are in the window, and a mirrored window counts them from its
    // right edge. The program can do anything while a step runs, so each step is followed by a look at Runs.
    internal sealed class ScrollBarTrack
    {
        private const uint WM_SYSCOMMAND = 0x0112;
        private const uint WM_HSCROLL = 0x0114;
        private const uint WM_VSCROLL = 0x0115;
        private const uint WM_MOUSELAST = 0x020E;
        private const uint WM_KEYLAST = 0x0109;
        private const int MsgfScrollBar = 5;
        private const byte VkLeftButton = 0x01;
        private const ulong RepeatTimer = 2;

        // NT: dtScroll of _SetDoubleClickTime.
        private const uint FirstDelay = Win32kHelper.DoubleClickTime * 4 / 5;
        private const uint NextDelay = FirstDelay / 8;

        internal const uint ScVScroll = 0xF070;
        internal const uint ScHScroll = 0xF080;

        private enum Start { Press, Jump, FromMenu }

        private readonly BinaryEmulator Instance;
        private readonly WindowsThreadState State;
        private readonly WinWindow Window;
        private readonly bool Vertical;
        private ScrollBarLayout Layout;
        private GdiClipRect Area;
        private uint Part;
        private bool HoldsThumb;
        private bool WasInside;
        private bool IsDrawnPressed;
        private bool Outdated;
        private Win32kHelper.Win32kTimer Timer;
        private int Grip;
        private int FirstThumbTop;
        private int LastThumbTop;
        private int LastPosition;
        private int NewPosition;

        private ScrollBarTrack(BinaryEmulator Instance, WindowsThreadState State, WinWindow Window, bool Vertical)
        {
            this.Instance = Instance;
            this.State = State;
            this.Window = Window;
            this.Vertical = Vertical;
        }

        private bool Runs => State.ScrollTrack == this && !Window.Destroyed;

        private bool HasCapture => Win32kHelper.GetCaptureOfThread(Instance, Window.OwnerThreadId) == Window.Hwnd;

        private static ScrollBarTrack Find(BinaryEmulator Instance, WinWindow Window)
            => Instance.Threads.TryGetValue(Window.OwnerThreadId, out EmulatedThread Thread) && WinEmulatedThread.TryGetState(Thread)?.ScrollTrack is { } Track
                && Track.Window == Window ? Track : null;

        internal static uint GetPressedPart(BinaryEmulator Instance, WinWindow Window, bool Vertical)
            => Find(Instance, Window) is { IsDrawnPressed: true } Track && Track.Vertical == Vertical ? Track.Part : ScrollBar.Nothing;

        internal static bool HoldsThumbOf(BinaryEmulator Instance, WinWindow Window, bool Vertical)
            => Find(Instance, Window) is { HoldsThumb: true } Track && Track.Vertical == Vertical;

        // NT: SBGetParms.
        internal static int GetTrackPosition(BinaryEmulator Instance, WinWindow Window, bool Vertical, int Position)
            => Find(Instance, Window) is { } Track && Track.Vertical == Vertical ? Track.NewPosition : Position;

        // NT: fTrackRecalc of xxxSetScrollBar.
        internal static void NoteBarChange(BinaryEmulator Instance, WinWindow Window)
        {
            if (Find(Instance, Window) is { } Track)
                Track.Outdated = true;
        }

        internal static bool TryHandle(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, ulong LParam, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            WindowsThreadState State = WinEmulatedThread.GetState(Instance.CurrentThread);
            uint Command = (uint)WParam;
            if (Message == WM_SYSCOMMAND && (Command & 0xFFF0) is ScVScroll or ScHScroll)
            {
                if (Win32kHelper.GetCaptureOfThread(Instance, Instance.CurrentThread.ThreadId) != 0 || (Window.Style & Win32kHelper.WindowStyleDisabled) != 0)
                    Instance.SetRawSyscallReturn(0);
                else
                    Status = Win32kRoutine.Start(Instance, Routine => AnswerCommand(Instance, Routine, State, Window, Command, LParam));
                return true;
            }

            if (Message == Win32kHelper.WM_CANCELMODE && State.ScrollTrack is { } Track && Track.Window == Window && Track.HasCapture)
            {
                Status = Win32kRoutine.Start(Instance, _ => Track.End(Cancels: true));
                return true;
            }

            return false;
        }

        private static IEnumerator<RoutineStep> AnswerCommand(BinaryEmulator Instance, Win32kRoutine R, WindowsThreadState State, WinWindow Window, uint Command, ulong LParam)
        {
            yield return RoutineStep.Do(E => E.WinHelper.Hooks.Ask(WindowHooks.HcbtSysCommand, Command & 0xFFF0, LParam, null));
            if (R.StepResult != 0 || Window.Destroyed)
                yield break;

            // NT takes the bar from the hit in the low bits.
            ScrollBarTrack Track = new ScrollBarTrack(Instance, State, Window, (Command & 1) != 0);
            (int X, int Y) = Track.ToWindow((short)LParam, (short)(LParam >> 16));
            bool Shift = (Win32kHelper.GetKeyState(Instance, Win32kHelper.VkShift) & 0x8000) != 0;
            yield return RoutineStep.Call(Track.Run(R, X, Y, Shift ? Start.Jump : Start.Press));
        }

        // NT: xxxDoScrollMenu. The low byte of a command is the scroll code.
        internal static IEnumerator<RoutineStep> RunMenu(BinaryEmulator Instance, Win32kRoutine R, WinWindow Window, bool Vertical, int X, int Y)
        {
            if (ScrollBar.GetDisabledArrows(Window, Vertical) == ScrollBar.DisableBoth)
                yield break;

            yield return RoutineStep.Do(E => Win32kMenu.BeginLoadScrollMenu(E, Vertical));
            if (Window.Destroyed || Win32kMenu.GetScrollMenu(Instance, Vertical) is not { } Menu)
                yield break;

            yield return RoutineStep.Call(MenuLoop.TrackCommand(Instance, R, Window, Menu, X, Y));
            uint Command = (uint)R.ReturnValue;
            R.ReturnValue = 0;
            if (Command == 0 || Window.Destroyed)
                yield break;

            ScrollBarTrack Track = new ScrollBarTrack(Instance, WinEmulatedThread.GetState(Instance.CurrentThread), Window, Vertical);
            if ((byte)Command == ScrollBar.ThumbPosition)
            {
                (X, Y) = Track.ToWindow(X, Y);
                yield return RoutineStep.Call(Track.Run(R, X, Y, Start.FromMenu));
                yield break;
            }

            yield return Track.Scroll((byte)Command, 0);
            if (!Window.Destroyed)
                yield return Track.Scroll(ScrollBar.EndScroll, 0);
        }

        private (int X, int Y) ToWindow(int ScreenX, int ScreenY)
        {
            Win32kHelper.GetScreenRects(Instance, Window, out GdiClipRect Rect, out _);
            return ((Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0 ? Rect.Right - ScreenX : ScreenX - Rect.Left, ScreenY - Rect.Top);
        }

        private IEnumerator<RoutineStep> Run(Win32kRoutine R, int X, int Y, Start How)
        {
            if (State.ScrollTrack != null || !TryPress(Vertical ? Y : X, How))
                yield break;

            State.ScrollTrack = this;
            try
            {
                if (HoldsThumb)
                {
                    yield return Capture();
                    if (!Runs)
                        yield break;

                    yield return Scroll(ScrollBar.ThumbTrack, LastPosition);
                    if (!Runs)
                        yield break;

                    if (How != Start.Press)
                        Grip = -(Layout.Thumb / 2);
                }

                yield return Capture();
                if (Runs)
                    yield return RoutineStep.Call(Handle(Win32kHelper.WM_LBUTTONDOWN, X, Y));

                while (Runs && HasCapture)
                {
                    yield return RoutineStep.Receive;
                    if (!Runs || !HasCapture)
                        break;

                    if (!ModalLoop.TryPeek(Instance, out Win32kMessage Message))
                    {
                        yield return RoutineStep.WaitForMessage(Win32kHelper.QS_ALLINPUT);
                        continue;
                    }

                    Win32kHelper.TakeRead(Instance, ref Message, Instance.CurrentThread.ThreadId);
                    if (Message.Message == Win32kHelper.WM_QUIT)
                        break;

                    yield return RoutineStep.Do(E => ModalLoop.CallFilter(E, Message, MsgfScrollBar));
                    if (R.StepResult != 0)
                        continue;

                    if (Message.Hwnd != Window.Hwnd || Message.Message is not (>= Win32kHelper.WM_MOUSEMOVE and <= WM_MOUSELAST or >= Win32kHelper.WM_KEYDOWN and <= WM_KEYLAST))
                    {
                        yield return RoutineStep.Call(ModalLoop.Dispatch(Instance, Message));
                    }
                    else if (Runs)
                    {
                        (X, Y) = ReadPoint(Message);
                        yield return RoutineStep.Call(Handle(Message.Message, X, Y));
                    }
                }
            }
            finally
            {
                if (IsDrawnPressed && Runs)
                    DrawPressed(false);
                Leave();
            }
        }

        private void Leave()
        {
            Win32kHelper.StopSystemTimer(Instance, Timer);
            Timer = null;
            if (State.ScrollTrack == this)
                State.ScrollTrack = null;
        }

        // NT: xxxCapture with WINDOW_CAPTURE.
        private RoutineStep Capture() => RoutineStep.Do(E => Win32kHelper.MoveCapture(E, Window.Hwnd, 0));

        // NT: xxxDoScroll.
        private RoutineStep Scroll(uint Command, int Position)
            => RoutineStep.Send(Window.Hwnd, Vertical ? WM_VSCROLL : WM_HSCROLL, Command | (ulong)(ushort)Position << 16, 0);

        // Mouse messages have window coordinates during such a capture, also the posted ones.
        private (int X, int Y) ReadPoint(in Win32kMessage Message)
        {
            if (!Message.IsInput)
                return ((short)Message.LParam, (short)(Message.LParam >> 16));

            (int X, int Y) = Win32kHelper.PointIn(Window, Message.X, Message.Y);
            return ToWindow(X, Y);
        }

        // NT: xxxSBTrackInit up to its loop.
        private bool TryPress(int Pixel, Start How)
        {
            uint Disabled = ScrollBar.GetDisabledArrows(Window, Vertical);
            if (Disabled == ScrollBar.DisableBoth)
                return false;

            Layout = ScrollBarLayout.Compute(Instance, Window, Vertical);
            Part = Pixel < Layout.UpArrow ? ScrollBar.LineUp
                : Pixel >= Layout.DownArrow ? ScrollBar.LineDown
                : Pixel < Layout.ThumbTop ? ScrollBar.PageUp
                : Pixel >= Layout.ThumbBottom ? ScrollBar.PageDown
                : ScrollBar.ThumbPosition;
            if ((Part == ScrollBar.LineUp && (Disabled & ScrollBar.DisableUp) != 0) || (Part == ScrollBar.LineDown && (Disabled & ScrollBar.DisableDown) != 0))
                return false;

            if (How == Start.FromMenu || How == Start.Jump && Part >= ScrollBar.PageUp)
                Part = ScrollBar.ThumbPosition;

            HoldsThumb = Part == ScrollBar.ThumbPosition;
            if (HoldsThumb)
            {
                if (Layout.DownArrow - Layout.UpArrow <= Layout.Thumb)
                    return false;

                FirstThumbTop = LastThumbTop = Layout.ThumbTop;
                LastPosition = NewPosition = Layout.Position;
                Grip = FirstThumbTop - Pixel;
            }

            Area = FindArea();
            return true;
        }

        private GdiClipRect FindArea() => Part switch
        {
            ScrollBar.LineUp => Layout.GetArea(Layout.Start, Layout.UpArrow),
            ScrollBar.LineDown => Layout.GetArea(Layout.DownArrow, Layout.End),
            ScrollBar.PageUp => Layout.GetArea(Layout.UpArrow, Layout.ThumbTop),
            ScrollBar.PageDown => Layout.GetArea(Layout.ThumbBottom, Layout.DownArrow),
            _ => Layout.GetDragArea(Window),
        };

        private bool IsInside(int X, int Y) => X >= Area.Left && X < Area.Right && Y >= Area.Top && Y < Area.Bottom;

        private void Refresh()
        {
            if (!Outdated)
                return;

            Outdated = false;
            Layout = ScrollBarLayout.Compute(Instance, Window, Vertical);
            Area = FindArea();
        }

        private void DrawPressed(bool Pressed)
        {
            IsDrawnPressed = Pressed;
            ScrollBar.Redraw(Instance, Window, Vertical);
        }

        private IEnumerator<RoutineStep> Handle(uint Message, int X, int Y)
        {
            if (Message is < Win32kHelper.WM_MOUSEMOVE or > WM_MOUSELAST)
                return Nothing();
            return HoldsThumb ? TrackThumb(Message, X, Y) : TrackBox(Message, X, Y);
        }

        private static IEnumerator<RoutineStep> Nothing()
        {
            yield break;
        }

        // NT: xxxTrackBox. Message is 0 for the timer.
        private IEnumerator<RoutineStep> TrackBox(uint Message, int X, int Y)
        {
            Refresh();
            bool Inside = IsInside(X, Y);
            if (Inside != WasInside)
                DrawPressed(Inside);

            if (Message == Win32kHelper.WM_LBUTTONUP)
            {
                yield return RoutineStep.Call(End(Cancels: false));
            }
            else if (Message is Win32kHelper.WM_LBUTTONDOWN or Win32kHelper.WM_MOUSEMOVE && Inside && !WasInside)
            {
                StartTimer(Message == Win32kHelper.WM_LBUTTONDOWN ? FirstDelay : NextDelay);
                yield return Scroll(Part, 0);
            }

            WasInside = Inside;
        }

        private void StartTimer(uint Delay)
        {
            Win32kHelper.StopSystemTimer(Instance, Timer);
            Timer = Win32kHelper.StartSystemTimer(Instance, Window.Hwnd, RepeatTimer, Delay);
        }

        internal static IEnumerator<RoutineStep> RunTimer(BinaryEmulator Instance, ulong Hwnd, ulong Id)
        {
            if (Id == RepeatTimer && Instance.WinHelper.GetWindow(Hwnd) is { } Window && Win32kHelper.IsOwnedByCurrentThread(Instance, Window) && Find(Instance, Window) is { Runs: true } Track)
                yield return RoutineStep.Call(Track.Repeat());
        }

        // NT: xxxContScroll.
        private IEnumerator<RoutineStep> Repeat()
        {
            Win32kHelper.GetLastCursorPosition(Instance, out int X, out int Y);
            (X, Y) = Win32kHelper.PointIn(Window, X, Y);
            (X, Y) = ToWindow(X, Y);
            yield return RoutineStep.Call(TrackBox(0, X, Y));
            if (!Runs || !WasInside)
                yield break;

            StartTimer(NextDelay);
            yield return Scroll(Part, 0);
        }

        // NT: xxxTrackThumb.
        private IEnumerator<RoutineStep> TrackThumb(uint Message, int X, int Y)
        {
            Refresh();
            int Pixel = IsInside(X, Y) ? Math.Clamp(Grip + (Vertical ? Y : X), Layout.UpArrow, Math.Max(Layout.LastThumbTop, Layout.UpArrow)) : FirstThumbTop;
            yield return RoutineStep.Call(MoveThumb(Pixel));
            if (Runs && (Message == Win32kHelper.WM_LBUTTONUP || (Win32kHelper.GetKeyState(Instance, VkLeftButton) & 0x8000) == 0))
                yield return RoutineStep.Call(End(Cancels: false));
        }

        // NT: xxxMoveThumb. The program can shorten the way of the thumb in its answer.
        private IEnumerator<RoutineStep> MoveThumb(int Pixel)
        {
            if (Pixel == LastThumbTop)
                yield break;

            while (true)
            {
                NewPosition = Layout.GetPosition(Pixel);
                if (NewPosition == LastPosition)
                    break;

                yield return Scroll(ScrollBar.ThumbTrack, NewPosition);
                if (!Runs)
                    yield break;

                LastPosition = NewPosition;
                if (Pixel < Layout.LastThumbTop)
                    break;

                Pixel = Layout.LastThumbTop;
            }

            Layout.ThumbTop = LastThumbTop = Pixel;
            ScrollBar.RedrawThumb(Instance, Window, Layout);
        }

        // NT: xxxEndScroll.
        private IEnumerator<RoutineStep> End(bool Cancels)
        {
            if (!Runs || !HasCapture)
                yield break;

            Win32kHelper.StopSystemTimer(Instance, Timer);
            Timer = null;
            yield return RoutineStep.Do(E => Win32kHelper.MoveCapture(E, 0, 0));
            if (!Runs)
                yield break;

            if (HoldsThumb)
            {
                if (Cancels)
                    LastPosition = Layout.Position;
                yield return Scroll(ScrollBar.ThumbPosition, LastPosition);
                if (!Runs)
                    yield break;

                ScrollBar.Redraw(Instance, Window, Vertical);
            }
            else if (IsDrawnPressed)
            {
                DrawPressed(false);
            }

            yield return Scroll(ScrollBar.EndScroll, 0);
            Leave();
        }
    }
}
