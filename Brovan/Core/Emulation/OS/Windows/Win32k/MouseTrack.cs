using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: the tracking state of tagDESKTOP. The window and the part of it that the last mouse message was for, and what
    // TrackMouseEvent asked about them.
    internal sealed class MouseTrack
    {
        internal const uint DefaultHoverTime = 400;
        internal const int HoverSize = 4;
        internal const ulong HoverTimer = 1;

        internal const uint TME_HOVER = 0x00000001;
        internal const uint TME_LEAVE = 0x00000002;
        internal const uint TME_NONCLIENT = 0x00000010;
        internal const uint TME_QUERY = 0x40000000;
        internal const uint TME_CANCEL = 0x80000000;

        internal const uint WM_NCMOUSEHOVER = 0x02A0;
        internal const uint WM_MOUSEHOVER = 0x02A1;
        private const uint WM_NCMOUSELEAVE = 0x02A2;
        private const uint WM_MOUSELEAVE = 0x02A3;

        private ulong Hwnd;
        private uint Hit;
        private bool Leaves;
        private Win32kHelper.Win32kTimer Hover;
        private uint HoverTime;
        private int HoverX;
        private int HoverY;
        private int LastX;
        private int LastY;

        // The item of the menu bar of Hwnd that shows the pointer over it, or -1.
        private int HotItem = -1;

        // The host window the pointer was last in, and whether it left that one after input nobody has read yet.
        private ulong HostWindow;
        private bool Left;

        private bool InClient => Hit == Win32kHelper.HtClient;

        internal void Query(BinaryEmulator Instance, uint ThreadId, out uint Flags, out ulong Window, out uint Time)
        {
            Flags = 0;
            Window = 0;
            Time = 0;
            if ((!Leaves && Hover == null) || Instance.WinHelper.GetWindow(Hwnd) is not { } Tracked || !Win32kHelper.SharesInputQueue(Instance, Tracked, ThreadId))
                return;

            Flags = (InClient ? 0 : TME_NONCLIENT) | (Leaves ? TME_LEAVE : 0) | (Hover != null ? TME_HOVER : 0);
            Window = Hwnd;
            Time = Hover != null ? HoverTime : 0;
        }

        // NT: TrackMouseEvent. A window the pointer is not in hears at once that it left.
        internal void Track(BinaryEmulator Instance, ulong Window, uint Flags, uint Time)
        {
            bool Client = (Flags & TME_NONCLIENT) == 0;
            bool Cancels = (Flags & TME_CANCEL) != 0;
            if (Window != Hwnd || Client != InClient)
            {
                if ((Flags & TME_LEAVE) != 0 && !Cancels)
                    PostLeave(Instance, Window, Client);
                return;
            }

            if ((Flags & TME_LEAVE) != 0)
                Leaves = !Cancels;

            if ((Flags & TME_HOVER) == 0)
                return;

            if (Cancels)
            {
                EndHover(Instance);
                return;
            }

            HoverTime = Time is 0 or uint.MaxValue ? DefaultHoverTime : Time;
            HoverX = LastX;
            HoverY = LastY;
            EndHover(Instance);
            Hover = Win32kHelper.StartSystemTimer(Instance, Hwnd, HoverTimer, HoverTime);
        }

        // NT: xxxTrackMouseMove, for each mouse message a thread reads.
        internal void MessageRead(BinaryEmulator Instance, in Win32kMessage Message, uint MessageHit, bool Moves)
        {
            int Item = MessageHit == Win32kHelper.HtMenu && Moves ? Win32kMenu.FindBarItem(Instance, Message.Hwnd, Message.X, Message.Y) : -1;
            if (Message.Hwnd != Hwnd || Item != HotItem)
                CoolItem(Instance);

            if (Message.Hwnd != Hwnd || (MessageHit == Win32kHelper.HtClient) != InClient)
                Leave(Instance);

            if (Item >= 0 && HotItem < 0 && Win32kMenu.HotTrackItem(Instance, Message.Hwnd, Item, true))
                HotItem = Item;

            Hwnd = Message.Hwnd;
            Hit = MessageHit;
            LastX = Message.X;
            LastY = Message.Y;
            if (Hover == null || (Moves && IsInHoverArea(LastX, LastY)))
                return;

            HoverX = LastX;
            HoverY = LastY;
            Win32kHelper.RestartSystemTimer(Instance, Hover);
        }

        internal void PointerIn(ulong Window)
        {
            HostWindow = Window;
            Left = false;
        }

        internal void PointerLeft(BinaryEmulator Instance, ulong Window)
        {
            if (Window != HostWindow)
                return;

            Left = true;
            Settle(Instance);
        }

        // The pointer is where the input that is read has it, and a capture keeps it in its window.
        internal void Settle(BinaryEmulator Instance)
        {
            if (!Left || Win32kHelper.GetCaptureWindow(Instance) != 0 || Win32kHelper.HasUnreadPointerInput(Instance))
                return;

            Left = false;
            Leave(Instance);
            Hwnd = 0;
        }

        // NT: xxxCapture ends the tracking of the menu bar.
        internal void CoolItem(BinaryEmulator Instance)
        {
            if (HotItem < 0)
                return;

            int Item = HotItem;
            HotItem = -1;
            Win32kMenu.HotTrackItem(Instance, Hwnd, Item, false);
        }

        internal void Forget(BinaryEmulator Instance, ulong Window)
        {
            if (Window != Hwnd)
                return;

            HotItem = -1;
            EndHover(Instance);
            Leaves = false;
            Hwnd = 0;
        }

        // NT: xxxSystemTimerProc. The timer runs on while the pointer is outside the hover area.
        internal void HoverDue(BinaryEmulator Instance)
        {
            Win32kHelper.GetLastCursorPosition(Instance, out int X, out int Y);
            if (!IsInHoverArea(X, Y))
            {
                Win32kHelper.RestartSystemTimer(Instance, Hover);
                Win32kHelper.WakeMessageWaiters(Instance);
                return;
            }

            EndHover(Instance);
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (InClient)
            {
                (X, Y) = Win32kHelper.PointInClient(Instance, Window, X, Y);
                Win32kHelper.PostMessage(Instance, Hwnd, WM_MOUSEHOVER, Win32kHelper.GetMouseKeys(Instance), HostEventQueue.MakeLParam(X, Y));
                return;
            }

            (X, Y) = Win32kHelper.PointIn(Window, X, Y);
            Win32kHelper.PostMessage(Instance, Hwnd, WM_NCMOUSEHOVER, Hit, HostEventQueue.MakeLParam(X, Y));
        }

        private void Leave(BinaryEmulator Instance)
        {
            CoolItem(Instance);
            EndHover(Instance);
            if (!Leaves)
                return;

            Leaves = false;
            PostLeave(Instance, Hwnd, InClient);
        }

        private static void PostLeave(BinaryEmulator Instance, ulong Window, bool Client)
        {
            Instance.NoteScanPost();
            Win32kHelper.PostMessage(Instance, Window, Client ? WM_MOUSELEAVE : WM_NCMOUSELEAVE, 0, 0);
        }

        private bool IsInHoverArea(int X, int Y)
        {
            const int Reach = HoverSize / 2;
            return X >= HoverX - Reach && X < HoverX + Reach && Y >= HoverY - Reach && Y < HoverY + Reach;
        }

        private void EndHover(BinaryEmulator Instance)
        {
            Win32kHelper.StopSystemTimer(Instance, Hover);
            Hover = null;
        }
    }
}
