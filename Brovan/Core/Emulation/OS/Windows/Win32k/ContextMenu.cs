using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: WM_RBUTTONUP, WM_NCRBUTTONDOWN and WM_CONTEXTMENU of xxxRealDefWindowProc.
    internal static class ContextMenu
    {
        internal const ulong ByKeyboard = ulong.MaxValue;
        private const uint WM_NCRBUTTONDOWN = 0x00A4;

        internal static bool TryHandle(BinaryEmulator Instance, WinWindow Window, uint Message, ulong LParam, out NTSTATUS Status)
        {
            int X = (short)LParam;
            int Y = (short)(LParam >> 16);
            Status = NTSTATUS.STATUS_SUCCESS;
            switch (Message)
            {
                case Win32kHelper.WM_RBUTTONUP:
                    Win32kHelper.GetScreenRects(Instance, Window, out _, out GdiClipRect Client);
                    int Left = (Window.ExStyle & Win32kHelper.WindowExStyleLayoutRtl) != 0 ? Client.Right - X : Client.Left + X;
                    Status = Ask(Instance, Window, ToLParam(Left, Client.Top + Y));
                    return true;

                case WM_NCRBUTTONDOWN:
                    if (!OpensMenu(Instance, Window, Win32kHelper.FindNCHit(Instance, Window, X, Y)))
                        return false;

                    Status = Win32kRoutine.Start(Instance, Routine => AskOnRelease(Instance, Routine, Window));
                    return true;

                case Win32kHelper.WM_CONTEXTMENU:
                    uint Hit = Win32kHelper.FindNCHit(Instance, Window, X, Y);
                    if (!IsScrollBar(Hit) && Win32kHelper.IsChild(Window))
                    {
                        ulong Parent = Window.ParentHwnd;
                        Status = Win32kRoutine.Start(Instance, _ => Send(Parent, Window.Hwnd, LParam));
                        return true;
                    }

                    if (!OpensMenu(Instance, Window, Hit))
                        return false;

                    if (Instance.WinHelper.BeginClientPfnFetch())
                        return true;

                    if (IsScrollBar(Hit))
                    {
                        Status = Win32kRoutine.Start(Instance, Routine => ScrollBarTrack.RunMenu(Instance, Routine, Window, Hit == Win32kHelper.HtVScroll, X, Y));
                        return true;
                    }

                    uint Default = Hit == Win32kHelper.HtSysMenu ? Win32kHelper.ScClose : Window.Minimized || Window.Maximized ? Win32kHelper.ScRestore : Win32kHelper.ScMaximize;
                    Status = Win32kRoutine.Start(Instance, Routine => MenuLoop.TrackSystemMenu(Instance, Routine, Window, Default, X, Y));
                    return true;

                default:
                    return false;
            }
        }

        internal static NTSTATUS Ask(BinaryEmulator Instance, WinWindow Window, ulong LParam)
            => Win32kRoutine.Start(Instance, _ => Send(Window.Hwnd, Window.Hwnd, LParam));

        private static IEnumerator<RoutineStep> Send(ulong Hwnd, ulong From, ulong LParam)
        {
            yield return RoutineStep.Send(Hwnd, Win32kHelper.WM_CONTEXTMENU, From, LParam);
        }

        private static IEnumerator<RoutineStep> AskOnRelease(BinaryEmulator Instance, Win32kRoutine R, WinWindow Window)
        {
            uint Thread = Instance.CurrentThread.ThreadId;
            yield return RoutineStep.Do(E => Win32kHelper.MoveCapture(E, Window.Hwnd, 0));
            Win32kMessage Message;
            while (true)
            {
                yield return RoutineStep.Receive;
                bool Read = Win32kHelper.TryGetMessage(Instance, 0, Win32kHelper.WM_MOUSEMOVE, Win32kHelper.WM_MOUSEHWHEEL, Win32kHelper.QS_ALLINPUT, false, Thread, out Message);
                if (Read)
                    Win32kHelper.TakeRead(Instance, ref Message, Thread);

                if (Read && Message.Message == Win32kHelper.WM_RBUTTONUP)
                    break;

                if (Win32kHelper.GetCaptureOfThread(Instance, Thread) != Window.Hwnd)
                    yield break;

                if (!Read)
                    yield return RoutineStep.WaitForMessage(Win32kHelper.QS_MOUSE);
            }

            yield return RoutineStep.Do(E => Win32kHelper.MoveCapture(E, 0, 0));
            (int X, int Y) = Win32kHelper.PointIn(Window, Message.X, Message.Y);
            if (Instance.WinHelper.GetWindow(Window.Hwnd) == Window && IsMenuPart(Win32kHelper.FindNCHit(Instance, Window, X, Y)))
                yield return RoutineStep.Send(Window.Hwnd, Win32kHelper.WM_CONTEXTMENU, Window.Hwnd, ToLParam(X, Y));
        }

        private static bool IsMenuPart(uint Hit) => Hit is Win32kHelper.HtCaption or Win32kHelper.HtSysMenu || IsScrollBar(Hit);

        private static bool IsScrollBar(uint Hit) => Hit is Win32kHelper.HtVScroll or Win32kHelper.HtHScroll;

        private static bool OpensMenu(BinaryEmulator Instance, WinWindow Window, uint Hit)
            => IsMenuPart(Hit) && Instance.WinHelper.ActiveWindow == (IsScrollBar(Hit) ? Win32kHelper.GetTopLevelWindow(Instance, Window) : Window)?.Hwnd;

        private static ulong ToLParam(int X, int Y) => (ulong)(int)HostEventQueue.MakeLParam(X, Y);
    }
}
