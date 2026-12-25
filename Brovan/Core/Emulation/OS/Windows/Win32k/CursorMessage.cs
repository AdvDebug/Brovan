using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: xxxDWP_SetCursor, the default of WM_SETCURSOR.
    internal static class CursorMessage
    {
        internal static bool TryHandle(BinaryEmulator Instance, WinWindow Window, uint Message, ulong WParam, ulong LParam, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (Message != Win32kHelper.WM_SETCURSOR)
                return false;

            uint Mouse = (ushort)(LParam >> 16);
            int Edge = Mouse == 0 ? -1 : FindEdgeCursor((ushort)LParam);
            Status = Win32kRoutine.Start(Instance, Routine => Edge >= 0 ? AnswerOnEdge(Instance, Routine, WParam, Edge) : Answer(Instance, Routine, Window, WParam, LParam));
            return true;
        }

        private static int FindEdgeCursor(uint Hit) => Hit switch
        {
            Win32kHelper.HtLeft or Win32kHelper.HtRight => SystemCursors.SizeWe,
            Win32kHelper.HtTop or Win32kHelper.HtBottom => SystemCursors.SizeNs,
            Win32kHelper.HtTopLeft or Win32kHelper.HtBottomRight => SystemCursors.SizeNwse,
            Win32kHelper.HtTopRight or Win32kHelper.HtBottomLeft => SystemCursors.SizeNesw,
            _ => -1,
        };

        private static IEnumerator<RoutineStep> AnswerOnEdge(BinaryEmulator Instance, Win32kRoutine R, ulong Hwnd, int Cursor)
        {
            if (Instance.WinHelper.GetWindow(Hwnd) is not { } Window)
                yield break;

            bool Sizes = true;
            if (Win32kMenu.HasSystemMenuStyle(Window))
            {
                yield return RoutineStep.Do(E => Window.SystemMenu == null && Win32kMenu.GetSystemMenu(E, Window, false, out _));
                Sizes = Win32kMenu.AllowsSize(Instance, Window);
            }

            Set(Instance, Sizes ? Cursor : SystemCursors.Arrow);
            R.ReturnValue = Sizes ? 1u : 0u;
        }

        private static IEnumerator<RoutineStep> Answer(BinaryEmulator Instance, Win32kRoutine R, WinWindow Window, ulong Hwnd, ulong LParam)
        {
            if (Window.ParentHwnd != 0)
            {
                yield return RoutineStep.Send(Window.ParentHwnd, Win32kHelper.WM_SETCURSOR, Hwnd, LParam);
                if (R.StepResult != 0)
                {
                    R.ReturnValue = 1;
                    yield break;
                }
            }

            uint Hit = (ushort)LParam;
            if ((ushort)(LParam >> 16) == 0 || Hit != Win32kHelper.HtClient && Instance.WinHelper.GetWindow(Hwnd) != null)
                Set(Instance, SystemCursors.Arrow);
            else if (Instance.WinHelper.GetWindow(Hwnd) is { } Target && Instance.WinHelper.GetWindowClass(Target.ClassAtom)?.CursorHandle is ulong Cursor and not 0
                && Win32kHelper.IsCursor(Instance, Cursor))
                Win32kHelper.SetCursorHandle(Instance, Cursor);
        }

        private static void Set(BinaryEmulator Instance, int Index) => Win32kHelper.SetCursorHandle(Instance, Win32kHelper.GetSystemCursor(Instance, Index));
    }
}
