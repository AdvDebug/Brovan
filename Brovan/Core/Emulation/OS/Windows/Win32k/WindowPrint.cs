using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: xxxDWPPrint, the default of WM_PRINT.
    internal static class WindowPrint
    {
        internal const uint WM_PRINT = 0x0317;
        internal const uint WM_PRINTCLIENT = 0x0318;

        internal const ulong PrfNonClient = 0x02;
        private const ulong PrfCheckVisible = 0x01;
        private const ulong PrfClient = 0x04;
        private const ulong PrfEraseBackground = 0x08;
        private const ulong PrfChildren = 0x10;
        private const ulong PrfOwned = 0x20;

        internal static IEnumerator<RoutineStep> Print(BinaryEmulator Instance, Win32kRoutine Routine, WinWindow Window, ulong Hdc, ulong Flags)
        {
            WinSysHelper Helper = Instance.WinHelper;
            Routine.ReturnValue = 0;
            if ((Flags & PrfCheckVisible) != 0 && !IsVisible(Helper, Window))
                yield break;

            // The window itself counts as shown here.
            WinWindow Parent = Window.ParentHwnd == 0 ? null : Helper.GetWindow(Window.ParentHwnd);
            if ((Flags & PrfNonClient) != 0 && !Window.Minimized && (Parent == null || (!Parent.Minimized && Win32kHelper.IsWindowShown(Instance, Parent))))
            {
                Win32kHelper.DrawWindowFrame(Instance, Window, Hdc, Outer: true);
                yield return RoutineStep.Call(Win32kMenu.DrawOwnerItems(Instance, Window, Hdc));
            }

            if ((Flags & PrfClient) == 0)
            {
                Routine.ReturnValue = 1;
                yield break;
            }

            int Level = Win32kHelper.SaveDeviceContext(Instance, Hdc);
            if (Level == 0)
                yield break;

            Helper.ReadDcWindowOrigin(Hdc, out int X, out int Y);
            Win32kHelper.GetScreenRects(Instance, Window, out GdiClipRect Outer, out GdiClipRect Client);
            if ((Flags & PrfNonClient) != 0)
                Helper.SetDcWindowOrigin(Hdc, X + Outer.Left - Client.Left, Y + Outer.Top - Client.Top);

            Win32kHelper.ClipDcRect(Instance, Hdc, 0, 0, Client.Right - Client.Left, Client.Bottom - Client.Top, false);
            if ((Flags & PrfEraseBackground) != 0)
                yield return RoutineStep.Send(Window.Hwnd, Win32kHelper.WM_ERASEBKGND, Hdc, 0);

            yield return RoutineStep.Send(Window.Hwnd, WM_PRINTCLIENT, Hdc, Flags);
            Win32kHelper.RestoreDeviceContext(Instance, Hdc, Level);

            Win32kHelper.GetScreenRects(Instance, Window, out Outer, out _);
            X += Outer.Left;
            Y += Outer.Top;
            if ((Flags & PrfChildren) != 0)
            {
                ulong ChildFlags = Flags & ~PrfCheckVisible | PrfNonClient | PrfEraseBackground;
                foreach (ulong Hwnd in Window.Children.ToArray())
                {
                    if (Helper.GetWindow(Hwnd) is not { Visible: true } Child)
                        continue;

                    Level = BeginOther(Instance, Child, Hdc, X, Y, Clips: !Win32kHelper.DrawsInParentDc(Instance, Child));
                    if (Level == 0)
                        yield break;

                    yield return RoutineStep.Send(Hwnd, WM_PRINT, Hdc, ChildFlags);
                    Win32kHelper.RestoreDeviceContext(Instance, Hdc, Level);
                }
            }

            if ((Flags & PrfOwned) != 0)
            {
                ulong[] Windows = Helper.TopLevelWindows.ToArray();
                for (int i = Windows.Length - 1; i >= 0; i--)
                {
                    if (Helper.GetWindow(Windows[i]) is not { Visible: true } Owned || Owned.OwnerHwnd != Window.Hwnd)
                        continue;

                    Level = BeginOther(Instance, Owned, Hdc, X, Y, Clips: false);
                    if (Level == 0)
                        yield break;

                    yield return RoutineStep.Send(Windows[i], WM_PRINT, Hdc, Flags);
                    Win32kHelper.RestoreDeviceContext(Instance, Hdc, Level);
                }
            }

            Routine.ReturnValue = 1;
        }

        private static int BeginOther(BinaryEmulator Instance, WinWindow Window, ulong Hdc, int X, int Y, bool Clips)
        {
            int Level = Win32kHelper.SaveDeviceContext(Instance, Hdc);
            if (Level == 0)
                return 0;

            Win32kHelper.GetScreenRects(Instance, Window, out GdiClipRect Outer, out _);
            Instance.WinHelper.SetDcWindowOrigin(Hdc, X - Outer.Left, Y - Outer.Top);
            if (Clips)
                Win32kHelper.ClipDcRect(Instance, Hdc, 0, 0, Outer.Right - Outer.Left, Outer.Bottom - Outer.Top, false);
            return Level;
        }

        private static bool IsVisible(WinSysHelper Helper, WinWindow Window)
        {
            for (int Depth = 0; Window != null && Depth < Win32kHelper.MaxWindowTreeDepth; Depth++)
            {
                if (!Window.Visible)
                    return false;

                Window = Window.ParentHwnd == 0 ? null : Helper.GetWindow(Window.ParentHwnd);
            }

            return true;
        }
    }
}
