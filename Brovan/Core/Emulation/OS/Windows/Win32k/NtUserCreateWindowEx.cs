using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCreateWindowEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            const uint ERROR_INVALID_WINDOW_HANDLE = 1400;

            ulong exStyleArg = Instance.WinHelper.GetArg(0);
            ulong ClassNamePtr = Instance.WinHelper.GetArg(1);
            ulong ClassVersionPtr = Instance.WinHelper.GetArg(2);
            ulong WindowNamePtr = Instance.WinHelper.GetArg(3);
            ulong StyleArg = Instance.WinHelper.GetArg(4);
            int x = unchecked((int)Instance.WinHelper.GetArg(5));
            int y = unchecked((int)Instance.WinHelper.GetArg(6));
            int width = unchecked((int)Instance.WinHelper.GetArg(7));
            int height = unchecked((int)Instance.WinHelper.GetArg(8));
            ulong ParentHwnd = Instance.WinHelper.GetArg(9);
            ulong MenuHandle = Instance.WinHelper.GetArg(10);
            ulong InstanceHandle = Instance.WinHelper.GetArg(11);
            ulong CreateParam = Instance.WinHelper.GetArg(12);

            bool InDesktop = Instance.WinHelper.IsDesktopWindow(ParentHwnd);
            if (InDesktop)
                ParentHwnd = 0;
            else if (Win32kMessageOnlyParent.IsHwndMessage(ParentHwnd))
            {
                Win32kMessageOnlyParent.Ensure(Instance);
                ParentHwnd = Win32kMessageOnlyParent.HwndMessage;
            }
            else if (ParentHwnd != 0 && Instance.WinHelper.GetWindow(ParentHwnd) == null)
                return Win32kHelper.FailWithError(Instance, ERROR_INVALID_WINDOW_HANDLE);

            uint Style = (uint)StyleArg;
            bool Child = (Style & (Win32kHelper.WindowStyleChild | Win32kHelper.WindowStylePopup)) == Win32kHelper.WindowStyleChild;
            if (Child && ParentHwnd == 0 && !InDesktop)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_TLW_WITH_WSCHILD);

            // Without WS_CHILD the argument is a menu for the bar.
            WinMenu BarMenu = null;
            if (!Child && MenuHandle != 0)
            {
                BarMenu = Win32kMenu.Validate(Instance, MenuHandle);
                if (BarMenu == null)
                {
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }
            }

            // ClassVersionPtr holds the class identity, even for unversioned classes.
            WinWindowClass WindowClass = null;
            if (ClassVersionPtr != 0 && ClassVersionPtr <= 0xFFFF)
            {
                WindowClass = Instance.WinHelper.GetWindowClass((ushort)ClassVersionPtr);
            }
            else if (ClassVersionPtr != 0)
            {
                string ClassName = null;
                if (ClassNamePtr > 0xFFFF)
                    ClassName = Win32kHelper.ReadLargeString(Instance, ClassNamePtr);
                else if (ClassNamePtr != 0)
                    Instance.WinHelper.TryGetAtomName((ushort)ClassNamePtr, out ClassName);

                string ClassVersion = Win32kHelper.ReadLargeString(Instance, ClassVersionPtr);
                WindowClass = Instance.WinHelper.GetWindowClass(InstanceHandle, ClassName ?? ClassVersion, ClassVersion);
            }

            // Answering "no such class" is what makes user32 register a standard control and call back in.
            if (WindowClass == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_CANNOT_FIND_WND_CLASS);

            string title = Win32kHelper.ReadLargeString(Instance, WindowNamePtr) ?? string.Empty;
            ulong hwnd = Instance.WinHelper.ReserveUserHandle(WinSysHelper.UserHandleTypeWindow);

            uint ExStyle = (uint)exStyleArg;

            // Without WS_CHILD the argument names the owner, not the parent. NT owns by its top-level window.
            ulong OwnerHwnd = 0;
            if (!Child && ParentHwnd != Win32kMessageOnlyParent.HwndMessage)
            {
                OwnerHwnd = Win32kHelper.GetTopLevelWindow(Instance, Instance.WinHelper.GetWindow(ParentHwnd))?.Hwnd ?? 0;
                ParentHwnd = 0;
            }

            // NT adds these implied styles.
            if (!Child)
                Style |= Win32kHelper.WindowStyleClipSiblings;

            bool Overlapped = (Style & (Win32kHelper.WindowStyleChild | Win32kHelper.WindowStylePopup)) == 0;
            if (Overlapped)
                Style |= Win32kHelper.WindowStyleCaption;

            // NT: NeedsWindowEdge, with the image version NtUserCreateWindowEx gets in its 15th argument.
            ushort ExpWinVer = (ushort)Instance.WinHelper.GetArg(14);
            ExStyle = Overlapped || Win32kHelper.NeedsWindowEdge(Style, ExStyle, ExpWinVer >= 0x400)
                ? ExStyle | Win32kHelper.WindowExStyleWindowEdge
                : ExStyle & ~Win32kHelper.WindowExStyleWindowEdge;

            uint DpiContext = Win32kDpi.GetCreationContext(Instance, Child ? Instance.WinHelper.GetWindow(ParentHwnd) : null);
            Win32kHelper.ResolveDefaultPlacement(Instance, Style, DpiContext, ref x, ref y, ref width, ref height);

            // NT ConstrainWindowSIZERECT.
            x = Math.Clamp(x, short.MinValue, short.MaxValue);
            y = Math.Clamp(y, short.MinValue, short.MaxValue);
            width = Math.Clamp(width, 0, ushort.MaxValue);
            height = Math.Clamp(height, 0, ushort.MaxValue);

            WinWindow window = new WinWindow
            {
                Hwnd = hwnd,
                ClassAtom = WindowClass.Atom,
                Title = title,
                ClassName = string.IsNullOrEmpty(WindowClass.Name) ? "#UNNAMED" : WindowClass.Name,
                Visible = (Style & Win32kHelper.WindowStyleVisible) != 0,
                Style = Style,
                ExStyle = ExStyle,
                X = x,
                Y = y,
                Width = (uint)width,
                Height = (uint)height,
                ParentHwnd = ParentHwnd,
                OwnerHwnd = OwnerHwnd,
                MenuHandle = Child ? MenuHandle : 0,
                InstanceHandle = InstanceHandle,
                CreateParam = CreateParam,
                OwnerThreadId = Instance.CurrentThread?.ThreadId ?? 0,
                WndProc = WindowClass.WndProc,
                ActivationContext = Instance.WinHelper.GetArg(16),
                DpiContext = DpiContext,
                WindowExtraBytes = WindowClass.WindowExtraBytes,
                Dirty = true,
            };

            Instance.WinHelper.RegisterWindow(window);
            if (BarMenu != null)
            {
                window.MenuBarStale = true;
                Win32kMenu.LockWindowMenu(Instance, window, BarMenu, System: false);
            }
            Instance.SetLastWinError(0);

            WinWindowCreation Creation = new WinWindowCreation { Hwnd = hwnd };
            if (!Child && BarMenu == null && Win32kMenu.BeginLoadClassMenu(Instance, WindowClass, Creation))
                return NTSTATUS.STATUS_SUCCESS;

            if (Win32kHelper.SendWindowCreateMessage(Instance, window, Win32kHelper.WM_NCCREATE, Creation))
                return NTSTATUS.STATUS_SUCCESS;

            Win32kHelper.ReturnAfterNotifications(Instance, hwnd);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}