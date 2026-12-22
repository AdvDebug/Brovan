namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserFindWindowEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ParentHwnd = Instance.WinHelper.GetArg(0);
            bool InDesktop = Instance.WinHelper.IsDesktopWindow(ParentHwnd);
            if (InDesktop)
                ParentHwnd = 0;
            ulong ChildAfterHwnd = Instance.WinHelper.GetArg(1);
            ulong ClassNamePtr = Instance.WinHelper.GetArg(2);
            ulong WindowNamePtr = Instance.WinHelper.GetArg(3);

            WinWindow Parent = null;
            if (Win32kMessageOnlyParent.IsHwndMessage(ParentHwnd))
                ParentHwnd = Win32kMessageOnlyParent.HwndMessage;
            else if (ParentHwnd != 0 && (Parent = Instance.WinHelper.GetWindow(ParentHwnd)) == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            // NT: the taskbar has no sibling of its class.
            if (ParentHwnd == 0 && Instance.WinHelper.IsTaskbarWindow(ChildAfterHwnd))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            WinWindow ChildAfter = null;
            if (ChildAfterHwnd != 0 && (ChildAfter = Instance.WinHelper.GetWindow(ChildAfterHwnd)) == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            ulong PointerSize = (ulong)Instance.WinHelper.PointerSize;
            if (!Instance.WinHelper.TryReadPointer(ClassNamePtr + PointerSize, out ulong ClassBuffer))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            // NT: a Buffer at or below 0xFFFF is the class atom, and atom 0 is any class.
            string ClassName = null;
            bool ClassKnown = true;
            if (ClassBuffer > 0xFFFF)
            {
                if (!Instance.WinHelper.TryReadUnicodeString(ClassNamePtr, out ClassName, out _))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

                // NT: UserFindAtom refuses an empty name.
                if (ClassName.Length == 0)
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_NAME);
            }
            else if (ClassBuffer != 0)
            {
                ClassKnown = Instance.WinHelper.TryGetAtomName((ushort)ClassBuffer, out ClassName);
            }

            if (!Instance.WinHelper.TryReadPointer(WindowNamePtr + PointerSize, out ulong TitleBuffer))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            string Title = null;
            if (TitleBuffer != 0 && !Instance.WinHelper.TryReadUnicodeString(WindowNamePtr, out Title, out _))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            WinWindow Found = null;
            if (ClassKnown && (ChildAfter == null || ChildAfter.ParentHwnd == ParentHwnd))
            {
                if (ParentHwnd != 0)
                {
                    Parent ??= Instance.WinHelper.GetWindow(ParentHwnd);
                    Found = Parent == null ? null : FindIn(Instance, Parent.Children, false, ChildAfterHwnd, ClassName, Title);
                }
                else
                {
                    // NT: the desktop's children from the top, then the message-only windows when no child is given.
                    Found = FindIn(Instance, Instance.WinHelper.TopLevelWindows, true, ChildAfterHwnd, ClassName, Title);
                    if (Found == null && string.IsNullOrEmpty(Title) && string.Equals(ClassName, Taskbar.ClassName, StringComparison.OrdinalIgnoreCase))
                        Found = Instance.WinHelper.FindTaskbarWindow();
                    if (Found == null && ChildAfter == null && !InDesktop && Instance.WinHelper.GetWindow(Win32kMessageOnlyParent.HwndMessage) is WinWindow MessageRoot)
                        Found = FindIn(Instance, MessageRoot.Children, false, 0, ClassName, Title);
                }
            }

            Instance.SetRawSyscallReturn(Found?.Hwnd ?? 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static WinWindow FindIn(BinaryEmulator Instance, List<ulong> Windows, bool TopLast, ulong ChildAfterHwnd, string ClassName, string Title)
        {
            int Start = 0;
            if (ChildAfterHwnd != 0)
            {
                int At = Windows.IndexOf(ChildAfterHwnd);
                if (At < 0)
                    return null;

                Start = TopLast ? Windows.Count - At : At + 1;
            }

            for (int i = Start; i < Windows.Count; i++)
            {
                WinWindow Window = Instance.WinHelper.GetWindow(Windows[TopLast ? Windows.Count - 1 - i : i]);
                if (Window == null)
                    continue;

                if (ClassName != null && !string.Equals(Window.ClassName, ClassName, StringComparison.OrdinalIgnoreCase))
                    continue;

                if (Title != null && !string.Equals(Window.Title ?? string.Empty, Title, StringComparison.OrdinalIgnoreCase))
                    continue;

                return Window;
            }

            return null;
        }
    }
}
