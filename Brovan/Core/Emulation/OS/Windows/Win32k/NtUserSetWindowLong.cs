using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetWindowLong : IWinSyscall
    {
        private const uint ERROR_INVALID_INDEX = 1413;
        private const int GWL_WNDPROC = -4;
        private const int GWL_HINSTANCE = -6;
        private const int GWL_ID = -12;
        private const int GWL_STYLE = -16;
        private const int GWL_EXSTYLE = -20;
        private const int GWL_USERDATA = -21;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            int Index = unchecked((int)(uint)Instance.WinHelper.GetArg(1));
            uint NewValue = (uint)Instance.WinHelper.GetArg(2);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            uint Previous;
            switch (Index)
            {
                case GWL_STYLE:
                    Previous = Window.Style;
                    Win32kHelper.SetWindowLongStyle(Instance, Window, NewValue);
                    break;

                case GWL_EXSTYLE:
                    Previous = Window.ExStyle;
                    Win32kHelper.SetWindowLongExStyle(Instance, Window, NewValue);
                    break;

                case GWL_USERDATA:
                    Previous = (uint)Window.UserData;
                    Window.UserData = NewValue;
                    break;

                case GWL_WNDPROC:
                    Previous = (uint)Window.WndProc;
                    Window.WndProc = NewValue;
                    break;

                case GWL_HINSTANCE:
                    Previous = (uint)Window.InstanceHandle;
                    Window.InstanceHandle = NewValue;
                    break;

                case GWL_ID:
                    if (!Win32kHelper.IsChild(Window))
                    {
                        Previous = (uint)Win32kMenu.ExchangeWindowMenu(Instance, Window, NewValue);
                        break;
                    }

                    Previous = (uint)Window.MenuHandle;
                    Window.MenuHandle = NewValue;
                    break;

                default:
                    if (!Win32kHelper.TryExchangeWindowExtra(Instance, Window, Index, NewValue, 4, out ulong PreviousExtra))
                        return Win32kHelper.FailWithError(Instance, ERROR_INVALID_INDEX);

                    Instance.SetLastWinError(0);
                    Instance.SetRawSyscallReturn((uint)PreviousExtra);
                    return NTSTATUS.STATUS_SUCCESS;
            }

            Instance.WinHelper.MaterializeUserWindow(Window);
            Instance.WinHelper.PresentDesktop();

            Instance.SetLastWinError(0);
            Instance.SetRawSyscallReturn(Previous);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
