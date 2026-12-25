using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserQueryWindow : IWinSyscall
    {
        private const uint QUERY_WINDOW_UNIQUE_PROCESS_ID = 0x00;
        private const uint QUERY_WINDOW_REAL_ID = 0x01;
        private const uint QUERY_WINDOW_UNIQUE_THREAD_ID = 0x02;
        private const uint QUERY_WINDOW_ACTIVE = 0x03;
        private const uint QUERY_WINDOW_FOCUS = 0x04;
        private const uint QUERY_WINDOW_ISHUNG = 0x05;
        private const uint QUERY_WINDOW_FOREGROUND = 0x07;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Index = (uint)Instance.WinHelper.GetArg(1);

            WinWindow Window = Instance.WinHelper.GetSessionOrSystemWindow(Hwnd);
            if (Window == null)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            bool OfOthers = Window.OtherProcessId != null;
            ulong Result = 0;

            switch (Index)
            {
                case QUERY_WINDOW_UNIQUE_PROCESS_ID:
                case QUERY_WINDOW_REAL_ID:
                    Result = Window.OtherProcessId ?? Instance.WinHelper.PID;
                    break;

                case QUERY_WINDOW_UNIQUE_THREAD_ID:
                    Result = Window.OwnerThreadId;
                    break;

                case QUERY_WINDOW_ACTIVE:
                    Result = OfOthers ? 0 : Instance.WinHelper.ActiveWindow;
                    break;

                case QUERY_WINDOW_FOCUS:
                    Result = OfOthers ? 0 : Instance.WinHelper.FocusWindow;
                    break;

                case QUERY_WINDOW_ISHUNG:
                    Result = !OfOthers && Win32kHelper.IsHungWindow(Instance, Window) ? 1UL : 0UL;
                    break;

                case QUERY_WINDOW_FOREGROUND:
                    Result = Instance.WinHelper.GetDesktopForegroundWindow() == Hwnd ? 1ul : 0ul;
                    break;

            }

            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}