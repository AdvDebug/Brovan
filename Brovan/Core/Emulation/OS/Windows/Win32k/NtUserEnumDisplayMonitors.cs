using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserEnumDisplayMonitors : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong EnumProc = Instance.WinHelper.GetArg(2);
            ulong CallbackData = Instance.WinHelper.GetArg(3);

            ulong Monitor = Instance.WinHelper.GetPrimaryMonitorHandle();
            if (Monitor == 0)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (EnumProc == 0)
            {
                Instance.SetRawSyscallReturn(1);
                return NTSTATUS.STATUS_SUCCESS;
            }

            ulong Rect = Instance.WinHelper.EnsureGuestCallScratch();
            if (Rect == 0)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Win32kHelper.TryWriteGuestRect(Instance, Rect, Win32kDpi.GetScreenRect(Win32kDpi.GetThreadContext(Instance)));
            if (!Instance.WinHelper.BeginGuestCall(EnumProc, Monitor, Hdc, Rect, CallbackData, 1))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
