using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserPeekMessage : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong MessagePtr = Instance.WinHelper.GetArg(0);
            ulong Hwnd = Instance.WinHelper.GetArg(1);
            uint MinMessage = (uint)Instance.WinHelper.GetArg(2);
            uint MaxMessage = (uint)Instance.WinHelper.GetArg(3);
            uint Flags = (uint)Instance.WinHelper.GetArg(4);

            WindowsThreadState Reader = WinEmulatedThread.TryGetState(Instance.CurrentThread);
            if (Win32kHelper.TryTakeApprovedInput(Reader, out Win32kMessage Input))
                return Give(Instance, MessagePtr, Input, Reader, Flags, Approved: true);

            if (Win32kQueuePort.TryCollectFirst(Instance, Instance.CurrentThread))
                return NTSTATUS.STATUS_PENDING;

            if (Reader != null)
                Reader.LastQueueRead = Instance.EmulatedTickCount64;

            if (!Win32kHelper.TryGetWindowFilter(Instance, Hwnd, out ulong HwndFilter))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            Win32kHelper.DrainHostEvents(Instance);

            uint WakeMask = Win32kHelper.WakeMaskFromPeekFlags(Flags);
            if ((WakeMask & Win32kHelper.QS_SENDMESSAGE) != 0
                && Win32kHelper.ReceiveNotification(Instance, Instance.WinHelper.GetSyscallRip()))
            {
                return NTSTATUS.STATUS_SUCCESS;
            }

            bool Remove = Win32kHelper.RemoveFlagSet(Flags);
            if (!Win32kHelper.TryGetMessage(Instance, HwndFilter, MinMessage, MaxMessage, WakeMask, Remove, Instance.CurrentThread?.ThreadId ?? 0, out Win32kMessage Message))
            {
                Instance.SetLastWinError(0);
                if (Win32kHelper.TryDeliverWindowPosChanged(Instance, 0))
                    return NTSTATUS.STATUS_SUCCESS;

                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            return Give(Instance, MessagePtr, Message, Reader, Flags, Approved: false);
        }

        private static NTSTATUS Give(BinaryEmulator Instance, ulong MessagePtr, in Win32kMessage Message, WindowsThreadState Reader, uint Flags, bool Approved)
        {
            if (MessagePtr == 0 || !Win32kHelper.TryCompleteRead(Instance, MessagePtr, Message, Reader, Flags, Approved, out bool CallbackEntered))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            if (CallbackEntered || Win32kHelper.TryDeliverWindowPosChanged(Instance, 1))
                return NTSTATUS.STATUS_SUCCESS;

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
