using System;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetThreadState : IWinSyscall
    {
        private const uint ThreadStateCaptureWindow = 0x2;
        private const uint ThreadStateInputState = 0x5;
        private const uint ThreadStateMessageExtraInfo = 0x7;
        private const uint ThreadStateMessageTime = 0x9;
        private const uint ThreadStateWin32ThreadInfo = 0xE;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Routine;

            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                Routine = (uint)Instance.WinHelper.GetArg(0);
            }
            else
            {
                Routine = (uint)Instance.WinHelper.GetArg(0);
            }

            if (Routine == ThreadStateCaptureWindow)
            {
                Instance.SetRawSyscallReturn(Win32kHelper.GetCaptureOfThread(Instance, Instance.CurrentThread?.ThreadId ?? 0));
                return NTSTATUS.STATUS_SUCCESS;
            }

            // NT looks at more kinds than it answers for, so posted messages are seen afterwards too.
            if (Routine == ThreadStateInputState)
            {
                const uint Asked = Win32kHelper.QS_ALLINPUT & ~Win32kHelper.QS_HOTKEY;
                uint Status = Win32kHelper.GetQueueStatus(Instance, Asked, Looks: true);
                Instance.SetBooleanSyscallReturn((Status & (Win32kHelper.QS_KEY | Win32kHelper.QS_MOUSEBUTTON)) != 0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Routine == ThreadStateMessageTime)
            {
                WindowsThreadState Reader = WinEmulatedThread.TryGetState(Instance.CurrentThread);
                Instance.SetRawSyscallReturn(Reader == null ? 0 : (ulong)(long)(int)Reader.LastMessageTime);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Routine == ThreadStateMessageExtraInfo)
            {
                Instance.SetRawSyscallReturn(WinEmulatedThread.TryGetState(Instance.CurrentThread)?.MessageExtraInfo ?? 0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Routine != ThreadStateWin32ThreadInfo)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            EmulatedThread Thread = Instance.CurrentThread;
            if (Thread == null || WinEmulatedThread.GetState(Thread).Teb == 0)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }

            ulong ThreadInfo = Instance.WinHelper.EnsureUserThreadInfo(Thread);
            if (ThreadInfo == 0)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }

            Instance.SetRawSyscallReturn(ThreadInfo);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
