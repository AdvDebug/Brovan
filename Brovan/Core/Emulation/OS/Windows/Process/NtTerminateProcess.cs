using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtTerminateProcess : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ProcessHandle = Instance.WinHelper.GetArg(0);
            uint ExitCode = (uint)Instance.WinHelper.GetArg(1);

            // NT: NULL ends every thread but the caller. A second call ends the caller too, with the first exit status.
            if (ProcessHandle == 0)
            {
                WinProcess Own = Instance.WinHelper.OwnProcess;
                if (Own.Exiting)
                {
                    TerminateCurrentProcess(Instance, Own.ExitStatus);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Own.ExitStatus = ExitCode;
                Own.Exiting = true;
                TerminateThreads(Instance, ExitCode, true);
                return NTSTATUS.STATUS_SUCCESS;
            }

            NTSTATUS Status = Instance.WinHelper.ResolveProcessHandle(ProcessHandle, AccessMask.ProcessTerminate, out WinProcess Process);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Instance.WinHelper.IsOwnProcess(Process))
            {
                TerminateCurrentProcess(Instance, ExitCode);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Process.Remote != null)
                return Process.Remote.Terminate(ExitCode);

            if (Process.ExitTime != 0)
                return NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

            // A listed process runs nothing, so ending it only marks it exited.
            Instance.WinHelper.UpdateProcessTimes(Process);
            if (!Process.Threadless)
                Process.ExitStatus = ExitCode;
            Process.MarkExited(Instance.GetEmulatedSystemTimeFileTimeUtc());
            Instance.WakeSignal.Bump();
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static void TerminateCurrentProcess(BinaryEmulator Instance, uint ExitCode)
        {
            if ((Instance.Settings.Flags & LogFlags.Important) != 0)
                Instance.TriggerEventMessage($"[{(ExitCode == 0 ? '+' : '!')}] Process asked to be terminated with exit code 0x{ExitCode:X}", LogFlags.Important);

            Direct3DRuntimeChoice.NoteOwnExit();
            Instance.WinHelper.OwnProcess.Exiting = true;
            NtTerminateJobObject.CloseJobsOfExitingProcess(Instance);
            Utils.SetGuestExitCode(Guests.WindowsGuest.PublishExit(Instance, ExitCode));
            TerminateThreads(Instance, ExitCode, false);
            Instance.WinHelper.HideDesktopWindow();
            Instance.MarkGuestEnded();
            Instance.StopEmulation();
        }

        private static void TerminateThreads(BinaryEmulator Instance, uint ExitCode, bool SpareCaller)
        {
            uint Caller = (uint)Instance.CurrentThreadId;
            List<EmulatedThread> Threads = new List<EmulatedThread>(Instance.Threads.Values);

            foreach (EmulatedThread Thread in Threads)
            {
                if (Thread == null || Thread.State == EmulatedThreadState.Terminated)
                    continue;

                bool Self = Instance.CurrentThread != null && Thread.ThreadId == Caller;
                if (Self && SpareCaller)
                    continue;

                using BinaryEmulator.ThreadClaim Claim = Self ? default : Instance.WaitUntilParked(Thread);

                // Without a spared caller the process ends, and emulator dispose releases its threads.
                NtTerminateThread.End(Instance, Thread, ExitCode, ReleaseResources: SpareCaller);
            }

            Instance.WakeSignal.Bump();
        }
    }
}
