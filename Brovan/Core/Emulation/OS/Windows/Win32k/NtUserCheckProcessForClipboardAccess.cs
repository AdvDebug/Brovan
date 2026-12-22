using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCheckProcessForClipboardAccess : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint ProcessId = Instance.WinHelper.GetArg32(0);
            ulong GrantedPtr = Instance.WinHelper.GetArg(1);

            bool Own = ProcessId == Instance.WinHelper.PID;
            if (!Own && !Instance.WinHelper.IsProcessOfSession(ProcessId))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            // NT grants it to a process in the foreground, which Brovan knows of this process alone.
            bool Granted = Own && Instance.WinHelper.GetWindow(Instance.WinHelper.GetForegroundWindow()) != null;
            if (!Instance._emulator.WriteMemory(GrantedPtr, Granted ? 1u : 0u, sizeof(uint)))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
