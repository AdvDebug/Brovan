using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserDisableThreadIme : IWinSyscall
    {
        private const uint EveryThread = uint.MaxValue;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            // Every thread has its input methods disabled already.
            uint ThreadId = (uint)Instance.WinHelper.GetArg(0);
            Instance.SetBooleanSyscallReturn(ThreadId is 0 or EveryThread || Instance.WinHelper.IsUserThread(ThreadId));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
