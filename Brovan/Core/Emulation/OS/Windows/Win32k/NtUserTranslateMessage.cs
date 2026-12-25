using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserTranslateMessage : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong MessagePtr = Instance.WinHelper.GetArg(0);
            uint Flags = Instance.WinHelper.GetArg32(1);
            bool Done = MessagePtr != 0 && Win32kHelper.TryReadMessage(Instance, MessagePtr, out Win32kMessage Message)
                && Win32kHelper.TranslateMessage(Instance, Message, Flags);
            Instance.SetRawSyscallReturn(Done ? 1UL : 0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
