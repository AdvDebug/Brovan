using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueueApcThreadEx2 : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong ThreadHandle = Instance.WinHelper.GetArg(0);
            ulong ReserveHandle = Instance.WinHelper.GetArg(1);
            uint ApcFlags = (uint)Instance.WinHelper.GetArg(2);
            ulong ApcRoutine = Instance.WinHelper.GetArg(3);
            ulong ApcArgument1 = Instance.WinHelper.GetArg(4);
            ulong ApcArgument2 = Instance.WinHelper.GetArg(5);
            ulong ApcArgument3 = Instance.WinHelper.GetArg(6);

            if ((ApcFlags & ~(WinPendingUserApc.SpecialUserApc | WinPendingUserApc.CallbackDataContext)) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // WOW64 has no special user APC.
            if ((ApcFlags & WinPendingUserApc.SpecialUserApc) != 0 && Instance.WinHelper.PointerSize == 4)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            EmulatedThread Thread = NtQueueApcThread.GetTargetThread(Instance, ThreadHandle);
            return NtQueueApcThread.Queue(Instance, Thread, ApcFlags, ApcRoutine, ApcArgument1, ApcArgument2, ApcArgument3);
        }
    }
}