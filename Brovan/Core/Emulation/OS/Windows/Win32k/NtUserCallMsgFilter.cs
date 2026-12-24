using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCallMsgFilter : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong MessagePtr = Instance.WinHelper.GetArg(0);
            int Code = (int)Instance.WinHelper.GetArg(1);

            byte[] Message = new byte[Win32kHelper.MessageSize(Instance.WinHelper.PointerSize == 8)];
            if (!Instance.ReadMemory(MessagePtr, Message, (uint)Message.Length))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            if (!new WinMessageFilter(new WindowHookEvent { Code = Code, Data = Message }).Begin(Instance))
                Instance.SetBooleanSyscallReturn(false);

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
