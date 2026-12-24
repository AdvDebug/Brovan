using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCallNextHookEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            int Code = (int)Instance.WinHelper.GetArg(0);
            ulong WParam = Instance.WinHelper.GetArg(1);
            ulong LParam = Instance.WinHelper.GetArg(2);
            return Instance.WinHelper.Hooks.CallNext(Code, WParam, LParam);
        }
    }
}
