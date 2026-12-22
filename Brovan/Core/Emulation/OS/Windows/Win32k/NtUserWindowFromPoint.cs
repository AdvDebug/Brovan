using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserWindowFromPoint : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Win32kHelper.ReadPointArg(Instance, 0, out int X, out int Y);
            Win32kDpi.ConvertPoint(ref X, ref Y, Win32kDpi.GetThreadContext(Instance), Win32kDpi.ContextPerMonitor);

            Instance.SetLastWinError(0);
            Instance.SetRawSyscallReturn(Win32kHelper.WindowFromPoint(Instance, X, Y));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
