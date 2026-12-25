using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetPath : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            int Count = Win32kHelper.GetPath(Instance, Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg(1), Instance.WinHelper.GetArg(2), unchecked((int)Instance.WinHelper.GetArg32(3)));
            Instance.SetRawSyscallReturn(unchecked((uint)Count));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
