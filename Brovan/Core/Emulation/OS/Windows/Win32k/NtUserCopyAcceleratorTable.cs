using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCopyAcceleratorTable : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
            => Win32kHelper.CopyAcceleratorTable(Instance, Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg(1), (int)Instance.WinHelper.GetArg32(2));
    }
}
