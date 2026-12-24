using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCreateAcceleratorTable : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
            => Win32kHelper.CreateAcceleratorTable(Instance, Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg32(1));
    }
}
