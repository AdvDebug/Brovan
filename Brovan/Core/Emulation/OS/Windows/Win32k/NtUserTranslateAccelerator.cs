using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserTranslateAccelerator : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
            => Win32kHelper.TranslateAccelerator(Instance, Instance.WinHelper.GetArg(0), Instance.WinHelper.GetArg(1), Instance.WinHelper.GetArg(2));
    }
}
