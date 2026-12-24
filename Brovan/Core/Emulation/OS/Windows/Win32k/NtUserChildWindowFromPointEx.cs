using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserChildWindowFromPointEx : IWinSyscall
    {
        // The POINT takes one slot on x64 and two on x86.
        public NTSTATUS Handle(BinaryEmulator Instance)
            => Win32kHelper.AnswerChildFromPoint(Instance, (uint)Instance.WinHelper.GetArg(Instance.WinHelper.PointerSize == 8 ? 2 : 3), GroupBoxLast: false);
    }
}
