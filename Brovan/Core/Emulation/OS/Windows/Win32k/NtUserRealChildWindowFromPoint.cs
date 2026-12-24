using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserRealChildWindowFromPoint : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
            => Win32kHelper.AnswerChildFromPoint(Instance, Win32kHelper.SkipInvisible, GroupBoxLast: true);
    }
}
