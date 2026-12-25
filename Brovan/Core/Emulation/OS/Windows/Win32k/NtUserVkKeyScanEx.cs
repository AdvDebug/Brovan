using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserVkKeyScanEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            char Character = (char)Instance.WinHelper.GetArg32(0);
            Instance.SetRawSyscallReturn(unchecked((ulong)Win32kHelper.FindKeyOfCharacter(Character)));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
