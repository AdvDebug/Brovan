using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetKeyboardState : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Span<byte> Keys = stackalloc byte[Win32kHelper.KeyStateSize];
            if (!Instance.ReadMemory(Instance.WinHelper.GetArg(0), Keys, Win32kHelper.KeyStateSize))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Win32kHelper.SetKeyboardState(Instance, Keys);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
