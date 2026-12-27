using System.Collections.Generic;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserSetThreadLayoutHandles : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Next = (uint)Instance.WinHelper.GetArg(0);
            uint Expected = (uint)Instance.WinHelper.GetArg(1);
            IReadOnlyList<uint> Layouts = Win32kHelper.GetKeyboardLayouts(Instance);
            Instance.SetBooleanSyscallReturn(Layouts.Count != 0 && Layouts[0] == Expected && Layouts[0] == Next);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
