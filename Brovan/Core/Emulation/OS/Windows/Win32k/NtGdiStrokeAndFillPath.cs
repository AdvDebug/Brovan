using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiStrokeAndFillPath : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetBooleanSyscallReturn(Win32kHelper.DrawDcPath(Instance, Instance.WinHelper.GetArg(0), Strokes: true, Fills: true));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
