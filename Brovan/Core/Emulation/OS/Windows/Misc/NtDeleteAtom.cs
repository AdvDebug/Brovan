using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtDeleteAtom : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => Instance.WinHelper.GlobalAtoms.Delete((ushort)Instance.WinHelper.GetArg(0));
    }
}
