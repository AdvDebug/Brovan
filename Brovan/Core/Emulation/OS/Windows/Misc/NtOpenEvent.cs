using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtOpenEvent : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => Instance.WinHelper.OpenNamedObject<WinEvent>(SharedObjectKind.Event);
    }
}
