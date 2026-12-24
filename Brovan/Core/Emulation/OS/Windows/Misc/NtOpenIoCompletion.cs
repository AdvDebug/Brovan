using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtOpenIoCompletion : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => Instance.WinHelper.OpenNamedObject<WinIoCompletion>(TypeIgnoresCase: true);
    }
}
