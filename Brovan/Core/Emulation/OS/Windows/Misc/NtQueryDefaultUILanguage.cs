using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryDefaultUILanguage : IWinSyscall
    {
        // NT calls NtQueryInstallUILanguage.
        public NTSTATUS Handle(BinaryEmulator Instance) => new NtQueryInstallUILanguage().Handle(Instance);
    }
}
