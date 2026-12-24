using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtReleaseKeyedEvent : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => WinKeyedEvent.Meet(Instance, Releases: true);
    }
}
