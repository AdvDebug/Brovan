using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtWaitForKeyedEvent : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => WinKeyedEvent.Meet(Instance, Releases: false);
    }
}
