using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class NtNotifyChangeDirectoryFileEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => NtNotifyChangeDirectoryFile.Notify(Instance, (uint)Instance.WinHelper.GetArg(9));
    }
}
