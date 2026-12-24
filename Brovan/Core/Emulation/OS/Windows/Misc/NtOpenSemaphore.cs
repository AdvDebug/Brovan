using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtOpenSemaphore : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance) => Instance.WinHelper.OpenNamedObject<WinSemaphore>(SharedObjectKind.Semaphore);
    }
}
