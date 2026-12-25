using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetMiterLimit : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Instance.SetBooleanSyscallReturn(Win32kHelper.TryGetMiterLimit(Instance, Instance.WinHelper.GetArg(0), out float Limit)
                && Instance._emulator.WriteMemory(Instance.WinHelper.GetArg(1), BitConverter.SingleToUInt32Bits(Limit)));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
