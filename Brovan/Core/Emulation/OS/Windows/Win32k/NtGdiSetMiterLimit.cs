using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiSetMiterLimit : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong BeforePtr = Instance.WinHelper.GetArg(2);
            float Limit = BitConverter.UInt32BitsToSingle(Instance.WinHelper.GetArg32(1));
            bool Done = Win32kHelper.SetMiterLimit(Instance, Instance.WinHelper.GetArg(0), Limit, out float Before);
            if (Done && BeforePtr != 0)
                Done = Instance._emulator.WriteMemory(BeforePtr, BitConverter.SingleToUInt32Bits(Before));
            Instance.SetBooleanSyscallReturn(Done);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
