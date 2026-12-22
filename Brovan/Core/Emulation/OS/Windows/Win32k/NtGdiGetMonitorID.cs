using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetMonitorID : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            uint Length = Instance.WinHelper.GetArg32(1);
            ulong BufferPtr = Instance.WinHelper.GetArg(2);

            ReadOnlySpan<byte> Id = MemoryMarshal.AsBytes((NtUserEnumDisplayDevices.MonitorId + "\0").AsSpan());
            bool Written = Win32kHelper.IsKnownDc(Instance, Hdc) && Id.Length <= Length && Instance.WriteMemory(BufferPtr, Id);
            Instance.SetBooleanSyscallReturn(Written);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
