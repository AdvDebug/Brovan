using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal sealed class NtUserBuildHimcList : IWinSyscall
    {
        private const uint EveryThread = uint.MaxValue;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint ThreadId = (uint)Instance.WinHelper.GetArg(0);
            uint Capacity = (uint)Instance.WinHelper.GetArg(1);
            ulong List = Instance.WinHelper.GetArg(2);
            ulong Count = Instance.WinHelper.GetArg(3);
            if (ThreadId != 0 && ThreadId != EveryThread && !Instance.WinHelper.IsUserThread(ThreadId))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint EntrySize = (uint)Instance.WinHelper.PointerSize;
            if (Capacity > uint.MaxValue / EntrySize)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Capacity == 0 ? NTSTATUS.STATUS_SUCCESS : Instance.WinHelper.ProbeForWrite(List, Capacity * EntrySize);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return Instance._emulator.WriteMemory(Count, 0u, 4) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
