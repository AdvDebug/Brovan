namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIOpenSyncObjectFromNtHandle : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;
            Span<byte> NtHandle = stackalloc byte[PointerSize];
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, NtHandle))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(WinSysHelper.ReadPointerField(NtHandle, 0, (uint)PointerSize),
                AccessMask.ReadControl, out DxgkSharedSyncObject Shared);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            Status = Shared.TryOpen(Instance, Process, out DxgkOpenedSyncObject Opened);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Instance.WinHelper.WriteUInt32(ArgumentsPtr + (ulong)PointerSize, Opened.Handle))
                return NTSTATUS.STATUS_SUCCESS;

            Process.Destroy(Instance, Opened);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
