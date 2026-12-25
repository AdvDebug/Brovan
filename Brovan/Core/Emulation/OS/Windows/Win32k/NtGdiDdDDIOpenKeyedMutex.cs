using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIOpenKeyedMutex : IWinSyscall
    {
        private const int OffsetHandle = 4;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            DxgkProcess Process = Instance.WinHelper.DxgkProcess;
            if (!Win32kDxgk.TryReadHandleArgument(Instance, out uint SharedHandle)
                || !DxgkGlobalShare.TryFind(Process, SharedHandle, out DxgkKeyedMutex Mutex))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Mutex.TryOpen(Instance, Process, 0, 0, out DxgkKeyedMutexHandle Opened);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Instance.WinHelper.WriteUInt32(Instance.WinHelper.GetArg(0) + OffsetHandle, Opened.Handle))
                return NTSTATUS.STATUS_SUCCESS;

            Process.Destroy(Instance, Opened);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }
    }
}
