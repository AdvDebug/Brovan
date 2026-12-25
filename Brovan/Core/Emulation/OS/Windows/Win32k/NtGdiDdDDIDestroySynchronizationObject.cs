namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDdDDIDestroySynchronizationObject : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (!Win32kDxgk.TryGetHandleArgument(Instance, out DxgkObject Object) || Object is not (DxgkFence or DxgkOpenedSyncObject))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // NT: a paging queue's fence goes with its queue.
            if (Object is DxgkFence { OwnedByPagingQueue: true })
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Instance.WinHelper.DxgkProcess.Destroy(Instance, Object);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
