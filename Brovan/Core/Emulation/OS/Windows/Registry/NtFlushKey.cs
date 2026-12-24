using System;
using System.Threading.Tasks;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class NtFlushKey : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            Task<NTSTATUS> Flushed = Instance.WinHelper.TakeRetriedHostWork<Task<NTSTATUS>>();
            if (Flushed != null)
                return Flushed.Result;

            // NT asks for no access.
            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(Instance.WinHelper.GetArg(0), AccessMask.GiveTemp, out WinRegKey Key);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Instance.WinHelper.IsRegistryKeyDeleted(Key))
                return NTSTATUS.STATUS_KEY_DELETED;

            Action? HostFlush = Key.HasParsedKey ? Key.Hive.TakeFlush() : null;
            if (HostFlush == null)
                return NTSTATUS.STATUS_SUCCESS;

            string MountPoint = Key.Hive.NtMountPoint;
            return Instance.WinHelper.RunParked(() =>
            {
                try
                {
                    HostFlush();
                    return NTSTATUS.STATUS_SUCCESS;
                }
                catch (Exception Ex)
                {
                    Utils.LogError($"[NtFlushKey] {MountPoint}: {Ex.Message}");
                    return NTSTATUS.STATUS_REGISTRY_IO_FAILED;
                }
            });
        }
    }
}
