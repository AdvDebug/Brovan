using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtDeleteKey : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong KeyHandle = Instance.WinHelper.GetArg(0);

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(KeyHandle, AccessMask.Delete, out WinRegKey RegKey);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] NtDeleteKey Running with the FullPath: {RegKey.FullPath}", LogFlags.Syscall);

            // NT: a key that is gone deletes again with success.
            if (Instance.WinHelper.IsRegistryKeyDeleted(RegKey))
                return NTSTATUS.STATUS_SUCCESS;

            if (!Instance.WinHelper.DeleteRegistryKey(RegKey, out RegistryDeleteStatus DeleteStatus))
            {
                switch (DeleteStatus)
                {
                    case RegistryDeleteStatus.HasSubKeys:
                        return NTSTATUS.STATUS_CANNOT_DELETE;
                    case RegistryDeleteStatus.NotWritable:
                        return NTSTATUS.STATUS_ACCESS_DENIED;
                    default:
                        return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
                }
            }

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
