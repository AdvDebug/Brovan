using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtOpenSemaphore : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong SemaphoreHandlePtr = Instance.WinHelper.GetArg(0);
            ulong DesiredAccess = (uint)Instance.WinHelper.GetArg(1);
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(2);

            return HandleOpenSemaphore(Instance, SemaphoreHandlePtr, DesiredAccess, ObjectAttributesPtr);
        }

        private static NTSTATUS HandleOpenSemaphore(BinaryEmulator Instance, ulong SemaphoreHandlePtr, ulong DesiredAccess, ulong ObjectAttributesPtr)
        {
            if (SemaphoreHandlePtr == 0 || ObjectAttributesPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(SemaphoreHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.TryReadObjectAttributesName(ObjectAttributesPtr, out _, out uint Attributes, out _, out string FullName, out NTSTATUS ObjectNameStatus))
                return ObjectNameStatus;

            if (!Instance.WinHelper.TryLookupNameForOpen(FullName, Attributes, out WinSemaphore? Semaphore, out NTSTATUS Status))
            {
                if (Status == NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND && SharedObjectClient.Covers(Instance, FullName))
                    return SharedObjectClient.CreateOrOpen(Instance, SharedObjectKind.Semaphore, FullName, Attributes, SharedDisposition.Open, default,
                        (AccessMask)(uint)DesiredAccess, SemaphoreHandlePtr);

                return Status;
            }

            WinHandle Handle = Instance.WinHelper.OpenObjectHandle(Semaphore, (AccessMask)(uint)DesiredAccess, WinSysHelper.NewHandleFlagsOf(Attributes));

            return Instance.WinHelper.PublishNewHandle(SemaphoreHandlePtr, Handle.Handle);
        }
    }
}
