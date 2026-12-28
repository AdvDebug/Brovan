using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateSemaphore : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance) => Instance.WinHelper.ResolveCreateDomain(Instance.WinHelper.GetArg(0));

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong SemaphoreHandlePtr = Instance.WinHelper.GetArg(0);
            ulong DesiredAccess = (uint)Instance.WinHelper.GetArg(1);
            ulong ObjectAttributesPtr = Instance.WinHelper.GetArg(2);
            int InitialCount = (int)Instance.WinHelper.GetArg(3);
            int MaximumCount = (int)Instance.WinHelper.GetArg(4);

            NTSTATUS Status = HandleCreateSemaphore(Instance, SemaphoreHandlePtr, DesiredAccess, ObjectAttributesPtr, InitialCount, MaximumCount);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Instance.WinHelper.KernelObjects?.NoteCreateSemaphore(ObjectAttributesPtr, (uint)DesiredAccess);
            return Status;
        }

        private static NTSTATUS HandleCreateSemaphore(BinaryEmulator Instance, ulong SemaphoreHandlePtr, ulong DesiredAccess, ulong ObjectAttributesPtr, int InitialCount, int MaximumCount)
        {
            if (!Instance.IsRegionMapped(SemaphoreHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (MaximumCount <= 0 || InitialCount < 0 || InitialCount > MaximumCount)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.BeginCreateObjectName(ObjectAttributesPtr, out RankedLock.Scope NameScope, out string Name, out uint Attributes);
            using (NameScope)
            {
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                if (!Instance.WinHelper.TryLookupNameForCreate(Name, Attributes, out WinSemaphore? Existing, out Status))
                    return Status;

                AccessMask Permissions = (AccessMask)(uint)DesiredAccess;
                ObjectHandleFlags Flags = WinSysHelper.NewHandleFlagsOf(Attributes);
                if (Existing == null && SharedObjectClient.Covers(Instance, Name))
                {
                    SharedDisposition Disposition = (Attributes & WinSysHelper.OBJ_OPENIF) != 0 ? SharedDisposition.OpenIf : SharedDisposition.Create;
                    return SharedObjectClient.CreateOrOpen(Instance, SharedObjectKind.Semaphore, Name, Attributes, Disposition,
                        new SharedCreation(Count: InitialCount, Maximum: MaximumCount), Permissions, SemaphoreHandlePtr);
                }

                WinHandle Handle = Existing != null
                    ? Instance.WinHelper.OpenObjectHandle(Existing, Permissions, Flags)
                    : Instance.WinHelper.CreateSemaphoreHandle(Name, InitialCount, MaximumCount, Permissions, Flags);

                return Instance.WinHelper.PublishNewHandle(SemaphoreHandlePtr, Handle.Handle, Status);
            }
        }
    }
}
