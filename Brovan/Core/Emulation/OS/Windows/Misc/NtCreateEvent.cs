using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateEvent : IWinSyscall
    {
        public WinSyscallDomain Domain => WinSyscallDomain.Resolved;

        public WinSyscallDomain ResolveDomain(BinaryEmulator Instance) => Instance.WinHelper.ResolveCreateDomain(Instance.WinHelper.GetArg(0));

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong EventHandlePtr = Instance.WinHelper.GetArg(0);
            ulong DesiredAccess = (uint)Instance.WinHelper.GetArg(1);
            ulong ObjectAttributes = Instance.WinHelper.GetArg(2);
            uint EventType = (uint)Instance.WinHelper.GetArg(3);
            bool InitialState = (byte)Instance.WinHelper.GetArg(4) != 0;

            if (EventHandlePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.IsRegionMapped(EventHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (EventType > 1)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.BeginCreateObjectName(ObjectAttributes, out RankedLock.Scope NameScope, out string Name, out uint Attributes);
            using (NameScope)
            {
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                if (!Instance.WinHelper.TryLookupNameForCreate(Name, Attributes, out WinEvent? Existing, out Status))
                    return Status;

                AccessMask Permissions = (AccessMask)(uint)DesiredAccess;
                ObjectHandleFlags Flags = WinSysHelper.NewHandleFlagsOf(Attributes);
                if (Existing == null && SharedObjectClient.Covers(Instance, Name))
                {
                    SharedDisposition Disposition = (Attributes & WinSysHelper.OBJ_OPENIF) != 0 ? SharedDisposition.OpenIf : SharedDisposition.Create;
                    return SharedObjectClient.CreateOrOpen(Instance, SharedObjectKind.Event, Name, Attributes, Disposition,
                        new SharedCreation(ManualReset: EventType == 0, Signaled: InitialState), Permissions, EventHandlePtr);
                }

                WinHandle Handle = Existing != null
                    ? Instance.WinHelper.OpenObjectHandle(Existing, Permissions, Flags)
                    : Instance.WinHelper.CreateEventHandle(Name, EventType, InitialState, Permissions, Flags);

                return Instance.WinHelper.PublishNewHandle(EventHandlePtr, Handle.Handle, Status);
            }
        }
    }
}
