using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtCreateDirectoryObject : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong DirectoryHandlePtr = Instance.WinHelper.GetArg(0);
            AccessMask DesiredAccess = (AccessMask)(uint)Instance.WinHelper.GetArg(1);

            if (!Instance.IsMemoryRangeMapped(DirectoryHandlePtr, (uint)Instance.WinHelper.PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ReadCreateObjectName(Instance.WinHelper.GetArg(2), out string Name, out uint Attributes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!Instance.WinHelper.TryLookupNameForCreate(Name, Attributes, out WinObjectDirectory Directory, out Status, TypeIgnoresCase: true))
                return Status;

            AccessMask Grantable = Directory != null ? Instance.WinHelper.GetGrantableAccess(Directory) : AccessMask.DirectoryAllAccess;
            if (!WinSysHelper.TryGrantObjectAccess(DesiredAccess, WinSysHelper.ObjectAccessKind.Directory, Grantable, out AccessMask Granted))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if (Directory == null && Name != null)
            {
                if (!SharedObjectClient.Covers(Instance, Name))
                    return NTSTATUS.STATUS_NOT_SUPPORTED;

                SharedDisposition Disposition = (Attributes & WinSysHelper.OBJ_OPENIF) != 0 ? SharedDisposition.OpenIf : SharedDisposition.Create;
                return SharedObjectClient.CreateOrOpen(Instance, SharedObjectKind.Directory, Name, Attributes, Disposition, default, Granted, DirectoryHandlePtr);
            }

            Directory ??= new WinObjectDirectory(Instance.WinHelper.GenerateAnonymousObjectName("Directory_"), AccessMask.DirectoryAllAccess, AccessMask.None,
                AccessMask.SymbolicLinkAllAccess);
            WinHandle Handle = Instance.WinHelper.OpenObjectHandle(Directory, Granted, WinSysHelper.NewHandleFlagsOf(Attributes));
            return Instance.WinHelper.PublishNewHandle(DirectoryHandlePtr, Handle.Handle, Status);
        }
    }
}
