using static Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCreateDesktopEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong ObjectAttributes = Helper.GetArg(0);
            AccessMask DesiredAccess = (AccessMask)(uint)Helper.GetArg(4);
            uint HeapKilobytes = (uint)Helper.GetArg(5);

            NTSTATUS Status = Helper.ReadOptionalObjectName(ObjectAttributes, out ulong RootDirectory, out uint Attributes, out string Name);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return FailWithStatus(Instance, Status);

            // NT: the root has to be a window station handle. user32 passes the process's.
            if (RootDirectory == 0)
                return FailWithError(Instance, ERROR_BAD_PATHNAME);

            WinWindowStation Station = Helper.HandleManager.GetObjectByHandle<WinWindowStation>(RootDirectory);
            if (Station == null || Name.Length == 0)
                return FailWithError(Instance, ERROR_INVALID_HANDLE);

            if (Name.Contains('\\'))
                return FailWithError(Instance, ERROR_BAD_PATHNAME);

            if (Helper.LacksSecurityPrivilegeFor(DesiredAccess))
                return FailWithError(Instance, ERROR_PRIVILEGE_NOT_HELD);

            WinDesktop Desktop = Station.CreateOrOpenDesktop(Name, (Attributes & WinSysHelper.OBJ_OPENIF) != 0, HeapKilobytes);
            if (Desktop == null)
                return FailWithStatus(Instance, NTSTATUS.STATUS_OBJECT_NAME_COLLISION);

            WinHandle Opened = Helper.OpenObjectHandle(Desktop, WinDesktop.MapAccess(DesiredAccess), WinSysHelper.NewHandleFlagsOf(Attributes));
            Instance.SetRawSyscallReturn(Opened.Handle);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
