using static Brovan.Core.Emulation.OS.Windows.Win32k.Win32kHelper;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserCreateWindowStation : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong ObjectAttributes = Helper.GetArg(0);
            AccessMask DesiredAccess = (AccessMask)(uint)Helper.GetArg(1);

            NTSTATUS Status = Helper.ReadOptionalObjectName(ObjectAttributes, out _, out uint Attributes, out string Name);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return FailWithStatus(Instance, Status);

            if (Name.Contains('\\'))
                return FailWithError(Instance, ERROR_ACCESS_DENIED);

            if (Helper.LacksSecurityPrivilegeFor(DesiredAccess))
                return FailWithError(Instance, ERROR_PRIVILEGE_NOT_HELD);

            if (!WinWindowStation.TryMapAccess(DesiredAccess, out AccessMask Granted))
                return FailWithError(Instance, ERROR_ACCESS_DENIED);

            Status = Helper.CreateWindowStation(Name, Attributes, out WinWindowStation Station);
            if (Station == null)
                return FailWithStatus(Instance, Status);

            WinHandle Opened = Helper.OpenObjectHandle(Station, Granted, WinSysHelper.NewHandleFlagsOf(Attributes));
            Instance.SetRawSyscallReturn(Opened.Handle);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
