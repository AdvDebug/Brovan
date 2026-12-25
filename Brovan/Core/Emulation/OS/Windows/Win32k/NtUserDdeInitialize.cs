using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserDdeInitialize : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong InstancePtr = Instance.WinHelper.GetArg(0);
            ulong WindowPtr = Instance.WinHelper.GetArg(1);
            ulong MonitorFlagsPtr = Instance.WinHelper.GetArg(2);
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;

            if (Instance.WinHelper.ProbeForWrite(InstancePtr, PointerSize) != NTSTATUS.STATUS_SUCCESS
                || Instance.WinHelper.ProbeForWrite(WindowPtr, PointerSize) != NTSTATUS.STATUS_SUCCESS
                || Instance.WinHelper.ProbeForWrite(MonitorFlagsPtr, sizeof(uint)) != NTSTATUS.STATUS_SUCCESS)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.Dde.TryCreate(out ulong Handle, out ulong Window))
            {
                Instance.SetRawSyscallReturn(DdeInstances.DmlErrSysError);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // NT gives no monitor flags, whatever the instance asks for.
            Instance.WinHelper.WritePointer(InstancePtr, Handle);
            Instance.WinHelper.WritePointer(WindowPtr, Window);
            Instance.WinHelper.WriteUInt32(MonitorFlagsPtr, 0);
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
