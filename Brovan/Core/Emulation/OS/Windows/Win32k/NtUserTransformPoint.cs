using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserTransformPoint : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong PointPtr = Instance.WinHelper.GetArg(0);
            uint To = (uint)Instance.WinHelper.GetArg(1);
            uint From = (uint)Instance.WinHelper.GetArg(2);
            if (!Win32kDpi.IsValidContext(To) || !Win32kDpi.IsValidContext(From))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            Span<int> Point = stackalloc int[2];
            if (!Instance.ReadMemory(PointPtr, MemoryMarshal.AsBytes(Point)))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Win32kDpi.ConvertPoint(ref Point[0], ref Point[1], From, To);
            if (!Instance.WriteMemory(PointPtr, MemoryMarshal.AsBytes(Point)))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
