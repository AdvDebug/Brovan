using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetClassInfoEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong InstanceHandle = Instance.WinHelper.GetArg(0);
            ulong ClassNamePtr = Instance.WinHelper.GetArg(1);
            ulong WndClassPtr = Instance.WinHelper.GetArg(2);
            ulong MenuNamePtr = Instance.WinHelper.GetArg(3);

            if (ClassNamePtr == 0 || WndClassPtr == 0)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            ulong Module = InstanceHandle != 0 ? InstanceHandle : Instance.WinHelper.GetUserModuleHandle();
            WinWindowClass WindowClass = Win32kHelper.ResolveWindowClass(Instance, Module, ClassNamePtr);
            if (WindowClass == null)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_CLASS_DOES_NOT_EXIST);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Instance.WinHelper.BeginClientPfnFetch())
                return NTSTATUS.STATUS_SUCCESS;

            ulong Procedure = Win32kHelper.GetClassProcedure(Instance, WindowClass, Instance.WinHelper.GetArg32(4) != 0);
            if (!Win32kHelper.TryWriteWindowClass(Instance, WndClassPtr, WindowClass, Procedure))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // user32 copies this straight into WNDCLASSEXW.lpszMenuName.
            if (MenuNamePtr != 0)
            {
                if (!Instance.IsRegionMapped(MenuNamePtr, (uint)Instance.WinHelper.PointerSize))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                if (!Instance.WinHelper.WritePointer(MenuNamePtr, 0))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            Instance.SetRawSyscallReturn(WindowClass.Atom);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
