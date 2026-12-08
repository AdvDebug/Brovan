using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserUnregisterClass : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ClassNamePtr = Instance.WinHelper.GetArg(0);
            ulong InstanceHandle = Instance.WinHelper.GetArg(1);
            ulong ClassMenuNamePtr = Instance.WinHelper.GetArg(2);

            WinWindowClass WindowClass = Win32kHelper.ResolveWindowClass(Instance, InstanceHandle, ClassNamePtr);
            if (WindowClass == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_CLASS_DOES_NOT_EXIST);

            if (Instance.WinHelper.ClassHasWindows(WindowClass.Atom))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_CLASS_HAS_WINDOWS);

            Instance.WinHelper.UnregisterWindowClass(WindowClass);

            // user32 frees every pointer this returns, so it must be written even when the class had no menu name.
            if (ClassMenuNamePtr != 0)
            {
                uint PointerSize = (uint)Instance.WinHelper.PointerSize;
                if (!Instance.IsRegionMapped(ClassMenuNamePtr, PointerSize * 3))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                for (uint Index = 0; Index < 3; Index++)
                    Instance.WinHelper.WritePointer(ClassMenuNamePtr + Index * PointerSize, 0);
            }

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
