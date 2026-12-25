namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserHiliteMenuItem : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong Handle = Instance.WinHelper.GetArg(1);
            uint Item = (uint)Instance.WinHelper.GetArg(2);
            uint Flags = (uint)Instance.WinHelper.GetArg(3);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if ((Flags & 0xFFFF0000) != 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_FLAGS);

            WinMenu Menu = Win32kMenu.Validate(Instance, Handle);
            if (Menu == null)
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            int Index = (Flags & Win32kMenu.MfByPosition) != 0 ? (int)Item : Win32kMenu.FindTopLevelItem(Instance, Menu, Item);
            return Win32kRoutine.Start(Instance, Routine => Win32kMenu.HiliteItem(Instance, Routine, Window, Menu, Index, (Flags & Win32kMenu.MfsHilite) != 0));
        }
    }
}
