namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetMenuIndex : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinMenu Menu = Win32kMenu.Validate(Instance, Instance.WinHelper.GetArg(0));
            WinMenu SubMenu = Menu == null ? null : Win32kMenu.Validate(Instance, Instance.WinHelper.GetArg(1));
            uint Result = 0;
            if (SubMenu != null)
            {
                Result = uint.MaxValue;
                for (int i = 0; i < Menu.Items.Count; i++)
                {
                    if (Menu.Items[i].SubMenu == SubMenu)
                    {
                        Result = (uint)i;
                        break;
                    }
                }
            }

            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
