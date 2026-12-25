namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetListBoxInfo : IWinSyscall
    {
        private const uint LB_GETLISTBOXINFO = 0x01B2;

        // LBIV of user32, which has the same layout under WOW64.
        private const ulong CountOffset = 0x20;
        private const ulong ColumnRowsOffset = 0x4C;
        private const ulong FlagsOffset = 0x5C;
        private const uint HasColumns = 0x40000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (!Win32kHelper.IsControl(Instance, Window, Win32kHelper.FnidListBox))
                return Win32kRoutine.Start(Instance, Routine => Win32kHelper.AskControl(Routine, Hwnd, LB_GETLISTBOXINFO, 0));

            ulong List = Win32kHelper.ReadControlData(Instance, Window);
            bool Columns = List != 0 && (Instance.ReadMemoryUInt(List + FlagsOffset) & HasColumns) != 0;
            Instance.SetRawSyscallReturn(List == 0 ? 0 : Instance.ReadMemoryUInt(List + (Columns ? ColumnRowsOffset : CountOffset)));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
