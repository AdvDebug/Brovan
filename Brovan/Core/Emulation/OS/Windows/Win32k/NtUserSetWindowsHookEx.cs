using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetWindowsHookEx : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (Helper.BeginClientPfnFetch())
                return NTSTATUS.STATUS_SUCCESS;

            ulong Module = Helper.GetArg(0);
            ulong ModuleName = Helper.GetArg(1);
            uint ThreadId = (uint)Helper.GetArg(2);
            int Kind = (int)Helper.GetArg(3);
            ulong Procedure = Helper.GetArg(4);
            uint Flags = (uint)Helper.GetArg(5);

            // NT: the program itself is no module that another process could load.
            bool HasModule = Module != 0 && Module != Helper.WinModules[0].MappedBase;
            bool Named = HasModule && Helper.TryReadUnicodeString(ModuleName, out string Name, out _) && !string.IsNullOrEmpty(Name);
            Instance.SetRawSyscallReturn(Helper.Hooks.Set(HasModule, Named, ThreadId, Kind, Procedure, Flags));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
