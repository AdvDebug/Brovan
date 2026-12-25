using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetCPD : IWinSyscall
    {
        private const uint CpdConversionBits = 0x03;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Options = (uint)Instance.WinHelper.GetArg(1);
            ulong Procedure = Instance.WinHelper.GetArg(2);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            uint Kind = Options & ~CpdConversionBits;
            ulong Result = Kind is WinSysHelper.CallProcOfWindow or WinSysHelper.CallProcOfDialog or WinSysHelper.CallProcOfWindowClass
                ? Instance.WinHelper.GetCallProcHandle(Window.ClassAtom, Procedure, (ushort)Options)
                : 0;

            Instance.SetRawSyscallReturn(Result);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
