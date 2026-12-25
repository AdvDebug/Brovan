using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT reads the SBDATA the caller passes from its desktop heap view. Brovan answers from the window it published that view for.
    internal class NtUserSBGetParms : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hwnd = Instance.WinHelper.GetArg(0);
            uint Bar = (uint)Instance.WinHelper.GetArg(1);
            ulong InfoPtr = Instance.WinHelper.GetArg(3);

            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            if (Bar == Win32kHelper.SbControl)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Span<byte> Raw = stackalloc byte[Win32kHelper.ScrollInfoSize];
            if (!Instance.ReadMemory(InfoPtr, Raw, Win32kHelper.ScrollInfoSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Win32kHelper.Win32kScrollInfo Info = Win32kHelper.Win32kScrollInfo.Read(Raw);
            bool Answered = Win32kHelper.GetScrollParameters(Instance, Window, (int)Bar, ref Info);
            Info.WriteFields(Raw);
            if (!Instance.WriteMemory(InfoPtr, Raw))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Instance.SetRawSyscallReturn(Answered ? 1ul : 0ul);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
