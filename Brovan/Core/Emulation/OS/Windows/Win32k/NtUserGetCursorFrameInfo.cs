using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetCursorFrameInfo : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Cursor = Instance.WinHelper.GetArg(0);
            uint Step = (uint)Instance.WinHelper.GetArg(1);
            ulong RatePtr = Instance.WinHelper.GetArg(2);
            ulong CountPtr = Instance.WinHelper.GetArg(3);

            if (!Win32kHelper.TryGetCursorObject(Instance, Cursor, out Win32kHelper.Win32kCursorIcon Data))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_CURSOR_HANDLE);

            uint Rate = 0;
            uint Count = 1;
            if (Data.Frames != null)
            {
                if (Step >= (uint)Data.Steps.Length)
                {
                    Instance.SetRawSyscallReturn(0);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Cursor = Data.Frames[Data.Steps[Step]];
                Rate = Data.Rates[Step];
                Count = (uint)Data.Steps.Length;
            }

            if (!Instance.WinHelper.WriteUInt32(RatePtr, Rate) || !Instance.WinHelper.WriteUInt32(CountPtr, Count))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetRawSyscallReturn(Cursor);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
