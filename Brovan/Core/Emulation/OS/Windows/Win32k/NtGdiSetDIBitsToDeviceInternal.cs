using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiSetDIBitsToDeviceInternal : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            int DestX = unchecked((int)Instance.WinHelper.GetArg(1));
            int DestY = unchecked((int)Instance.WinHelper.GetArg(2));
            int Width = unchecked((int)Instance.WinHelper.GetArg(3));
            int Height = unchecked((int)Instance.WinHelper.GetArg(4));
            int SourceX = unchecked((int)Instance.WinHelper.GetArg(5));
            int SourceY = unchecked((int)Instance.WinHelper.GetArg(6));
            uint StartScan = (uint)Instance.WinHelper.GetArg(7);
            uint Scans = (uint)Instance.WinHelper.GetArg(8);
            ulong BitsAddress = Instance.WinHelper.GetArg(9);
            ulong HeaderAddress = Instance.WinHelper.GetArg(10);
            uint Usage = (uint)Instance.WinHelper.GetArg(11);

            if (!Win32kHelper.TryReadDibHeader(Instance, HeaderAddress, out Win32kHelper.DibHeader Header) || Header.Width <= 0 || Header.Rows <= 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            // NT: an empty destination draws nothing and still answers Scans.
            bool Parked = false;
            if (Scans != 0 && Width != 0 && Height != 0
                && !Win32kHelper.TrySetDibBitsToDevice(Instance, Hdc, DestX, DestY, Width, Height, SourceX, SourceY, StartScan, Scans, BitsAddress, Header, Usage, out Parked))
            {
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            }

            if (Parked)
                return NTSTATUS.STATUS_PENDING;

            Instance.SetRawSyscallReturn(Scans);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
