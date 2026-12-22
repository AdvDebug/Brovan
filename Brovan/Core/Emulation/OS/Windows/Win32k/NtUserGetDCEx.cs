using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetDCEx : IWinSyscall
    {
        private const uint DcxWindow = 0x00000001;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong HdcClipRegion = Instance.WinHelper.GetArg(1);
            uint Flags = (uint)Instance.WinHelper.GetArg(2);

            return Win32kHelper.GetWindowDeviceContext(Instance, Hwnd, (Flags & DcxWindow) != 0);
        }
    }
}
