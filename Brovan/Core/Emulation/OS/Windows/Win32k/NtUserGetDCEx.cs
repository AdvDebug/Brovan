using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetDCEx : IWinSyscall
    {
        private const uint DcxWindow = 0x00000001;
        private const uint DcxCache = 0x00000002;
        private const uint DcxWindowByStyle = 0x00010001;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong HdcClipRegion = Instance.WinHelper.GetArg(1);
            uint Flags = (uint)Instance.WinHelper.GetArg(2);

            // NT: DCX_USESTYLE takes the window area from the cache.
            bool FromCache = (Flags & DcxCache) != 0 || (Flags & DcxWindowByStyle) == DcxWindowByStyle;
            return Win32kHelper.GetWindowDeviceContext(Instance, Hwnd, (Flags & DcxWindow) != 0, FromCache);
        }
    }
}
