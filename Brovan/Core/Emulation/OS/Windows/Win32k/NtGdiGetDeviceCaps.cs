using Brovan.Core.Emulation.OS.SharedHelpers;
namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetDeviceCaps : IWinSyscall
    {
        internal const int HORZSIZE = 4;
        internal const int VERTSIZE = 6;
        internal const int HORZRES = 8;
        internal const int VERTRES = 10;
        private const int LOGPIXELSX = 88;
        private const int LOGPIXELSY = 90;
        private const int DESKTOPVERTRES = 117;
        private const int DESKTOPHORZRES = 118;

        private const int TenthsOfMillimetrePerInch = 254;

        // RASTERCAPS: RC_BITBLT | RC_BITMAP64 | RC_GDI20_OUTPUT | RC_DI_BITMAP | RC_DIBTODEV | RC_BIGFONT
        // | RC_STRETCHBLT | RC_FLOODFILL | RC_STRETCHDIB | RC_OP_DX_OUTPUT
        private const int RasterCaps = 0x00007E99;

        private const int AllCurves = 0x1FF;
        private const int AllLines = 0xFE;
        private const int AllPolygons = 0xFF;
        private const int TextCaps = 0x7807;
        private const int DotLength = 36;
        private const int DotDiagonal = 51;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            int Index = unchecked((int)Instance.WinHelper.GetArg(1));
            Instance.SetRawSyscallReturn(unchecked((ulong)(uint)GetDeviceCapability(Instance, Index)));
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static int GetDeviceCapability(BinaryEmulator Instance, int Index)
        {
            uint Context = Win32kDpi.GetThreadContext(Instance);
            int Dpi = (int)Win32kDpi.GetDpi(Context);
            GdiClipRect Screen = Win32kDpi.GetScreenRect(Context);

            switch (Index)
            {
                case HORZSIZE:
                    return Screen.Right * TenthsOfMillimetrePerInch / (Dpi * 10);
                case VERTSIZE:
                    return Screen.Bottom * TenthsOfMillimetrePerInch / (Dpi * 10);
                case HORZRES:
                    return Screen.Right;
                case VERTRES:
                    return Screen.Bottom;
                case DESKTOPHORZRES:
                    return HostDisplayMetrics.ScreenWidth;
                case DESKTOPVERTRES:
                    return HostDisplayMetrics.ScreenHeight;
                case LOGPIXELSX:
                case LOGPIXELSY:
                    return Dpi;
            }

            return Index switch
            {
                2 => 1, // TECHNOLOGY: DT_RASDISPLAY
                12 => Win32kHelper.DisplayBitsPerPixel, // BITSPIXEL
                14 => 1, // PLANES
                16 => -1, // NUMBRUSHES
                18 => -1, // NUMPENS
                24 => -1, // NUMCOLORS
                28 => AllCurves,
                30 => AllLines,
                32 => AllPolygons,
                34 => TextCaps,
                36 => 1, // CLIPCAPS: CP_RECTANGLE
                38 => RasterCaps,
                40 => DotLength, // ASPECTX
                42 => DotLength, // ASPECTY
                44 => DotDiagonal, // ASPECTXY
                108 => 24, // COLORRES
                116 => 60, // VREFRESH
                121 => 0x00000003, // COLORMGMTCAPS: CM_DEVICE_ICM | CM_GAMMA_RAMP
                _ => 0,
            };
        }
    }
}
