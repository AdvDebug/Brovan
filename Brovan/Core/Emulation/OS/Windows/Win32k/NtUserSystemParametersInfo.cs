using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSystemParametersInfo : IWinSyscall
    {
        private const uint SpiGetBeep = 0x0001;
        private const uint SpiGetMouse = 0x0003;
        private const uint SpiGetKeyboardSpeed = 0x000A;
        private const uint SpiGetScreenSaveActive = 0x0010;
        private const uint SpiSetScreenSaveActive = 0x0011;
        private const uint SpiGetKeyboardDelay = 0x0016;
        internal const uint SpiGetIconTitleLogFont = 0x001F;
        internal const uint SpiGetNonClientMetrics = 0x0029;
        internal const uint SpiGetIconMetrics = 0x002D;
        private const uint NonClientMetricsSizeWithoutPadding = 500;
        private const uint SpiGetWorkArea = 0x0030;
        private const uint SpiGetHighContrast = 0x0042;
        private const uint SpiGetScreenReader = 0x0046;
        private const uint SpiGetFontSmoothing = 0x004A;
        private const uint SpiGetMouseHoverWidth = 0x0062;
        private const uint SpiGetMouseHoverHeight = 0x0064;
        private const uint SpiGetMouseHoverTime = 0x0066;
        private const uint SpiGetWheelScrollLines = 0x0068;
        private const uint SpiGetWheelScrollChars = 0x006C;
        private const uint SpiGetMouseSpeed = 0x0070;
        private const uint SpiFirstPreferenceBit = 0x1000;
        private const uint SpiLastPreferenceBit = 0x1055;
        private const uint SpiFirstPreferenceDword = 0x2000;
        private const uint SpiLastPreferenceDword = 0x2039;
        private const uint SpiGetActiveWindowTracking = 0x1000;
        private const uint SpiGetKeyboardCues = 0x100A;
        private const uint SpiGetActiveWndTrkZOrder = 0x100C;
        private const uint SpiGetMouseSonar = 0x101C;
        private const uint SpiGetMouseClickLock = 0x101E;
        private const uint SpiGetBlockSendInputResets = 0x1026;
        private const uint SpiGetUiEffects = 0x103E;
        private const ulong UiEffectsBit = 1UL << (int)((SpiGetUiEffects - SpiFirstPreferenceBit) / 2);
        private const uint SpiGetFontSmoothingType = 0x200A;
        private const uint SpiGetFontSmoothingContrast = 0x200C;
        private const uint SpiGetFontSmoothingOrientation = 0x2012;
        private const uint SpiGetMessageDuration = 0x2016;

        private const uint DefaultKeyboardSpeed = 31;
        private const uint DefaultKeyboardDelay = 1;
        private const uint DefaultWheelScrollLines = 3;
        private const uint DefaultWheelScrollChars = 3;
        private const uint DefaultMouseSpeed = 10;
        private const uint DefaultMouseThreshold1 = 6;
        private const uint DefaultMouseThreshold2 = 10;
        private const uint DefaultMouseAcceleration = 1;
        private const uint DefaultMessageDuration = 5;
        private const uint DefaultFontSmoothing = 1;
        private const uint FontSmoothingClearType = 2;
        private const uint DefaultFontSmoothingContrast = 1200;
        private const uint FontSmoothingOrientationRgb = 1;

        // HIGHCONTRAST {cbSize, dwFlags, lpszDefaultScheme}, whose scheme buffer win32k fills with 128 characters.
        private const ulong HighContrastFlagsOffset = 4;
        private const ulong HighContrastSchemeOffset = 8;
        private const uint HighContrastSchemeBytes = 0x100;
        private const uint DefaultHighContrastFlags = 0x7E;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Action = Instance.WinHelper.GetArg32(0);
            uint UiParam = Instance.WinHelper.GetArg32(1);
            ulong ParameterPtr = Instance.WinHelper.GetArg(2);

            // NT: every preference getter but SPI_GETBLOCKSENDINPUTRESETS refuses a uiParam.
            if (UiParam != 0 && IsPreferenceGetter(Action) && Action != SpiGetBlockSendInputResets)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            switch (Action)
            {
                case SpiGetWorkArea:
                {
                    GdiClipRect Work = Win32kDpi.GetWorkArea(Win32kDpi.GetThreadContext(Instance));
                    Span<uint> Rect = stackalloc uint[4] { (uint)Work.Left, (uint)Work.Top, (uint)Work.Right, (uint)Work.Bottom };
                    if (!TryWriteDwords(Instance, ParameterPtr, Rect))
                        break;

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SpiGetMouse:
                {
                    Span<uint> Mouse = stackalloc uint[3] { DefaultMouseThreshold1, DefaultMouseThreshold2, DefaultMouseAcceleration };
                    if (!TryWriteDwords(Instance, ParameterPtr, Mouse))
                        break;

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SpiGetBeep:
                case SpiGetScreenSaveActive:
                case SpiGetScreenReader:
                {
                    Span<uint> Disabled = stackalloc uint[1] { 0 };
                    if (!TryWriteDwords(Instance, ParameterPtr, Disabled))
                        break;

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SpiGetKeyboardSpeed:
                case SpiGetKeyboardDelay:
                case SpiGetMouseHoverWidth:
                case SpiGetMouseHoverHeight:
                case SpiGetMouseHoverTime:
                case SpiGetWheelScrollLines:
                case SpiGetWheelScrollChars:
                case SpiGetMouseSpeed:
                case SpiGetMessageDuration:
                case SpiGetFontSmoothing:
                case SpiGetFontSmoothingType:
                case SpiGetFontSmoothingContrast:
                case SpiGetFontSmoothingOrientation:
                {
                    uint Value = Action switch
                    {
                        SpiGetKeyboardSpeed => DefaultKeyboardSpeed,
                        SpiGetKeyboardDelay => DefaultKeyboardDelay,
                        SpiGetMouseHoverWidth or SpiGetMouseHoverHeight => MouseTrack.HoverSize,
                        SpiGetMouseHoverTime => MouseTrack.DefaultHoverTime,
                        SpiGetWheelScrollLines => DefaultWheelScrollLines,
                        SpiGetWheelScrollChars => DefaultWheelScrollChars,
                        SpiGetMessageDuration => DefaultMessageDuration,
                        SpiGetFontSmoothing => DefaultFontSmoothing,
                        SpiGetFontSmoothingType => FontSmoothingClearType,
                        SpiGetFontSmoothingContrast => DefaultFontSmoothingContrast,
                        SpiGetFontSmoothingOrientation => FontSmoothingOrientationRgb,
                        _ => DefaultMouseSpeed,
                    };

                    Span<uint> Single = stackalloc uint[1] { Value };
                    if (!TryWriteDwords(Instance, ParameterPtr, Single))
                        break;

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case >= SpiFirstPreferenceBit and <= SpiLastPreferenceBit when (Action & 1) == 0 && Action != SpiGetBlockSendInputResets:
                {
                    Span<uint> Preference = stackalloc uint[1] { GetPreference(Win32kHelper.GetUserPreferencesMask(Instance), Action) ? 1u : 0u };
                    if (!TryWriteDwords(Instance, ParameterPtr, Preference))
                        break;

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SpiGetHighContrast:
                {
                    Span<uint> Flags = stackalloc uint[1] { DefaultHighContrastFlags };
                    if (ParameterPtr == 0 || !Instance.WinHelper.TryReadPointer(ParameterPtr + HighContrastSchemeOffset, out ulong SchemePtr)
                        || SchemePtr == 0 || !Instance.WinHelper.WriteZeroMemory(SchemePtr, HighContrastSchemeBytes)
                        || !TryWriteDwords(Instance, ParameterPtr + HighContrastFlagsOffset, Flags))
                    {
                        Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
                        break;
                    }

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SpiGetNonClientMetrics:
                {
                    // NT: user32 passes cbSize, and the size before iPaddedBorderWidth is still accepted.
                    uint Size = Instance.WinHelper.GetArg32(1);
                    if (Size != WinSysHelper.NonClientMetricsSize && Size != NonClientMetricsSizeWithoutPadding)
                    {
                        Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                        break;
                    }

                    Span<byte> Metrics = stackalloc byte[WinSysHelper.NonClientMetricsSize];
                    Metrics.Clear();
                    if (ParameterPtr == 0 || !Instance.ReadMemory(ParameterPtr, Metrics.Slice(0, sizeof(uint))))
                    {
                        Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
                        break;
                    }

                    Instance.WinHelper.WriteNonClientMetrics(Metrics, Win32kDpi.GetDpi(Win32kDpi.GetThreadContext(Instance)));
                    if (!Instance.WriteMemory(ParameterPtr, Metrics.Slice(0, (int)Size)))
                    {
                        Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
                        break;
                    }

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SpiGetIconTitleLogFont:
                case SpiGetIconMetrics:
                {
                    // NT: neither uiParam nor cbSize is checked.
                    Span<byte> Icon = stackalloc byte[WinSysHelper.IconMetricsSize];
                    Icon = Icon.Slice(0, Action == SpiGetIconMetrics ? WinSysHelper.IconMetricsSize : WinSysHelper.LogFontSize);
                    if (!Win32kHelper.IsWritableParameter(Instance, ParameterPtr, (uint)Icon.Length))
                        return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

                    uint Dpi = Win32kDpi.GetDpi(Win32kDpi.GetThreadContext(Instance));
                    if (Action == SpiGetIconMetrics)
                    {
                        BinaryPrimitives.WriteInt32LittleEndian(Icon, WinSysHelper.IconMetricsSize);
                        Instance.WinHelper.WriteIconMetrics(Icon, Dpi);
                    }
                    else
                    {
                        WinSysHelper.WriteSystemLogFont(Icon, Instance.WinHelper.GetSystemFontHeight(Dpi));
                    }

                    if (!Instance.WriteMemory(ParameterPtr, Icon))
                        return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SpiSetScreenSaveActive:
                {
                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                default:
                    Instance.TriggerEventMessage($"[!] NtUserSystemParametersInfo: action 0x{Action:X} is not implemented.", LogFlags.Issues);
                    break;
            }

            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool IsPreferenceGetter(uint Action)
        {
            return (Action & 1) == 0 && (Action - SpiFirstPreferenceBit <= SpiLastPreferenceBit - SpiFirstPreferenceBit
                || Action - SpiFirstPreferenceDword <= SpiLastPreferenceDword - SpiFirstPreferenceDword);
        }

        private static bool GetPreference(ulong Mask, uint Action)
        {
            bool Bit = ((Mask >> (int)((Action - SpiFirstPreferenceBit) / 2)) & 1) != 0;
            if (Action >= SpiGetUiEffects || (Mask & UiEffectsBit) != 0)
                return Bit;

            // NT: with UI effects off, keyboard cues show and only these four keep their bit.
            return Action switch
            {
                SpiGetKeyboardCues => true,
                SpiGetActiveWindowTracking or SpiGetActiveWndTrkZOrder or SpiGetMouseSonar or SpiGetMouseClickLock => Bit,
                _ => false,
            };
        }

        private static bool TryWriteDwords(BinaryEmulator Instance, ulong Address, ReadOnlySpan<uint> Values)
        {
            if (Address != 0 && Instance.WriteMemory(Address, MemoryMarshal.AsBytes(Values)))
                return true;

            Instance.SetLastWinError(Win32kHelper.ERROR_NOACCESS);
            return false;
        }
    }
}
