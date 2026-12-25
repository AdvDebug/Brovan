using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSystemParametersInfo : IWinSyscall
    {
        private const uint SpiGetBeep = 0x0001;
        private const uint SpiGetBorder = 0x0005;
        private const uint SpiGetScreenSaveTimeout = 0x000E;
        private const uint SpiGetGridGranularity = 0x0012;
        private const uint SpiGetIconTitleWrap = 0x0019;
        private const uint SpiGetMenuDropAlignment = 0x001B;
        private const uint SpiGetFastTaskSwitch = 0x0023;
        private const uint SpiGetDragFullWindows = 0x0026;
        private const uint SpiGetMinimizedMetrics = 0x002B;
        private const uint SpiGetFilterKeys = 0x0032;
        private const uint SpiGetToggleKeys = 0x0034;
        private const uint SpiGetMouseKeys = 0x0036;
        private const uint SpiGetShowSounds = 0x0038;
        private const uint SpiGetStickyKeys = 0x003A;
        private const uint SpiGetAccessTimeout = 0x003C;
        private const uint SpiGetKeyboardPref = 0x0044;
        private const uint SpiGetAnimation = 0x0048;
        private const uint SpiGetLowPowerTimeout = 0x004F;
        private const uint SpiGetPowerOffTimeout = 0x0050;
        private const uint SpiGetLowPowerActive = 0x0053;
        private const uint SpiGetPowerOffActive = 0x0054;
        private const uint SpiGetDefaultInputLang = 0x0059;
        private const uint SpiGetWindowsExtension = 0x005C;
        private const uint SpiGetMouseTrails = 0x005E;
        private const uint SpiGetSnapToDefButton = 0x005F;
        private const uint SpiGetMenuShowDelay = 0x006A;
        private const uint SpiGetShowImeUi = 0x006E;
        private const uint SpiGetScreenSaverRunning = 0x0072;
        private const uint SpiGetAudioDescription = 0x0074;
        private const uint SpiGetScreenSaveSecure = 0x0076;
        private const uint SpiGetHungAppTimeout = 0x0078;
        private const uint SpiGetWaitToKillTimeout = 0x007A;
        private const uint SpiGetWaitToKillServiceTimeout = 0x007C;
        private const uint SpiGetMouseDockThreshold = 0x007E;
        private const uint SpiGetPenDockThreshold = 0x0080;
        private const uint SpiGetWinArranging = 0x0082;
        private const uint SpiGetMouseDragOutThreshold = 0x0084;
        private const uint SpiGetPenDragOutThreshold = 0x0086;
        private const uint SpiGetMouseSideMoveThreshold = 0x0088;
        private const uint SpiGetPenSideMoveThreshold = 0x008A;
        private const uint SpiGetDragFromMaximize = 0x008C;
        private const uint SpiGetSnapSizing = 0x008E;
        private const uint SpiGetDockMoving = 0x0090;
        private const uint SpiGetForegroundLockTimeout = 0x2000;
        private const uint SpiGetActiveWindowTrackingTimeout = 0x2002;
        private const uint SpiGetForegroundFlashCount = 0x2004;
        private const uint SpiGetCaretWidth = 0x2006;
        private const uint SpiGetMouseClickLockTime = 0x2008;
        private const uint SpiGetFocusBorderWidth = 0x200E;
        private const uint SpiGetFocusBorderHeight = 0x2010;
        private const uint SpiGetContactVisualization = 0x2018;
        private const uint SpiGetGestureVisualization = 0x201A;
        private const uint SpiGetMouseWheelRouting = 0x201C;
        private const uint SpiGetPenVisualization = 0x201E;
        private const uint SpiGetPenArbitrationType = 0x2020;
        private const uint SpiGetCaretTimeout = 0x2022;
        private const uint SpiGetHandedness = 0x2024;
        private const uint ArrangeHide = 8;
        private const uint AnimationInfoBytes = 8;
        private const uint ErrorInvalidSpiValue = 1439;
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

            // NT: wow64win knows none of these three.
            if (Action is SpiGetHungAppTimeout or SpiGetWaitToKillTimeout or SpiGetWaitToKillServiceTimeout && Instance.WinHelper.PointerSize == 4)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_CALL_NOT_IMPLEMENTED);

            if (TryGetNumber(Action, out uint Number))
            {
                Instance.SetRawSyscallReturn(TryWriteDwords(Instance, ParameterPtr, [Number]) ? 1u : 0u);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (GetRecord(Action) is { } Record)
            {
                // The first field is cbSize. NT refuses another size without an error.
                Span<uint> Size = stackalloc uint[1];
                bool Fits = ParameterPtr != 0 && (Action != SpiGetAnimation || UiParam == AnimationInfoBytes) && Instance.ReadMemory(ParameterPtr, MemoryMarshal.AsBytes(Size)) && Size[0] == sizeof(uint) * (uint)(Record.Length + 1);
                Instance.SetRawSyscallReturn(Fits && TryWriteDwords(Instance, ParameterPtr + sizeof(uint), Record) ? 1u : 0u);
                return NTSTATUS.STATUS_SUCCESS;
            }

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

                // NT writes the 0 and fails.
                case SpiGetGridGranularity:
                    return TryWriteDwords(Instance, ParameterPtr, [0]) ? Win32kHelper.FailWithError(Instance, ErrorInvalidSpiValue) : NTSTATUS.STATUS_SUCCESS;

                case SpiGetWindowsExtension:
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

                case SpiGetDefaultInputLang:
                {
                    IReadOnlyList<uint> Layouts = Win32kHelper.GetKeyboardLayouts(Instance);
                    if (!Instance.WinHelper.WritePointer(ParameterPtr, Layouts.Count != 0 ? Layouts[0] : 0))
                        return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case >= SpiFirstPreferenceBit and <= SpiLastPreferenceBit when (Action & 1) == 0:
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

        // The values of a user who changed no setting, measured on build 26100.
        private static bool TryGetNumber(uint Action, out uint Value)
        {
            Value = Action switch
            {
                SpiGetBeep or SpiGetBorder or SpiGetIconTitleWrap or SpiGetFastTaskSwitch or SpiGetDragFullWindows or SpiGetShowImeUi => 1,
                SpiGetWinArranging or SpiGetDragFromMaximize or SpiGetSnapSizing or SpiGetDockMoving => 1,
                SpiGetScreenSaveTimeout or SpiGetScreenSaveActive or SpiGetMenuDropAlignment or SpiGetShowSounds or SpiGetKeyboardPref or SpiGetScreenReader => 0,
                SpiGetLowPowerTimeout or SpiGetPowerOffTimeout or SpiGetLowPowerActive or SpiGetPowerOffActive or SpiGetMouseTrails => 0,
                SpiGetSnapToDefButton or SpiGetScreenSaverRunning or SpiGetScreenSaveSecure or SpiGetBlockSendInputResets => 0,
                SpiGetKeyboardSpeed => DefaultKeyboardSpeed,
                SpiGetKeyboardDelay => DefaultKeyboardDelay,
                SpiGetMouseHoverWidth or SpiGetMouseHoverHeight => MouseTrack.HoverSize,
                SpiGetMouseHoverTime => MouseTrack.DefaultHoverTime,
                SpiGetWheelScrollLines => DefaultWheelScrollLines,
                SpiGetWheelScrollChars => DefaultWheelScrollChars,
                SpiGetMenuShowDelay => Win32kHelper.MenuShowDelay,
                SpiGetMouseSpeed => DefaultMouseSpeed,
                SpiGetHungAppTimeout or SpiGetWaitToKillTimeout or SpiGetWaitToKillServiceTimeout => 5000,
                SpiGetMouseDockThreshold or SpiGetMouseSideMoveThreshold => 64,
                SpiGetPenDockThreshold => 72,
                SpiGetMouseDragOutThreshold => 138,
                SpiGetPenDragOutThreshold or SpiGetPenSideMoveThreshold => 144,
                SpiGetFontSmoothing => DefaultFontSmoothing,
                SpiGetForegroundLockTimeout => 200000,
                SpiGetActiveWindowTrackingTimeout => 0,
                SpiGetForegroundFlashCount => 7,
                SpiGetCaretWidth or SpiGetFocusBorderWidth or SpiGetFocusBorderHeight or SpiGetContactVisualization => 1,
                SpiGetMouseClickLockTime => 1200,
                SpiGetFontSmoothingType => FontSmoothingClearType,
                SpiGetFontSmoothingContrast => DefaultFontSmoothingContrast,
                SpiGetFontSmoothingOrientation => FontSmoothingOrientationRgb,
                SpiGetMessageDuration => DefaultMessageDuration,
                SpiGetGestureVisualization => 0x1F,
                SpiGetMouseWheelRouting => 2,
                SpiGetPenVisualization => 0x23,
                SpiGetPenArbitrationType => 3,
                SpiGetCaretTimeout => 5000,
                SpiGetHandedness => 0,
                _ => uint.MaxValue,
            };
            return Value != uint.MaxValue;
        }

        // The fields after cbSize.
        private static uint[] GetRecord(uint Action) => Action switch
        {
            SpiGetMinimizedMetrics => [(uint)WinSysHelper.MinimizedTitleWidth(HostDisplayMetrics.SystemDpi), 0, 0, ArrangeHide],
            SpiGetFilterKeys => [0x7E, 1000, 1000, 500, 0],
            SpiGetToggleKeys => [0x3E],
            SpiGetMouseKeys => [0x3E, 80, 3000, 0, 0, 0],
            SpiGetStickyKeys => [0x1FE],
            SpiGetAccessTimeout => [2, 300000],
            SpiGetAnimation => [1],
            SpiGetAudioDescription => [0, 0],
            _ => null,
        };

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
