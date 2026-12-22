using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal static class Win32kDpi
    {
        internal const uint ContextUnaware = 0x00006010;
        internal const uint ContextUnawareGdiScaled = 0x40006010;
        internal const uint ContextPerMonitor = 0x00000012;
        internal const uint ContextPerMonitorV2 = 0x00000022;
        private const uint ContextMask = 0x7FFFFFFF;

        internal const uint AwarenessUnaware = 0;
        internal const uint AwarenessSystem = 1;
        internal const uint AwarenessPerMonitor = 2;

        internal const uint MonitorDpiTypeEffective = 0;
        internal const uint MonitorDpiTypeAngular = 1;

        internal const int DpiInformationSize = 0x60;
        private const int DpiInfoUnscaledOffset = 0x00;
        private const int DpiInfoScaleOffset = 0x08;
        private const int DpiInfoPhysicalSizeOffset = 0x18;
        private const int DpiInfoResolutionOffset = 0x20;
        private const int DpiInfoRawDpiOffset = 0x28;
        private const int DpiInfoOverrideDpiOffset = 0x30;
        private const uint UnscaledPercent = 100;
        private const uint TenthsOfMillimetrePerInch = 254;

        private const uint SystemAwareFlags = 0x11;
        private const uint AwarenessMask = 0xF;
        private const uint DpiFieldMask = 0x1FF;
        private const int DpiFieldShift = 8;

        private const uint SpiSetLogicalDpiOverride = 0x009F;

        private const ulong TebContextOffset = 0x8E8;

        private const ulong WindowMonitorOffset = 0x100;
        private const ulong WindowContextOffset = 0x120;
        private const ulong WindowMonitorDpiOffset = 0x11C;
        private const ulong WindowOwnDpiOffset = 0x11E;

        private static readonly ConditionalWeakTable<BinaryEmulator, DpiState> States = new();

        private sealed class DpiState
        {
            public uint ProcessContext = ContextUnaware;
            public bool Declared;
        }

        private static DpiState GetState(BinaryEmulator Instance)
        {
            return States.GetValue(Instance, static _ => new DpiState());
        }

        internal static uint GetProcessContext(BinaryEmulator Instance)
        {
            return GetState(Instance).ProcessContext;
        }

        // NT: W32GetCurrentThreadDpiAwarenessContext. user32 keeps the context of a thread in its TEB, and 0 is the one of the process.
        internal static uint GetThreadContext(BinaryEmulator Instance) => GetThreadContext(Instance, WinEmulatedThread.TryGetState(Instance.CurrentThread));

        internal static uint GetThreadContext(BinaryEmulator Instance, WindowsThreadState Thread)
        {
            uint Context = Thread == null || Thread.Teb == 0 ? 0 : Instance.ReadMemoryUInt(ContextAddress(Thread));
            return IsValidContext(Context) ? Context & ContextMask : GetProcessContext(Instance);
        }

        // NT runs a window procedure in the context of its window. Null when the thread is in it already.
        internal static uint? EnterWindowContext(BinaryEmulator Instance, WindowsThreadState Thread, WinWindow Window)
        {
            if (Window == null || GetThreadContext(Instance, Thread) == Window.DpiContext)
                return null;

            ulong Address = ContextAddress(Thread);
            uint Previous = Instance.ReadMemoryUInt(Address);
            Instance._emulator.WriteMemory(Address, Window.DpiContext, 4);
            return Previous;
        }

        internal static void LeaveWindowContext(BinaryEmulator Instance, WindowsThreadState Thread, uint Previous)
            => Instance._emulator.WriteMemory(ContextAddress(Thread), Previous, 4);

        private static ulong ContextAddress(WindowsThreadState Thread) => (Thread.NativeTeb != 0 ? Thread.NativeTeb : Thread.Teb) + TebContextOffset;

        internal static uint GetAwareness(uint Context) => Context & AwarenessMask;

        internal static DpiAwareness GetHostAwareness(uint Context)
        {
            return GetAwareness(Context) switch
            {
                AwarenessPerMonitor => DpiAwareness.PerMonitor,
                AwarenessSystem => DpiAwareness.System,
                _ => DpiAwareness.Unaware,
            };
        }

        // The DPI of the coordinates a context sees. A per monitor aware one has none of its own and sees real pixels.
        internal static uint GetDpi(uint Context)
        {
            uint Dpi = Context >> DpiFieldShift & DpiFieldMask;
            return Dpi != 0 ? Dpi : HostDisplayMetrics.SystemDpi;
        }

        internal static bool HaveSamePixels(uint A, uint B) => !HostDisplayMetrics.VirtualizesUnawareWindows || GetDpi(A) == GetDpi(B);

        internal static int Convert(int Value, uint From, uint To)
        {
            if (HaveSamePixels(From, To))
                return Value;

            uint FromDpi = GetDpi(From);
            uint ToDpi = GetDpi(To);

            // NT: EngMulDiv, which rounds the half away from zero.
            long Scaled = (Math.Abs((long)Value) * ToDpi + FromDpi / 2) / FromDpi;
            return (int)Math.Clamp(Value < 0 ? -Scaled : Scaled, int.MinValue, int.MaxValue);
        }

        internal static void ConvertPoint(ref int X, ref int Y, uint From, uint To)
        {
            X = Convert(X, From, To);
            Y = Convert(Y, From, To);
        }

        // NT: ScaleDPIRect. The corner and the size are scaled apart.
        internal static GdiClipRect ConvertRect(in GdiClipRect Rect, uint From, uint To)
        {
            int Left = Convert(Rect.Left, From, To);
            int Top = Convert(Rect.Top, From, To);
            return new GdiClipRect
            {
                Left = Left,
                Top = Top,
                Right = Left + Convert(Rect.Right - Rect.Left, From, To),
                Bottom = Top + Convert(Rect.Bottom - Rect.Top, From, To),
            };
        }

        internal static GdiClipRect GetScreenRect(uint Context)
            => ConvertRect(new GdiClipRect { Right = HostDisplayMetrics.ScreenWidth, Bottom = HostDisplayMetrics.ScreenHeight }, ContextPerMonitor, Context);

        internal static GdiClipRect GetWorkArea(uint Context)
        {
            HostDisplayMetrics.GetWorkArea(out int Left, out int Top, out int Right, out int Bottom);
            return ConvertRect(new GdiClipRect { Left = Left, Top = Top, Right = Right, Bottom = Bottom }, ContextPerMonitor, Context);
        }

        // NT: NtUserGetDpiForMonitor. The two physical values are scaled for a context that does not see real pixels.
        internal static uint GetMonitorDpi(uint Context, uint DpiType)
        {
            return DpiType switch
            {
                MonitorDpiTypeEffective => GetDpi(Context),
                MonitorDpiTypeAngular => (uint)Convert((int)HostDisplayMetrics.AngularDpi, ContextPerMonitor, Context),
                _ => (uint)Convert((int)HostDisplayMetrics.RawDpi, ContextPerMonitor, Context),
            };
        }

        // NT _DPI_INFORMATION. The view distance and the override range stay zero.
        internal static void FillDpiInformation(Span<byte> Info)
        {
            Info.Slice(0, DpiInformationSize).Clear();

            uint Scale = (UnscaledPercent * HostDisplayMetrics.SystemDpi + HostDisplayMetrics.DefaultDpi / 2) / HostDisplayMetrics.DefaultDpi;
            uint RawDpi = HostDisplayMetrics.RawDpi;
            uint Width = (uint)Math.Max(HostDisplayMetrics.ScreenWidth, 0);
            uint Height = (uint)Math.Max(HostDisplayMetrics.ScreenHeight, 0);

            WritePair(Info, DpiInfoUnscaledOffset, UnscaledPercent, UnscaledPercent);
            WritePair(Info, DpiInfoScaleOffset, Scale, Scale);
            WritePair(Info, DpiInfoPhysicalSizeOffset, MillimetresAt(Width, RawDpi), MillimetresAt(Height, RawDpi));
            WritePair(Info, DpiInfoResolutionOffset, Width, Height);
            WritePair(Info, DpiInfoRawDpiOffset, RawDpi, RawDpi);
            WritePair(Info, DpiInfoOverrideDpiOffset, RawDpi, RawDpi);
        }

        private static uint MillimetresAt(uint Pixels, uint Dpi)
        {
            return Dpi == 0 ? 0 : (Pixels * TenthsOfMillimetrePerInch + Dpi * 5) / (Dpi * 10);
        }

        private static void WritePair(Span<byte> Info, int Offset, uint First, uint Second)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(Info.Slice(Offset), First);
            BinaryPrimitives.WriteUInt32LittleEndian(Info.Slice(Offset + 4), Second);
        }

        // NT: IsValidKernelDpiAwarenessContext.
        internal static bool IsValidContext(uint Context)
        {
            Context &= ContextMask;
            return Context is ContextUnaware or ContextUnawareGdiScaled or ContextPerMonitor or ContextPerMonitorV2
                || ((Context & ~(DpiFieldMask << DpiFieldShift)) == SystemAwareFlags && (Context >> DpiFieldShift & DpiFieldMask) != 0);
        }

        // NT: NtUserSetProcessDpiAwarenessContext. Replace is set when user32 had declared more than the program asked for.
        internal static bool TrySetProcessContext(BinaryEmulator Instance, uint Context, bool Replace)
        {
            Context &= ContextMask;
            if (!IsValidContext(Context) || (GetAwareness(Context) == AwarenessSystem && GetDpi(Context) != HostDisplayMetrics.SystemDpi))
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                return false;
            }

            DpiState State = GetState(Instance);
            if (State.Declared && (!Replace || GetAwareness(Context) == AwarenessUnaware || State.ProcessContext != ContextPerMonitor))
                return false;

            State.Declared = true;
            if (State.ProcessContext == Context)
                return true;

            State.ProcessContext = Context;
            Instance.WinHelper.ApplyProcessDpiContext(Context);
            return true;
        }

        // NT: a child window has the context of its parent. The parent of the message-only windows takes windows of any context.
        internal static bool GivesContext(WinWindow Parent) => Parent is { SystemProcess: null } && Parent.Hwnd != Win32kMessageOnlyParent.HwndMessage;

        internal static uint GetCreationContext(BinaryEmulator Instance, WinWindow Parent) => GivesContext(Parent) ? Parent.DpiContext : GetThreadContext(Instance);

        // user32 scales by this and the DPI of the thread. Where the host does not scale, an unaware process gets its own DPI, so
        // that user32 leaves the real pixels alone.
        internal static uint GetPublishedMonitorDpi(BinaryEmulator Instance)
            => HostDisplayMetrics.VirtualizesUnawareWindows ? HostDisplayMetrics.SystemDpi : GetDpi(GetProcessContext(Instance));

        internal static void ApplyWindowContext(BinaryEmulator Instance, WinWindow Window)
        {
            if (Window.ClientWindowAddress == 0)
                return;

            Instance._emulator.WriteMemory(Window.ClientWindowAddress + WindowContextOffset, Window.DpiContext, 4);
            Instance._emulator.WriteMemory(Window.ClientWindowAddress + WindowMonitorDpiOffset, (ushort)GetPublishedMonitorDpi(Instance), 2);
            Instance._emulator.WriteMemory(Window.ClientWindowAddress + WindowOwnDpiOffset, (ushort)0, 2);
            Instance._emulator.WriteMemory(Window.ClientWindowAddress + WindowMonitorOffset, Instance.WinHelper.GetPrimaryMonitorHandle(), 8);
        }

        internal static void DrainHostDpiChange(BinaryEmulator Instance)
        {
            uint NewDpi = HostEventQueue.ConsumeDpiChange();
            if (NewDpi == 0 || Instance.WinHelper == null)
                return;

            Instance.WinHelper.RefreshDisplayDependentState();
            BroadcastScaleChange(Instance);

            ulong Hwnd = Instance.WinHelper.GetForegroundWindow();
            WinWindow Window = Hwnd == 0 ? null : Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null || GetAwareness(Window.DpiContext) != AwarenessPerMonitor)
                return;

            ulong Rect = Instance.WinHelper.EnsureDpiChangeRect();
            if (Rect == 0)
                return;

            int Left = Window.X == unchecked((int)0x80000000) ? 0 : Window.X;
            int Top = Window.Y == unchecked((int)0x80000000) ? 0 : Window.Y;
            Instance._emulator.WriteMemory(Rect + 0x00, (uint)Left, 4);
            Instance._emulator.WriteMemory(Rect + 0x04, (uint)Top, 4);
            Instance._emulator.WriteMemory(Rect + 0x08, (uint)(Left + (int)Window.Width), 4);
            Instance._emulator.WriteMemory(Rect + 0x0C, (uint)(Top + (int)Window.Height), 4);

            Win32kHelper.PostMessage(Instance, Hwnd, Win32kHelper.WM_DPICHANGED, (NewDpi << 16) | NewDpi, Rect);
        }

        // NT sends the setting change to every window before the display change (UserNotifyUniversalScaleFactorChanged).
        private static void BroadcastScaleChange(BinaryEmulator Instance)
        {
            GdiClipRect Screen = GetScreenRect(GetProcessContext(Instance));
            ulong Resolution = HostEventQueue.MakeLParam(Screen.Right, Screen.Bottom);
            Win32kHelper.BroadcastNotification(Instance, Win32kHelper.WM_SETTINGCHANGE, SpiSetLogicalDpiOverride, 0, WithoutSender: true);
            Win32kHelper.BroadcastNotification(Instance, Win32kHelper.WM_DISPLAYCHANGE, Win32kHelper.DisplayBitsPerPixel, Resolution, WithoutSender: true);
        }
    }
}
