using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: csrss loads these icons from user32 at logon, and win32k keeps one of each for the session under other names.
    // Here the first caller loads the one it asks for.
    internal static class SystemIcons
    {
        private const uint FirstName = 32512;
        private const string ModuleName = "USER32";
        private const uint ClientLoadImageCallbackIndex = 74;
        private const ulong CallbackArgumentReserve = 0x100;
        private const uint ImageIcon = 1;
        private const int LoadImageMessageSize64 = 0x60;
        private const int LoadImageMessageSize32 = 0x3C;

        private static ReadOnlySpan<byte> Groups => [100, 103, 102, 101, 104, 105, 106];

        internal static int Count => Groups.Length;

        internal static bool TryGetIndex(string Module, ulong Name, out int Index)
        {
            Index = (int)Math.Min(Name - FirstName, int.MaxValue);
            return Index < Groups.Length && IsOwnModule(Module);
        }

        internal static bool IsOwnModule(string Module) => string.Equals(Module, ModuleName, StringComparison.OrdinalIgnoreCase);

        internal static bool BeginLoad(BinaryEmulator Instance, int Index)
            => BeginLoadImage(Instance, Groups[Index], ImageIcon, WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricIconWidth, HostDisplayMetrics.SystemDpi), 0,
                new IconLoad(Index, Instance.GetLastWinError()));

        // NT: xxxClientLoadImage. Without a module user32 takes its own.
        internal static bool BeginLoadImage(BinaryEmulator Instance, uint Group, uint Type, int Size, uint Flags, WinCallbackContinuation Then)
        {
            if (!Instance.WinHelper.AreUserCallbacksKnown()
                || !Win32kHelper.TryBeginUserCallback(Instance, ClientLoadImageCallbackIndex, CallbackArgumentReserve, out ulong Callback, out ulong Message))
                return false;

            bool Is64 = Instance.WinHelper.PointerSize == 8;
            Span<byte> Data = stackalloc byte[LoadImageMessageSize64];
            Data = Data.Slice(0, Is64 ? LoadImageMessageSize64 : LoadImageMessageSize32);
            Data.Clear();
            BinaryPrimitives.WriteInt32LittleEndian(Data, Data.Length);

            Span<byte> Image = Data.Slice(Is64 ? 0x40 : 0x24);
            BinaryPrimitives.WriteUInt32LittleEndian(Image, Group);
            Image = Image.Slice(Instance.WinHelper.PointerSize);
            BinaryPrimitives.WriteUInt32LittleEndian(Image, Type);
            BinaryPrimitives.WriteInt32LittleEndian(Image.Slice(4), Size);
            BinaryPrimitives.WriteInt32LittleEndian(Image.Slice(8), Size);
            BinaryPrimitives.WriteUInt32LittleEndian(Image.Slice(12), Flags);

            return Instance.WriteMemory(Message, Data) && Instance.WinHelper.EnterUserCallback(Callback, ClientLoadImageCallbackIndex, Message, Then);
        }

        private sealed class IconLoad : WinCallbackContinuation
        {
            private readonly int Index;
            private readonly uint LastError;

            internal IconLoad(int Index, uint LastError)
            {
                this.Index = Index;
                this.LastError = LastError;
            }

            // The caller only looks an icon up, so the load leaves its LastError as it was.
            internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
            {
                Value = Win32kHelper.KeepSystemIcon(Emulator, Index, Value);
                Emulator.SetLastWinError(LastError);
                return false;
            }
        }
    }
}
