using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: csrss loads these cursors from user32 at logon. Here a cursor has its handle at once and gets its image from the first caller
    // that looks it up. Not served: the files that the registry names for a cursor scheme.
    internal static class SystemCursors
    {
        internal const int Arrow = 0;
        internal const int Wait = 2;
        internal const int SizeNwse = 5;
        internal const int SizeNesw = 6;
        internal const int SizeWe = 7;
        internal const int SizeNs = 8;

        private const uint FirstGroup = 100;
        private const uint ImageCursor = 2;
        private const uint LoadFlags = 0x240;

        // In the order of the cursor groups in user32.
        private static ReadOnlySpan<ushort> Names =>
            [32512, 32513, 32514, 32515, 32516, 32642, 32643, 32644, 32645, 32646, 32648, 32650, 32651, 32631, 32649, 0, 32663, 32671, 32672];

        internal static int Count => Names.Length;

        internal static ulong GetName(int Index) => Names[Index];

        internal static bool TryGetIndex(string Module, ulong Name, out int Index)
        {
            Index = Name is 0 or > ushort.MaxValue || !SystemIcons.IsOwnModule(Module) ? -1 : Names.IndexOf((ushort)Name);
            return Index >= 0;
        }

        internal static bool BeginLoad(BinaryEmulator Instance, int Index)
            => SystemIcons.BeginLoadImage(Instance, FirstGroup + (uint)Index, ImageCursor, 0, LoadFlags, new CursorLoad(Index, Instance.GetLastWinError()));

        private sealed class CursorLoad(int Index, uint LastError) : WinCallbackContinuation
        {
            internal override bool Resume(BinaryEmulator Emulator, ref ulong Value)
            {
                Value = Win32kHelper.KeepSystemCursor(Emulator, Index, Value);
                Emulator.SetLastWinError(LastError);
                return false;
            }
        }
    }
}
