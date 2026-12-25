using System.Runtime.InteropServices;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiDoPalette : IWinSyscall
    {
        private const uint PaletteAnimate = 0;
        private const uint PaletteSetEntries = 1;
        private const uint PaletteGetEntries = 2;
        private const uint PaletteGetColorTable = 4;
        private const uint PaletteSetColorTable = 5;
        private const uint EntryReserved = 0x01000000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            // A palette, or a DC for the two colour table calls.
            ulong Owner = Instance.WinHelper.GetArg(0);
            int Start = (ushort)Instance.WinHelper.GetArg(1);
            int Count = (ushort)Instance.WinHelper.GetArg(2);
            ulong EntriesPtr = Instance.WinHelper.GetArg(3);
            uint Function = (uint)Instance.WinHelper.GetArg(4);

            int Done = Function switch
            {
                PaletteAnimate or PaletteSetEntries => SetEntries(Instance, Owner, Start, Count, EntriesPtr, Function == PaletteAnimate),
                PaletteGetEntries => GetEntries(Instance, Owner, Start, Count, EntriesPtr),
                PaletteSetColorTable => SetColorTable(Instance, Owner, Start, Count, EntriesPtr),
                PaletteGetColorTable => GetColorTable(Instance, Owner, Start, Count, EntriesPtr),

                // The display has no palette.
                _ => 0,
            };

            Instance.SetRawSyscallReturn((ulong)(uint)Done);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static int SetEntries(BinaryEmulator Instance, ulong Palette, int Start, int Count, ulong EntriesPtr, bool Animate)
        {
            // NT: the stock palette takes no change and answers as if it did.
            if (!Win32kHelper.TryGetPalette(Instance, Palette, out uint[] Entries) || Start >= Entries.Length)
                return 0;

            Count = Math.Min(Count, Entries.Length - Start);
            Span<uint> Values = MemoryMarshal.Cast<byte, uint>(Instance.WinHelper.Shared.GetSpan((ulong)Count * 4).Slice(0, Count * 4));
            if (Count == 0 || !Instance.ReadMemory(EntriesPtr, MemoryMarshal.AsBytes(Values)))
                return 0;

            if (Win32kHelper.IsStockObject(Instance, Palette))
                return Animate ? 0 : Count;

            int Changed = 0;
            for (int Index = 0; Index < Count; Index++)
            {
                ref uint Entry = ref Entries[Start + Index];
                if (Animate && (Entry & EntryReserved) == 0)
                    continue;

                Entry = Values[Index];
                Changed++;
            }

            return Changed;
        }

        private static int GetEntries(BinaryEmulator Instance, ulong Palette, int Start, int Count, ulong EntriesPtr)
        {
            if (!Win32kHelper.TryGetPalette(Instance, Palette, out uint[] Entries))
                return 0;

            return EntriesPtr == 0 ? Entries.Length : WriteEntries(Instance, Entries, Start, Count, EntriesPtr);
        }

        private static int SetColorTable(BinaryEmulator Instance, ulong Hdc, int Start, int Count, ulong EntriesPtr)
        {
            if (!Win32kHelper.TryGetDcBitmap(Instance, Hdc, out Win32kBitmap Bitmap) || Bitmap.Colors == null)
            {
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);
                return 0;
            }

            uint[] Colors = Bitmap.Colors;
            if (Start >= Colors.Length)
                return 0;

            Count = Math.Min(Count, Colors.Length - Start);
            Span<uint> Values = MemoryMarshal.Cast<byte, uint>(Instance.WinHelper.Shared.GetSpan((ulong)Count * 4).Slice(0, Count * 4));
            if (Count == 0 || !Instance.ReadMemory(EntriesPtr, MemoryMarshal.AsBytes(Values)))
                return 0;

            for (int Index = 0; Index < Count; Index++)
                Colors[Start + Index] = Values[Index] & 0x00FFFFFF;

            return Count;
        }

        private static int GetColorTable(BinaryEmulator Instance, ulong Hdc, int Start, int Count, ulong EntriesPtr)
        {
            uint[] Colors = Win32kHelper.TryGetDcBitmap(Instance, Hdc, out Win32kBitmap Bitmap) ? Win32kHelper.GetBitmapColors(Bitmap) : null;
            if (Colors == null)
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

            return Colors == null ? 0 : WriteEntries(Instance, Colors, Start, Count, EntriesPtr);
        }

        private static int WriteEntries(BinaryEmulator Instance, uint[] Entries, int Start, int Count, ulong EntriesPtr)
        {
            Count = Math.Min(Count, Entries.Length - Start);
            return Count > 0 && Instance.WriteMemory(EntriesPtr, MemoryMarshal.AsBytes(Entries.AsSpan(Start, Count))) ? Count : 0;
        }
    }
}
