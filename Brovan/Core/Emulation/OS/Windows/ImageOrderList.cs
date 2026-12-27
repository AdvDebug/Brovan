using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static class ImageOrderList
    {
        private const uint LoadConfigDirectoryIndex = 10;
        private const uint PointerOffset32 = 0xA0;
        private const uint PointerOffset64 = 0x100;

        // IMAGE_VOLATILE_METADATA.
        private const int HeaderSize = 24;
        private const int PlacesOffset = 8;
        private const int RangesOffset = 16;

        internal static void Publish(BinaryEmulator Emulator, WinModule Module)
        {
            if (!Emulator._emulator.WantsOrderedPlaces)
                return;

            MappedImage Image = new MappedImage(Emulator, Module.MappedBase);
            ulong ImageSize = Module.SizeOfImage;
            if (!TryFindHeader(Image, Module, ImageSize, out uint Header))
                return;

            Span<byte> Fields = stackalloc byte[HeaderSize];
            uint[] Places = null;
            uint[] Pairs = null;
            try
            {
                if (Image.TryRead(Header, Fields) && BinaryPrimitives.ReadUInt32LittleEndian(Fields) >= HeaderSize
                    && TryReadTable(Image, Fields.Slice(PlacesOffset), ImageSize, ref Places, out ReadOnlySpan<uint> Ordered) && IsSorted(Ordered, ImageSize)
                    && TryReadTable(Image, Fields.Slice(RangesOffset), ImageSize, ref Pairs, out ReadOnlySpan<uint> Halves)
                    && IsSorted(MemoryMarshal.Cast<uint, OrderedRange>(Halves), ImageSize))
                    Emulator._emulator.SetOrderedPlaces(Module.MappedBase, MemoryMarshal.Cast<uint, OrderedRange>(Halves), Ordered);
                else
                    Utils.LogError($"[ImageOrderList] The order list of {Module.Name} is damaged or too long, so its code keeps the full memory order.");
            }
            finally
            {
                if (Places != null)
                    ArrayPool<uint>.Shared.Return(Places);
                if (Pairs != null)
                    ArrayPool<uint>.Shared.Return(Pairs);
            }
        }

        private static bool TryFindHeader(MappedImage Image, WinModule Module, ulong ImageSize, out uint Header)
        {
            Header = 0;
            bool Wide = Module.Architecture == BinaryArchitecture.x64;
            uint Offset = Wide ? PointerOffset64 : PointerOffset32;
            int Width = Wide ? sizeof(ulong) : sizeof(uint);
            Span<byte> Value = stackalloc byte[sizeof(ulong)];
            Value.Clear();
            if (!ImageResources.TryGetDataDirectory(Image, LoadConfigDirectoryIndex, out uint Config, out _) || Config == 0
                || Config > ImageSize - Math.Min(ImageSize, Offset + (uint)Width)
                || !Image.TryRead(Config, Value.Slice(0, sizeof(uint))) || BinaryPrimitives.ReadUInt32LittleEndian(Value) < Offset + (uint)Width
                || !Image.TryRead(Config + Offset, Value.Slice(0, Width)))
                return false;

            ulong Pointer = Wide ? BinaryPrimitives.ReadUInt64LittleEndian(Value) : BinaryPrimitives.ReadUInt32LittleEndian(Value);
            if (Pointer < Module.MappedBase || Pointer - Module.MappedBase >= ImageSize)
                return false;

            Header = (uint)(Pointer - Module.MappedBase);
            return true;
        }

        private static bool TryReadTable(MappedImage Image, ReadOnlySpan<byte> Entry, ulong ImageSize, ref uint[] Rented, out ReadOnlySpan<uint> Values)
        {
            uint Rva = BinaryPrimitives.ReadUInt32LittleEndian(Entry);
            uint Bytes = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(sizeof(uint)));
            Values = default;
            if (Bytes % sizeof(uint) != 0 || Bytes > ImageSize || Rva > ImageSize - Bytes || Bytes / sizeof(uint) > MemoryBudget.OrderedPlaces)
                return false;

            Rented = ArrayPool<uint>.Shared.Rent((int)(Bytes / sizeof(uint)));
            Span<uint> Table = Rented.AsSpan(0, (int)(Bytes / sizeof(uint)));
            Values = Table;
            return Table.IsEmpty || Image.TryRead(Rva, MemoryMarshal.AsBytes(Table));
        }

        private static bool IsSorted(ReadOnlySpan<uint> Places, ulong ImageSize)
        {
            for (int i = 1; i < Places.Length; i++)
            {
                if (Places[i] <= Places[i - 1])
                    return false;
            }

            return Places.IsEmpty || Places[^1] < ImageSize;
        }

        private static bool IsSorted(ReadOnlySpan<OrderedRange> Ranges, ulong ImageSize)
        {
            ulong End = 0;
            foreach (OrderedRange Range in Ranges)
            {
                if (Range.Begin < End)
                    return false;

                End = Range.Begin + (ulong)Range.Size;
            }

            return End <= ImageSize;
        }
    }
}
