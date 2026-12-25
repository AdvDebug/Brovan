using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetDIBitsInternal : IWinSyscall
    {
        private const uint DibPalIndices = 2;
        private const int ChunkPixels = 0x10000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            ulong BitmapHandle = Instance.WinHelper.GetArg(1);
            uint Start = (uint)Instance.WinHelper.GetArg(2);
            uint Scans = (uint)Instance.WinHelper.GetArg(3);
            ulong BitsAddress = Scans != 0 ? Instance.WinHelper.GetArg(4) : 0;
            ulong HeaderAddress = Instance.WinHelper.GetArg(5);
            uint Usage = (uint)Instance.WinHelper.GetArg(6);
            uint MaxBitsBytes = (uint)Instance.WinHelper.GetArg(7);

            int Answer = 0;
            if (Usage <= DibPalIndices && Win32kHelper.TryGetBitmap(Instance, BitmapHandle, out Win32kBitmap Bitmap)
                && Win32kHelper.TryReadDibHeader(Instance, HeaderAddress, out Win32kHelper.DibHeader Header))
            {
                Answer = BitsAddress == 0 && Header.BitsPerPixel == 0 ? Describe(Instance, Header, Bitmap)
                    : Win32kHelper.IsKnownDc(Instance, Hdc) ? Convert(Instance, Hdc, Bitmap, Header, Usage, Start, Scans, BitsAddress, MaxBitsBytes) : 0;
            }

            Instance.SetRawSyscallReturn((ulong)(uint)Answer);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static int Describe(BinaryEmulator Instance, in Win32kHelper.DibHeader Header, in Win32kBitmap Bitmap)
        {
            ushort BitsPerPixel = Bitmap.BitsPerPixel;
            Span<byte> Buffer = stackalloc byte[Win32kHelper.BitmapInfoHeaderSize];
            Buffer.Clear();
            if (Header.HeaderSize == Win32kHelper.BitmapCoreHeaderSize)
            {
                Buffer = Buffer.Slice(0, Win32kHelper.BitmapCoreHeaderSize);
                BinaryPrimitives.WriteInt32LittleEndian(Buffer, Win32kHelper.BitmapCoreHeaderSize);
                BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x04), (ushort)Bitmap.Width);
                BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x06), (ushort)Bitmap.Height);
                BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x08), 1);
                BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x0A), Math.Min(BitsPerPixel, (ushort)24));
                return Instance.WriteMemory(Header.Address, Buffer) ? 1 : 0;
            }

            int Colors = BitsPerPixel <= 8 ? 1 << BitsPerPixel : 0;
            int Stride = Win32kHelper.GetBitmapStride(Bitmap.Width, 1, BitsPerPixel, true);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer, Win32kHelper.BitmapInfoHeaderSize);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x04), Bitmap.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x08), Bitmap.Height);
            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x0C), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x0E), BitsPerPixel);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x10), BitsPerPixel is 16 or 32 ? Win32kHelper.BI_BITFIELDS : Win32kHelper.BI_RGB);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x14), (uint)((long)Stride * Bitmap.Height));
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x20), Colors);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x24), Colors);
            return Instance.WriteMemory(Header.Address, Buffer) ? 1 : 0;
        }

        // NT: GreGetDIBitsInternalWorker. A call without bits fills only the header and the table.
        private static int Convert(BinaryEmulator Instance, ulong Hdc, in Win32kBitmap Bitmap, in Win32kHelper.DibHeader Header, uint Usage,
            uint Start, uint Scans, ulong BitsAddress, uint MaxBitsBytes)
        {
            bool Bitfields = Header.Compression == Win32kHelper.BI_BITFIELDS;
            if (Header.BitsPerPixel is not (1 or 4 or 8 or 16 or 24 or 32) || (Bitfields && Header.BitsPerPixel is not (16 or 32)))
                return 0;

            if (!Bitfields && Header.Compression != Win32kHelper.BI_RGB)
            {
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage($"[!] NtGdiGetDIBitsInternal: compression {Header.Compression} is not implemented.", LogFlags.Issues);
                return 0;
            }

            int Stride = Win32kHelper.GetBitmapStride(Header.Width, 1, Header.BitsPerPixel, true);
            if (Header.Width <= 0 || Header.Height == 0 || Header.Height == int.MinValue || Stride == 0)
            {
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
                return 0;
            }

            Win32kBitmap Target = new()
            {
                Width = Header.Width,
                Planes = 1,
                BitsPerPixel = Header.BitsPerPixel,
                Stride = Stride,
                BitsAddress = BitsAddress,
                TopDown = Header.TopDown,
            };
            bool SameFormat = ChooseFormat(Instance, Hdc, Bitmap, Bitfields, Usage, ref Target);
            if (Usage == DibPalIndices && !SameFormat)
                return 0;

            uint First = Math.Min(Start, (uint)Header.Rows);
            uint Count = Math.Min(Scans, (uint)Header.Rows - First);
            ulong Bytes = (ulong)Stride * Count;
            if (BitsAddress == 0 || Count == 0)
                return WriteHeader(Instance, Header, Bitfields, Usage, Stride, Target) ? 1 : 0;

            if (Bytes > MaxBitsBytes || (BitsAddress & 3) != 0 || !Instance.IsAccessible(BitsAddress, Bytes, true))
                return 0;

            // The scans count from the bottom of the DIB, also for a top-down one.
            int Top = Header.Rows - (int)First - (int)Count;
            int Rows = Math.Min((int)Count, Bitmap.Height - Top);
            int Width = Math.Min(Header.Width, Bitmap.Width);
            bool Covered = Rows == Count && (long)Width * Header.BitsPerPixel == Stride * 8L;
            if ((!Covered && !Instance.WinHelper.WritePadded(BitsAddress, Bytes, default)) || Rows <= 0)
                return 0;

            Target.Height = (int)Count;
            Target.BitsSize = (uint)Bytes;
            return CopyRows(Instance, Bitmap, Target, Top, Width, Rows, SameFormat) && WriteHeader(Instance, Header, Bitfields, Usage, Stride, Target) ? Rows : 0;
        }

        private static bool ChooseFormat(BinaryEmulator Instance, ulong Hdc, in Win32kBitmap Bitmap, bool Bitfields, uint Usage, ref Win32kBitmap Target)
        {
            bool SameDepth = Bitmap.BitsPerPixel == Target.BitsPerPixel;
            switch (Target.BitsPerPixel)
            {
                case 16:
                    bool Own = Bitfields && SameDepth;
                    Target.RedMask = Own ? Bitmap.RedMask : 0x7C00;
                    Target.GreenMask = Own ? Bitmap.GreenMask : 0x03E0;
                    Target.BlueMask = Own ? Bitmap.BlueMask : 0x001F;
                    break;

                case 32 when Bitfields:
                    bool Masked = SameDepth && Bitmap.HasMasks;
                    Target.RedMask = Masked ? Bitmap.RedMask : 0x00FF0000;
                    Target.GreenMask = Masked ? Bitmap.GreenMask : 0x0000FF00;
                    Target.BlueMask = Masked ? Bitmap.BlueMask : 0x000000FF;
                    break;

                case 1 or 4 or 8 when Usage == Win32kHelper.DIB_PAL_COLORS:
                    Win32kHelper.TryGetPalette(Instance, Win32kHelper.GetDcSelectedPalette(Instance, Hdc), out uint[] Palette);
                    Target.Colors = new uint[1 << Target.BitsPerPixel];
                    for (int Index = 0; Index < Math.Min(Palette.Length, Target.Colors.Length); Index++)
                        Target.Colors[Index] = HostColor.FromColorRef(Palette[Index] & 0x00FFFFFF);
                    return false;

                case 1 or 4 or 8:
                    Target.Colors = SameDepth && Bitmap.Colors != null ? Bitmap.Colors : Win32kHelper.GetDefaultDibColors(Target.BitsPerPixel);
                    return SameDepth;
            }

            return SameDepth && Target.IsConverted == Bitmap.IsConverted
                && (!Target.IsConverted || (Target.RedMask == Bitmap.RedMask && Target.GreenMask == Bitmap.GreenMask && Target.BlueMask == Bitmap.BlueMask));
        }

        private static bool WriteHeader(BinaryEmulator Instance, in Win32kHelper.DibHeader Header, bool Bitfields, uint Usage, int Stride, in Win32kBitmap Target)
        {
            bool Core = Header.HeaderSize == Win32kHelper.BitmapCoreHeaderSize;
            int EntryBytes = Usage switch
            {
                Win32kHelper.DIB_PAL_COLORS => sizeof(ushort),
                DibPalIndices => 0,
                _ => Core ? 3 : sizeof(uint),
            };
            Span<byte> Table = stackalloc byte[Win32kHelper.MaxDibColors * sizeof(uint)];
            int TableBytes = 0;
            if (Target.Colors != null)
            {
                for (int Index = 0; Index < Target.Colors.Length; Index++, TableBytes += EntryBytes)
                {
                    if (EntryBytes == sizeof(ushort))
                        BinaryPrimitives.WriteUInt16LittleEndian(Table.Slice(TableBytes), (ushort)Index);
                    else if (EntryBytes != 0)
                        MemoryMarshal.AsBytes(Target.Colors.AsSpan(Index, 1)).Slice(0, EntryBytes).CopyTo(Table.Slice(TableBytes));
                }
            }
            else if (Bitfields)
            {
                TableBytes = 3 * sizeof(uint);
                BinaryPrimitives.WriteUInt32LittleEndian(Table, Target.RedMask);
                BinaryPrimitives.WriteUInt32LittleEndian(Table.Slice(4), Target.GreenMask);
                BinaryPrimitives.WriteUInt32LittleEndian(Table.Slice(8), Target.BlueMask);
            }

            if (Core)
            {
                return Instance._emulator.WriteMemory(Header.Address + 0x08, (ushort)1, 2)
                    && (TableBytes == 0 || Instance.WriteMemory(Header.Address + Win32kHelper.BitmapCoreHeaderSize, Table.Slice(0, TableBytes)));
            }

            Span<byte> Fields = stackalloc byte[0x18];
            BinaryPrimitives.WriteInt32LittleEndian(Fields, Win32kHelper.BitmapInfoHeaderSize);
            BinaryPrimitives.WriteInt32LittleEndian(Fields.Slice(0x04), Header.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Fields.Slice(0x08), Header.Height);
            BinaryPrimitives.WriteUInt16LittleEndian(Fields.Slice(0x0C), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(Fields.Slice(0x0E), Header.BitsPerPixel);
            BinaryPrimitives.WriteUInt32LittleEndian(Fields.Slice(0x10), Header.Compression);
            BinaryPrimitives.WriteUInt32LittleEndian(Fields.Slice(0x14), (uint)((long)Stride * Header.Rows));
            return Instance.WriteMemory(Header.Address, Fields)
                && Instance._emulator.WriteMemory(Header.Address + 0x20, 0ul, 8)
                && (TableBytes == 0 || Instance.WriteMemory(Header.Address + Win32kHelper.BitmapInfoHeaderSize, Table.Slice(0, TableBytes)));
        }

        private static bool CopyRows(BinaryEmulator Instance, in Win32kBitmap Bitmap, in Win32kBitmap Target, int Top, int Width, int Rows, bool Stored)
        {
            int ChunkRows = Math.Clamp(ChunkPixels / Width, 1, Rows);
            uint[] Rented = ArrayPool<uint>.Shared.Rent(Width * ChunkRows);
            try
            {
                for (int Row = 0; Row < Rows; Row += ChunkRows)
                {
                    int Height = Math.Min(ChunkRows, Rows - Row);
                    Span<uint> Block = Rented.AsSpan(0, Width * Height);
                    if (!Win32kHelper.TryReadBitmapBlock(Instance, Bitmap, 0, Top + Row, Width, Height, Block, Stored)
                        || !Win32kHelper.TryBlitBlockIntoBitmap(Instance, Target, 0, Row, Width, Height, Block, Width, Height, Win32kHelper.SrcCopyRop, 0, null,
                            null, Stored))
                        return false;
                }

                return true;
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }
        }
    }
}
