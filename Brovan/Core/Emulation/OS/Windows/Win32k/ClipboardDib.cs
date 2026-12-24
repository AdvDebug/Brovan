using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    /// <summary>
    /// The bitmap formats that win32k makes from each other for the clipboard. user32 makes the ones from a CF_DIBV5.
    /// </summary>
    internal static class ClipboardDib
    {
        private const int InfoHeaderBytes = Win32kHelper.BitmapInfoHeaderSize;
        private const int V5HeaderBytes = 124;
        private const int MaskBytes = 12;

        private const int WidthOffset = 4;
        private const int HeightOffset = 8;
        private const int PlanesOffset = 12;
        private const int DepthOffset = 14;
        private const int CompressionOffset = 16;
        private const int ImageBytesOffset = 20;
        private const int ColorsUsedOffset = 32;
        private const int V5MasksOffset = 40;
        private const int V5ColorSpaceOffset = 56;
        private const int V5IntentOffset = 108;
        private const int V5ProfileBytesOffset = 116;

        private const uint ColorSpaceSrgb = 0x73524742;
        private const uint ColorSpaceWindows = 0x57696E20;
        private const uint IntentImages = 4;
        private const uint BI_RLE8 = 1;
        private const uint BI_RLE4 = 2;

        private const int StoredHeaderBytes = 16;
        private const uint StoredDibSection = 1;
        private const uint StoredTopDown = 2;

        private readonly record struct Layout(int Width, int Height, int Depth, uint Compression, int TableBytes, long BitsOffset, long BitsBytes)
        {
            internal long Bytes => BitsOffset + BitsBytes;
        }

        // False for another header than the caller takes, and for data that ends before its bits do.
        private static bool TryDescribe(ReadOnlySpan<byte> Dib, int HeaderBytes, out Layout Found)
        {
            Found = default;
            if (Dib.Length < HeaderBytes || BinaryPrimitives.ReadInt32LittleEndian(Dib) != HeaderBytes)
                return false;

            int Width = BinaryPrimitives.ReadInt32LittleEndian(Dib.Slice(WidthOffset));
            int Height = BinaryPrimitives.ReadInt32LittleEndian(Dib.Slice(HeightOffset));
            int Depth = BinaryPrimitives.ReadUInt16LittleEndian(Dib.Slice(DepthOffset));
            uint Compression = BinaryPrimitives.ReadUInt32LittleEndian(Dib.Slice(CompressionOffset));
            int Stride = Win32kHelper.GetBitmapStride(Width, 1, Depth, true);
            if (Stride == 0 || Height == 0 || Height == int.MinValue)
                return false;

            // A V5 header holds the masks itself, and a color profile can follow its table.
            bool V5 = HeaderBytes == V5HeaderBytes;
            long TableBytes = V5 && Compression == Win32kHelper.BI_BITFIELDS ? 0
                : ColorTableBytes(Compression, Depth, BinaryPrimitives.ReadUInt32LittleEndian(Dib.Slice(ColorsUsedOffset)));
            long BitsOffset = HeaderBytes + TableBytes + (V5 ? BinaryPrimitives.ReadUInt32LittleEndian(Dib.Slice(V5ProfileBytesOffset)) : 0);
            long BitsBytes = (long)Stride * Math.Abs(Height);
            if (BitsOffset + BitsBytes > Dib.Length)
                return false;

            Found = new Layout(Width, Height, Depth, Compression, (int)TableBytes, BitsOffset, BitsBytes);
            return true;
        }

        // NT: SizeOfDibColorTable.
        private static long ColorTableBytes(uint Compression, int Depth, uint ColorsUsed) => Compression switch
        {
            Win32kHelper.BI_BITFIELDS => Depth is 16 or 32 ? MaskBytes : 0,
            BI_RLE4 => 16 * sizeof(uint),
            BI_RLE8 => 256 * sizeof(uint),
            Win32kHelper.BI_RGB when ColorsUsed != 0 => (long)ColorsUsed * sizeof(uint),
            Win32kHelper.BI_RGB when Depth <= 8 => (1L << Depth) * sizeof(uint),
            _ => 0,
        };

        /// <summary>
        /// Makes a CF_DIBV5 from a CF_DIB (NT: DIBtoDIBV5).
        /// </summary>
        internal static ClipboardData ToV5(SharedClipboard Record, ReadOnlySpan<byte> Dib)
        {
            if (!TryDescribe(Dib, InfoHeaderBytes, out Layout From))
                return null;

            ClipboardData Made = Record.CreateData((uint)(V5HeaderBytes + From.TableBytes + From.BitsBytes));
            if (Made == null)
                return null;

            Span<byte> To = Made.Bytes;
            Dib.Slice(0, InfoHeaderBytes).CopyTo(To);
            ReadOnlySpan<byte> Rest = Dib.Slice(InfoHeaderBytes, (int)(From.TableBytes + From.BitsBytes));
            ExtendHeader(To, From.Compression == Win32kHelper.BI_BITFIELDS && From.TableBytes != 0 ? Rest.Slice(0, MaskBytes) : default);
            Rest.CopyTo(To.Slice(V5HeaderBytes));
            return Made;
        }

        private static void ExtendHeader(Span<byte> Header, ReadOnlySpan<byte> Masks)
        {
            BinaryPrimitives.WriteInt32LittleEndian(Header, V5HeaderBytes);
            Masks.CopyTo(Header.Slice(V5MasksOffset));
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(V5ColorSpaceOffset), ColorSpaceSrgb);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(V5IntentOffset), IntentImages);
        }

        internal static bool CanMakeFrom(in Win32kBitmap Bitmap) => Bitmap.Planes == 1 && Bitmap.BitsPerPixel is 1 or 24 or 32;

        /// <summary>
        /// Makes a CF_DIB or a CF_DIBV5 from a bitmap (NT: xxxBMPtoDIB and xxxBMPtoDIBV5).
        /// </summary>
        internal static ClipboardData FromBitmap(BinaryEmulator Instance, SharedClipboard Record, in Win32kBitmap Bitmap, bool V5)
        {
            int Depth = Bitmap.BitsPerPixel;
            int Stride = Win32kHelper.GetBitmapStride(Bitmap.Width, 1, Depth, true);
            int HeaderBytes = V5 ? V5HeaderBytes : InfoHeaderBytes;
            int TableBytes = Depth switch { 32 => MaskBytes, 1 => 2 * sizeof(uint), _ => 0 };
            long BitsBytes = (long)Stride * Bitmap.Height;
            long Bytes = HeaderBytes + TableBytes + BitsBytes;
            if (Stride == 0 || Bitmap.Height <= 0 || Bytes > MemoryBudget.ClipboardBytes)
                return null;

            ClipboardData Made = Record.CreateData((uint)Bytes);
            if (Made == null)
                return null;

            Span<byte> To = Made.Bytes;
            BinaryPrimitives.WriteInt32LittleEndian(To, InfoHeaderBytes);
            BinaryPrimitives.WriteInt32LittleEndian(To.Slice(WidthOffset), Bitmap.Width);
            BinaryPrimitives.WriteInt32LittleEndian(To.Slice(HeightOffset), Bitmap.Height);
            BinaryPrimitives.WriteUInt16LittleEndian(To.Slice(PlanesOffset), 1);
            BinaryPrimitives.WriteUInt16LittleEndian(To.Slice(DepthOffset), (ushort)Depth);
            BinaryPrimitives.WriteUInt32LittleEndian(To.Slice(CompressionOffset), Depth == 32 ? Win32kHelper.BI_BITFIELDS : Win32kHelper.BI_RGB);
            BinaryPrimitives.WriteUInt32LittleEndian(To.Slice(ImageBytesOffset), (uint)BitsBytes);

            Span<byte> Table = To.Slice(HeaderBytes, TableBytes);
            if (Depth == 32)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Table, 0x00FF0000);
                BinaryPrimitives.WriteUInt32LittleEndian(Table.Slice(4), 0x0000FF00);
                BinaryPrimitives.WriteUInt32LittleEndian(Table.Slice(8), 0x000000FF);
            }
            else if (Depth == 1)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Table, Bitmap.Colors != null ? Bitmap.Colors[0] & 0x00FFFFFF : 0);
                BinaryPrimitives.WriteUInt32LittleEndian(Table.Slice(4), Bitmap.Colors != null ? Bitmap.Colors[1] & 0x00FFFFFF : 0x00FFFFFF);
            }

            if (V5)
                ExtendHeader(To, Depth == 32 ? Table : default);

            if (TryWriteRows(Instance, Bitmap, To.Slice(HeaderBytes + TableBytes), Stride))
                return Made;

            Made.Dispose();
            Record.RemoveData(Made.Id);
            return null;
        }

        private static bool TryWriteRows(BinaryEmulator Instance, in Win32kBitmap Bitmap, Span<byte> Bits, int Stride)
        {
            uint[] Rented = ArrayPool<uint>.Shared.Rent(Bitmap.Width);
            try
            {
                Span<uint> Pixels = Rented.AsSpan(0, Bitmap.Width);
                for (int Row = 0; Row < Bitmap.Height; Row++)
                {
                    if (!Win32kHelper.TryReadBitmapBlock(Instance, Bitmap, 0, Row, Bitmap.Width, 1, Pixels, Bitmap.BitsPerPixel == 1 && Bitmap.Colors != null))
                        return false;

                    Span<byte> Line = Bits.Slice((Bitmap.Height - 1 - Row) * Stride, Stride);
                    switch (Bitmap.BitsPerPixel)
                    {
                        case 32:
                            MemoryMarshal.AsBytes(Pixels).CopyTo(Line);
                            break;
                        case 24:
                            DibRows.Narrow24(Pixels, Line);
                            break;
                        default:
                            for (int Column = 0; Column < Pixels.Length; Column++)
                            {
                                if ((Pixels[Column] & 0x00FFFFFF) != 0)
                                    Line[Column >> 3] |= (byte)(0x80 >> (Column & 7));
                            }

                            break;
                    }
                }

                return true;
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }
        }

        /// <summary>
        /// Makes a bitmap of the display's format from a CF_DIB (NT: xxxDIBtoBMP).
        /// </summary>
        internal static ulong ToBitmap(BinaryEmulator Instance, ReadOnlySpan<byte> Dib)
        {
            if (!TryDescribe(Dib, InfoHeaderBytes, out Layout From))
                return 0;

            // NT asks for a bitmap of this negative height, which GDI refuses.
            if (From.Height < 0)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                return 0;
            }

            return Draw(Instance, Dib, From);
        }

        /// <summary>
        /// Makes a bitmap of the display's format from a CF_DIBV5 whose colors are the display's (user32: GdiConvertBitmapV5).
        /// </summary>
        internal static ulong ToBitmapFromV5(BinaryEmulator Instance, ReadOnlySpan<byte> Dib)
        {
            if (!TryDescribe(Dib, V5HeaderBytes, out Layout From)
                || BinaryPrimitives.ReadUInt32LittleEndian(Dib.Slice(V5ColorSpaceOffset)) is not (ColorSpaceSrgb or ColorSpaceWindows))
                return 0;

            return Draw(Instance, Dib, From);
        }

        private static ulong Draw(BinaryEmulator Instance, ReadOnlySpan<byte> Dib, in Layout From)
        {
            // The DIB readers of the blit path take guest memory.
            ulong Copy = Instance.MapUniqueAddress((ulong)From.Bytes, MemoryProtection.ReadWrite);
            if (Copy == 0)
                return 0;

            int Rows = Math.Abs(From.Height);
            ushort Depth = From.Depth == 1 ? (ushort)1 : Win32kHelper.DisplayBitsPerPixel;
            ulong Handle = Win32kHelper.CreateBitmap(Instance, From.Width, Rows, 1, Depth, false, false);
            bool Drawn = Handle != 0 && Instance.WriteMemory(Copy, Dib.Slice(0, (int)From.Bytes))
                && Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap)
                && Win32kHelper.TryReadDibHeader(Instance, Copy, out Win32kHelper.DibHeader Header)
                && Win32kHelper.TrySetDibBitsToBitmap(Instance, Bitmap, 0, (uint)Rows, Copy + (ulong)From.BitsOffset, Header, Win32kHelper.DIB_RGB_COLORS);
            Instance.UnmapMemoryRegion(Copy);
            if (Drawn)
                return Handle;

            if (Handle != 0)
                Win32kHelper.DeleteBitmap(Instance, Handle);
            return 0;
        }

        /// <summary>
        /// Stores a bitmap so that another process can make it again.
        /// </summary>
        internal static ClipboardData Store(BinaryEmulator Instance, SharedClipboard Record, in Win32kBitmap Bitmap)
        {
            if (!Win32kHelper.TryGetBitmapLayout(Bitmap.Width, Bitmap.Height, Bitmap.Planes, Bitmap.BitsPerPixel, Bitmap.DibSection, out int Stride, out uint BitsSize)
                || Stride != Bitmap.Stride || (long)BitsSize + StoredHeaderBytes > MemoryBudget.ClipboardBytes)
                return null;

            ClipboardData Made = Record.CreateData(StoredHeaderBytes + BitsSize);
            if (Made == null)
                return null;

            Span<byte> To = Made.Bytes;
            BinaryPrimitives.WriteInt32LittleEndian(To, Bitmap.Width);
            BinaryPrimitives.WriteInt32LittleEndian(To.Slice(4), Bitmap.Height);
            BinaryPrimitives.WriteUInt16LittleEndian(To.Slice(8), Bitmap.Planes);
            BinaryPrimitives.WriteUInt16LittleEndian(To.Slice(10), Bitmap.BitsPerPixel);
            BinaryPrimitives.WriteUInt32LittleEndian(To.Slice(12), (Bitmap.DibSection ? StoredDibSection : 0) | (Bitmap.TopDown ? StoredTopDown : 0));
            if (Instance.ReadMemory(Bitmap.BitsAddress, To.Slice(StoredHeaderBytes)))
                return Made;

            Made.Dispose();
            Record.RemoveData(Made.Id);
            return null;
        }

        internal static ulong Restore(BinaryEmulator Instance, ReadOnlySpan<byte> Stored)
        {
            if (Stored.Length < StoredHeaderBytes)
                return 0;

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Stored.Slice(12));
            ulong Handle = Win32kHelper.CreateBitmap(Instance, BinaryPrimitives.ReadInt32LittleEndian(Stored), BinaryPrimitives.ReadInt32LittleEndian(Stored.Slice(4)),
                BinaryPrimitives.ReadUInt16LittleEndian(Stored.Slice(8)), BinaryPrimitives.ReadUInt16LittleEndian(Stored.Slice(10)),
                (Flags & StoredDibSection) != 0, (Flags & StoredTopDown) != 0);
            if (Handle == 0)
                return 0;

            ReadOnlySpan<byte> Bits = Stored.Slice(StoredHeaderBytes);
            if (Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap) && Bitmap.BitsSize == (uint)Bits.Length && Instance.WriteMemory(Bitmap.BitsAddress, Bits))
                return Handle;

            Win32kHelper.DeleteBitmap(Instance, Handle);
            return 0;
        }
    }
}
