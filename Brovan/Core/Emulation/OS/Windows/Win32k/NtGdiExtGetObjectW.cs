using System.Buffers.Binary;
using System.Runtime.InteropServices;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiExtGetObjectW : IWinSyscall
    {
        private const int Bitmap64Size = 0x20;
        private const int Bitmap32Size = 0x18;
        private const int DibSection64Size = 0x68;
        private const int DibSection32Size = 0x54;
        private const int BitmapInfoHeaderSize = 0x28;
        private const int LogPenSize = 0x10;
        private const int NullExtLogPen64Size = 0x20;
        private const int ExtLogPen64Size = 0x1C;
        private const int ExtLogPen32Size = 0x18;
        private const int LogBrush64Size = 0x10;

        // lbHatch is a ULONG_PTR, so LOGBRUSH loses its tail padding on x86.
        private const int LogBrush32Size = 0x0C;
        private const uint BiRgb = 0;
        private const uint BiBitfields = 3;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Handle = Instance.WinHelper.GetArg(0);
            int Count = unchecked((int)Instance.WinHelper.GetArg32(1));
            ulong OutBuffer = Instance.WinHelper.GetArg(2);

            if (Win32kHelper.TryGetFontEnumLogFont(Instance, Handle, out byte[] EnumLogFont))
                return GetFont(Instance, EnumLogFont, (uint)Count, OutBuffer);

            if (Win32kHelper.TryGetPalette(Instance, Handle, out uint[] Entries))
                return GetPalette(Instance, Entries.Length, Count, OutBuffer);

            bool IsBitmap = Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap);
            Win32kPenBrush PenBrush = default;
            bool IsPenBrush = false;

            if (!IsBitmap)
                IsPenBrush = Win32kHelper.TryGetPenBrush(Instance, Handle, out PenBrush);

            if (!IsBitmap && !IsPenBrush)
                return Fail(Instance);

            bool Wide = Instance.WinHelper.PointerSize == 8;
            int BitmapSize = Wide ? Bitmap64Size : Bitmap32Size;

            // A DIB section answers with the longer form only when the caller asked for all of it.
            bool AsDibSection = IsBitmap && Bitmap.DibSection && Count >= (Wide ? DibSection64Size : DibSection32Size);

            // NT returns a style-only EXTLOGPEN for a null pen (cjGetBrushOrPen).
            bool AsNullExtPen = IsPenBrush && PenBrush.IsPen && PenBrush.IsNull && Wide && Count == NullExtLogPen64Size && OutBuffer != 0;

            int Size = IsBitmap
                ? (AsDibSection ? (Wide ? DibSection64Size : DibSection32Size) : BitmapSize)
                : PenBrush.Extended != null ? (Wide ? ExtLogPen64Size : ExtLogPen32Size) + PenBrush.Extended.Entries.Length * sizeof(uint)
                : (PenBrush.IsPen ? (AsNullExtPen ? NullExtLogPen64Size : LogPenSize) : (Wide ? LogBrush64Size : LogBrush32Size));

            if (OutBuffer == 0)
            {
                // NT: a DIB section says the size of a BITMAP here too (GreExtGetObjectW).
                Win32kHelper.SetLastGdiError(Instance, 0);
                Instance.SetRawSyscallReturn((ulong)(IsBitmap ? BitmapSize : Size));
                return NTSTATUS.STATUS_SUCCESS;
            }

            // NT: a brush gives what the buffer holds of it, and answers its whole size.
            int Copied = IsPenBrush && !PenBrush.IsPen ? (int)Math.Min((uint)Count, (uint)Size) : Size;
            if (Count < Copied || (Copied != 0 && !Instance.IsRegionMapped(OutBuffer, (ulong)Copied)))
                return Fail(Instance);

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan((ulong)Size).Slice(0, Size);
            Buffer.Clear();

            if (IsBitmap)
                WriteBitmap(Buffer, Bitmap, Wide, AsDibSection, BitmapSize);
            else if (AsNullExtPen)
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer, PenBrush.Style);
            else if (PenBrush.Extended != null)
                WriteExtendedPen(Buffer, PenBrush, Wide);
            else
                WritePenBrush(Buffer, PenBrush);

            Win32kHelper.SetLastGdiError(Instance, 0);
            Instance.SetRawSyscallReturn(Copied == 0 || Instance.WriteMemory(OutBuffer, Buffer.Slice(0, Copied)) ? (ulong)Size : 0ul);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS GetFont(BinaryEmulator Instance, byte[] EnumLogFont, uint Count, ulong OutBuffer)
        {
            if (OutBuffer == 0)
            {
                Instance.SetRawSyscallReturn((ulong)EnumLogFont.Length);
                return NTSTATUS.STATUS_SUCCESS;
            }

            int Copied = (int)Math.Min(Count, (uint)EnumLogFont.Length);
            bool Written = Copied == 0 || Instance.WriteMemory(OutBuffer, EnumLogFont.AsSpan(0, Copied));
            Instance.SetRawSyscallReturn(Written ? (ulong)Copied : 0ul);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS GetPalette(BinaryEmulator Instance, int Entries, int Count, ulong OutBuffer)
        {
            bool Answered = OutBuffer == 0 || (Count >= sizeof(ushort) && Instance._emulator.WriteMemory(OutBuffer, (ushort)Entries, sizeof(ushort)));
            Instance.SetRawSyscallReturn(Answered ? sizeof(ushort) : 0ul);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS Fail(BinaryEmulator Instance)
        {
            Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void WriteBitmap(Span<byte> Buffer, in Win32kBitmap Bitmap, bool Wide, bool AsDibSection, int BitmapSize)
        {
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x04, 4), Bitmap.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x08, 4), Bitmap.Height);
            // NT derives bmWidthBytes from the width. A surface over caller bits is a DIB, so it is DWORD aligned.
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x0C, 4),
                Win32kHelper.GetBitmapStride(Bitmap.Width, Bitmap.Planes, Bitmap.BitsPerPixel, Bitmap.DibSection || Bitmap.CallerOwnsBits));
            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x10, 2), Bitmap.Planes);
            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(0x12, 2), Bitmap.BitsPerPixel);

            // A device-dependent bitmap reports no bits.
            if (Bitmap.DibSection || Bitmap.CallerOwnsBits)
            {
                if (Wide)
                    BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x18, 8), Bitmap.BitsAddress);
                else
                    BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x14, 4), (uint)Bitmap.BitsAddress);
            }

            if (!AsDibSection)
                return;

            Span<byte> Header = Buffer.Slice(BitmapSize, BitmapInfoHeaderSize);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x00, 4), BitmapInfoHeaderSize);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x04, 4), Bitmap.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x08, 4), Bitmap.Height);
            BinaryPrimitives.WriteUInt16LittleEndian(Header.Slice(0x0C, 2), Bitmap.Planes);
            BinaryPrimitives.WriteUInt16LittleEndian(Header.Slice(0x0E, 2), Bitmap.BitsPerPixel);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x10, 4), Bitmap.HasMasks ? BiBitfields : BiRgb);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x14, 4), Bitmap.BitsSize);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(0x20, 4), Bitmap.Colors?.Length ?? 0);

            Span<byte> Masks = Buffer.Slice(BitmapSize + BitmapInfoHeaderSize);
            BinaryPrimitives.WriteUInt32LittleEndian(Masks, Bitmap.RedMask);
            BinaryPrimitives.WriteUInt32LittleEndian(Masks.Slice(4), Bitmap.GreenMask);
            BinaryPrimitives.WriteUInt32LittleEndian(Masks.Slice(8), Bitmap.BlueMask);

            // dsBitfields follows the header, then dshSection at pointer alignment and dsOffset.
            if (Wide)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x58, 8), Bitmap.SectionHandle);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x60, 4), Bitmap.SectionOffset);
            }
            else
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x4C, 4), (uint)Bitmap.SectionHandle);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x50, 4), Bitmap.SectionOffset);
            }
        }

        // EXTLOGPEN.
        private static void WriteExtendedPen(Span<byte> Buffer, in Win32kPenBrush Pen, bool Wide)
        {
            ExtendedPen Extended = Pen.Extended;
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, Pen.Style);
            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x04), Pen.PenWidth);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x08), Extended.BrushStyle);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x0C), Pen.ColorRef);
            if (Wide)
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x10), Extended.ClientHatch);
            else
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x10), (uint)Extended.ClientHatch);

            Span<byte> Count = Buffer.Slice(Wide ? 0x18 : 0x14);
            BinaryPrimitives.WriteInt32LittleEndian(Count, Extended.Entries.Length);
            MemoryMarshal.AsBytes(Extended.Entries.AsSpan()).CopyTo(Count.Slice(sizeof(uint)));
        }

        private static void WritePenBrush(Span<byte> Buffer, in Win32kPenBrush PenBrush)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x00, 4), PenBrush.Style);
            if (PenBrush.IsPen)
            {
                BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(0x04, 4), PenBrush.PenWidth);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x0C, 4), PenBrush.ColorRef);
                return;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x04, 4), PenBrush.ColorRef);
            if (Buffer.Length == LogBrush64Size)
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x08, 8), PenBrush.Hatch);
            else
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x08, 4), (uint)PenBrush.Hatch);
        }
    }
}
