using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreateDIBitmapInternal : IWinSyscall
    {
        private const uint CbmCreateDib = 0x02;
        private const uint CbmInit = 0x04;
        private const uint DibPalColors = 1;
        private const uint DibPalIndices = 2;
        private const uint BI_JPEG = 4;
        private const uint BI_PNG = 5;
        private const uint BitfieldsInfoSize = 0x34;
        private const uint White = 0x00FFFFFF;
        private const int RowCopyChunkBytes = 0x10000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            int Width = unchecked((int)Instance.WinHelper.GetArg32(1));
            int Height = unchecked((int)Instance.WinHelper.GetArg32(2));
            uint Init = Instance.WinHelper.GetArg32(3);
            ulong InitialBits = Instance.WinHelper.GetArg(4);
            ulong HeaderAddress = Instance.WinHelper.GetArg(5);
            uint Usage = Instance.WinHelper.GetArg32(6);
            uint MaxInfoBytes = Instance.WinHelper.GetArg32(7);
            uint MaxBitsBytes = Instance.WinHelper.GetArg32(8);

            // NT captures the BITMAPINFO only when it has a size, and reads the bits only with a BITMAPINFO.
            Win32kHelper.DibHeader Header = default;
            bool HasHeader = HeaderAddress != 0 && MaxInfoBytes != 0;
            if (HasHeader && !Win32kHelper.TryReadDibHeader(Instance, HeaderAddress, out Header))
                return Fail(Instance);

            if (!HasHeader)
                InitialBits = 0;

            ulong Handle = (Init & CbmCreateDib) != 0
                ? CreateDib(Instance, Hdc, HasHeader, Header, Usage, MaxInfoBytes, InitialBits, MaxBitsBytes)
                : CreateCompatible(Instance, Hdc, Width, Height, (Init & CbmInit) != 0 ? InitialBits : 0, Header, Usage);
            if (Handle == 0)
                return Fail(Instance);

            Win32kHelper.SetLastGdiError(Instance, 0);
            Instance.SetRawSyscallReturn(Handle);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: GrepCreateDIBitmapReal makes the bitmap in the format of the BITMAPINFO and copies the bits in unchanged.
        internal static ulong CreateDib(BinaryEmulator Instance, ulong Hdc, bool HasHeader, in Win32kHelper.DibHeader Header, uint Usage, uint MaxInfoBytes,
            ulong Bits, uint MaxBitsBytes)
        {
            if ((Usage != Win32kHelper.DIB_RGB_COLORS && Usage != DibPalColors) || !HasHeader || !IsValidDibFormat(Header, Usage, MaxInfoBytes))
                return 0;

            if (!Win32kHelper.TryReadDibFormat(Instance, Hdc, Header, Usage, out Win32kBitmap Format))
                return 0;

            // NT marks a black and white table as monochrome, and such a bitmap is drawn in the colours of the DC.
            if (Header.BitsPerPixel == 1 && Format.Colors[0] == 0 && Format.Colors[1] == White)
                Format.Colors = null;

            ulong Handle = Win32kHelper.CreateBitmap(Instance, Header.Width, Header.Rows, 1, Header.BitsPerPixel, false, false);
            Win32kHelper.SetBitmapFormat(Instance, Handle, Format);
            if (Handle == 0 || Bits == 0)
                return Handle;

            long DibBytes = (long)Win32kHelper.GetBitmapStride(Header.Width, 1, Header.BitsPerPixel, true) * Header.Rows;
            if (DibBytes <= MaxBitsBytes && Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap)
                && CopyRows(Instance, Bitmap, Bits, Header))
            {
                return Handle;
            }

            Win32kHelper.DeleteBitmap(Instance, Handle);
            return 0;
        }

        // NT: GrepCreateDIBitmapComp makes a bitmap compatible with the DC and converts the bits in through SetDIBits.
        private static ulong CreateCompatible(BinaryEmulator Instance, ulong Hdc, int Width, int Height, ulong Bits,
            in Win32kHelper.DibHeader Header, uint Usage)
        {
            if (Usage > DibPalIndices || (Header.HeaderSize >= Win32kHelper.BitmapInfoHeaderSize
                && (Header.Compression == BI_JPEG || Header.Compression == BI_PNG)))
            {
                return 0;
            }

            if (Width <= 0 || Height == 0 || Height == int.MinValue)
                return 0;

            int Rows = Math.Abs(Height);
            ulong Handle = Hdc == 0
                ? Win32kHelper.CreateBitmap(Instance, Width, Rows, 1, 1, false, false)
                : Win32kHelper.CreateCompatibleBitmap(Instance, Hdc, Width, Rows);
            if (Handle == 0 || Bits == 0)
                return Handle;

            if (Win32kHelper.TryGetBitmap(Instance, Handle, out Win32kBitmap Bitmap)
                && Win32kHelper.TrySetDibBitsToBitmap(Instance, Bitmap, 0, (uint)Rows, Bits, Header, Usage))
            {
                return Handle;
            }

            Win32kHelper.DeleteBitmap(Instance, Handle);
            return 0;
        }

        private static bool IsValidDibFormat(in Win32kHelper.DibHeader Header, uint Usage, uint MaxInfoBytes)
        {
            if (MaxInfoBytes < Win32kHelper.BitmapInfoHeaderSize || Header.HeaderSize < Win32kHelper.BitmapInfoHeaderSize
                || Header.HeaderSize > MaxInfoBytes || Header.Width <= 0 || Header.Rows <= 0)
            {
                return false;
            }

            int BitsPerPixel = Header.BitsPerPixel;
            if (Header.Compression == Win32kHelper.BI_BITFIELDS)
                return MaxInfoBytes >= BitfieldsInfoSize && Usage == Win32kHelper.DIB_RGB_COLORS && (BitsPerPixel == 16 || BitsPerPixel == 32);

            if (Header.Compression != Win32kHelper.BI_RGB)
                return false;

            if (BitsPerPixel == 16 || BitsPerPixel == 24 || BitsPerPixel == 32)
                return true;

            if (BitsPerPixel != 1 && BitsPerPixel != 4 && BitsPerPixel != 8)
                return false;

            uint Entries = 1u << BitsPerPixel;
            if (Header.ColorsUsed != 0 && Header.ColorsUsed < Entries)
                Entries = Header.ColorsUsed;

            return MaxInfoBytes - Header.HeaderSize >= Entries * (Usage == DibPalColors ? 2u : 4u);
        }

        private static NTSTATUS Fail(BinaryEmulator Instance)
        {
            Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            Instance.SetRawSyscallReturn(0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        /// <summary>
        /// The source DIB pads its scanlines to a DWORD while the bitmap created here pads to a WORD, so the
        /// initial bits have to be moved a row at a time even when both sides share a pixel format.
        /// </summary>
        private static bool CopyRows(BinaryEmulator Instance, in Win32kBitmap Bitmap, ulong SourceAddress, in Win32kHelper.DibHeader Header)
        {
            int SourceStride = Win32kHelper.GetBitmapStride(Header.Width, 1, Header.BitsPerPixel, true);
            if (SourceStride == 0)
                return false;

            int Rows = Math.Min(Header.Rows, Bitmap.Height);
            int RowBytes = Math.Min(SourceStride, Bitmap.Stride);
            if (Rows <= 0 || RowBytes <= 0 || !Instance.IsRegionMapped(SourceAddress, (ulong)SourceStride * (ulong)Rows))
                return false;

            Span<byte> Row = Instance.WinHelper.Shared.GetSpan((ulong)Math.Min(RowBytes, RowCopyChunkBytes));
            for (int y = 0; y < Rows; y++)
            {
                ulong SourceRow = SourceAddress + (ulong)((long)y * SourceStride);
                int Line = Header.TopDown ? Bitmap.Height - 1 - y : y;
                ulong TargetRow = Bitmap.BitsAddress + (ulong)((long)Line * Bitmap.Stride);

                for (int Copied = 0; Copied < RowBytes;)
                {
                    int Size = Math.Min(RowCopyChunkBytes, RowBytes - Copied);
                    Span<byte> Slice = Row.Slice(0, Size);
                    if (!Instance.ReadMemory(SourceRow + (ulong)Copied, Slice, (uint)Size))
                        return false;

                    if (!Instance.WriteMemory(TargetRow + (ulong)Copied, Slice))
                        return false;

                    Copied += Size;
                }
            }

            return true;
        }
    }
}
