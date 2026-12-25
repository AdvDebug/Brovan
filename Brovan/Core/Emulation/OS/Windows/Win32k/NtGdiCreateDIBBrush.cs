namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreateDIBBrush : IWinSyscall
    {
        private const uint MaxUsage = 2;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Packed = Instance.WinHelper.GetArg(0);
            uint Usage = Instance.WinHelper.GetArg32(1);
            uint Bytes = Instance.WinHelper.GetArg32(2);
            ulong Client = Instance.WinHelper.GetArg(5);

            Instance.SetRawSyscallReturn(TryMakePattern(Instance, Packed, Usage, Bytes, Client, out Win32kPenBrush Brush) ? Win32kHelper.CreatePenBrush(Instance, Brush) : 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: GreCreateDIBBrush. The packed DIB is the header, the table of colours and the bits.
        internal static bool TryMakePattern(BinaryEmulator Instance, ulong Packed, uint Usage, uint Bytes, ulong Client, out Win32kPenBrush Brush)
        {
            Brush = default;
            if (Bytes > Win32kHelper.MaxGdiBufferBytes)
                return false;

            if (Bytes < Win32kHelper.BitmapInfoHeaderSize || Usage > MaxUsage || !Win32kHelper.TryReadDibHeader(Instance, Packed, out Win32kHelper.DibHeader Header)
                || Header.HeaderSize > Bytes)
                return Refuse(Instance);

            // NT ignores the usage where there is no table of colours.
            if (Header.BitsPerPixel > 8 && Usage == Win32kHelper.DIB_PAL_COLORS)
                Usage = Win32kHelper.DIB_RGB_COLORS;

            uint TableBytes = GetTableBytes(Header, Usage);
            if (TableBytes > Bytes - Header.HeaderSize)
                return Refuse(Instance);

            uint BitsOffset = Header.HeaderSize + TableBytes;
            ulong Bitmap = NtGdiCreateDIBitmapInternal.CreateDib(Instance, 0, true, Header, Usage, Bytes, Packed + BitsOffset, Bytes - BitsOffset);
            if (Bitmap == 0)
                return false;

            try
            {
                return Win32kHelper.TryGetBitmap(Instance, Bitmap, out Win32kBitmap Source)
                    && Win32kHelper.TryMakePattern(Instance, Source, Win32kHelper.BrushStyleDibPattern, Client, out Brush);
            }
            finally
            {
                Win32kHelper.DeleteBitmap(Instance, Bitmap);
            }
        }

        private static bool Refuse(BinaryEmulator Instance)
        {
            Win32kHelper.SetObjectError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            return false;
        }

        private static uint GetTableBytes(in Win32kHelper.DibHeader Header, uint Usage)
        {
            if (Header.Compression == Win32kHelper.BI_BITFIELDS)
                return 3 * sizeof(uint);
            if (Header.BitsPerPixel > 8 || Usage == MaxUsage)
                return 0;

            uint Most = 1u << Header.BitsPerPixel;
            uint Entries = Header.ColorsUsed == 0 || Header.ColorsUsed > Most ? Most : Header.ColorsUsed;
            return (Entries * (Usage == Win32kHelper.DIB_PAL_COLORS ? 2u : 4u) + 3) & ~3u;
        }
    }
}
