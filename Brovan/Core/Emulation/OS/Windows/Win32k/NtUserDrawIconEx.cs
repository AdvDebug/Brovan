using System.Buffers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: win32kfull _DrawIconEx and BltIcon.
    internal class NtUserDrawIconEx : IWinSyscall
    {
        private const uint DiMask = 0x01;
        private const uint DiImage = 0x02;
        private const uint DiNormal = DiMask | DiImage;
        private const uint DiDefaultSize = 0x08;
        private const uint SrcAndRop = 0x008800C6;
        private const uint SrcInvertRop = 0x00660046;
        private const uint SourceAlphaBlend = Win32kHelper.PremultipliedSourceOver;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg32(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg32(2));
            ulong IconHandle = Instance.WinHelper.GetArg(3);
            int Width = unchecked((int)Instance.WinHelper.GetArg32(4));
            int Height = unchecked((int)Instance.WinHelper.GetArg32(5));
            ulong Brush = Instance.WinHelper.GetArg(7);
            uint Flags = Instance.WinHelper.GetArg32(8);
            bool MetaDc = Instance.WinHelper.GetArg32(9) != 0;

            if (!Win32kHelper.TryGetCursorIcon(Instance, IconHandle, out Win32kHelper.Win32kCursorIcon Icon))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_CURSOR_HANDLE);

            // NT: a metafile DC asks for the icon bitmaps instead. Brovan has no metafile DCs.
            if (MetaDc)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            // NT: the icon height counts the mask twice.
            int SourceWidth = Icon.Width;
            int SourceHeight = Icon.Height / 2;
            uint Dpi = Win32kDpi.GetDpi(Win32kDpi.GetThreadContext(Instance));
            if (Width == 0)
                Width = (Flags & DiDefaultSize) != 0 ? WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricIconWidth, Dpi) : SourceWidth;
            if (Height == 0)
                Height = (Flags & DiDefaultSize) != 0 ? WinSysHelper.ScaleDpiMetric(WinSysHelper.DpiMetricIconHeight, Dpi) : SourceHeight;

            bool Drawn = Draw(Instance, Hdc, X, Y, Width, Height, Icon, Brush, Flags);
            if (!Drawn)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static bool Draw(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, in Win32kHelper.Win32kCursorIcon Icon, ulong Brush = 0, uint Flags = DiNormal)
        {
            int SourceWidth = Icon.Width;
            int SourceHeight = Icon.Height / 2;
            if (!Win32kHelper.IsBlitExtentValid(Width, Height) || !Win32kHelper.IsBlitExtentValid(SourceWidth, SourceHeight))
                return false;

            int Count = SourceWidth * SourceHeight;
            uint[] MaskPixels = ArrayPool<uint>.Shared.Rent(Count);
            uint[] ImagePixels = ArrayPool<uint>.Shared.Rent(Count);
            try
            {
                Span<uint> MaskBlock = MaskPixels.AsSpan(0, Count);
                Span<uint> ImageBlock = ImagePixels.AsSpan(0, Count);
                if (!Win32kHelper.TryReadIconBlocks(Instance, Icon, SourceWidth, SourceHeight, MaskBlock, ImageBlock, out bool Alpha))
                    return false;

                Alpha &= (Flags & DiNormal) == DiNormal;
                if (Alpha)
                    ShapeRows.Premultiply(ImageBlock);
                return Brush != 0
                    ? DrawFlickerFree(Instance, Hdc, X, Y, Width, Height, Brush, Flags, Alpha, MaskBlock, ImageBlock, SourceWidth, SourceHeight)
                    : DrawDirect(Instance, Hdc, X, Y, Width, Height, Flags, Alpha, MaskBlock, ImageBlock, SourceWidth, SourceHeight);
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(MaskPixels);
                ArrayPool<uint>.Shared.Return(ImagePixels);
            }
        }

        private static bool DrawDirect(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, uint Flags, bool Alpha,
            ReadOnlySpan<uint> MaskBlock, ReadOnlySpan<uint> ImageBlock, int SourceWidth, int SourceHeight)
        {
            if (Alpha)
                return Win32kHelper.BlitBlockToDc(Instance, Hdc, X, Y, Width, Height, ImageBlock, SourceWidth, SourceHeight, Win32kHelper.SrcCopyRop, SourceAlphaBlend);

            if ((Flags & DiMask) != 0)
            {
                uint Rop = (Flags & DiImage) != 0 ? SrcAndRop : Win32kHelper.SrcCopyRop;
                if (!Win32kHelper.BlitBlockToDc(Instance, Hdc, X, Y, Width, Height, MaskBlock, SourceWidth, SourceHeight, Rop))
                    return false;
            }

            if ((Flags & DiImage) != 0)
            {
                uint Rop = (Flags & DiMask) != 0 ? SrcInvertRop : Win32kHelper.SrcCopyRop;
                if (!Win32kHelper.BlitBlockToDc(Instance, Hdc, X, Y, Width, Height, ImageBlock, SourceWidth, SourceHeight, Rop))
                    return false;
            }

            return true;
        }

        private static bool DrawFlickerFree(BinaryEmulator Instance, ulong Hdc, int X, int Y, int Width, int Height, ulong Brush, uint Flags,
            bool Alpha, ReadOnlySpan<uint> MaskBlock, ReadOnlySpan<uint> ImageBlock, int SourceWidth, int SourceHeight)
        {
            int Count = Width * Height;
            uint[] Rented = ArrayPool<uint>.Shared.Rent(Count);
            try
            {
                Span<uint> Target = Rented.AsSpan(0, Count);
                Target.Fill(HostColor.FromColorRef(Win32kHelper.ResolvePenBrush(Instance, Brush, false).ColorRef));

                for (int Row = 0; Row < Height; Row++)
                {
                    int SourceRow = BlitRows.SampleAt(Row, Height, SourceHeight);
                    for (int Column = 0; Column < Width; Column++)
                    {
                        int Source = SourceRow * SourceWidth + BlitRows.SampleAt(Column, Width, SourceWidth);
                        ref uint Pixel = ref Target[Row * Width + Column];
                        if (Alpha)
                        {
                            Pixel = HostColor.Blend(SourceAlphaBlend, ImageBlock[Source], Pixel);
                            continue;
                        }

                        if ((Flags & DiMask) != 0)
                            Pixel = (Flags & DiImage) != 0 ? Pixel & MaskBlock[Source] : MaskBlock[Source];

                        if ((Flags & DiImage) != 0)
                            Pixel = (Flags & DiMask) != 0 ? Pixel ^ ImageBlock[Source] : ImageBlock[Source];
                    }
                }

                return Win32kHelper.BlitBlockToDc(Instance, Hdc, X, Y, Width, Height, Target, Width, Height, Win32kHelper.SrcCopyRop);
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
            }
        }
    }
}
