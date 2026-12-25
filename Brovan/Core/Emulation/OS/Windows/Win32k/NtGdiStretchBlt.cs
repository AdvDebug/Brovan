using System;
using System.Buffers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiStretchBlt : IWinSyscall
    {
        // NOMIRRORBITMAP and CAPTUREBLT ride above the ROP3 code.
        private const uint RopFlags = 0xC0000000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong DestDc = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg(2));
            int Width = unchecked((int)Instance.WinHelper.GetArg(3));
            int Height = unchecked((int)Instance.WinHelper.GetArg(4));
            ulong SourceDc = Instance.WinHelper.GetArg(5);
            int SourceX = unchecked((int)Instance.WinHelper.GetArg(6));
            int SourceY = unchecked((int)Instance.WinHelper.GetArg(7));
            int SourceWidth = unchecked((int)Instance.WinHelper.GetArg(8));
            int SourceHeight = unchecked((int)Instance.WinHelper.GetArg(9));
            uint Rop = (uint)Instance.WinHelper.GetArg(10) & ~RopFlags;

            return Stretch(Instance, DestDc, X, Y, Width, Height, SourceDc, SourceX, SourceY, SourceWidth, SourceHeight, Rop);
        }

        internal static NTSTATUS Stretch(BinaryEmulator Instance, ulong DestDc, int X, int Y, int Width, int Height, ulong SourceDc,
            int SourceX, int SourceY, int SourceWidth, int SourceHeight, uint Rop)
        {
            // A rop with no source term needs no source DC.
            if (!Win32kHelper.RopUsesSource(Rop))
            {
                bool Filled = Win32kHelper.PatBltDc(Instance, DestDc, X, Y, Width, Height, Rop, Instance.WinHelper.ReadDcSelectedBrush(DestDc));
                Win32kHelper.SetLastGdiError(Instance, Filled ? Win32kHelper.ERROR_SUCCESS : Win32kHelper.ERROR_INVALID_HANDLE);
                Instance.SetRawSyscallReturn(Filled ? 1UL : 0UL);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // NT: a source that is turned is refused.
            bool Turned = !Win32kHelper.PlaceBlit(Instance, DestDc, ref X, ref Y, ref Width, ref Height);
            if (!Win32kHelper.PlaceBlit(Instance, SourceDc, ref SourceX, ref SourceY, ref SourceWidth, ref SourceHeight))
                return Win32kHelper.FailGdiCall(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Width == 0 || Height == 0 || SourceWidth == 0 || SourceHeight == 0)
            {
                Instance.SetRawSyscallReturn(1);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // NT hands a stretch between equal sizes to BitBlt, which orders the edges of a negative extent.
            if (Width == SourceWidth && Height == SourceHeight)
            {
                X = unchecked(X + Math.Min(Width, 0));
                Y = unchecked(Y + Math.Min(Height, 0));
                SourceX = unchecked(SourceX + Math.Min(Width, 0));
                SourceY = unchecked(SourceY + Math.Min(Height, 0));
                Width = SourceWidth = Math.Max(Width, unchecked(-Width));
                Height = SourceHeight = Math.Max(Height, unchecked(-Height));
            }

            bool MirrorX = (Width < 0) != (SourceWidth < 0);
            bool MirrorY = (Height < 0) != (SourceHeight < 0);
            if (!Win32kHelper.OrderExtent(ref X, ref Width) || !Win32kHelper.OrderExtent(ref Y, ref Height) || !Win32kHelper.OrderExtent(ref SourceX, ref SourceWidth)
                || !Win32kHelper.OrderExtent(ref SourceY, ref SourceHeight) || !Win32kHelper.IsBlitTargetValid(X, Y, Width, Height)
                || !Win32kHelper.IsBlitExtentValid(SourceWidth, SourceHeight))
            {
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Width == SourceWidth && Height == SourceHeight && !MirrorX && !MirrorY && !Turned)
            {
                if (!Win32kHelper.CutToDrawBox(Instance, DestDc, ref X, ref Y, ref Width, ref Height, ref SourceX, ref SourceY))
                    return Win32kHelper.FinishHiddenBlit(Instance, SourceDc, Rop);

                (SourceWidth, SourceHeight) = (Width, Height);
            }

            if (!Win32kHelper.TryLocateBlitSource(Instance, SourceDc, ref SourceX, ref SourceY, SourceWidth, SourceHeight, out Win32kBitmap Source,
                out GdiClipRect Inside))
                return Win32kHelper.FailGdiCall(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

            int BlockWidth = Inside.Right - Inside.Left;
            int BlockHeight = Inside.Bottom - Inside.Top;
            int Count = BlockWidth * BlockHeight;
            if (Count == 0)
            {
                Instance.SetRawSyscallReturn(1);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Win32kHelper.WaitsForBlitRoom(Instance, DestDc, BlockWidth, BlockHeight))
                return NTSTATUS.STATUS_PENDING;

            // NT copies pixel by pixel when both sizes differ by one at most, and repeats the last pixel. A mirrored image is stretched.
            bool Near = !MirrorX && !MirrorY && Math.Abs(Width - SourceWidth) <= 1 && Math.Abs(Height - SourceHeight) <= 1;
            uint[] Pixels = Win32kHelper.RentWindowBlock(Instance, DestDc, Count, out bool ForWindow, out bool Pooled);
            bool Handed = false;
            bool Rendered;
            try
            {
                Span<uint> Block = Pixels.AsSpan(0, Count);
                bool Stored = Win32kHelper.SharesFormat(Instance, DestDc, Source);
                if (!Win32kHelper.TryReadBitmapBlock(Instance, Source, SourceX + Inside.Left, SourceY + Inside.Top, BlockWidth, BlockHeight, Block, Stored))
                    return Win32kHelper.FailGdiCall(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

                Win32kHelper.TranslateBlitSource(Instance, SourceDc, DestDc, Block);
                BlitRows.Mirror(Block, ref Inside, SourceWidth, SourceHeight, MirrorX, MirrorY);
                Rendered = Turned ? Win32kHelper.BlitTurnedBlock(Instance, DestDc, X, Y, Width, Height, Block, default, Inside, SourceWidth, SourceHeight, Rop, null, Stored)
                    : Win32kHelper.DrawSourcePart(Instance, DestDc, default, X, Y, Width, Height, Pixels, ForWindow, Pooled, Inside, SourceWidth,
                    SourceHeight, Near, Instance.WinHelper.ReadDcStretchJoin(DestDc), Rop, Stored, out Handed);
            }
            finally
            {
                if (!Handed && Pooled)
                    ArrayPool<uint>.Shared.Return(Pixels);
            }

            Win32kHelper.SetLastGdiError(Instance, Rendered ? Win32kHelper.ERROR_SUCCESS : Win32kHelper.ERROR_INVALID_HANDLE);
            Instance.SetRawSyscallReturn(Rendered ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
