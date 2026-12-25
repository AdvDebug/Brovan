using System;
using System.Buffers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiBitBlt : IWinSyscall
    {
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
            uint Rop = (uint)Instance.WinHelper.GetArg(8);

            // NT: a scale on either side makes a stretch of it.
            if (Width <= 0 || Height <= 0 || Win32kHelper.HasScale(Instance, DestDc) || Win32kHelper.HasScale(Instance, SourceDc))
                return NtGdiStretchBlt.Stretch(Instance, DestDc, X, Y, Width, Height, SourceDc, SourceX, SourceY, Width, Height, Rop);

            if (!Win32kHelper.IsBlitExtentValid(Width, Height))
            {
                Win32kHelper.SetLastGdiError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // A rop with no source term needs no source DC.
            if (!Win32kHelper.RopUsesSource(Rop))
            {
                bool Filled = Win32kHelper.PatBltDc(Instance, DestDc, X, Y, Width, Height, Rop, Instance.WinHelper.ReadDcSelectedBrush(DestDc));
                Win32kHelper.SetLastGdiError(Instance, Filled ? Win32kHelper.ERROR_SUCCESS : Win32kHelper.ERROR_INVALID_HANDLE);
                Instance.SetRawSyscallReturn(Filled ? 1UL : 0UL);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!Win32kHelper.CutToDrawBox(Instance, DestDc, ref X, ref Y, ref Width, ref Height, ref SourceX, ref SourceY))
                return Win32kHelper.FinishHiddenBlit(Instance, SourceDc, Rop);

            if (!Win32kHelper.TryLocateBlitSource(Instance, SourceDc, ref SourceX, ref SourceY, Width, Height, out Win32kBitmap Source, out GdiClipRect Inside))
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
                Rendered = Win32kHelper.DrawSourcePart(Instance, DestDc, default, X, Y, Width, Height, Pixels, ForWindow, Pooled, Inside, Width, Height,
                    false, StretchJoin.None, Rop, Stored, out Handed);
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
