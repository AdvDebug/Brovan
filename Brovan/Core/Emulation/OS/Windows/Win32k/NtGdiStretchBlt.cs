using System;
using System.Buffers;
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

            bool MirrorX = (Width < 0) != (SourceWidth < 0);
            bool MirrorY = (Height < 0) != (SourceHeight < 0);
            if (!Normalize(ref X, ref Width) || !Normalize(ref Y, ref Height) || !Normalize(ref SourceX, ref SourceWidth)
                || !Normalize(ref SourceY, ref SourceHeight) || !Win32kHelper.IsBlitExtentValid(Width, Height)
                || !Win32kHelper.IsBlitExtentValid(SourceWidth, SourceHeight))
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            int Count = SourceWidth * SourceHeight;
            uint[] Pixels = Win32kHelper.RentWindowBlock(Instance, DestDc, Count, out bool ForWindow, out bool Pooled);
            bool Handed = false;
            bool Rendered;
            try
            {
                Span<uint> Block = Pixels.AsSpan(0, Count);
                if (!Win32kHelper.TryReadDcBlock(Instance, SourceDc, SourceX, SourceY, SourceWidth, SourceHeight, Block))
                {
                    // A rop with no source term needs no source DC.
                    if (Win32kHelper.RopUsesSource(Rop))
                    {
                        Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_HANDLE);
                        Instance.SetRawSyscallReturn(0);
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                    Block.Clear();
                }
                else
                {
                    Win32kHelper.TranslateBlitSource(Instance, SourceDc, DestDc, Block);
                }

                Mirror(Block, SourceWidth, SourceHeight, MirrorX, MirrorY);
                if (ForWindow)
                {
                    Handed = true;
                    Rendered = Win32kHelper.BlitOwnedBlockToDc(Instance, DestDc, X, Y, Width, Height, Pixels, Pooled, SourceWidth, SourceHeight, Rop);
                }
                else
                {
                    Rendered = Win32kHelper.BlitBlockToDc(Instance, DestDc, X, Y, Width, Height, Block, SourceWidth, SourceHeight, Rop);
                }
            }
            finally
            {
                if (!Handed && Pooled)
                    ArrayPool<uint>.Shared.Return(Pixels);
            }

            Instance.SetLastWinError(Rendered ? Win32kHelper.ERROR_SUCCESS : Win32kHelper.ERROR_INVALID_HANDLE);
            Instance.SetRawSyscallReturn(Rendered ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: a negative extent covers Start + Extent + 1 through Start and mirrors the image.
        private static bool Normalize(ref int Start, ref int Extent)
        {
            if (Extent >= 0)
                return true;

            if (Extent == int.MinValue)
                return false;

            long Moved = (long)Start + Extent + 1;
            if (Moved < int.MinValue)
                return false;

            Start = (int)Moved;
            Extent = -Extent;
            return true;
        }

        private static void Mirror(Span<uint> Block, int Width, int Height, bool MirrorX, bool MirrorY)
        {
            if (MirrorX)
            {
                for (int Row = 0; Row < Height; Row++)
                    Block.Slice(Row * Width, Width).Reverse();
            }

            if (MirrorY)
            {
                for (int Top = 0, Bottom = Height - 1; Top < Bottom; Top++, Bottom--)
                    ShapeRows.Swap(Block.Slice(Top * Width, Width), Block.Slice(Bottom * Width, Width));
            }
        }
    }
}
