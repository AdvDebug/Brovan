using System;
using System.Buffers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiAlphaBlend : IWinSyscall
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
            int SourceWidth = unchecked((int)Instance.WinHelper.GetArg(8));
            int SourceHeight = unchecked((int)Instance.WinHelper.GetArg(9));
            uint Function = (uint)Instance.WinHelper.GetArg(10);

            byte Operation = (byte)Function;
            byte Format = (byte)(Function >> 24);
            if (Operation != Win32kHelper.BlendOpSourceOver || (Format & ~Win32kHelper.AlphaFormatSourceAlpha) != 0
                || Width < 0 || Height < 0 || SourceWidth < 0 || SourceHeight < 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            // A null source DC leaves LastError unchanged, and an empty source ends the call before its DC is looked at.
            if (SourceDc == 0 || SourceWidth == 0 || SourceHeight == 0)
            {
                Instance.SetRawSyscallReturn(SourceDc == 0 ? 0UL : 1UL);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // NT: the target can be mirrored or turned, the source not.
            bool Turned = !Win32kHelper.PlaceBlit(Instance, DestDc, ref X, ref Y, ref Width, ref Height);
            if (!Win32kHelper.PlaceBlit(Instance, SourceDc, ref SourceX, ref SourceY, ref SourceWidth, ref SourceHeight) || SourceWidth < 0 || SourceHeight < 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Width == 0 || Height == 0 || SourceWidth == 0 || SourceHeight == 0)
            {
                Instance.SetRawSyscallReturn(1);
                return NTSTATUS.STATUS_SUCCESS;
            }

            bool MirrorX = Width < 0;
            bool MirrorY = Height < 0;
            if (!Win32kHelper.OrderExtent(ref X, ref Width) || !Win32kHelper.OrderExtent(ref Y, ref Height)
                || !Win32kHelper.IsBlitTargetValid(X, Y, Width, Height) || !Win32kHelper.IsBlitExtentValid(SourceWidth, SourceHeight))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!Win32kHelper.TryGetDcBitmap(Instance, SourceDc, out Win32kBitmap Source))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

            Instance.WinHelper.ReadDcOrigin(SourceDc, out int SourceOffsetX, out int SourceOffsetY);
            long Left = (long)SourceX + SourceOffsetX;
            long Top = (long)SourceY + SourceOffsetY;
            if (Left < 0 || Top < 0 || Left + SourceWidth > Source.Width || Top + SourceHeight > Source.Height)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Width == SourceWidth && Height == SourceHeight && !Turned && !MirrorX && !MirrorY)
            {
                int CutLeft = (int)Left;
                int CutTop = (int)Top;
                if (!Win32kHelper.CutToDrawBox(Instance, DestDc, ref X, ref Y, ref Width, ref Height, ref CutLeft, ref CutTop))
                {
                    Instance.SetRawSyscallReturn(1);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                (Left, Top, SourceWidth, SourceHeight) = (CutLeft, CutTop, Width, Height);
            }

            if (Win32kHelper.WaitsForBlitRoom(Instance, DestDc, SourceWidth, SourceHeight))
                return NTSTATUS.STATUS_PENDING;

            int Count = SourceWidth * SourceHeight;
            uint[] Pixels = Win32kHelper.RentGuiPixels(Count, out bool Pooled);
            bool Handed = false;
            bool Rendered;
            try
            {
                Span<uint> Block = Pixels.AsSpan(0, Count);
                if (!Win32kHelper.TryReadBitmapBlock(Instance, Source, (int)Left, (int)Top, SourceWidth, SourceHeight, Block))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

                GdiClipRect Inside = new GdiClipRect { Right = SourceWidth, Bottom = SourceHeight };
                BlitRows.Mirror(Block, ref Inside, SourceWidth, SourceHeight, MirrorX, MirrorY);
                if (Turned)
                {
                    Rendered = Win32kHelper.BlitTurnedBlock(Instance, DestDc, X, Y, Width, Height, Block, default, Inside, SourceWidth, SourceHeight,
                        Win32kHelper.SrcCopyRop, Function, false);
                }
                else if (Win32kHelper.DrawsToWindow(Instance, DestDc))
                {
                    Handed = true;
                    Rendered = Win32kHelper.BlitOwnedBlockToDcPixels(Instance, DestDc, X, Y, Width, Height, Pixels, Pooled, SourceWidth, SourceHeight,
                        Win32kHelper.SrcCopyRop, Function);
                }
                else
                {
                    Rendered = Win32kHelper.BlitBlockToDcPixels(Instance, DestDc, X, Y, Width, Height, Block, SourceWidth, SourceHeight, Win32kHelper.SrcCopyRop, Function);
                }
            }
            finally
            {
                if (!Handed && Pooled)
                    ArrayPool<uint>.Shared.Return(Pixels);
            }

            Instance.SetRawSyscallReturn(Rendered ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
