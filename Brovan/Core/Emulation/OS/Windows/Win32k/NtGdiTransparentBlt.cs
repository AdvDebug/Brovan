using System.Buffers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiTransparentBlt : IWinSyscall
    {
        private const uint PerPixelAlpha = 0x01FF0000;
        private const uint Opaque = 0xFF000000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong DestDc = Instance.WinHelper.GetArg(0);
            int X = unchecked((int)Instance.WinHelper.GetArg32(1));
            int Y = unchecked((int)Instance.WinHelper.GetArg32(2));
            int Width = unchecked((int)Instance.WinHelper.GetArg32(3));
            int Height = unchecked((int)Instance.WinHelper.GetArg32(4));
            ulong SourceDc = Instance.WinHelper.GetArg(5);
            int SourceX = unchecked((int)Instance.WinHelper.GetArg32(6));
            int SourceY = unchecked((int)Instance.WinHelper.GetArg32(7));
            int SourceWidth = unchecked((int)Instance.WinHelper.GetArg32(8));
            int SourceHeight = unchecked((int)Instance.WinHelper.GetArg32(9));
            uint Key = Instance.WinHelper.GetArg32(10);

            if (!Win32kHelper.IsKnownDc(Instance, DestDc) || !Win32kHelper.IsKnownDc(Instance, SourceDc) || Width < 0 || Height < 0 || SourceWidth < 0 || SourceHeight < 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Width == 0 || Height == 0)
            {
                Instance.SetRawSyscallReturn(1);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (SourceWidth == 0 || SourceHeight == 0)
            {
                Instance.SetRawSyscallReturn(0);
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
            if (!Win32kHelper.OrderExtent(ref X, ref Width) || !Win32kHelper.OrderExtent(ref Y, ref Height))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!Win32kHelper.TryGetDcBitmap(Instance, SourceDc, out Win32kBitmap Source))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

            Instance.WinHelper.ReadDcOrigin(SourceDc, out int OffsetX, out int OffsetY);
            long Left = (long)SourceX + OffsetX;
            long Top = (long)SourceY + OffsetY;
            if (Left < 0 || Top < 0 || Left + SourceWidth > Source.Width || Top + SourceHeight > Source.Height
                || !Win32kHelper.IsBlitTargetValid(X, Y, Width, Height) || !Win32kHelper.IsBlitExtentValid(SourceWidth, SourceHeight))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            bool ToWindow = Win32kHelper.DrawsToWindow(Instance, DestDc);
            Win32kBitmap Target = default;
            if (!ToWindow)
            {
                if (!Win32kHelper.TryGetDcBitmap(Instance, DestDc, out Target))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

                Instance.WinHelper.ReadDcOrigin(DestDc, out int TargetX, out int TargetY);
                if (Target.BitsAddress == Source.BitsAddress && Overlaps(Left, SourceWidth, (long)X + TargetX, Width) && Overlaps(Top, SourceHeight, (long)Y + TargetY, Height))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            }

            int Count = SourceWidth * SourceHeight;
            uint[] Pixels = Win32kHelper.RentGuiPixels(Count, out bool Pooled);
            uint[] MaskPixels = ArrayPool<uint>.Shared.Rent(Count);
            bool Handed = false;
            bool Drawn;
            try
            {
                Span<uint> Block = Pixels.AsSpan(0, Count);
                Span<uint> Mask = MaskPixels.AsSpan(0, Count);
                if (!Win32kHelper.TryReadTransparentBlock(Instance, Source, (int)Left, (int)Top, SourceWidth, SourceHeight, Key, Block, Mask))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

                Win32kHelper.TranslateBlitSource(Instance, SourceDc, DestDc, Block);
                GdiClipRect Inside = new GdiClipRect { Right = SourceWidth, Bottom = SourceHeight };
                GdiClipRect MaskInside = Inside;
                BlitRows.Mirror(Block, ref Inside, SourceWidth, SourceHeight, MirrorX, MirrorY);
                BlitRows.Mirror(Mask, ref MaskInside, SourceWidth, SourceHeight, MirrorX, MirrorY);
                if (Turned)
                {
                    Drawn = Win32kHelper.BlitTurnedBlock(Instance, DestDc, X, Y, Width, Height, Block, Mask, Inside, SourceWidth, SourceHeight,
                        Win32kHelper.SrcCopyRop, null, false);
                }
                else if (ToWindow)
                {
                    for (int Index = 0; Index < Count; Index++)
                        Block[Index] = (Block[Index] | Opaque) & ~Mask[Index];

                    Handed = true;
                    Drawn = Win32kHelper.BlitOwnedBlockToDcPixels(Instance, DestDc, X, Y, Width, Height, Pixels, Pooled, SourceWidth, SourceHeight, Win32kHelper.SrcCopyRop,
                        PerPixelAlpha);
                }
                else
                {
                    Drawn = Win32kHelper.TransparentBlitToBitmap(Instance, DestDc, Target, X, Y, Width, Height, Block, Mask, SourceWidth, SourceHeight);
                }
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(MaskPixels);
                if (!Handed && Pooled)
                    ArrayPool<uint>.Shared.Return(Pixels);
            }

            Instance.SetRawSyscallReturn(Drawn ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool Overlaps(long A, int LengthA, long B, int LengthB) => A < B + LengthB && B < A + LengthA;
    }
}
