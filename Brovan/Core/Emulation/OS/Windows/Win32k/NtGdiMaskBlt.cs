using System.Buffers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: win32kfull GrepMaskBlt. A set mask bit takes the foreground rop, a clear bit the background rop.
    internal class NtGdiMaskBlt : IWinSyscall
    {
        internal const uint DestinationOnly = 0xAA;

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
            ulong MaskHandle = Instance.WinHelper.GetArg(8);
            int MaskX = unchecked((int)Instance.WinHelper.GetArg32(9));
            int MaskY = unchecked((int)Instance.WinHelper.GetArg32(10));
            uint Rop4 = Instance.WinHelper.GetArg32(11);

            if (Win32kHelper.HasScale(Instance, DestDc) || Win32kHelper.HasScale(Instance, SourceDc))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (!Win32kHelper.IsBlitExtentValid(Width, Height))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            uint Foreground = (Rop4 >> 16) & 0xFF;
            uint Background = Rop4 >> 24;
            uint ForegroundRop = Rop4 & 0x00FFFFFF;
            bool Masked = MaskHandle != 0 && Foreground != Background;

            Win32kBitmap Mask = default;
            if (Masked && (!Win32kHelper.TryGetBitmap(Instance, MaskHandle, out Mask) || Mask.BitsPerPixel != 1 || Mask.Planes != 1))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);

            if (Win32kHelper.RopUsesSource(Foreground << 16) || Masked && Win32kHelper.RopUsesSource(Background << 16))
            {
                (int FromX, int FromY) = (X, Y);
                if (!Win32kHelper.CutToSource(Instance, SourceDc, ref X, ref Y, ref Width, ref Height, ref SourceX, ref SourceY))
                {
                    Instance.SetBooleanSyscallReturn(true);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                MaskX += X - FromX;
                MaskY += Y - FromY;
            }

            int Count = Width * Height;
            uint[] SourcePixels = ArrayPool<uint>.Shared.Rent(Count);
            uint[] MaskPixels = Masked ? ArrayPool<uint>.Shared.Rent(Count) : null;
            bool Rendered;
            try
            {
                Span<uint> Source = SourcePixels.AsSpan(0, Count);
                if (Win32kHelper.TryReadDcBlock(Instance, SourceDc, SourceX, SourceY, Width, Height, Source))
                {
                    Win32kHelper.TranslateBlitSource(Instance, SourceDc, DestDc, Source);
                }
                else if (Win32kHelper.RopUsesSource(Foreground << 16) || (Masked && Win32kHelper.RopUsesSource(Background << 16)))
                {
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_HANDLE);
                }
                else
                {
                    Source.Clear();
                }

                if (!Masked)
                {
                    Rendered = Win32kHelper.BlitBlockToDcPixels(Instance, DestDc, X, Y, Width, Height, Source, Width, Height, ForegroundRop);
                }
                else
                {
                    Span<uint> MaskBlock = MaskPixels.AsSpan(0, Count);
                    Rendered = Win32kHelper.TryReadBitmapBlock(Instance, Mask, MaskX, MaskY, Width, Height, MaskBlock)
                        && Compose(Instance, DestDc, X, Y, Width, Height, Source, MaskBlock, Foreground, Background);
                }
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(SourcePixels);
                if (MaskPixels != null)
                    ArrayPool<uint>.Shared.Return(MaskPixels);
            }

            if (!Rendered)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A window surface cannot be read back, so there each pixel must keep the destination or ignore it.
        private static bool Compose(BinaryEmulator Instance, ulong DestDc, int X, int Y, int Width, int Height, Span<uint> Source,
            ReadOnlySpan<uint> MaskBlock, uint Foreground, uint Background)
        {
            uint Pattern = HostColor.FromColorRef(Win32kHelper.ResolveDcPenBrush(Instance, DestDc, Instance.WinHelper.ReadDcSelectedBrush(DestDc), false).ColorRef);
            int Count = Width * Height;
            uint[] Tiles = Win32kHelper.RentPatternBlock(Instance, DestDc, X, Y, Width, Height);
            uint[] Rented = ArrayPool<uint>.Shared.Rent(Count);
            try
            {
                Span<uint> Destination = Rented.AsSpan(0, Count);
                bool Readable = Win32kHelper.TryReadDcBlock(Instance, DestDc, X, Y, Width, Height, Destination);
                if (!Readable && ((ReadsDestination(Foreground) && MaskBlock.ContainsAnyExcept(0u)) || (ReadsDestination(Background) && MaskBlock.Contains(0u))))
                    return false;

                for (int At = 0, Run; At < Count; At += Run)
                {
                    Run = Count - At;
                    if (Tiles != null)
                    {
                        Pattern = Tiles[At];
                        int Same = Tiles.AsSpan(At, Run).IndexOfAnyExcept(Pattern);
                        Run = Same < 0 ? Run : Same;
                    }

                    if (Readable)
                        ShapeRows.ApplyMaskedRop(Foreground, Background, Pattern, MaskBlock.Slice(At, Run), Destination.Slice(At, Run), Source.Slice(At, Run));
                    else
                        ShapeRows.ApplyMaskedRopOverBlack(Foreground, Background, Pattern, MaskBlock.Slice(At, Run), Source.Slice(At, Run));
                }

                return Win32kHelper.BlitBlockToDcPixels(Instance, DestDc, X, Y, Width, Height, Source, Width, Height, Win32kHelper.SrcCopyRop,
                    Readable ? null : Win32kHelper.PremultipliedSourceOver);
            }
            finally
            {
                ArrayPool<uint>.Shared.Return(Rented);
                if (Tiles != null)
                    ArrayPool<uint>.Shared.Return(Tiles);
            }
        }

        private static bool ReadsDestination(uint Index) => Index != DestinationOnly && Win32kHelper.RopUsesDestination(Index << 16);
    }
}
