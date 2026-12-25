using System;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiStretchDIBitsInternal : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            int DestX = unchecked((int)Instance.WinHelper.GetArg(1));
            int DestY = unchecked((int)Instance.WinHelper.GetArg(2));
            int DestWidth = unchecked((int)Instance.WinHelper.GetArg(3));
            int DestHeight = unchecked((int)Instance.WinHelper.GetArg(4));
            int SourceX = unchecked((int)Instance.WinHelper.GetArg(5));
            int SourceY = unchecked((int)Instance.WinHelper.GetArg(6));
            int SourceWidth = unchecked((int)Instance.WinHelper.GetArg(7));
            int SourceHeight = unchecked((int)Instance.WinHelper.GetArg(8));
            ulong BitsAddress = Instance.WinHelper.GetArg(9);
            ulong HeaderAddress = Instance.WinHelper.GetArg(10);
            uint Usage = (uint)Instance.WinHelper.GetArg(11);
            uint Rop = (uint)Instance.WinHelper.GetArg(12);

            // NT: a rop that ignores the source is a PatBlt and reads no bits.
            if (!Win32kHelper.RopUsesSource(Rop))
            {
                bool Filled = Win32kHelper.PatBltDc(Instance, Hdc, DestX, DestY, DestWidth, DestHeight, Rop, Instance.WinHelper.ReadDcSelectedBrush(Hdc));
                Instance.SetRawSyscallReturn(Filled ? 1UL : 0UL);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!Win32kHelper.TryReadDibHeader(Instance, HeaderAddress, out Win32kHelper.DibHeader Header) || Header.Width <= 0 || Header.Rows <= 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            int Rows = Header.Rows;
            bool Copy = Rop == Win32kHelper.SrcCopyRop;

            // NT: an unscaled copy from the corner goes through SetDIBitsToDevice and answers what it answers.
            if (Copy && DestWidth == SourceWidth && DestHeight == SourceHeight && SourceWidth > 0 && SourceHeight > 0 && SourceX == 0 && SourceY == 0
                && !Win32kHelper.HasScale(Instance, Hdc))
            {
                uint Scans = (uint)Math.Min(SourceHeight, Rows);
                if (!Win32kHelper.TrySetDibBitsToDevice(Instance, Hdc, DestX, DestY, DestWidth, DestHeight, 0, 0, 0, Scans, BitsAddress, Header, Usage, out bool Waits))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

                if (Waits)
                    return NTSTATUS.STATUS_PENDING;

                Instance.SetRawSyscallReturn(Scans);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // NT: a copy answers the row count and counts rows from the bottom. Any other rop and a turned copy answer biHeight and
            // count the rows of a top-down DIB from the top.
            bool Turned = !Win32kHelper.PlaceBlit(Instance, Hdc, ref DestX, ref DestY, ref DestWidth, ref DestHeight);
            bool Counted = Copy && !Turned;
            int Answer = Counted ? Rows : Header.Height;
            if (DestWidth == 0 || DestHeight == 0)
            {
                Instance.SetRawSyscallReturn(unchecked((uint)(Copy ? SourceHeight : Answer)));
                return NTSTATUS.STATUS_SUCCESS;
            }

            long SourceTop = !Counted && Header.TopDown ? SourceY : Win32kHelper.GetDibSourceTop(0, Rows, SourceY, SourceHeight);
            bool MirrorX = (DestWidth < 0) != (SourceWidth < 0);
            bool MirrorY = (DestHeight < 0) != (SourceHeight < 0);
            if (!Win32kHelper.OrderExtent(ref DestX, ref DestWidth) || !Win32kHelper.OrderExtent(ref DestY, ref DestHeight)
                || !Win32kHelper.OrderExtent(ref SourceX, ref SourceWidth) || !Win32kHelper.OrderExtent(ref SourceTop, ref SourceHeight)
                || !Win32kHelper.TryDrawDibRect(Instance, Hdc, BitsAddress, Header, Usage, Rows, DestX, DestY, DestWidth, DestHeight, SourceX, SourceTop,
                    SourceWidth, SourceHeight, MirrorX, MirrorY, Rop, out bool Drawn, out bool Parked, Turned))
            {
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);
            }

            if (Parked)
                return NTSTATUS.STATUS_PENDING;

            Instance.SetRawSyscallReturn(unchecked((uint)(Drawn || !Copy ? Answer : 0)));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
