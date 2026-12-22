using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using Brovan.Core.Helpers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiExtCreateRegion : IWinSyscall
    {
        private const int HeaderSize = 32;
        private const int XFormSize = 24;
        private const uint MaxRects = 4096;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong XFormPtr = Instance.WinHelper.GetArg(0);
            uint Bytes = (uint)Instance.WinHelper.GetArg(1);
            ulong DataPtr = Instance.WinHelper.GetArg(2);

            Win32kHelper.GetRegionScratch(Instance, out List<GdiClipRect> Rects, out _, out _);
            ulong Region = TryReadData(Instance, XFormPtr, DataPtr, Bytes, Rects) ? Win32kHelper.CreateRectRegion(Instance, default) : 0;
            if (Region != 0 && Win32kHelper.WriteRegion(Instance, Region, Rects) == Win32kHelper.RegionError)
            {
                Win32kHelper.DeleteGdiObject(Instance, Region);
                Region = 0;
            }

            Instance.SetRawSyscallReturn(Region);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT reads neither the type, the byte count nor the bounds of the header.
        private static bool TryReadData(BinaryEmulator Instance, ulong XFormPtr, ulong DataPtr, uint Bytes, List<GdiClipRect> Rects)
        {
            Span<byte> Header = stackalloc byte[HeaderSize];
            if (Bytes < HeaderSize || !Instance.ReadMemory(DataPtr, Header) || BinaryPrimitives.ReadUInt32LittleEndian(Header) != HeaderSize)
                return false;

            uint Count = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(8));
            if (Count > (Bytes - HeaderSize) / Win32kHelper.GuestRectSize)
                return false;

            Span<byte> Form = stackalloc byte[XFormSize];
            if (XFormPtr != 0 && !Instance.ReadMemory(XFormPtr, Form))
                return false;

            float ScaleX = XFormPtr == 0 ? 1 : BinaryPrimitives.ReadSingleLittleEndian(Form);
            float ScaleY = XFormPtr == 0 ? 1 : BinaryPrimitives.ReadSingleLittleEndian(Form.Slice(12));
            bool Turns = BinaryPrimitives.ReadSingleLittleEndian(Form.Slice(4)) != 0 || BinaryPrimitives.ReadSingleLittleEndian(Form.Slice(8)) != 0;
            if (Turns || Count > MaxRects)
            {
                Utils.LogError($"[-] win32k: a region of {Count} rectangles{(Turns ? " with a rotation" : string.Empty)} is not made.");
                return false;
            }

            float MoveX = BinaryPrimitives.ReadSingleLittleEndian(Form.Slice(16));
            float MoveY = BinaryPrimitives.ReadSingleLittleEndian(Form.Slice(20));
            int Size = (int)Count * Win32kHelper.GuestRectSize;
            Span<byte> Data = Instance.WinHelper.Shared.GetSpan((ulong)Size).Slice(0, Size);
            if (Size != 0 && !Instance.ReadMemory(DataPtr + HeaderSize, Data))
                return false;

            for (int Offset = 0; Offset < Size; Offset += Win32kHelper.GuestRectSize)
            {
                GdiClipRect Rect = Win32kHelper.ReadGuestRect(Data.Slice(Offset));
                if (XFormPtr != 0)
                {
                    Rect = Win32kHelper.OrderRect((int)MathF.Round(Rect.Left * ScaleX + MoveX), (int)MathF.Round(Rect.Top * ScaleY + MoveY),
                        (int)MathF.Round(Rect.Right * ScaleX + MoveX), (int)MathF.Round(Rect.Bottom * ScaleY + MoveY));
                }

                Win32kHelper.UnionRect(Instance, Rects, Rect, int.MaxValue);
                if (Rects.Count > Win32kHelper.MaxRegionRects)
                {
                    Utils.LogError("[-] win32k: a region whose rectangles cross in too many pieces is not made.");
                    return false;
                }
            }

            return true;
        }
    }
}
