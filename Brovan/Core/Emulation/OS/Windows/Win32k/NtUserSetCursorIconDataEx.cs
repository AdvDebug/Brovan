using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSetCursorIconDataEx : IWinSyscall
    {
        // CURSORDATA, which CreateIconIndirect fills in and hands to win32k. WOW64 user32 uses the same layout.
        private const int CursorDataSize = 0x88;

        private const int ResourceTypeOffset = 0x10;
        private const int FlagsOffset = 0x18;
        private const int HotspotOffset = 0x1C;
        private const int MaskBitmapOffset = 0x20;
        private const int ColorBitmapOffset = 0x28;
        private const int BppOffset = 0x50;
        private const int WidthOffset = 0x54;
        private const int HeightOffset = 0x58;
        private const int FrameCountOffset = 0x60;
        private const int StepCountOffset = 0x64;
        private const int FramesOffset = 0x68;
        private const int StepsOffset = 0x70;
        private const int RatesOffset = 0x78;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Cursor = Instance.WinHelper.GetArg(0);
            ulong ModuleName = Instance.WinHelper.GetArg(1);
            ulong ResourceName = Instance.WinHelper.GetArg(2);
            ulong DataPtr = Instance.WinHelper.GetArg(3);

            if (Cursor == 0 || DataPtr == 0 || !Instance.IsRegionMapped(DataPtr, CursorDataSize))
                return Fail(Instance);

            if (!Win32kHelper.TryGetCursorObject(Instance, Cursor, out Win32kHelper.Win32kCursorIcon Old))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_CURSOR_HANDLE);

            if (!Old.IsEmpty)
            {
                Instance.SetLastWinError(Win32kHelper.ERROR_SUCCESS);
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(CursorDataSize).Slice(0, CursorDataSize);
            if (!Instance.ReadMemory(DataPtr, Buffer))
                return Fail(Instance);

            Win32kHelper.Win32kCursorIcon Data = new()
            {
                ResourceType = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(ResourceTypeOffset, 2)),
                Flags = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(FlagsOffset, 4)),
                HotspotX = BinaryPrimitives.ReadInt16LittleEndian(Buffer.Slice(HotspotOffset, 2)),
                HotspotY = BinaryPrimitives.ReadInt16LittleEndian(Buffer.Slice(HotspotOffset + 2, 2)),
                // A GDI handle has 32 bits, and a 32-bit user32 extends its sign.
                MaskBitmap = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(MaskBitmapOffset, 4)),
                ColorBitmap = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(ColorBitmapOffset, 4)),
                BitsPerPixel = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(BppOffset, 4)),
                Width = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(WidthOffset, 4)),
                Height = BinaryPrimitives.ReadInt32LittleEndian(Buffer.Slice(HeightOffset, 4)),
            };

            if ((Data.Flags & ~Win32kHelper.CursorKnownFlags) != 0)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_FLAGS);

            if (ModuleName != 0 && Instance.WinHelper.TryReadUnicodeString(ModuleName, out string Module, out _) && Module.Length != 0)
                Data.Module = Module;

            if (Win32kHelper.TryReadResourceName(Instance, ResourceName, out ulong Id, out string Name))
                (Data.Id, Data.Name) = (Id, Name);

            if ((Data.Flags & Win32kHelper.CursorAnimated) != 0)
            {
                ulong Frames = BinaryPrimitives.ReadUInt64LittleEndian(Buffer.Slice(FramesOffset, 8));
                uint FrameCount = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(FrameCountOffset, 4));
                uint StepCount = BinaryPrimitives.ReadUInt32LittleEndian(Buffer.Slice(StepCountOffset, 4));
                ulong Steps = BinaryPrimitives.ReadUInt64LittleEndian(Buffer.Slice(StepsOffset, 8));
                ulong Rates = BinaryPrimitives.ReadUInt64LittleEndian(Buffer.Slice(RatesOffset, 8));
                if (FrameCount is 0 or > ushort.MaxValue || StepCount is 0 or > ushort.MaxValue || Rates != FrameCount * (uint)Instance.WinHelper.PointerSize || Steps != Rates + StepCount * 4
                    || !TryReadFrames(Instance, Data, Frames, (int)FrameCount, (int)StepCount))
                    return Fail(Instance);

                if (!Win32kHelper.TryChargeCursor(Instance, Data, ((int)FrameCount + (int)StepCount) * sizeof(ulong)))
                    return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);

                Win32kHelper.SetCursorIconData(Instance, Cursor, Data);
                Instance.SetBooleanSyscallReturn(true);
                return NTSTATUS.STATUS_SUCCESS;
            }

            // The mask holds the AND and XOR images one above the other unless a colour bitmap is given.
            if ((Data.Width <= 0 || Data.Height <= 0) && Win32kHelper.TryGetBitmap(Instance, Data.MaskBitmap, out Win32kBitmap Mask))
            {
                Data.Width = Mask.Width;
                Data.Height = Data.ColorBitmap != 0 ? Mask.Height : Mask.Height / 2;
            }

            if (Data.Width <= 0 || Data.Height <= 0)
                return Fail(Instance);

            if (Data.BitsPerPixel == 0)
                Data.BitsPerPixel = Data.ColorBitmap != 0 ? 32u : 1u;

            Win32kHelper.SetCursorIconData(Instance, Cursor, Data);

            Instance.SetLastWinError(Win32kHelper.ERROR_SUCCESS);
            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // One block has the frame handles, the rate of each step and then the frame of each step.
        private static bool TryReadFrames(BinaryEmulator Instance, Win32kHelper.Win32kCursorIcon Data, ulong Address, int FrameCount, int StepCount)
        {
            int HandleSize = Instance.WinHelper.PointerSize;
            byte[] Block = new byte[FrameCount * HandleSize + StepCount * 8];
            if (!Instance.ReadMemory(Address, Block))
                return false;

            Data.Frames = new ulong[FrameCount];
            for (int i = 0; i < FrameCount; i++)
            {
                Data.Frames[i] = HandleSize == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(Block.AsSpan(i * 8)) : BinaryPrimitives.ReadUInt32LittleEndian(Block.AsSpan(i * 4));
                if (!Win32kHelper.TryGetCursorObject(Instance, Data.Frames[i], out Win32kHelper.Win32kCursorIcon Frame) || Frame.IsEmpty || (Frame.Flags & (Win32kHelper.CursorAnimated | Win32kHelper.CursorFrame)) != Win32kHelper.CursorFrame)
                    return false;
            }

            Data.Rates = new uint[StepCount];
            Data.Steps = new int[StepCount];
            ReadOnlySpan<byte> Rates = Block.AsSpan(FrameCount * HandleSize);
            ReadOnlySpan<byte> Steps = Rates.Slice(StepCount * 4);
            for (int i = 0; i < StepCount; i++)
            {
                Data.Rates[i] = BinaryPrimitives.ReadUInt32LittleEndian(Rates.Slice(i * 4));
                Data.Steps[i] = BinaryPrimitives.ReadInt32LittleEndian(Steps.Slice(i * 4));
                if ((uint)Data.Steps[i] >= (uint)FrameCount)
                    return false;
            }

            return true;
        }

        private static NTSTATUS Fail(BinaryEmulator Instance)
        {
            Instance.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);
            Instance.SetBooleanSyscallReturn(false);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
