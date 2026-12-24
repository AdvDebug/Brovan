using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.SharedHelpers;
using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // D3DKMT_CREATEDCFROMMEMORY: pMemory, Format, Width, Height, Pitch, hDeviceDc, pColorTable, then hDc and hBitmap out.
    internal class NtGdiDdDDICreateDCFromMemory : IWinSyscall
    {
        private const uint D3DDDIFMT_R8G8B8 = 20;
        private const uint D3DDDIFMT_A8R8G8B8 = 21;
        private const uint D3DDDIFMT_R5G6B5 = 23;
        private const uint D3DDDIFMT_X1R5G5B5 = 24;
        private const uint D3DDDIFMT_A1R5G5B5 = 25;
        private const uint D3DDDIFMT_P8 = 41;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ArgumentsPtr = Instance.WinHelper.GetArg(0);
            int PointerSize = Instance.WinHelper.PointerSize;
            Span<byte> Arguments = stackalloc byte[0x38];
            Arguments = Arguments.Slice(0, 5 * PointerSize + 16);
            if (ArgumentsPtr == 0 || !Instance.ReadMemory(ArgumentsPtr, Arguments))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong Memory = WinSysHelper.ReadPointerField(Arguments, 0, (uint)PointerSize);
            uint Format = BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(PointerSize));
            int Width = BinaryPrimitives.ReadInt32LittleEndian(Arguments.Slice(PointerSize + 4));
            int Height = BinaryPrimitives.ReadInt32LittleEndian(Arguments.Slice(PointerSize + 8));
            uint Pitch = BinaryPrimitives.ReadUInt32LittleEndian(Arguments.Slice(PointerSize + 12));
            ulong DeviceDc = WinSysHelper.ReadPointerField(Arguments.Slice(PointerSize + 16), 0, (uint)PointerSize);
            ulong ColorTable = WinSysHelper.ReadPointerField(Arguments.Slice(2 * PointerSize + 16), 0, (uint)PointerSize);

            if (Width <= 0 || Height <= 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ushort BitsPerPixel;
            Win32kBitmap Layout = default;
            switch (Format)
            {
                case D3DDDIFMT_R8G8B8:
                    BitsPerPixel = 24;
                    break;
                case D3DDDIFMT_A8R8G8B8:
                case Win32kDxgk.FormatX8R8G8B8:
                    BitsPerPixel = 32;
                    break;
                case D3DDDIFMT_R5G6B5:
                    BitsPerPixel = 16;
                    (Layout.RedMask, Layout.GreenMask, Layout.BlueMask) = (0xF800, 0x07E0, 0x001F);
                    break;
                case D3DDDIFMT_X1R5G5B5:
                case D3DDDIFMT_A1R5G5B5:
                    BitsPerPixel = 16;
                    (Layout.RedMask, Layout.GreenMask, Layout.BlueMask) = (0x7C00, 0x03E0, 0x001F);
                    break;
                case D3DDDIFMT_P8:
                    BitsPerPixel = 8;
                    if (ColorTable == 0)
                        break;

                    Layout.Colors = new uint[Win32kHelper.MaxDibColors];
                    if (!Instance.ReadMemory(ColorTable, MemoryMarshal.AsBytes(Layout.Colors.AsSpan())))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;

                    for (int Index = 0; Index < Layout.Colors.Length; Index++)
                        Layout.Colors[Index] = HostColor.FromColorRef(Layout.Colors[Index] & 0x00FFFFFF);
                    break;
                default:
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            ulong Length = (ulong)(uint)Height * Pitch;
            if (Length > uint.MaxValue || Length == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if ((Memory & 3) != 0 || Instance.WinHelper.ProbeForWrite(Memory, (uint)Length) != NTSTATUS.STATUS_SUCCESS
                || !Win32kHelper.IsKnownDc(Instance, DeviceDc))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong Hdc = 0;
            ulong Bitmap = CreateSurface(Instance, Memory, Width, Height, Pitch, BitsPerPixel, Layout);
            if (Bitmap != 0)
            {
                Hdc = Win32kHelper.CreateDeviceContext(Instance, 0, false);
                if (Hdc == 0 || !Win32kHelper.TrySelectDcBitmap(Instance, Hdc, Bitmap, out _))
                {
                    Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
                    Win32kHelper.DeleteGdiObject(Instance, Bitmap);
                    Hdc = 0;
                    Bitmap = 0;
                }
            }

            if (!Instance.WinHelper.WritePointer(ArgumentsPtr + (ulong)(3 * PointerSize + 16), Hdc)
                || !Instance.WinHelper.WritePointer(ArgumentsPtr + (ulong)(4 * PointerSize + 16), Bitmap))
            {
                Win32kHelper.ReleaseDeviceContext(Instance, Hdc);
                Win32kHelper.DeleteGdiObject(Instance, Bitmap);
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            return Hdc != 0 ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_NO_MEMORY;
        }

        // NT bCreateDIB: rows step by the DWORD aligned size of the whole pixels in the pitch, not by the pitch.
        private static ulong CreateSurface(BinaryEmulator Instance, ulong Memory, int Width, int Height, uint Pitch, ushort BitsPerPixel,
            in Win32kBitmap Layout)
        {
            if (BitsPerPixel == 8 && Layout.Colors == null)
            {
                if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                    Instance.TriggerEventMessage("[!] NtGdiDdDDICreateDCFromMemory: an 8 bpp surface with no colour table is not implemented.", LogFlags.Issues);
                return 0;
            }

            int PixelsPerRow = (int)Math.Min(Pitch / (uint)(BitsPerPixel / 8), int.MaxValue);
            int Stride = 0;
            uint BitsSize = 0;
            if (PixelsPerRow != 0 && !Win32kHelper.TryGetBitmapLayout(PixelsPerRow, Height, 1, BitsPerPixel, true, out Stride, out BitsSize))
                return 0;

            return Win32kHelper.AddBitmap(Instance, new Win32kBitmap
            {
                Width = Math.Min(Width, PixelsPerRow),
                Height = Height,
                Planes = 1,
                BitsPerPixel = BitsPerPixel,
                Stride = Stride,
                BitsAddress = Memory,
                BitsSize = BitsSize,
                TopDown = true,
                CallerOwnsBits = true,
                Colors = Layout.Colors,
                RedMask = Layout.RedMask,
                GreenMask = Layout.GreenMask,
                BlueMask = Layout.BlueMask,
            });
        }
    }
}
