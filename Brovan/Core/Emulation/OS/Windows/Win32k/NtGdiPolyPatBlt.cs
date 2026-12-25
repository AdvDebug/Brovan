using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiPolyPatBlt : IWinSyscall
    {
        // POLYPATBLT has the same layout for an x86 caller, with the brush at eight bytes.
        private const int EntryBytes = 24;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {

            ulong Hdc = Instance.WinHelper.GetArg(0);
            uint Rop = (uint)Instance.WinHelper.GetArg(1);
            ulong SrcPtr = Instance.WinHelper.GetArg(2);
            uint Count = (uint)Instance.WinHelper.GetArg(3);

            if (!Win32kHelper.IsKnownDc(Instance, Hdc) || SrcPtr == 0 || Count == 0)
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Span<byte> Entry = stackalloc byte[EntryBytes];
            for (uint i = 0; i < Count; i++)
            {
                if (!Instance.ReadMemory(SrcPtr + (ulong)i * EntryBytes, Entry))
                    break;

                int X = BinaryPrimitives.ReadInt32LittleEndian(Entry);
                int Y = BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(4));
                int Width = BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(8));
                int Height = BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(12));
                ulong BrushHandle = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(16));

                // An entry with no brush of its own paints with the one selected into the DC.
                if (BrushHandle == 0)
                    BrushHandle = Instance.WinHelper.ReadDcSelectedBrush(Hdc);

                Win32kHelper.PatBltDc(Instance, Hdc, X, Y, Width, Height, Rop, BrushHandle);
            }

            Instance.SetRawSyscallReturn(1);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
