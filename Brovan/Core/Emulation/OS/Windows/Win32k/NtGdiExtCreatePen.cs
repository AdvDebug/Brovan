using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiExtCreatePen : IWinSyscall
    {
        private const uint MaxCaptured = 0x9C4000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Style = Instance.WinHelper.GetArg32(0);
            int Width = unchecked((int)Instance.WinHelper.GetArg32(1));
            uint BrushStyle = Instance.WinHelper.GetArg32(2);
            uint ColorRef = Instance.WinHelper.GetArg32(3);
            ulong ClientHatch = Instance.WinHelper.GetArg(4);
            ulong Hatch = Instance.WinHelper.GetArg(5);
            uint Count = Instance.WinHelper.GetArg32(6);
            ulong EntriesPtr = Instance.WinHelper.GetArg(7);
            uint DibBytes = Instance.WinHelper.GetArg32(8);

            // A null list with a count goes on without entries, and is refused with an error.
            uint[] Entries = Count == 0 ? [] : null;
            if (EntriesPtr != 0)
            {
                if (Count is 0 or > MaxCaptured)
                    return Return(Instance, 0);

                Entries = new uint[Math.Min(Count, Win32kHelper.MaxPenEntries + 1)];
                if (!Instance.ReadMemory(EntriesPtr, MemoryMarshal.AsBytes(Entries.AsSpan())))
                    return Return(Instance, 0);
            }

            return Return(Instance, Win32kHelper.CreateExtendedPen(Instance, Style, Width, BrushStyle, ColorRef, ClientHatch, Hatch, Entries, DibBytes));
        }

        private static NTSTATUS Return(BinaryEmulator Instance, ulong Pen)
        {
            Instance.SetRawSyscallReturn(Pen);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
