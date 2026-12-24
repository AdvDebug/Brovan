using System.Runtime.InteropServices;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiCreatePaletteInternal : IWinSyscall
    {
        private const int LogPaletteEntriesOffset = 4;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong LogPalette = Instance.WinHelper.GetArg(0);
            uint Count = (uint)Instance.WinHelper.GetArg(1);
            uint[] Entries = Count is > 0 and <= Win32kHelper.MaxPaletteEntries ? new uint[Count] : null;
            if (Entries == null || !Instance.ReadMemory(LogPalette + LogPaletteEntriesOffset, MemoryMarshal.AsBytes(Entries.AsSpan())))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            Instance.SetRawSyscallReturn(Win32kHelper.CreatePaletteHandle(Instance, Entries));
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
