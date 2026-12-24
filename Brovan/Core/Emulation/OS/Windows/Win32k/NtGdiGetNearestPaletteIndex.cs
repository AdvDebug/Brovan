using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetNearestPaletteIndex : IWinSyscall
    {
        private const uint ColorInvalid = 0xFFFFFFFF;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            uint Color = Instance.WinHelper.GetArg32(1);
            bool Found = Win32kHelper.TryGetPalette(Instance, Instance.WinHelper.GetArg(0), out uint[] Entries);
            Instance.SetRawSyscallReturn(Found ? (uint)DibRows.NearestColor(Entries, Color) : ColorInvalid);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
