using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtGdiGetAndSetDCDword : IWinSyscall
    {
        private const uint IndexMapMode = 8;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong Hdc = Instance.WinHelper.GetArg(0);
            uint Index = Instance.WinHelper.GetArg32(1);
            uint Value = Instance.WinHelper.GetArg32(2);
            ulong PreviousPtr = Instance.WinHelper.GetArg(3);

            // SetArcDirection and the metafile calls take the others, which nothing here reads.
            if (Index != IndexMapMode || !Win32kHelper.IsKnownDc(Instance, Hdc))
            {
                Instance.SetRawSyscallReturn(0);
                return NTSTATUS.STATUS_SUCCESS;
            }

            uint Previous = Win32kHelper.SetDcMapMode(Instance, Hdc, Value);
            Instance.SetRawSyscallReturn(Instance.WinHelper.WriteUInt32(PreviousPtr, Previous) ? 1UL : 0UL);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
