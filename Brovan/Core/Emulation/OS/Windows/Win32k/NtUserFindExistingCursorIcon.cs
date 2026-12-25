using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserFindExistingCursorIcon : IWinSyscall
    {
        private const ulong ResourceTypeOffset = 8;
        private const uint ResourceTypeCursor = 1;
        private const uint ResourceTypeIcon = 3;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ModuleName = Instance.WinHelper.GetArg(0);
            ulong ResourceName = Instance.WinHelper.GetArg(1);
            ulong Find = Instance.WinHelper.GetArg(2);

            uint Type = Find == 0 ? 0 : Instance.ReadMemoryUInt(Find + ResourceTypeOffset);
            ulong Found = 0;
            if (Type == ResourceTypeCursor)
            {
                Found = Win32kHelper.EnsureStockCursor(Instance);
            }
            else if (Type == ResourceTypeIcon && TryReadNames(Instance, ModuleName, ResourceName, out string Module, out ulong Name)
                && SystemIcons.TryGetIndex(Module, Name, out int Index))
            {
                Found = Win32kHelper.GetSystemIcon(Instance, Index);
                if (Found == 0 && SystemIcons.BeginLoad(Instance, Index))
                    return NTSTATUS.STATUS_SUCCESS;
            }

            Instance.SetRawSyscallReturn(Found);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A name that is a number stands in the pointer of its string.
        private static bool TryReadNames(BinaryEmulator Instance, ulong ModuleName, ulong ResourceName, out string Module, out ulong Name)
        {
            Module = null;
            Name = 0;
            return ResourceName != 0 && ModuleName != 0 && Instance.WinHelper.TryReadPointer(ResourceName + (ulong)Instance.WinHelper.PointerSize, out Name)
                && Instance.WinHelper.TryReadUnicodeString(ModuleName, out Module, out _);
        }
    }
}
