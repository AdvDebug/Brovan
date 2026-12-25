namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtEnumerateKey : IWinSyscall
    {
        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong KeyHandle = Instance.WinHelper.GetArg(0);
            uint Index = (uint)Instance.WinHelper.GetArg(1);
            KEY_INFORMATION_CLASS KeyInformationClass = (KEY_INFORMATION_CLASS)(uint)Instance.WinHelper.GetArg(2);
            ulong KeyInformationPtr = Instance.WinHelper.GetArg(3);
            uint Length = (uint)Instance.WinHelper.GetArg(4);
            ulong ResultLengthPtr = Instance.WinHelper.GetArg(5);

            if (KeyInformationClass is not (KEY_INFORMATION_CLASS.KeyBasicInformation or KEY_INFORMATION_CLASS.KeyNodeInformation or KEY_INFORMATION_CLASS.KeyFullInformation))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = NtQueryKey.OpenForQuery(Instance, KeyHandle, KeyInformationPtr, Length, ResultLengthPtr, out WinRegKey RegKey);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!Instance.WinHelper.TryEnumerateRegistrySubKey(RegKey, (int)Index, out string SubKeyName))
                return NTSTATUS.STATUS_NO_MORE_ENTRIES;

            WinRegKey SubKey = null;
            if (KeyInformationClass == KEY_INFORMATION_CLASS.KeyFullInformation)
            {
                SubKey = Instance.WinHelper.ResolveNativeRegistryKey(RegKey.FullPath + "\\" + SubKeyName);
                if (SubKey == null)
                    return NTSTATUS.STATUS_NO_MORE_ENTRIES;
            }

            return NtQueryKey.Describe(Instance, SubKey, SubKeyName, KeyInformationClass, KeyInformationPtr, Length, ResultLengthPtr);
        }
    }
}
