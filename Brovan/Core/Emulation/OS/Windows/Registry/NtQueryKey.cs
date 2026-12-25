using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryKey : IWinSyscall
    {
        // The fixed part of each class. NT refuses a buffer below it and cuts the name to what fits after it.
        private const int BasicHeader = 16;
        private const int NodeHeader = 24;
        private const int FullHeader = 44;
        private const int NameHeader = 4;
        private const int CachedBytes = 40;
        private const int FlagsBytes = 12;

        private const uint NoClassOffset = 0xFFFFFFFF;
        private const uint KeyIsVolatile = 1;
        private const KEY_INFORMATION_CLASS LastClass = (KEY_INFORMATION_CLASS)8;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong KeyHandle = Instance.WinHelper.GetArg(0);
            KEY_INFORMATION_CLASS KeyInformationClass = (KEY_INFORMATION_CLASS)(uint)Instance.WinHelper.GetArg(1);
            ulong KeyInformationPtr = Instance.WinHelper.GetArg(2);
            uint Length = (uint)Instance.WinHelper.GetArg(3);
            ulong ResultLengthPtr = Instance.WinHelper.GetArg(4);

            if ((uint)KeyInformationClass > (uint)LastClass)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = OpenForQuery(Instance, KeyHandle, KeyInformationPtr, Length, ResultLengthPtr, out WinRegKey RegKey);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Span<byte> Header = stackalloc byte[FullHeader];
            Header.Clear();
            string Name;
            switch (KeyInformationClass)
            {
                case KEY_INFORMATION_CLASS.KeyBasicInformation:
                case KEY_INFORMATION_CLASS.KeyNodeInformation:
                case KEY_INFORMATION_CLASS.KeyFullInformation:
                    return Describe(Instance, RegKey, null, KeyInformationClass, KeyInformationPtr, Length, ResultLengthPtr);

                case KEY_INFORMATION_CLASS.KeyNameInformation:
                    Name = Instance.WinHelper.NormalizeNtRegistryPath(RegKey.FullPath);
                    if (string.IsNullOrEmpty(Name))
                        return NTSTATUS.STATUS_UNSUCCESSFUL;

                    BinaryPrimitives.WriteUInt32LittleEndian(Header, (uint)Name.Length * sizeof(char));
                    return Reply(Instance, KeyInformationPtr, Length, ResultLengthPtr, Header.Slice(0, NameHeader), Name);

                case KEY_INFORMATION_CLASS.KeyCachedInformation:
                    if (!Instance.WinHelper.TryQueryRegistryKeyFullInfo(RegKey, out int SubKeyCount, out int ValueCount, out int MaxSubKeyNameChars,
                        out int MaxValueNameChars, out int MaxValueDataBytes, out Name))
                        return NTSTATUS.STATUS_UNSUCCESSFUL;

                    BinaryPrimitives.WriteInt64LittleEndian(Header, RegKey.LastWriteTime);
                    BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(12), SubKeyCount);
                    BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(16), MaxSubKeyNameChars * sizeof(char));
                    BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(20), ValueCount);
                    BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(24), MaxValueNameChars * sizeof(char));
                    BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(28), MaxValueDataBytes);
                    BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(32), (Name?.Length ?? 0) * sizeof(char));
                    return Reply(Instance, KeyInformationPtr, Length, ResultLengthPtr, Header.Slice(0, CachedBytes), string.Empty);

                case KEY_INFORMATION_CLASS.KeyFlagsInformation:
                    BinaryPrimitives.WriteUInt32LittleEndian(Header, RegKey.Wow64Flags);
                    BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(4), RegKey.MemoryKey is { Shadow: false } ? KeyIsVolatile : 0);
                    BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(8), RegKey.ControlFlags);
                    return Reply(Instance, KeyInformationPtr, Length, ResultLengthPtr, Header.Slice(0, FlagsBytes), string.Empty);

                case KEY_INFORMATION_CLASS.KeyHandleTagsInformation:
                    BinaryPrimitives.WriteUInt32LittleEndian(Header, RegKey.HandleTags);
                    return Reply(Instance, KeyInformationPtr, Length, ResultLengthPtr, Header.Slice(0, sizeof(uint)), string.Empty);

                default:
                    return NTSTATUS.STATUS_NOT_SUPPORTED;
            }
        }

        internal static NTSTATUS OpenForQuery(BinaryEmulator Instance, ulong KeyHandle, ulong Information, uint Length, ulong ResultLengthPtr, out WinRegKey RegKey)
        {
            RegKey = null;
            if (!Instance.IsMemoryRangeMapped(ResultLengthPtr, sizeof(uint)) || (Length != 0 && !Instance.IsMemoryRangeMapped(Information, Length)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            RegKey = Instance.WinHelper.HandleManager.GetObjectByHandle<WinRegKey>(KeyHandle);
            if (RegKey == null)
            {
                if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                {
                    IHandleObject Existing = Instance.WinHelper.HandleManager.GetObjectByHandle(KeyHandle);
                    Instance.TriggerEventMessage($"[!] Handle 0x{KeyHandle:X} is {(Existing == null ? "unknown" : Existing.ObjectType + " \"" + Existing.ObjectId + "\"")}, not a registry key.", LogFlags.Syscall);
                }

                return NTSTATUS.STATUS_INVALID_HANDLE;
            }

            if (Instance.WinHelper.IsRegistryKeyDeleted(RegKey))
                return NTSTATUS.STATUS_KEY_DELETED;

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] Query of the registry key {RegKey.FullPath}", LogFlags.Syscall);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A subkey that an enumeration names has no key object when only its name is asked for.
        internal static NTSTATUS Describe(BinaryEmulator Instance, WinRegKey RegKey, string Name, KEY_INFORMATION_CLASS Class, ulong Information, uint Length, ulong ResultLengthPtr)
        {
            Span<byte> Header = stackalloc byte[FullHeader];
            Header.Clear();
            BinaryPrimitives.WriteInt64LittleEndian(Header, RegKey?.LastWriteTime ?? 0);
            if (Class == KEY_INFORMATION_CLASS.KeyFullInformation)
            {
                if (!Instance.WinHelper.TryQueryRegistryKeyFullInfo(RegKey, out int SubKeyCount, out int ValueCount, out int MaxSubKeyNameChars,
                    out int MaxValueNameChars, out int MaxValueDataBytes))
                    return NTSTATUS.STATUS_UNSUCCESSFUL;

                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(12), NoClassOffset);
                BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(20), SubKeyCount);
                BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(24), MaxSubKeyNameChars * sizeof(char));
                BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(32), ValueCount);
                BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(36), MaxValueNameChars * sizeof(char));
                BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(40), MaxValueDataBytes);
                return Reply(Instance, Information, Length, ResultLengthPtr, Header, string.Empty);
            }

            if (Name == null && !Instance.WinHelper.TryGetRegistryKeyName(RegKey, out Name))
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            Name ??= string.Empty;
            if (Class == KEY_INFORMATION_CLASS.KeyBasicInformation)
            {
                BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(12), Name.Length * sizeof(char));
                return Reply(Instance, Information, Length, ResultLengthPtr, Header.Slice(0, BasicHeader), Name);
            }

            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(12), NoClassOffset);
            BinaryPrimitives.WriteInt32LittleEndian(Header.Slice(20), Name.Length * sizeof(char));
            return Reply(Instance, Information, Length, ResultLengthPtr, Header.Slice(0, NodeHeader), Name);
        }

        private static NTSTATUS Reply(BinaryEmulator Instance, ulong Information, uint Length, ulong ResultLengthPtr, ReadOnlySpan<byte> Header, string Name)
        {
            ReadOnlySpan<byte> NameBytes = MemoryMarshal.AsBytes(Name.AsSpan());
            uint Required = (uint)(Header.Length + NameBytes.Length);
            if (!Instance._emulator.WriteMemory(ResultLengthPtr, Required))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Length < Header.Length)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            NameBytes = NameBytes.Slice(0, (int)Math.Min((uint)NameBytes.Length, Length - (uint)Header.Length));
            if (!Instance.WriteMemory(Information, Header) || (NameBytes.Length != 0 && !Instance.WriteMemory(Information + (uint)Header.Length, NameBytes)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return Length < Required ? NTSTATUS.STATUS_BUFFER_OVERFLOW : NTSTATUS.STATUS_SUCCESS;
        }
    }
}
