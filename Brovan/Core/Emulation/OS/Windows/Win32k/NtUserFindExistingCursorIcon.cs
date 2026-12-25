using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    // NT: _FindExistingCursorIcon.
    internal class NtUserFindExistingCursorIcon : IWinSyscall
    {
        private const int FindSize = 0x18;
        private const int ResourceTypeOffset = 0x08;
        private const int WidthOffset = 0x0C;
        private const int HeightOffset = 0x10;
        private const int BitsPerPixelOffset = 0x14;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong ModuleName = Instance.WinHelper.GetArg(0);
            ulong ResourceName = Instance.WinHelper.GetArg(1);
            ulong Find = Instance.WinHelper.GetArg(2);

            ulong Found = 0;
            Span<byte> Data = stackalloc byte[FindSize];
            if (Find != 0 && Instance.ReadMemory(Find, Data) && ModuleName != 0 && Instance.WinHelper.TryReadUnicodeString(ModuleName, out string Module, out _)
                && Win32kHelper.TryReadResourceName(Instance, ResourceName, out ulong Id, out string Name))
            {
                ushort Type = BinaryPrimitives.ReadUInt16LittleEndian(Data.Slice(ResourceTypeOffset));
                Found = Win32kHelper.FindSharedCursorIcon(Instance, Module, Id, Name, Type, BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(WidthOffset)),
                    BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(HeightOffset)), BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(BitsPerPixelOffset)));

                if (Found == 0 && Type == Win32kHelper.ResourceTypeCursor && SystemCursors.TryGetIndex(Module, Id, out int Cursor))
                {
                    Found = Win32kHelper.GetSystemCursor(Instance, Cursor);
                    if (!Win32kHelper.TryGetCursorIcon(Instance, Found, out _) && SystemCursors.BeginLoad(Instance, Cursor))
                        return NTSTATUS.STATUS_SUCCESS;
                }
                else if (Found == 0 && Type == Win32kHelper.ResourceTypeIcon && SystemIcons.TryGetIndex(Module, Id, out int Icon))
                {
                    Found = Win32kHelper.GetSystemIcon(Instance, Icon);
                    if (Found == 0 && SystemIcons.BeginLoad(Instance, Icon))
                        return NTSTATUS.STATUS_SUCCESS;
                }
            }

            Instance.SetRawSyscallReturn(Found);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
