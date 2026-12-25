using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserThunkedMenuInfo : IWinSyscall
    {
        private const int MenuInfoSize64 = 0x28;
        private const int MenuInfoSize32 = 0x1C;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Handle = Instance.WinHelper.GetArg(0);
            ulong InfoPtr = Instance.WinHelper.GetArg(1);
            bool Is64 = Instance.WinHelper.PointerSize == 8;

            Span<byte> Data = stackalloc byte[MenuInfoSize64];
            Data = Data.Slice(0, Is64 ? MenuInfoSize64 : MenuInfoSize32);
            if (!Instance.ReadMemory(InfoPtr, Data))
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            uint Mask = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x04));
            uint Style = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x08));
            uint MaxHeight = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x0C));
            ulong Background = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(Data.Slice(0x10)) : BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x10));
            uint HelpId = BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(Is64 ? 0x18 : 0x14));
            ulong MenuData = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(Data.Slice(0x20)) : BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x18));

            WinMenu Menu = Win32kMenu.Validate(Instance, Handle);
            bool Result = Menu != null;
            if (Result)
                Win32kMenu.SetMenuInfo(Instance, Menu, Mask, Style, MaxHeight, Background, HelpId, MenuData);

            return MenuLoop.Answer(Instance, Result ? 1u : 0);
        }
    }
}
