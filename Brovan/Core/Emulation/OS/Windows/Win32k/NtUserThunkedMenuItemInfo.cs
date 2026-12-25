using System.Buffers.Binary;
using System.Text;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserThunkedMenuItemInfo : IWinSyscall
    {
        private const int ItemInfoSize64 = 0x50;
        private const int ItemInfoSize32 = 0x30;

        // NT: a state with any of these bits is refused.
        private const uint StateRefused = 0xFFFFEF74;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Handle = Instance.WinHelper.GetArg(0);
            uint Item = (uint)Instance.WinHelper.GetArg(1);
            bool ByPosition = (uint)Instance.WinHelper.GetArg(2) != 0;
            bool InsertItem = (uint)Instance.WinHelper.GetArg(3) != 0;
            ulong InfoPtr = Instance.WinHelper.GetArg(4);
            ulong TextPtr = Instance.WinHelper.GetArg(5);

            return MenuLoop.Answer(Instance, Apply(Instance, Handle, Item, ByPosition, InsertItem, InfoPtr, TextPtr) ? 1u : 0);
        }

        private static bool Apply(BinaryEmulator Instance, ulong Handle, uint Item, bool ByPosition, bool InsertItem, ulong InfoPtr,
            ulong TextPtr)
        {
            if (!TryReadInfo(Instance, InfoPtr, out MenuItemInfo Info) || !TryReadText(Instance, TextPtr, out string Text))
                return false;

            if ((Info.Mask & Win32kMenu.MiimState) != 0 && (Info.State & StateRefused) != 0)
                return false;

            WinMenu Menu = Win32kMenu.Validate(Instance, Handle);
            if (Menu == null)
                return false;

            return InsertItem
                ? Win32kMenu.Insert(Instance, Menu, Item, ByPosition, Info, Text)
                : Win32kMenu.SetInfo(Instance, Menu, Item, ByPosition, Info, Text);
        }

        private static bool TryReadInfo(BinaryEmulator Instance, ulong Address, out MenuItemInfo Info)
        {
            Info = default;
            bool Is64 = Instance.WinHelper.PointerSize == 8;
            Span<byte> Data = stackalloc byte[ItemInfoSize64];
            Data = Data.Slice(0, Is64 ? ItemInfoSize64 : ItemInfoSize32);
            if (!Instance.ReadMemory(Address, Data))
                return false;

            uint Width = (uint)Instance.WinHelper.PointerSize;
            ulong Bitmap = ReadField(Data, Is64 ? 0x48 : 0x2C, Width);

            // HBMMENU_CALLBACK is minus one in either width.
            if (Bitmap == uint.MaxValue)
                Bitmap = Win32kMenu.HbmMenuCallback;

            Info = new MenuItemInfo(
                BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x04)),
                BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x08)),
                BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x0C)),
                BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(0x10)),
                ReadField(Data, Is64 ? 0x18 : 0x14, Width),
                ReadField(Data, Is64 ? 0x20 : 0x18, Width),
                ReadField(Data, Is64 ? 0x28 : 0x1C, Width),
                ReadField(Data, Is64 ? 0x30 : 0x20, Width),
                Bitmap);
            return true;
        }

        private static ulong ReadField(ReadOnlySpan<byte> Data, int Offset, uint Width) => Width == 8
            ? BinaryPrimitives.ReadUInt64LittleEndian(Data.Slice(Offset))
            : BinaryPrimitives.ReadUInt32LittleEndian(Data.Slice(Offset));

        // NT keeps an empty string apart from no string: a non-NULL buffer of length 0 is still text.
        private static bool TryReadText(BinaryEmulator Instance, ulong Address, out string Text)
        {
            Text = null;
            if (Address == 0)
                return true;

            int Width = Instance.WinHelper.PointerSize;
            Span<byte> Header = stackalloc byte[16];
            Header = Header.Slice(0, Width * 2);
            if (!Instance.ReadMemory(Address, Header))
                return false;

            ushort Length = BinaryPrimitives.ReadUInt16LittleEndian(Header);
            ushort MaximumLength = BinaryPrimitives.ReadUInt16LittleEndian(Header.Slice(2));
            ulong Buffer = Width == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(Header.Slice(8)) : BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(4));
            if ((Buffer & 1) != 0 || (Length & 1) != 0 || Length > MaximumLength)
                return false;

            if (Buffer == 0)
                return true;

            Span<byte> Chars = Instance.WinHelper.Shared.GetSpan(Length).Slice(0, Length);
            if (Length != 0 && !Instance.ReadMemory(Buffer, Chars))
                return false;

            Text = Encoding.Unicode.GetString(Chars);
            return true;
        }
    }
}
