using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.SharedHelpers;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserGetComboBoxInfo : IWinSyscall
    {
        private const uint CB_GETCOMBOBOXINFO = 0x0164;
        private const int InfoSize64 = 0x40;
        private const int InfoSize32 = 0x34;
        private const int ItemRectOffset = 0x04;
        private const int ButtonRectOffset = 0x14;
        private const int ButtonStateOffset = 0x24;
        private const int HandlesOffset = 0x28;

        private const uint StatePressed = 0x8;
        private const uint StateInvisible = 0x8000;

        // CBOX of user32, which has the same layout under WOW64, and the pointer to it in the LBIV of its list.
        private const int BoxSize = 0x58;
        private const int BoxItemRectOffset = 0x10;
        private const int BoxButtonRectOffset = 0x20;
        private const int BoxEditOffset = 0x40;
        private const int BoxListOffset = 0x48;
        private const int BoxFlagsOffset = 0x50;
        private const uint BoxStyleMask = 0x3;
        private const uint BoxStyleSimple = 0x1;
        private const uint BoxButtonDown = 0x20;
        private const ulong ListBoxOffset = 0x90;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            if (Win32kRoutine.TryContinue(Instance, out NTSTATUS Status))
                return Status;

            ulong Hwnd = Instance.WinHelper.GetArg(0);
            ulong InfoPtr = Instance.WinHelper.GetArg(1);
            WinWindow Window = Instance.WinHelper.GetWindow(Hwnd);
            if (Window == null)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);

            bool Is64 = Instance.WinHelper.PointerSize == 8;
            Span<byte> Info = stackalloc byte[InfoSize64];
            Info = Info.Slice(0, Is64 ? InfoSize64 : InfoSize32);
            if ((InfoPtr & 3) != 0 || !Instance.ReadMemory(InfoPtr, Info))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            bool IsList = !Win32kHelper.IsControl(Instance, Window, Win32kHelper.FnidComboBox);
            if (IsList && !Win32kHelper.IsControl(Instance, Window, Win32kHelper.FnidComboLBox))
                return Win32kRoutine.Start(Instance, Routine => Win32kHelper.AskControl(Routine, Hwnd, CB_GETCOMBOBOXINFO, InfoPtr));

            if (BinaryPrimitives.ReadUInt32LittleEndian(Info) != (uint)Info.Length)
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_INVALID_PARAMETER);

            Span<byte> Box = stackalloc byte[BoxSize];
            if (!TryReadBox(Instance, Window, IsList, Box))
            {
                Instance.SetBooleanSyscallReturn(false);
                return NTSTATUS.STATUS_SUCCESS;
            }

            Info.Slice(4).Clear();
            uint Context = Win32kDpi.GetThreadContext(Instance);
            Win32kHelper.WriteGuestRect(Info.Slice(ItemRectOffset), Win32kDpi.ConvertRect(ReadRect(Box.Slice(BoxItemRectOffset)), Window.DpiContext, Context));
            Win32kHelper.WriteGuestRect(Info.Slice(ButtonRectOffset), Win32kDpi.ConvertRect(ReadRect(Box.Slice(BoxButtonRectOffset)), Window.DpiContext, Context));
            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Box.Slice(BoxFlagsOffset));
            BinaryPrimitives.WriteUInt32LittleEndian(Info.Slice(ButtonStateOffset),
                ((Flags & BoxStyleMask) == BoxStyleSimple ? StateInvisible : 0) | ((Flags & BoxButtonDown) != 0 ? StatePressed : 0));

            ulong Edit = ReadHandle(Instance, Box.Slice(BoxEditOffset));
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            WinSysHelper.WritePointerField(Info.Slice(HandlesOffset), 0, PointerSize, ReadHandle(Instance, Box));
            WinSysHelper.WritePointerField(Info.Slice(HandlesOffset), 1, PointerSize, Edit == Hwnd ? 0 : Edit);
            WinSysHelper.WritePointerField(Info.Slice(HandlesOffset), 2, PointerSize, ReadHandle(Instance, Box.Slice(BoxListOffset)));
            if (!Instance.WriteMemory(InfoPtr, Info))
                return Win32kHelper.FailWithError(Instance, Win32kHelper.ERROR_NOACCESS);

            Instance.SetBooleanSyscallReturn(true);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool TryReadBox(BinaryEmulator Instance, WinWindow Window, bool IsList, Span<byte> Box)
        {
            ulong Address = Win32kHelper.ReadControlData(Instance, Window);
            if (Address != 0 && IsList)
                Address = Instance.ReadMemoryULong(Address + ListBoxOffset);
            return Address != 0 && Instance.ReadMemory(Address, Box);
        }

        private static GdiClipRect ReadRect(ReadOnlySpan<byte> Data) => new GdiClipRect
        {
            Left = BinaryPrimitives.ReadInt32LittleEndian(Data),
            Top = BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(4)),
            Right = BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(8)),
            Bottom = BinaryPrimitives.ReadInt32LittleEndian(Data.Slice(12)),
        };

        // The field points to the window object, which starts with the handle.
        private static ulong ReadHandle(BinaryEmulator Instance, ReadOnlySpan<byte> Field)
        {
            ulong Object = BinaryPrimitives.ReadUInt64LittleEndian(Field);
            return Object == 0 ? 0 : Instance.ReadMemoryULong(Object);
        }
    }
}
