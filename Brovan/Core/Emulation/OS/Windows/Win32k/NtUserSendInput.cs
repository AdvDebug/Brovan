using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows.Win32k
{
    internal class NtUserSendInput : IWinSyscall
    {
        private const uint InputMouse = 0;
        private const uint InputKeyboard = 1;
        private const uint InputHardware = 2;
        private const int InputSize = 0x28;
        private const int InputSize32 = 0x1C;
        private const uint MaxInputs = 0x10000;
        private const uint MouseFlagInjectedTouch = 0x10000;
        private const uint MouseFlagInjectedPen = 0x40000;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            uint Count = (uint)Helper.GetArg(0);
            ulong InputsPtr = Helper.GetArg(1);
            bool Wide = Helper.PointerSize == 8;
            int Size = Wide ? InputSize : InputSize32;
            if ((int)Helper.GetArg(2) != Size || Count == 0)
                return Finish(Instance, 0, Win32kHelper.ERROR_INVALID_PARAMETER);

            if (Count > MaxInputs)
                return Finish(Instance, 0, Win32kHelper.ERROR_NOT_ENOUGH_MEMORY);

            uint Length = Count * (uint)Size;
            if (Instance.AccessibleLength(InputsPtr, Length, false) != Length)
                return Finish(Instance, 0, Win32kHelper.ERROR_NOACCESS);

            // This drains the host events and starts from where the pointer is.
            Win32kHelper.GetCursorPosition(Instance, out _, out _);

            Span<byte> Input = stackalloc byte[InputSize];
            Input = Input.Slice(0, Size);
            for (uint Sent = 0; Sent < Count; Sent++)
            {
                if (!Instance.ReadMemory(InputsPtr + Sent * (uint)Size, Input))
                    return Finish(Instance, Sent, Win32kHelper.ERROR_NOACCESS);

                Span<byte> Fields = Input.Slice(Wide ? 8 : 4);
                switch (BinaryPrimitives.ReadUInt32LittleEndian(Input))
                {
                    case InputMouse:
                    {
                        const uint Both = MouseFlagInjectedTouch | MouseFlagInjectedPen;
                        uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Fields.Slice(0x0C));
                        if ((Flags & Both) == Both)
                            return Finish(Instance, Sent, 0);

                        Win32kHelper.InjectMouse(Instance, BinaryPrimitives.ReadInt32LittleEndian(Fields), BinaryPrimitives.ReadInt32LittleEndian(Fields.Slice(0x04)),
                            BinaryPrimitives.ReadInt32LittleEndian(Fields.Slice(0x08)), Flags, ReadOrigin(Fields, 0x10, Wide));
                        break;
                    }

                    case InputKeyboard:
                        Win32kHelper.InjectKey(Instance, BinaryPrimitives.ReadUInt16LittleEndian(Fields), BinaryPrimitives.ReadUInt16LittleEndian(Fields.Slice(0x02)),
                            BinaryPrimitives.ReadUInt32LittleEndian(Fields.Slice(0x04)), ReadOrigin(Fields, 0x08, Wide));
                        break;

                    case InputHardware:
                        return Finish(Instance, Sent, 0);
                }
            }

            return Finish(Instance, Count, 0);
        }

        private static Win32kHelper.InjectedOrigin ReadOrigin(ReadOnlySpan<byte> Fields, int Offset, bool Wide)
        {
            uint Time = BinaryPrimitives.ReadUInt32LittleEndian(Fields.Slice(Offset));
            return new Win32kHelper.InjectedOrigin(Time,
                Wide ? BinaryPrimitives.ReadUInt64LittleEndian(Fields.Slice(Offset + 8)) : BinaryPrimitives.ReadUInt32LittleEndian(Fields.Slice(Offset + 4)));
        }

        private static NTSTATUS Finish(BinaryEmulator Instance, uint Sent, uint Error)
        {
            if (Error != 0)
                Instance.SetLastWinError(Error);
            Instance.SetRawSyscallReturn(Sent);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
