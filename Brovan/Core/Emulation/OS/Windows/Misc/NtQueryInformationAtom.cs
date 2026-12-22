using System.Buffers.Binary;
using System.Text;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtQueryInformationAtom : IWinSyscall
    {
        private const uint AtomBasicInformation = 0;
        private const uint NameOffset = 6;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ushort Atom = (ushort)Instance.WinHelper.GetArg(0);
            uint InformationClass = Instance.WinHelper.GetArg32(1);
            ulong InformationPtr = Instance.WinHelper.GetArg(2);
            uint Length = Instance.WinHelper.GetArg32(3);
            ulong ReturnLengthPtr = Instance.WinHelper.GetArg(4);

            if (Length != 0 && (InformationPtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            if ((Length != 0 && !Instance.IsAccessible(InformationPtr, Length, Write: true))
                || (ReturnLengthPtr != 0 && !Instance.IsAccessible(ReturnLengthPtr, 4, Write: true)))
            {
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            if (InformationClass != AtomBasicInformation)
                return NTSTATUS.STATUS_INVALID_INFO_CLASS;

            if (Length < NameOffset)
                return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

            uint Returned = NameOffset;
            NTSTATUS Status = Instance.WinHelper.GlobalAtoms.Query(Atom, out string Name, out ushort Uses, out bool Pinned);
            if (Status == NTSTATUS.STATUS_SUCCESS)
            {
                // NT cuts the name to the room before its terminator, and refuses only when no character fits.
                uint Room = (Length - NameOffset) / 2;
                int Characters = (int)Math.Min((uint)Name.Length, Math.Max(Room, 1) - 1);
                if (Characters == 0)
                {
                    Status = NTSTATUS.STATUS_BUFFER_TOO_SMALL;
                }
                else
                {
                    int NameBytes = Characters * 2;
                    Returned = NameOffset + (uint)NameBytes + 2;
                    Span<byte> Record = Instance.WinHelper.Shared.GetSpan(Returned);
                    BinaryPrimitives.WriteUInt16LittleEndian(Record, Uses);
                    BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice(2), Pinned ? (ushort)1 : (ushort)0);
                    BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice(4), (ushort)NameBytes);
                    Encoding.Unicode.GetBytes(Name.AsSpan(0, Characters), Record.Slice((int)NameOffset));
                    BinaryPrimitives.WriteUInt16LittleEndian(Record.Slice((int)NameOffset + NameBytes), 0);
                    if (!Instance.WriteMemory(InformationPtr, Record))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;
                }
            }

            if (ReturnLengthPtr != 0 && !Instance._emulator.WriteMemory(ReturnLengthPtr, Returned, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return Status;
        }
    }
}
