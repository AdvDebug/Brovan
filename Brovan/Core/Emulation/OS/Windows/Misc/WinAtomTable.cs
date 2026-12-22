using System.Buffers.Binary;
using System.Runtime.InteropServices;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: the global atoms belong to the window station. Registered messages and classes are atoms of another table.
    internal sealed class WinAtomTable
    {
        private const ushort FirstStringAtom = 0xC000;
        private const int MaxStringAtoms = 0x3FFF;
        internal const int MaxNameLength = 0xFF;

        private sealed class Entry
        {
            internal string Name;
            internal ushort Uses;
            internal bool Pinned;
        }

        private readonly Dictionary<string, ushort> Atoms = new(StringComparer.OrdinalIgnoreCase);
        private readonly List<Entry> Entries = new() { null };
        private int FirstFree = 1;

        internal NTSTATUS Add(ReadOnlySpan<char> Name, out ushort Atom)
        {
            NTSTATUS Status = Find(Name, out Atom);
            if (Status == NTSTATUS.STATUS_SUCCESS && TryGetEntry(Atom, out Entry Existing))
            {
                if (Existing.Uses == ushort.MaxValue)
                    Existing.Pinned = true;
                else
                    Existing.Uses++;
            }

            if (Status != NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND)
                return Status;

            int Index = FirstFree < Entries.Count ? Entries.IndexOf(null, FirstFree) : -1;
            if (Index < 0)
            {
                Index = Entries.Count;
                if (Index > MaxStringAtoms)
                    return NTSTATUS.STATUS_NO_MEMORY;
                Entries.Add(null);
            }

            FirstFree = Index + 1;
            Entry Created = new Entry { Name = Name.ToString(), Uses = 1 };
            Entries[Index] = Created;
            Atom = (ushort)(FirstStringAtom + Index);
            Atoms.Add(Created.Name, Atom);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS Find(ReadOnlySpan<char> Name, out ushort Atom)
        {
            Atom = 0;
            if (Name.Length > MaxNameLength)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (TryGetInteger(Name, out Atom))
                return Atom != 0 ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Name.Length == 0)
                return NTSTATUS.STATUS_OBJECT_NAME_INVALID;

            return Atoms.GetAlternateLookup<ReadOnlySpan<char>>().TryGetValue(Name, out Atom) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
        }

        internal NTSTATUS Delete(ushort Atom)
        {
            if (Atom < FirstStringAtom)
                return Atom != 0 ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_HANDLE;

            if (!TryGetEntry(Atom, out Entry Entry))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Entry.Pinned)
                return NTSTATUS.STATUS_WAS_LOCKED;

            if (--Entry.Uses == 0)
            {
                int Index = Atom - FirstStringAtom;
                Entries[Index] = null;
                FirstFree = Math.Min(FirstFree, Index);
                Atoms.Remove(Entry.Name);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS Query(ushort Atom, out string Name, out ushort Uses, out bool Pinned)
        {
            if (Atom < FirstStringAtom)
            {
                (Name, Uses, Pinned) = ("#" + Atom, 1, true);
                return Atom != 0 ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            bool Found = TryGetEntry(Atom, out Entry Entry);
            (Name, Uses, Pinned) = Found ? (Entry.Name, Entry.Uses, Entry.Pinned) : (null, (ushort)0, false);
            return Found ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_HANDLE;
        }

        private bool TryGetEntry(ushort Atom, out Entry Entry)
        {
            int Index = Atom - FirstStringAtom;
            Entry = Index > 0 && Index < Entries.Count ? Entries[Index] : null;
            return Entry != null;
        }

        // NT: RtlGetIntegerAtom. "#" and digits name a number from 1 to 0xBFFF, or no atom at all.
        private static bool TryGetInteger(ReadOnlySpan<char> Name, out ushort Atom)
        {
            Atom = 0;
            if (Name.Length < 2 || Name[0] != '#')
                return false;

            uint Value = 0;
            for (int i = 1; i < Name.Length; i++)
            {
                if (!char.IsAsciiDigit(Name[i]))
                    return false;

                Value = unchecked(Value * 10 + (uint)(Name[i] - '0'));
            }

            if (Value < FirstStringAtom)
                Atom = (ushort)Value;
            return true;
        }

        /// <summary>Reads a name into Buffer, which holds MaxNameLength characters.</summary>
        internal static NTSTATUS ReadName(BinaryEmulator Instance, ulong Address, uint Length, Span<char> Buffer, out int Characters)
        {
            Characters = 0;
            if (Length > MaxNameLength * 2 || Address == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Length != 0 && (Address & 1) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            Buffer = Buffer.Slice(0, (int)Length / 2);
            if (Buffer.Length != 0 && !Instance.ReadMemory(Address, MemoryMarshal.AsBytes(Buffer)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            int End = Buffer.IndexOf('\0');
            Characters = End >= 0 ? End : Buffer.Length;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: CaptureAtomName. The name is a UNICODE_STRING.
        internal static NTSTATUS ReadCountedName(BinaryEmulator Instance, ulong Address, Span<char> Buffer, out int Characters)
        {
            Characters = 0;
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> Counted = stackalloc byte[16];
            Counted = Counted.Slice(0, (int)PointerSize * 2);
            if (!Instance.ReadMemory(Address, Counted))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ushort Length = BinaryPrimitives.ReadUInt16LittleEndian(Counted);
            if (Length > BinaryPrimitives.ReadUInt16LittleEndian(Counted.Slice(2)) || (Length & 1) != 0)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return Length == 0
                ? NTSTATUS.STATUS_OBJECT_NAME_INVALID
                : ReadName(Instance, WinSysHelper.ReadPointerField(Counted, 1, PointerSize), Length, Buffer, out Characters);
        }
    }
}
