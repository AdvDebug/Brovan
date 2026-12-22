using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAddAtomEx : IWinSyscall
    {
        private const uint AllowedFlags = 0x2;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong NamePtr = Instance.WinHelper.GetArg(0);
            uint Length = Instance.WinHelper.GetArg32(1);
            ulong AtomPtr = Instance.WinHelper.GetArg(2);
            uint Flags = Instance.WinHelper.GetArg32(3);

            if ((Flags & ~AllowedFlags) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (AtomPtr != 0 && !Instance.IsAccessible(AtomPtr, 2, Write: true))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Span<char> Name = stackalloc char[WinAtomTable.MaxNameLength];
            NTSTATUS Status = WinAtomTable.ReadName(Instance, NamePtr, Length, Name, out int Characters);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = Instance.WinHelper.GlobalAtoms.Add(Name.Slice(0, Characters), out ushort Atom);
            if (Status == NTSTATUS.STATUS_SUCCESS && AtomPtr != 0 && !Instance._emulator.WriteMemory(AtomPtr, Atom, 2))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return Status;
        }
    }
}
