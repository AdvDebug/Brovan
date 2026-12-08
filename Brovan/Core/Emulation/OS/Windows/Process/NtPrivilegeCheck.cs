using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: NtPrivilegeCheck and SepPrivilegeCheck.
    internal sealed class NtPrivilegeCheck : IWinSyscall
    {
        private const int HeaderSize = 8;
        private const int EntrySize = 12;
        private const uint AllNecessary = 1;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong TokenHandle = Instance.WinHelper.GetArg(0);
            ulong RequiredPrivileges = Instance.WinHelper.GetArg(1);
            ulong Result = Instance.WinHelper.GetArg(2);

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(TokenHandle, AccessMask.TokenQuery, out WinToken Token);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Token.Type == TokenType.Impersonation && Token.ImpersonationLevel < SecurityImpersonationLevel.SecurityIdentification)
                return NTSTATUS.STATUS_BAD_IMPERSONATION_LEVEL;

            if ((RequiredPrivileges & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            Span<byte> Header = stackalloc byte[HeaderSize];
            if (!Instance.ReadMemory(RequiredPrivileges, Header))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            uint Count = BinaryPrimitives.ReadUInt32LittleEndian(Header);
            uint Control = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(4));
            // NT probes the whole set for write, then Result, before it checks the count.
            uint ProbeSize = unchecked(EntrySize * (Count - 1) + HeaderSize + EntrySize);
            if (!Instance.IsRegionMapped(RequiredPrivileges, ProbeSize) || !Instance.IsRegionMapped(Result, 1))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Count > NtAdjustPrivilegesToken.MaxEntries)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Entries = stackalloc byte[(int)NtAdjustPrivilegesToken.MaxEntries * EntrySize];
            Entries = Entries.Slice(0, (int)Count * EntrySize);
            if (!Instance.ReadMemory(RequiredPrivileges + HeaderSize, Entries))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            PrivilegeMasks Masks = Token.Revision.Masks;
            ulong Usable = Masks.Present & Masks.Enabled;
            uint Held = 0;
            for (int Offset = 0; Offset < Entries.Length; Offset += EntrySize)
            {
                uint Luid = BinaryPrimitives.ReadUInt32LittleEndian(Entries.Slice(Offset));
                uint Attributes = BinaryPrimitives.ReadUInt32LittleEndian(Entries.Slice(Offset + 8)) & ~PrivilegeMasks.AttributeUsedForAccess;
                if ((Usable & (1UL << (int)(Luid & 63))) != 0)
                {
                    Attributes |= PrivilegeMasks.AttributeUsedForAccess;
                    Held++;
                }

                BinaryPrimitives.WriteUInt32LittleEndian(Entries.Slice(Offset + 8), Attributes);
            }

            bool Granted = (Control & AllNecessary) != 0 ? Held == Count : Held != 0;
            if (!Instance.WriteMemory(RequiredPrivileges + HeaderSize, Entries) || !Instance.WriteMemory(Result, [(byte)(Granted ? 1 : 0)]))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
