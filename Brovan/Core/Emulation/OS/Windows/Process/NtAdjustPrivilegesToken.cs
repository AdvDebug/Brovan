using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: NtAdjustPrivilegesToken and SepAdjustPrivileges, which run once to measure and once to apply.
    internal sealed class NtAdjustPrivilegesToken : IWinSyscall
    {
        private const int EntrySize = 12;
        internal const uint MaxEntries = 66;

        // NT: below medium integrity a token may enable only these (SepAdjustPrivileges).
        private const ulong LowIntegrityEnable = 0x202800000;
        private const ulong AppContainerEnable = 0x200800000;

        private struct Outcome
        {
            internal PrivilegeMasks Masks;
            internal int Changed;
            internal bool NotAllAssigned;
        }

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            ulong TokenHandle = Instance.WinHelper.GetArg(0);
            bool DisableAll = (byte)Instance.WinHelper.GetArg(1) != 0;
            ulong NewState = Instance.WinHelper.GetArg(2);
            uint BufferLength = (uint)Instance.WinHelper.GetArg(3);
            ulong PreviousState = Instance.WinHelper.GetArg(4);
            ulong ReturnLength = Instance.WinHelper.GetArg(5);

            if (!DisableAll && NewState == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Count = 0;
            if (!DisableAll)
            {
                if ((NewState & 3) != 0)
                    return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

                Span<byte> Raw = stackalloc byte[4];
                if (!Instance.ReadMemory(NewState, Raw))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                Count = BinaryPrimitives.ReadUInt32LittleEndian(Raw);
            }

            if (PreviousState != 0)
            {
                NTSTATUS Probed = ProbeOutputs(Instance, PreviousState, BufferLength, ReturnLength);
                if (Probed != NTSTATUS.STATUS_SUCCESS)
                    return Probed;
            }

            if (Count > MaxEntries)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Entries = stackalloc byte[(int)MaxEntries * EntrySize];
            Entries = Entries.Slice(0, (int)Count * EntrySize);
            if (Count != 0 && !Instance.ReadMemory(NewState + 4, Entries))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            AccessMask Access = AccessMask.TokenAdjustPrivileges | (PreviousState != 0 ? AccessMask.TokenQuery : AccessMask.None);
            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(TokenHandle, Access, out WinToken Token);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Token.IsLaunchSnapshot)
                return WinToken.RefuseSnapshot("NtAdjustPrivilegesToken");

            TokenRevision Read = Token.Revision;
            ulong Enableable = EnableableOf(Token);

            Span<byte> Previous = stackalloc byte[4 + (int)MaxEntries * EntrySize];
            Outcome Measured = Adjust(Read.Masks, DisableAll, Entries, Enableable, default);
            uint Required = NtQueryInformationToken.PrivilegeArraySize(Measured.Changed);
            if (PreviousState != 0)
            {
                if (!Instance._emulator.WriteMemory(ReturnLength, Required))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                if (Required > BufferLength)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;
            }

            Previous.Clear();
            Outcome Applied = Adjust(Read.Masks, DisableAll, Entries, Enableable, Previous.Slice(4));
            // NT gives a new ModifiedId to an enable or a disable, not to a removal alone.
            if (Applied.Masks != Read.Masks || Applied.Changed != 0)
                Token.Publish(Read.WithMasks(Applied.Masks, Applied.Changed != 0 ? NtAllocateLocallyUniqueId.Allocate() : Read.ModifiedId));

            if (PreviousState != 0)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Previous, (uint)Applied.Changed);
                if (!Instance.WriteMemory(PreviousState, Previous.Slice(0, (int)NtQueryInformationToken.PrivilegeArraySize(Applied.Changed))))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            return !DisableAll && Applied.NotAllAssigned ? NTSTATUS.STATUS_NOT_ALL_ASSIGNED : NTSTATUS.STATUS_SUCCESS;
        }

        // NT: ProbeForWrite with alignment 4 on PreviousState, which touches its pages, then a write probe of ReturnLength.
        // KernelLock keeps the probed pages mapped until the handler writes them.
        internal static NTSTATUS ProbeOutputs(BinaryEmulator Instance, ulong PreviousState, uint BufferLength, ulong ReturnLength)
        {
            if (BufferLength != 0)
            {
                if ((PreviousState & 3) != 0)
                    return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

                NTSTATUS Status = Instance.WinHelper.ProbeForWrite(PreviousState, BufferLength);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
            }

            return Instance.WinHelper.ProbeForWrite(ReturnLength, sizeof(uint));
        }

        private static ulong EnableableOf(WinToken Token)
        {
            if (NtQueryInformationToken.IntegrityRidOf(Token) >= NtQueryInformationToken.MediumIntegrityRid)
                return ulong.MaxValue;
            return Token.IsAppContainer ? AppContainerEnable : LowIntegrityEnable;
        }

        // Previous is empty on the measuring pass. NT takes the LUID modulo 64, as its shift does.
        private static Outcome Adjust(PrivilegeMasks Masks, bool DisableAll, ReadOnlySpan<byte> Entries, ulong Enableable, Span<byte> Previous)
        {
            bool Apply = !Previous.IsEmpty;
            Outcome Result = new Outcome { Masks = Masks };
            ulong Present = Masks.Present;
            ulong Enabled = Masks.Enabled;

            if (DisableAll)
            {
                for (uint Luid = 0; Luid <= PrivilegeMasks.MaxLuid; Luid++)
                {
                    ulong Bit = 1UL << (int)Luid;
                    if ((Enabled & Bit) == 0)
                        continue;
                    if (Apply)
                    {
                        WritePrevious(Previous, Result.Changed, Luid, Masks.AttributesOf(Luid));
                        Enabled &= ~Bit;
                    }
                    Result.Changed++;
                }
            }
            else
            {
                int Held = 0;
                for (int Index = 0; Index < Entries.Length; Index += EntrySize)
                {
                    uint Luid = BinaryPrimitives.ReadUInt32LittleEndian(Entries.Slice(Index));
                    uint Attributes = BinaryPrimitives.ReadUInt32LittleEndian(Entries.Slice(Index + 8));
                    ulong Bit = 1UL << (int)(Luid & 63);
                    if ((Present & Bit) == 0)
                        continue;

                    Held++;
                    uint Old = ((Enabled & Bit) != 0 ? PrivilegeMasks.AttributeEnabled : 0) | ((Masks.EnabledByDefault & Bit) != 0 ? PrivilegeMasks.AttributeEnabledByDefault : 0);
                    if ((Attributes & PrivilegeMasks.AttributeRemoved) != 0)
                    {
                        if (Apply)
                        {
                            Present &= ~Bit;
                            Enabled &= ~Bit;
                        }
                        continue;
                    }

                    bool IsOn = (Enabled & Bit) != 0;
                    bool WantOn = (Attributes & PrivilegeMasks.AttributeEnabled) != 0;
                    if (IsOn == WantOn)
                        continue;

                    if (Apply)
                    {
                        WritePrevious(Previous, Result.Changed, Luid & 63, Old);
                        if (!WantOn)
                            Enabled &= ~Bit;
                        else if ((Enableable & Bit) != 0)
                            Enabled |= Bit;
                        else
                            Result.NotAllAssigned = true;
                    }
                    else if (WantOn && (Enableable & Bit) == 0)
                    {
                        Result.NotAllAssigned = true;
                    }

                    Result.Changed++;
                }

                if (Held < Entries.Length / EntrySize)
                    Result.NotAllAssigned = true;
            }

            Result.Masks = new PrivilegeMasks(Present, Enabled, Masks.EnabledByDefault);
            return Result;
        }

        private static void WritePrevious(Span<byte> Previous, int Index, uint Luid, uint Attributes)
        {
            Span<byte> Entry = Previous.Slice(Index * EntrySize, EntrySize);
            BinaryPrimitives.WriteUInt32LittleEndian(Entry, Luid);
            BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(4), 0);
            BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(8), Attributes);
        }
    }
}
