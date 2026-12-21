using System.Buffers.Binary;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: NtAdjustGroupsToken and SepAdjustGroups, which run once to measure and once to apply. An x86 caller gets the
    // answers of the WOW64 thunk (whNtAdjustGroupsToken), which copies NewState first and converts PreviousState after.
    internal sealed class NtAdjustGroupsToken : IWinSyscall
    {
        internal const uint MaxEntries = 0x1000;
        internal const uint RefusedAttributes = 0x1FFFFF80;
        private const uint Wow64EntrySize = 8;

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong TokenHandle = Helper.GetArg(0);
            bool Reset = (byte)Helper.GetArg(1) != 0;
            ulong NewState = Helper.GetArg(2);
            uint BufferLength = (uint)Helper.GetArg(3);
            ulong PreviousState = Helper.GetArg(4);
            ulong ReturnLength = Helper.GetArg(5);
            bool Wow64 = Helper.PointerSize == 4;

            uint Count = 0;
            bool CountRead = false;
            if (Wow64 && NewState != 0)
            {
                NTSTATUS Copied = ReadCount(Instance, NewState, out Count);
                if (Copied != NTSTATUS.STATUS_SUCCESS)
                    return Copied;
                if (Instance.AccessibleLength(NewState + 4, Count * (ulong)Wow64EntrySize, false) != Count * (ulong)Wow64EntrySize)
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                CountRead = true;
            }

            if (!Reset && NewState == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Wow64 && !Reset && (NewState & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            // The thunk gives the kernel its own buffer for PreviousState, so only then is the x86 pointer not probed.
            bool Converted = Wow64 && BufferLength != 0 && PreviousState != 0;
            if (PreviousState != 0)
            {
                NTSTATUS Probed = Converted
                    ? Helper.ProbeForWrite(ReturnLength, sizeof(uint))
                    : NtAdjustPrivilegesToken.ProbeOutputs(Instance, PreviousState, BufferLength, ReturnLength);
                if (Probed != NTSTATUS.STATUS_SUCCESS)
                    return Probed;
            }

            AccessMask Access = AccessMask.TokenAdjustGroups | (PreviousState != 0 ? AccessMask.TokenQuery : AccessMask.None);
            NTSTATUS HandleStatus = Helper.ReferenceObjectByHandle(TokenHandle, Access, out WinToken Token);
            TokenRevision Read = Token?.Revision;
            TokenGroup[] Groups = Token != null ? NtQueryInformationToken.GroupsOf(Token, Read) : Array.Empty<TokenGroup>();

            Span<sbyte> Chosen = stackalloc sbyte[GroupOverlay.MaxGroups];
            Chosen.Fill(-1);
            int Matched = 0;
            if (!Reset)
            {
                if (!CountRead)
                {
                    NTSTATUS Counted = ReadCount(Instance, NewState, out Count);
                    if (Counted != NTSTATUS.STATUS_SUCCESS)
                        return Counted;
                }

                NTSTATUS Captured = Capture(Instance, NewState, Count, Wow64, Groups, Chosen, out Matched);
                if (Captured != NTSTATUS.STATUS_SUCCESS)
                    return Captured;
            }

            if (HandleStatus != NTSTATUS.STATUS_SUCCESS)
                return HandleStatus;

            if (Token.IsLaunchSnapshot)
                return WinToken.RefuseSnapshot("NtAdjustGroupsToken");

            TokenGroup[] Base = NtQueryInformationToken.BaseGroupsOf(Token);
            Span<byte> Indexes = stackalloc byte[GroupOverlay.MaxGroups];
            Span<uint> Attributes = stackalloc uint[GroupOverlay.MaxGroups];
            int Entries = GroupOverlay.Entries(Read.Groups, Base, Indexes, Attributes);

            Span<byte> Changed = stackalloc byte[GroupOverlay.MaxGroups];
            int ChangedCount = 0;
            uint SidBytes = 0;
            for (int Entry = 0; Entry < Entries; Entry++)
            {
                uint Old = Attributes[Entry];
                bool Enabled = (Old & GroupOverlay.AttributeEnabled) != 0;
                bool Wanted;
                if (Reset)
                {
                    Wanted = (Old & GroupOverlay.AttributeEnabledByDefault) != 0;
                }
                else
                {
                    if (Chosen[Entry] < 0)
                        continue;
                    Wanted = Chosen[Entry] != 0;
                    if (Wanted != Enabled && (Old & GroupOverlay.AttributeMandatory) != 0)
                        return MeasureFailed(Instance, PreviousState, ReturnLength, NTSTATUS.STATUS_CANT_DISABLE_MANDATORY);
                    if (Wanted != Enabled && (Old & GroupOverlay.AttributeUseForDenyOnly) != 0)
                        return MeasureFailed(Instance, PreviousState, ReturnLength, NTSTATUS.STATUS_CANT_ENABLE_DENY_ONLY);
                }

                if (Wanted == Enabled)
                    continue;

                Changed[ChangedCount++] = (byte)Entry;
                SidBytes += (uint)Groups[Entry].Sid.Length;
            }

            uint Required = 8 + 16 * (uint)ChangedCount + SidBytes;
            if (PreviousState != 0)
            {
                if (!Helper.WriteUInt32(ReturnLength, Required))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                if (Required > BufferLength)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;
            }

            NTSTATUS Status = !Reset && Matched < (int)Count ? NTSTATUS.STATUS_NOT_ALL_ASSIGNED : NTSTATUS.STATUS_SUCCESS;
            Span<uint> OldAttributes = stackalloc uint[GroupOverlay.MaxGroups];
            for (int Change = 0; Change < ChangedCount; Change++)
            {
                int Entry = Changed[Change];
                OldAttributes[Change] = Attributes[Entry];
                Attributes[Entry] ^= GroupOverlay.AttributeEnabled;
            }

            if (ChangedCount != 0)
            {
                GroupOverlay Next = GroupOverlay.Create(Base, Indexes.Slice(0, Entries), Attributes.Slice(0, Entries));
                Token.Publish(Read.WithGroups(Next, NtAllocateLocallyUniqueId.Allocate()));
            }

            if (PreviousState == 0)
                return Status;

            return WritePrevious(Instance, PreviousState, ReturnLength, Converted, Groups, Changed.Slice(0, ChangedCount),
                OldAttributes.Slice(0, ChangedCount), SidBytes) ? Status : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        internal static NTSTATUS ReadCount(BinaryEmulator Instance, ulong NewState, out uint Count)
        {
            Span<byte> Raw = stackalloc byte[4];
            bool Read = ReadGuest(Instance, NewState, Raw);
            Count = Read ? BinaryPrimitives.ReadUInt32LittleEndian(Raw) : 0;
            return Read ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        // NT writes ReturnLength before it measures the size, so a failed measure leaves it 0.
        private static NTSTATUS MeasureFailed(BinaryEmulator Instance, ulong PreviousState, ulong ReturnLength, NTSTATUS Status)
        {
            if (PreviousState != 0 && !Instance.WinHelper.WriteUInt32(ReturnLength, 0))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            return Status;
        }

        // NT: SeCaptureSidAndAttributesArray, then the first entry per token group that SepAdjustGroups takes.
        private static NTSTATUS Capture(BinaryEmulator Instance, ulong NewState, uint Count, bool Wow64, TokenGroup[] Groups,
            Span<sbyte> Chosen, out int Matched)
        {
            Matched = 0;
            NTSTATUS Status = CaptureEntries(Instance, NewState, Count, Wow64, out Span<byte> Entries, out Span<byte> SubAuthorities);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            int PointerSize = Wow64 ? 4 : 8;
            int EntrySize = PointerSize * 2;
            Span<byte> Copy = stackalloc byte[NtQueryInformationToken.MaxSidLength];
            for (int Entry = 0; Entry < Count; Entry++)
            {
                uint Attributes = BinaryPrimitives.ReadUInt32LittleEndian(Entries.Slice(Entry * EntrySize + PointerSize, 4));
                if ((Attributes & RefusedAttributes) != 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                Status = CaptureSid(Instance, Entries, Entry, Wow64, SubAuthorities[Entry], Copy, out Span<byte> Owned);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                for (int Group = 0; Group < Groups.Length; Group++)
                {
                    if (Chosen[Group] >= 0 || !Owned.SequenceEqual(Groups[Group].Sid))
                        continue;

                    Chosen[Group] = (sbyte)((Attributes & GroupOverlay.AttributeEnabled) != 0 ? 1 : 0);
                    Matched++;
                    break;
                }
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // The first pass of the capture over a SID_AND_ATTRIBUTES array of the guest's width: the entries, and for each SID
        // its sub-authority count. Both are in the worker's shared buffer.
        internal static NTSTATUS CaptureEntries(BinaryEmulator Instance, ulong List, uint Count, bool Wow64, out Span<byte> Entries, out Span<byte> SubAuthorities)
        {
            Entries = default;
            SubAuthorities = default;
            if (Count > MaxEntries)
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            if (Count == 0)
                return NTSTATUS.STATUS_SUCCESS;

            int PointerSize = Wow64 ? 4 : 8;
            int EntriesBytes = (int)Count * PointerSize * 2;
            Span<byte> Scratch = Instance.WinHelper.Shared.GetSpan((ulong)(EntriesBytes + (int)Count));
            Entries = Scratch.Slice(0, EntriesBytes);
            SubAuthorities = Scratch.Slice(EntriesBytes, (int)Count);
            if (!ReadGuest(Instance, List + (ulong)PointerSize, Entries))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            for (int Entry = 0; Entry < Count; Entry++)
            {
                ulong Sid = SidPointer(Entries, Entry, PointerSize);
                Span<byte> CountByte = SubAuthorities.Slice(Entry, 1);
                if (!ReadGuest(Instance, Sid + 1, CountByte))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                if (CountByte[0] > NtQueryInformationToken.MaxSubAuthorities)
                    return NTSTATUS.STATUS_INVALID_SID;
                if ((Sid & 3) != 0)
                    return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // The second pass, for one entry: its SID, read at the length the first pass found, into Copy.
        internal static NTSTATUS CaptureSid(BinaryEmulator Instance, ReadOnlySpan<byte> Entries, int Entry, bool Wow64, byte SubAuthorityCount, Span<byte> Copy,
            out Span<byte> Owned)
        {
            ulong Sid = SidPointer(Entries, Entry, Wow64 ? 4 : 8);
            Owned = Copy.Slice(0, NtQueryInformationToken.SidLength(SubAuthorityCount));
            Owned[1] = SubAuthorityCount;
            if (!ReadGuest(Instance, Sid, Owned.Slice(0, 1)) || !ReadGuest(Instance, Sid + 2, Owned.Slice(2)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return NtQueryInformationToken.IsValidSid(Owned) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_SID;
        }

        // A read the guest makes in NT faults on a page it cannot read, which ReadMemory does not check.
        internal static bool ReadGuest(BinaryEmulator Instance, ulong Address, Span<byte> Data)
            => (ulong)Data.Length == Instance.AccessibleLength(Address, (ulong)Data.Length, false) && Instance.ReadMemory(Address, Data);

        private static ulong SidPointer(ReadOnlySpan<byte> Entries, int Entry, int PointerSize)
        {
            ReadOnlySpan<byte> Field = Entries.Slice(Entry * PointerSize * 2, PointerSize);
            return PointerSize == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(Field) : BinaryPrimitives.ReadUInt32LittleEndian(Field);
        }

        // x64: GroupCount, padding, 16-byte entries, then the SIDs. x86, as the WOW64 thunk converts it: ReturnLength first,
        // then GroupCount, 8-byte entries and the SIDs packed right after them.
        private static bool WritePrevious(BinaryEmulator Instance, ulong PreviousState, ulong ReturnLength, bool Converted, TokenGroup[] Groups,
            ReadOnlySpan<byte> Changed, ReadOnlySpan<uint> OldAttributes, uint SidBytes)
        {
            int Header = Converted ? 4 : 8;
            int EntrySize = Converted ? 8 : 16;
            int Size = Header + EntrySize * Changed.Length + (int)SidBytes;
            if (Converted && !Instance.WinHelper.WriteUInt32(ReturnLength, (uint)Size))
                return false;

            Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan((ulong)Size).Slice(0, Size);
            Buffer.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, (uint)Changed.Length);
            int SidOffset = Header + EntrySize * Changed.Length;
            for (int Change = 0; Change < Changed.Length; Change++)
            {
                byte[] Sid = Groups[Changed[Change]].Sid;
                Span<byte> Entry = Buffer.Slice(Header + EntrySize * Change, EntrySize);
                ulong Address = PreviousState + (ulong)SidOffset;
                if (Converted)
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(Entry, (uint)Address);
                    BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(4), OldAttributes[Change]);
                }
                else
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(Entry, Address);
                    BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(8), OldAttributes[Change]);
                }

                Sid.CopyTo(Buffer.Slice(SidOffset));
                SidOffset += Sid.Length;
            }

            // The thunk writes in user mode, so a page the guest made inaccessible faults.
            return (!Converted || Instance.WinHelper.ProbeForWrite(PreviousState, (uint)Size) == NTSTATUS.STATUS_SUCCESS)
                && Instance.WriteMemory(PreviousState, Buffer);
        }
    }
}
