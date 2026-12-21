using System.Buffers.Binary;
using System.Collections.Immutable;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // NT: NtFilterToken and SepFilterToken, in the order build 26300 checks. An x86 caller comes through WOW64, which
    // copies the three lists, so the alignment check and the zeroed attributes of the deny list are for an x64 caller.
    internal sealed class NtFilterToken : IWinSyscall
    {
        private const uint DisableMaxPrivilege = 0x1;
        private const uint SandboxInert = 0x2;
        private const uint LuaToken = 0x4;
        private const uint WriteRestricted = 0x8;

        private const uint PackageRid = 2;
        private const uint CapabilityRid = 3;
        private const int PrivilegeEntrySize = 12;

        // The limited half of a logon has these two groups for deny only.
        private static readonly ImmutableArray<ImmutableArray<byte>> AdministratorGroups =
        [
            [.. NtQueryInformationToken.LocalAccountAndAdministratorSid],
            [.. NtQueryInformationToken.AdministratorsSid],
        ];

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            ulong ExistingTokenHandle = Helper.GetArg(0);
            uint Flags = (uint)Helper.GetArg(1);
            ulong SidsToDisable = Helper.GetArg(2);
            ulong PrivilegesToDelete = Helper.GetArg(3);
            ulong RestrictedSids = Helper.GetArg(4);
            ulong NewTokenHandlePtr = Helper.GetArg(5);

            NTSTATUS Status = Helper.ProbeForWrite(NewTokenHandlePtr, (uint)Helper.PointerSize);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = CaptureSids(Instance, SidsToDisable, true, out ImmutableArray<ImmutableArray<byte>> Denied, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = CapturePrivileges(Instance, PrivilegesToDelete, out ulong Deleted);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = CaptureSids(Instance, RestrictedSids, false, out ImmutableArray<ImmutableArray<byte>> Restricting, out bool Tagged);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Tagged)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Status = Helper.ReferenceObjectByHandle(ExistingTokenHandle, AccessMask.TokenDuplicate, out WinToken Source, out _, out AccessMask SourceAccess);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Source.IsLaunchSnapshot)
                return WinToken.RefuseSnapshot("NtFilterToken");

            // No token here is sandbox inert, the third state NT refuses this flag for.
            if ((Flags & WriteRestricted) != 0 && (Source.IsRestricted || Source.WriteRestricted))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            foreach (ImmutableArray<byte> Sid in Restricting)
            {
                if (NtQueryInformationToken.FirstSubAuthority(Sid.AsSpan(), NtQueryInformationToken.AppPackageAuthority) is PackageRid or CapabilityRid)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            // NT ignores the delete list when it keeps one privilege, and a LUID outside the known ones.
            ulong KeptPrivileges = (Flags & DisableMaxPrivilege) != 0 ? PrivilegeMasks.Bit(PrivilegeMasks.ChangeNotify) : PrivilegeMasks.ValidBits & ~Deleted;
            if ((Flags & LuaToken) != 0)
            {
                KeptPrivileges &= PrivilegeMasks.LimitedKeep;
                Denied = Denied.AddRange(AdministratorGroups);
            }

            WinToken Filtered = Source.Filter(Denied, KeptPrivileges, Restricting, (Flags & WriteRestricted) != 0);
            if (Filtered == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // NT makes a token sandbox inert only for a caller whose process token is SYSTEM, and for any other the flag does nothing.
            if ((Flags & SandboxInert) != 0 && Helper.OwnProcess.GetPrimaryToken().User == User.System)
            {
                Utils.LogError("[Issues] NtFilterToken was asked by a SYSTEM process for a sandbox inert token, which Brovan does not make. It is refused.");
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            if (Filtered.WriteRestricted && Filtered.IsRestricted)
            {
                Utils.LogError("[Issues] NtFilterToken was asked for a write restricted token with restricting SIDs, which Brovan does not check as one. It is refused.");
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            WinHandle NewHandle = Helper.OpenObjectHandle(Filtered, SourceAccess);
            if (!Helper.WritePointer(NewTokenHandlePtr, NewHandle.Handle))
            {
                Helper.CloseHandle(NewHandle.Handle);
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            if ((Instance.Settings.Flags & LogFlags.Syscall) != 0)
                Instance.TriggerEventMessage($"[+] NtFilterToken: Token=0x{ExistingTokenHandle:X} -> 0x{NewHandle.Handle:X}, Flags=0x{Flags:X}, Denied={Denied.Length}, Restricting={Filtered.RestrictedSids.Length}.", LogFlags.Syscall);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A TOKEN_GROUPS of the guest's width (SeCaptureSidAndAttributesArray), or none for a null pointer or no entry. NT
        // writes 0 over the attributes of a deny list in the caller's buffer before it captures it. Tagged says that an
        // entry of another list has attributes.
        private static NTSTATUS CaptureSids(BinaryEmulator Instance, ulong List, bool Deny, out ImmutableArray<ImmutableArray<byte>> Sids, out bool Tagged)
        {
            Sids = ImmutableArray<ImmutableArray<byte>>.Empty;
            Tagged = false;
            if (List == 0)
                return NTSTATUS.STATUS_SUCCESS;

            bool Wow64 = Instance.WinHelper.PointerSize == 4;
            if (!Wow64 && (List & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            NTSTATUS Status = NtAdjustGroupsToken.ReadCount(Instance, List, out uint Count);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            int PointerSize = Wow64 ? 4 : 8;
            int EntrySize = PointerSize * 2;
            if (Deny && !Wow64)
            {
                // NT zeroes every entry before the capture refuses the count. Brovan refuses first, so that the count of a
                // guest never sets the length of this loop.
                if (Count > NtAdjustGroupsToken.MaxEntries)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                ulong Entries64 = List + (ulong)PointerSize;
                ulong Bytes = Count * (ulong)EntrySize;
                if (Instance.AccessibleLength(Entries64, Bytes, true) != Bytes)
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                for (uint Entry = 0; Entry < Count; Entry++)
                {
                    if (!Instance.WinHelper.WriteUInt32(Entries64 + Entry * (ulong)EntrySize + (ulong)PointerSize, 0))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;
                }
            }

            Status = NtAdjustGroupsToken.CaptureEntries(Instance, List, Count, Wow64, out Span<byte> Entries, out Span<byte> SubAuthorities);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            ImmutableArray<ImmutableArray<byte>>.Builder Captured = ImmutableArray.CreateBuilder<ImmutableArray<byte>>((int)Count);
            Span<byte> Copy = stackalloc byte[NtQueryInformationToken.MaxSidLength];
            for (int Entry = 0; Entry < Count; Entry++)
            {
                if (!Deny)
                {
                    uint Attributes = BinaryPrimitives.ReadUInt32LittleEndian(Entries.Slice(Entry * EntrySize + PointerSize, 4));
                    if ((Attributes & NtAdjustGroupsToken.RefusedAttributes) != 0)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    Tagged |= Attributes != 0;
                }

                Status = NtAdjustGroupsToken.CaptureSid(Instance, Entries, Entry, Wow64, SubAuthorities[Entry], Copy, out Span<byte> Owned);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                Captured.Add(ImmutableArray.Create<byte>(Owned));
            }

            Sids = Captured.MoveToImmutable();
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A TOKEN_PRIVILEGES as the mask of the privileges it names. NT matches an entry by the low part of its LUID alone.
        // The bound on the entries is the one NtAdjustPrivilegesToken has for the same capture.
        private static NTSTATUS CapturePrivileges(BinaryEmulator Instance, ulong List, out ulong Named)
        {
            Named = 0;
            if (List == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if (Instance.WinHelper.PointerSize == 8 && (List & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            NTSTATUS Status = NtAdjustGroupsToken.ReadCount(Instance, List, out uint Count);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;
            if (Count > NtAdjustPrivilegesToken.MaxEntries)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Entries = stackalloc byte[(int)NtAdjustPrivilegesToken.MaxEntries * PrivilegeEntrySize];
            Entries = Entries.Slice(0, (int)Count * PrivilegeEntrySize);
            if (Count != 0 && !NtAdjustGroupsToken.ReadGuest(Instance, List + sizeof(uint), Entries))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            for (int Entry = 0; Entry < Count; Entry++)
            {
                uint Low = BinaryPrimitives.ReadUInt32LittleEndian(Entries.Slice(Entry * PrivilegeEntrySize));
                if (Low >= PrivilegeMasks.MinLuid && Low <= PrivilegeMasks.MaxLuid)
                    Named |= PrivilegeMasks.Bit(Low);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
