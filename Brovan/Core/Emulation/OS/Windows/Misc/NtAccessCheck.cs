using System;
using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using static Brovan.Core.Emulation.OS.Windows.NtQueryInformationToken;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class NtAccessCheck : IWinSyscall
    {
        private const uint GenericRead = 0x80000000;
        private const uint GenericWrite = 0x40000000;
        private const uint GenericExecute = 0x20000000;
        private const uint GenericAll = 0x10000000;
        private const uint GenericBits = GenericRead | GenericWrite | GenericExecute | GenericAll;
        private const uint MaximumAllowed = 0x02000000;
        private const uint AccessSystemSecurity = 0x01000000;
        private const uint Synchronize = 0x00100000;
        private const uint WriteDac = 0x00040000;
        private const uint ReadControl = 0x00020000;
        private const uint StandardRightsAll = 0x001F0000;
        private const uint SpecificRightsAll = 0x0000FFFF;
        private const uint OwnerImpliedRights = ReadControl | WriteDac;

        private const byte SecurityDescriptorRevision = 1;
        private const int OffControl = 2;
        internal const ushort SeDaclPresent = 0x0004;
        internal const ushort SeSaclPresent = 0x0010;
        internal const ushort SeDaclAutoInherited = 0x0400;
        internal const ushort SeSaclAutoInherited = 0x0800;
        private const ushort SeSelfRelative = 0x8000;
        internal const int SelfRelativeHeaderSize = 20;

        private const int OwnerField = 0;
        private const int GroupField = 1;
        private const int SaclField = 2;
        private const int DaclField = 3;
        private const int FieldCount = 4;

        private const byte AclRevision = 2;
        private const byte AclRevisionDs = 4;
        private const int AclHeaderSize = 8;
        private const int AceHeaderSize = 4;
        private const int AceSidOffset = 8;
        private const int ObjectAceFlagsSize = 4;
        private const int ObjectTypeSize = 16;

        private const byte AccessAllowedAce = 0;
        private const byte AccessDeniedAce = 1;
        private const byte SystemAuditAce = 2;
        private const byte SystemAlarmAce = 3;
        private const byte AccessAllowedObjectAce = 5;
        private const byte AccessDeniedObjectAce = 6;
        private const byte SystemAuditObjectAce = 7;
        private const byte SystemAlarmObjectAce = 8;
        private const byte AccessAllowedCallbackAce = 9;
        private const byte AccessDeniedCallbackAce = 0x0A;
        private const byte AccessAllowedCallbackObjectAce = 0x0B;
        private const byte AccessDeniedCallbackObjectAce = 0x0C;
        private const byte SystemAuditCallbackAce = 0x0D;
        private const byte SystemAlarmCallbackAce = 0x0E;
        private const byte SystemMandatoryLabelAce = 0x11;
        internal const byte ObjectInheritAce = 0x01;
        internal const byte ContainerInheritAce = 0x02;
        private const byte InheritOnlyAce = 0x08;
        internal const byte InheritedAce = 0x10;
        private const uint AceObjectTypePresent = 1;
        private const uint AceInheritedObjectTypePresent = 2;

        internal const uint MandatoryNoWriteUp = 1;
        internal const uint MandatoryNoReadUp = 2;
        private const uint MandatoryNoExecuteUp = 4;

        private const uint AllowGroups = SeGroupEnabled;
        private const uint DenyGroups = SeGroupEnabled | SeGroupUseForDenyOnly;

        private const int PrivilegeSetEmptySize = 20;

        internal static uint ApplyGenericMapping(uint DesiredAccess, uint MapRead, uint MapWrite, uint MapExecute, uint MapAll)
        {
            uint Mapped = DesiredAccess;

            if ((Mapped & GenericRead) != 0)
            {
                Mapped &= ~GenericRead;
                Mapped |= MapRead;
            }

            if ((Mapped & GenericWrite) != 0)
            {
                Mapped &= ~GenericWrite;
                Mapped |= MapWrite;
            }

            if ((Mapped & GenericExecute) != 0)
            {
                Mapped &= ~GenericExecute;
                Mapped |= MapExecute;
            }

            if ((Mapped & GenericAll) != 0)
            {
                Mapped &= ~GenericAll;
                Mapped |= MapAll;
            }

            return Mapped;
        }

        internal static uint ApplyGenericMapping(uint DesiredAccess, in GENERIC_MAPPING Mapping)
            => ApplyGenericMapping(DesiredAccess, Mapping.GenericRead, Mapping.GenericWrite, Mapping.GenericExecute, Mapping.GenericAll);

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            WinSysHelper Helper = Instance.WinHelper;
            return Check(Instance, DescriptorPtr: Helper.GetArg(0), SelfSidPtr: 0, TokenHandle: Helper.GetArg(1), Desired: (uint)Helper.GetArg(2), ObjectTypeListLength: 0,
                MappingPtr: Helper.GetArg(3), PrivilegeSetPtr: Helper.GetArg(4), PrivilegeSetLengthPtr: Helper.GetArg(5), GrantedAccessPtr: Helper.GetArg(6),
                AccessStatusPtr: Helper.GetArg(7));
        }

        internal readonly ref struct Descriptor
        {
            internal readonly ReadOnlySpan<byte> Owner;
            internal readonly ReadOnlySpan<byte> Group;
            internal readonly ReadOnlySpan<byte> Dacl;
            internal readonly ReadOnlySpan<byte> Sacl;

            // NT: a present DACL with no ACL grants every right, so an empty Dacl alone does not say which one it is.
            internal readonly bool DaclPresent;

            internal Descriptor(ReadOnlySpan<byte> Owner, ReadOnlySpan<byte> Group, ReadOnlySpan<byte> Dacl, ReadOnlySpan<byte> Sacl, bool DaclPresent)
            {
                this.Owner = Owner;
                this.Group = Group;
                this.Dacl = Dacl;
                this.Sacl = Sacl;
                this.DaclPresent = DaclPresent;
            }
        }

        // The SIDs one pass of the check matches: the user and the groups of a token, or its restricting SIDs alone.
        private ref struct Identity
        {
            internal readonly WinToken Token;
            private readonly byte[] User;
            private readonly TokenGroup[] Groups;
            private readonly ReadOnlySpan<byte> OwnerSid;
            private bool? Owner;

            private Identity(WinToken Token, byte[] User, TokenGroup[] Groups, ReadOnlySpan<byte> OwnerSid)
            {
                this.Token = Token;
                this.User = User;
                this.Groups = Groups;
                this.OwnerSid = OwnerSid;
            }

            internal static Identity Of(WinToken Token, ReadOnlySpan<byte> OwnerSid) => new Identity(Token, UserSidOf(Token), GroupsOf(Token), OwnerSid);

            internal static Identity RestrictingOf(WinToken Token, ReadOnlySpan<byte> OwnerSid) => new Identity(Token, null, null, OwnerSid);

            internal bool IsOwner() => Owner ??= Contains(OwnerSid, AllowGroups);

            internal readonly bool Contains(scoped ReadOnlySpan<byte> Sid, uint GroupAttributes)
            {
                if (User == null)
                {
                    foreach (ImmutableArray<byte> Restricting in Token.RestrictedSids)
                    {
                        if (Sid.SequenceEqual(Restricting.AsSpan()))
                            return true;
                    }

                    return false;
                }

                // NT: a user that a filter denied matches as a deny-only group does.
                if (Sid.SequenceEqual(User))
                    return (Token.UserAttributes & SeGroupUseForDenyOnly) == 0 || (GroupAttributes & SeGroupUseForDenyOnly) != 0;

                foreach (TokenGroup Group in Groups)
                {
                    if ((Group.Attributes & GroupAttributes) != 0 && Sid.SequenceEqual(Group.Sid))
                        return true;
                }

                return false;
            }
        }

        internal static NTSTATUS Check(BinaryEmulator Instance, ulong DescriptorPtr, ulong SelfSidPtr, ulong TokenHandle, uint Desired, uint ObjectTypeListLength,
            ulong MappingPtr, ulong PrivilegeSetPtr, ulong PrivilegeSetLengthPtr, ulong GrantedAccessPtr, ulong AccessStatusPtr)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (!Touch(Helper, PrivilegeSetLengthPtr, out uint PrivilegeSetLength) || !Touch(Helper, AccessStatusPtr, out _) || !Touch(Helper, GrantedAccessPtr, out _))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (PrivilegeSetLength != 0)
            {
                if ((PrivilegeSetPtr & 3) != 0)
                    return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;
                if (!Instance.IsMemoryRangeMapped(PrivilegeSetPtr, PrivilegeSetLength))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            if (PrivilegeSetPtr != 0 && PrivilegeSetLength >= PrivilegeSetEmptySize && !Helper.WriteUInt32(PrivilegeSetPtr, 0))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if ((MappingPtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            GENERIC_MAPPING Mapping = default;
            if (!Instance.ReadMemory(MappingPtr, MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref Mapping, 1))))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if ((Desired & GenericBits) != 0)
                return NTSTATUS.STATUS_GENERIC_NOT_MAPPED;

            NTSTATUS Status = ResolveClientToken(Instance, TokenHandle, out WinToken Token);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (ObjectTypeListLength != 0)
            {
                Utils.LogError("[-] NtAccessCheckByType: object type lists are not modelled.");
                return NTSTATUS.STATUS_NOT_IMPLEMENTED;
            }

            Status = CaptureDescriptor(Instance, DescriptorPtr, out Descriptor Captured);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Captured.Owner.IsEmpty || Captured.Group.IsEmpty)
                return NTSTATUS.STATUS_INVALID_SECURITY_DESCR;

            Label Integrity = CheckLabel(Captured, Token, Desired, Mapping);
            if (Integrity.DeniesAll)
                return Finish(Helper, GrantedAccessPtr, AccessStatusPtr, 0, NTSTATUS.STATUS_ACCESS_DENIED);

            // SeSecurityPrivilege is never enabled in a token Brovan hands out.
            if ((Desired & AccessSystemSecurity) != 0)
                return Finish(Helper, GrantedAccessPtr, AccessStatusPtr, 0, NTSTATUS.STATUS_PRIVILEGE_NOT_HELD);

            if (PrivilegeSetLength < PrivilegeSetEmptySize)
                return Helper.WriteUInt32(PrivilegeSetLengthPtr, PrivilegeSetEmptySize) ? NTSTATUS.STATUS_BUFFER_TOO_SMALL : NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Helper.WriteUInt64(PrivilegeSetPtr, 0))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            scoped ReadOnlySpan<byte> Self = default;
            if (SelfSidPtr != 0)
            {
                Status = ReadSid(Instance, SelfSidPtr, stackalloc byte[SidLength(MaxSubAuthorities)], out Self);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
            }

            NTSTATUS AccessStatus = Grant(Captured, Token, Self, Desired, Mapping, Integrity, out uint Granted);
            if (AccessStatus == NTSTATUS.STATUS_NOT_IMPLEMENTED)
                return AccessStatus;

            return Finish(Helper, GrantedAccessPtr, AccessStatusPtr, Granted, AccessStatus);
        }

        internal static NTSTATUS CheckHost(ReadOnlySpan<byte> SelfRelative, WinToken Token, ReadOnlySpan<byte> Self, uint Desired,
            in GENERIC_MAPPING Mapping, out uint Granted)
        {
            Granted = 0;
            if (!TryParseSelfRelative(SelfRelative, out Descriptor Captured) || Captured.Owner.IsEmpty || Captured.Group.IsEmpty)
                return NTSTATUS.STATUS_INVALID_SECURITY_DESCR;

            Label Integrity = CheckLabel(Captured, Token, Desired, Mapping);
            if (Integrity.DeniesAll)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            if ((Desired & AccessSystemSecurity) != 0)
                return NTSTATUS.STATUS_PRIVILEGE_NOT_HELD;

            return Grant(Captured, Token, Self, Desired, Mapping, Integrity, out Granted);
        }

        private readonly record struct Label(uint Mask, bool Restricts, bool Denies, bool PackageMayOverride)
        {
            internal bool DeniesAll => Denies && !PackageMayOverride;
        }

        private static Label CheckLabel(in Descriptor Captured, WinToken Token, uint Desired, in GENERIC_MAPPING Mapping)
        {
            uint IntegrityRid = IntegrityRidOf(Token);
            uint Requested = Desired & ~MaximumAllowed;
            bool Maximum = (Desired & MaximumAllowed) != 0;
            uint IntegrityMask = IntegrityAllowedMask(Captured.Sacl, IntegrityRid, Mapping, out uint ObjectRid);
            bool IntegrityDenies = (IntegrityMask & Requested) != Requested;

            // NT lets a package or capability ACE override the label of an object at medium or below.
            bool PackageMayOverrideLabel = Token.IsAppContainer && ObjectRid <= MediumIntegrityRid && (IntegrityDenies || Maximum);
            return new Label(IntegrityMask, IntegrityRid < ObjectRid, IntegrityDenies, PackageMayOverrideLabel);
        }

        private static NTSTATUS Grant(in Descriptor Captured, WinToken Token, scoped ReadOnlySpan<byte> Self, uint Desired,
            in GENERIC_MAPPING Mapping, in Label Integrity, out uint Granted)
        {
            bool Maximum = (Desired & MaximumAllowed) != 0;
            Identity Client = Identity.Of(Token, Captured.Owner);
            NTSTATUS AccessStatus = GrantTo(Captured, ref Client, Self, Desired, Mapping.GenericAll, out Granted, out bool PackageMatched);

            // NT: a restricted token gets a right only when its restricting SIDs are granted it as well, with the owner's
            // rights only for an owner among them.
            if (AccessStatus == NTSTATUS.STATUS_SUCCESS && Token.IsRestricted)
            {
                Identity Restricting = Identity.RestrictingOf(Token, Captured.Owner);
                AccessStatus = GrantTo(Captured, ref Restricting, Self, Desired, Mapping.GenericAll, out uint Second, out bool SecondMatched);
                Granted &= Second;
                PackageMatched &= SecondMatched;
                if (AccessStatus == NTSTATUS.STATUS_SUCCESS && Granted == 0)
                    AccessStatus = NTSTATUS.STATUS_ACCESS_DENIED;
            }

            if (AccessStatus == NTSTATUS.STATUS_SUCCESS)
            {
                bool LabelOverridden = Integrity.PackageMayOverride && PackageMatched;
                if (!Maximum && Integrity.Denies && !LabelOverridden)
                    AccessStatus = NTSTATUS.STATUS_ACCESS_DENIED;
                else if (Maximum && Integrity.Restricts && !LabelOverridden)
                {
                    Granted &= Integrity.Mask;
                    if (Granted == 0)
                        AccessStatus = NTSTATUS.STATUS_ACCESS_DENIED;
                }
            }

            if (AccessStatus != NTSTATUS.STATUS_SUCCESS)
                Granted = 0;
            return AccessStatus;
        }

        // One pass: what the owner has by owning, then the DACL.
        private static NTSTATUS GrantTo(in Descriptor Captured, ref Identity Client, scoped ReadOnlySpan<byte> Self, uint Desired, uint MapAll,
            out uint Granted, out bool PackageMatched)
        {
            Granted = 0;
            PackageMatched = false;
            if ((Desired & (MaximumAllowed | OwnerImpliedRights)) != 0 && Client.IsOwner() && !OwnerRightsAcePresent(Captured.Dacl))
            {
                Granted = (Desired & MaximumAllowed) != 0 ? OwnerImpliedRights : Desired & OwnerImpliedRights;
                Desired &= ~OwnerImpliedRights;
                if (Desired == 0 && !Client.Token.IsAppContainer)
                    return NTSTATUS.STATUS_SUCCESS;
            }

            return EvaluateDacl(Captured, ref Client, Self, Desired, MapAll, ref Granted, out PackageMatched);
        }

        private static NTSTATUS Finish(WinSysHelper Helper, ulong GrantedAccessPtr, ulong AccessStatusPtr, uint Granted, NTSTATUS AccessStatus)
        {
            if (!Helper.WriteUInt32(AccessStatusPtr, (uint)AccessStatus) || !Helper.WriteUInt32(GrantedAccessPtr, Granted))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static bool Touch(WinSysHelper Helper, ulong Address, out uint Value)
        {
            return Helper.TryReadUInt32(Address, out Value) && Helper.WriteUInt32(Address, Value);
        }

        // NT skips the type and level checks for the effective-token pseudo handles (SepReferenceTokenByHandle).
        private static NTSTATUS ResolveClientToken(BinaryEmulator Instance, ulong TokenHandle, out WinToken Token)
        {
            if (HandleManager.IsTokenPseudoHandle(TokenHandle))
                return ResolvePseudoToken(Instance, TokenHandle, out Token);

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(TokenHandle, AccessMask.TokenQuery, out Token);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Token.Type != TokenType.Impersonation)
                return NTSTATUS.STATUS_NO_IMPERSONATION_TOKEN;

            return Token.ImpersonationLevel < SecurityImpersonationLevel.SecurityIdentification ? NTSTATUS.STATUS_BAD_IMPERSONATION_LEVEL : NTSTATUS.STATUS_SUCCESS;
        }

        // The spans point into the shared scratch buffer and stay valid until its next use.
        internal static NTSTATUS CaptureDescriptor(BinaryEmulator Instance, ulong DescriptorPtr, out Descriptor Captured)
        {
            Captured = default;
            WinSysHelper Helper = Instance.WinHelper;

            // NT captures a NULL descriptor as nothing, and the caller then refuses it for its missing owner.
            if (DescriptorPtr == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if ((DescriptorPtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            // NT reads the whole header before it checks alignment and revision (SeCaptureSecurityDescriptor).
            Span<byte> Raw = stackalloc byte[sizeof(ulong) + FieldCount * sizeof(ulong)];
            if (!Instance.ReadMemory(DescriptorPtr, Raw.Slice(0, SelfRelativeHeaderSize)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // Self-relative fields are 4-byte offsets. Absolute fields are pointers and pointer aligned.
            ushort Control = BinaryPrimitives.ReadUInt16LittleEndian(Raw.Slice(OffControl));
            bool SelfRelative = (Control & SeSelfRelative) != 0;
            if (!SelfRelative && (DescriptorPtr & (ulong)(Helper.PointerSize - 1)) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            if (Raw[0] != SecurityDescriptorRevision)
                return NTSTATUS.STATUS_UNKNOWN_REVISION;

            int FieldSize = SelfRelative ? sizeof(uint) : Helper.PointerSize;
            int End = FieldSize * (FieldCount + 1);
            if (End > SelfRelativeHeaderSize && !Instance.ReadMemory(DescriptorPtr + SelfRelativeHeaderSize, Raw.Slice(SelfRelativeHeaderSize, End - SelfRelativeHeaderSize)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Span<byte> Fields = Raw.Slice(FieldSize, FieldSize * FieldCount);

            Span<ulong> Locations = stackalloc ulong[FieldCount];
            for (int Index = 0; Index < FieldCount; Index++)
            {
                ulong Value = WinSysHelper.ReadPointerField(Fields, Index, (uint)FieldSize);
                Locations[Index] = Value == 0 ? 0 : SelfRelative ? DescriptorPtr + Value : Value;
            }

            if ((Control & SeSaclPresent) == 0)
                Locations[SaclField] = 0;
            if ((Control & SeDaclPresent) == 0)
                Locations[DaclField] = 0;

            Span<int> Sizes = stackalloc int[FieldCount];
            int TotalSize = 0;
            for (int Index = 0; Index < FieldCount; Index++)
            {
                if (Locations[Index] == 0)
                    continue;

                NTSTATUS Status = Index <= GroupField ? SidSize(Instance, Locations[Index], out Sizes[Index]) : AclSize(Instance, Locations[Index], out Sizes[Index]);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
                TotalSize += Sizes[Index];
            }

            Span<byte> Storage = Helper.Shared.GetSpan((ulong)TotalSize);
            Span<int> Offsets = stackalloc int[FieldCount];
            int Offset = 0;
            for (int Index = 0; Index < FieldCount; Index++)
            {
                if (Sizes[Index] != 0 && !Instance.ReadMemory(Locations[Index], Storage.Slice(Offset, Sizes[Index])))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                Offsets[Index] = Offset;
                Offset += Sizes[Index];
            }

            ReadOnlySpan<byte> Sacl = Storage.Slice(Offsets[SaclField], Sizes[SaclField]);
            ReadOnlySpan<byte> Dacl = Storage.Slice(Offsets[DaclField], Sizes[DaclField]);
            if (!AclIsValid(Sacl) || !AclIsValid(Dacl))
                return NTSTATUS.STATUS_INVALID_ACL;

            Captured = new Descriptor(Owner: Storage.Slice(Offsets[OwnerField], Sizes[OwnerField]), Group: Storage.Slice(Offsets[GroupField], Sizes[GroupField]),
                Dacl: Dacl, Sacl: Sacl, DaclPresent: (Control & SeDaclPresent) != 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static bool TryParseSelfRelative(ReadOnlySpan<byte> Bytes, out Descriptor Captured)
        {
            Captured = default;
            if (Bytes.Length < SelfRelativeHeaderSize || Bytes[0] != SecurityDescriptorRevision)
                return false;

            ushort Control = BinaryPrimitives.ReadUInt16LittleEndian(Bytes.Slice(OffControl));
            if ((Control & SeSelfRelative) == 0)
                return false;

            if (!TrySliceField(Bytes, OwnerField, out ReadOnlySpan<byte> Owner) || !TrySliceField(Bytes, GroupField, out ReadOnlySpan<byte> Group)
                || !TrySliceField(Bytes, SaclField, out ReadOnlySpan<byte> Sacl) || !TrySliceField(Bytes, DaclField, out ReadOnlySpan<byte> Dacl))
                return false;

            if ((Control & SeSaclPresent) == 0)
                Sacl = default;
            if ((Control & SeDaclPresent) == 0)
                Dacl = default;

            if (!AclIsValid(Sacl) || !AclIsValid(Dacl))
                return false;

            Captured = new Descriptor(Owner, Group, Dacl, Sacl, DaclPresent: (Control & SeDaclPresent) != 0);
            return true;
        }

        private static bool TrySliceField(ReadOnlySpan<byte> Bytes, int Field, out ReadOnlySpan<byte> Part)
        {
            Part = default;
            uint Offset = BinaryPrimitives.ReadUInt32LittleEndian(Bytes.Slice(FieldOffset(Field)));
            if (Offset == 0)
                return true;

            int Size;
            if (Field <= GroupField)
            {
                if (Offset > (uint)(Bytes.Length - 2) || !IsValidSidHeader(Bytes[(int)Offset], Bytes[(int)Offset + 1]))
                    return false;
                Size = SidLength(Bytes[(int)Offset + 1]);
            }
            else
            {
                if (Offset > (uint)(Bytes.Length - AclHeaderSize))
                    return false;
                Size = BinaryPrimitives.ReadUInt16LittleEndian(Bytes.Slice((int)Offset + 2));
                if (Size < AclHeaderSize)
                    return false;
            }

            if (Size > Bytes.Length - (int)Offset)
                return false;

            Part = Bytes.Slice((int)Offset, Size);
            return true;
        }

        internal static void WriteSelfRelativeHeader(Span<byte> Descriptor, ushort Control, int OwnerOffset, int GroupOffset, int DaclOffset, int SaclOffset = 0)
        {
            Span<byte> Header = Descriptor.Slice(0, SelfRelativeHeaderSize);
            Header.Clear();
            Header[0] = SecurityDescriptorRevision;
            BinaryPrimitives.WriteUInt16LittleEndian(Header.Slice(OffControl), (ushort)(Control | SeSelfRelative));
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(FieldOffset(OwnerField)), (uint)OwnerOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(FieldOffset(GroupField)), (uint)GroupOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(FieldOffset(SaclField)), (uint)SaclOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(FieldOffset(DaclField)), (uint)DaclOffset);
        }

        internal readonly record struct AceEntry(byte Type, byte[] Sid, uint Mask, byte Flags = 0)
        {
            internal static AceEntry Allow(byte[] Sid, uint Mask) => new AceEntry(AccessAllowedAce, Sid, Mask);

            internal static AceEntry MandatoryLabel(byte[] Sid, uint Policy) => new AceEntry(SystemMandatoryLabelAce, Sid, Policy);
        }

        internal static byte[] BuildAcl(params ReadOnlySpan<AceEntry> Entries)
        {
            int Size = AclHeaderSize;
            foreach (AceEntry Entry in Entries)
                Size += AceSidOffset + Entry.Sid.Length;

            byte[] Acl = new byte[Size];
            Acl[0] = AclRevision;
            BinaryPrimitives.WriteUInt16LittleEndian(Acl.AsSpan(2, 2), (ushort)Size);
            BinaryPrimitives.WriteUInt16LittleEndian(Acl.AsSpan(4, 2), (ushort)Entries.Length);

            int Offset = AclHeaderSize;
            foreach (AceEntry Entry in Entries)
            {
                Span<byte> Ace = Acl.AsSpan(Offset);
                int AceSize = AceSidOffset + Entry.Sid.Length;
                Ace[0] = Entry.Type;
                Ace[1] = Entry.Flags;
                BinaryPrimitives.WriteUInt16LittleEndian(Ace.Slice(2, 2), (ushort)AceSize);
                BinaryPrimitives.WriteUInt32LittleEndian(Ace.Slice(4, 4), Entry.Mask);
                Entry.Sid.CopyTo(Ace.Slice(AceSidOffset));
                Offset += AceSize;
            }

            return Acl;
        }

        internal static byte[] BuildSelfRelative(ReadOnlySpan<byte> Owner, ReadOnlySpan<byte> Group, ReadOnlySpan<byte> Dacl, ReadOnlySpan<byte> Sacl)
        {
            int OwnerOffset = SelfRelativeHeaderSize;
            int GroupOffset = OwnerOffset + Owner.Length;
            int SaclOffset = GroupOffset + Group.Length;
            int DaclOffset = SaclOffset + Sacl.Length;

            byte[] Buffer = new byte[DaclOffset + Dacl.Length];
            Span<byte> Span = Buffer;
            ushort Control = (ushort)((Dacl.IsEmpty ? 0 : SeDaclPresent) | (Sacl.IsEmpty ? 0 : SeSaclPresent));
            WriteSelfRelativeHeader(Span, Control, Owner.IsEmpty ? 0 : OwnerOffset, Group.IsEmpty ? 0 : GroupOffset,
                Dacl.IsEmpty ? 0 : DaclOffset, Sacl.IsEmpty ? 0 : SaclOffset);
            Owner.CopyTo(Span.Slice(OwnerOffset));
            Group.CopyTo(Span.Slice(GroupOffset));
            Sacl.CopyTo(Span.Slice(SaclOffset));
            Dacl.CopyTo(Span.Slice(DaclOffset));
            return Buffer;
        }

        internal static byte[] BuildSingleAllowDescriptor(ReadOnlySpan<byte> Owner, ReadOnlySpan<byte> Group, ReadOnlySpan<byte> Allowed, uint Mask)
        {
            return BuildSelfRelative(Owner, Group, BuildAcl(AceEntry.Allow(Allowed.ToArray(), Mask)), ReadOnlySpan<byte>.Empty);
        }

        // The checks follow IsValidCOMSecurityDescriptor in rpcss, and 0 means rpcss refuses the descriptor.
        internal static int ComDescriptorLength(ReadOnlySpan<byte> SelfRelative)
        {
            const byte OtherComRights = 0x7E;

            if (!TryParseSelfRelative(SelfRelative, out Descriptor Captured) || Captured.Owner.IsEmpty || Captured.Group.IsEmpty
                || !HasOnlyValidKnownAces(Captured.Dacl) || !HasOnlyValidKnownAces(Captured.Sacl))
                return 0;

            ReadOnlySpan<byte> Dacl = Captured.Dacl;
            int Count = Dacl.IsEmpty ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(Dacl.Slice(4));
            int Offset = AclHeaderSize;
            int WithOther = 0;
            for (int Index = 0; Index < Count; Index++)
            {
                byte Rights = Dacl[Offset + AceHeaderSize];
                if ((Rights & RPC.Ports.RpcssPortHandler.ComRightsExecute) == 0)
                    return 0;

                WithOther += (Rights & OtherComRights) != 0 ? 1 : 0;
                Offset += BinaryPrimitives.ReadUInt16LittleEndian(Dacl.Slice(Offset + 2));
            }

            if (WithOther != 0 && WithOther != Count)
                return 0;

            // NT RtlLengthSecurityDescriptor rounds each ACL size up to a multiple of four.
            int Length = SelfRelativeHeaderSize + Captured.Owner.Length + Captured.Group.Length + ((Dacl.Length + 3) & ~3)
                + ((Captured.Sacl.Length + 3) & ~3);
            return Length <= SelfRelative.Length ? Length : 0;
        }

        // RtlValidAcl checks ACE types 0-3, 9, 10, 13, 14, 17, 19, 20 and 23 as a header, a mask and one SID.
        // Other types have their own layouts and are refused here.
        private static bool HasOnlyValidKnownAces(ReadOnlySpan<byte> Acl)
        {
            const uint KnownAceTypes = 0x009A660F;
            const int MinimumKnownAceSize = 0x10;

            int Count = Acl.IsEmpty ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(Acl.Slice(4));
            int Offset = AclHeaderSize;
            for (int Index = 0; Index < Count; Index++)
            {
                byte Type = Acl[Offset];
                int AceSize = BinaryPrimitives.ReadUInt16LittleEndian(Acl.Slice(Offset + 2));
                if (Type > 31 || (KnownAceTypes & (1u << Type)) == 0 || AceSize < MinimumKnownAceSize
                    || !IsValidSidHeader(Acl[Offset + AceSidOffset], Acl[Offset + AceSidOffset + 1])
                    || AceSize < AceSidOffset + SidLength(Acl[Offset + AceSidOffset + 1]))
                    return false;

                Offset += AceSize;
            }

            return true;
        }

        // NT maps generic rights and drops rights the type does not define (RtlpApplyAclToObject).
        internal static bool MapGenericRights(Span<byte> SelfRelative, in GENERIC_MAPPING Mapping)
        {
            if (!TryParseSelfRelative(SelfRelative, out _))
                return false;

            MapAclRights(SelfRelative, DaclField, Mapping);
            MapAclRights(SelfRelative, SaclField, Mapping);
            return true;
        }

        private static void MapAclRights(Span<byte> SelfRelative, int Field, in GENERIC_MAPPING Mapping)
        {
            uint Offset = BinaryPrimitives.ReadUInt32LittleEndian(SelfRelative.Slice(FieldOffset(Field)));
            ushort Control = BinaryPrimitives.ReadUInt16LittleEndian(SelfRelative.Slice(OffControl));
            ushort Present = Field == DaclField ? SeDaclPresent : SeSaclPresent;
            if (Offset == 0 || (Control & Present) == 0)
                return;

            Span<byte> Acl = SelfRelative.Slice((int)Offset);
            MapAclRights(Acl.Slice(0, BinaryPrimitives.ReadUInt16LittleEndian(Acl.Slice(2))), Mapping);
        }

        internal static void MapAclRights(Span<byte> Acl, in GENERIC_MAPPING Mapping)
        {
            int AceCount = BinaryPrimitives.ReadUInt16LittleEndian(Acl.Slice(4));
            int Position = AclHeaderSize;
            for (int Index = 0; Index < AceCount; Index++)
            {
                Span<byte> Ace = Acl.Slice(Position);
                byte Type = Ace[0];
                int AceSize = BinaryPrimitives.ReadUInt16LittleEndian(Ace.Slice(2));
                Position += AceSize;
                if (AceSize < AceSidOffset || (Ace[1] & InheritOnlyAce) != 0
                    || Type is not (<= AccessDeniedCallbackAce or SystemAuditCallbackAce or SystemAlarmCallbackAce))
                    continue;

                uint Mapped = ApplyGenericMapping(BinaryPrimitives.ReadUInt32LittleEndian(Ace.Slice(4)), Mapping) & ~GenericBits;
                bool AuditOrAlarm = Type is SystemAuditAce or SystemAlarmAce or SystemAuditObjectAce or SystemAlarmObjectAce
                    or SystemAuditCallbackAce or SystemAlarmCallbackAce;
                BinaryPrimitives.WriteUInt32LittleEndian(Ace.Slice(4), Mapped & (AuditOrAlarm ? Mapping.GenericAll | AccessSystemSecurity : Mapping.GenericAll));
            }
        }

        private static int FieldOffset(int Field) => sizeof(uint) * (1 + Field);

        private static NTSTATUS SidSize(BinaryEmulator Instance, ulong SidPtr, out int Size)
        {
            Size = 0;
            Span<byte> Head = stackalloc byte[2];
            if (!Instance.ReadMemory(SidPtr, Head))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            if (!IsValidSidHeader(Head[0], Head[1]))
                return NTSTATUS.STATUS_INVALID_SID;
            Size = SidLength(Head[1]);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS ReadSid(BinaryEmulator Instance, ulong SidPtr, Span<byte> Buffer, out ReadOnlySpan<byte> Sid)
        {
            Sid = default;
            NTSTATUS Status = SidSize(Instance, SidPtr, out int Size);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Sid = Buffer.Slice(0, Size);
            return Instance.ReadMemory(SidPtr, Buffer.Slice(0, Size)) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        internal static NTSTATUS AclSize(BinaryEmulator Instance, ulong AclPtr, out int Size)
        {
            Size = 0;
            Span<byte> Head = stackalloc byte[AclHeaderSize];
            if (!Instance.ReadMemory(AclPtr, Head))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            Size = BinaryPrimitives.ReadUInt16LittleEndian(Head.Slice(2));
            return Size < AclHeaderSize ? NTSTATUS.STATUS_INVALID_ACL : NTSTATUS.STATUS_SUCCESS;
        }

        internal static bool AclIsValid(ReadOnlySpan<byte> Acl)
        {
            if (Acl.IsEmpty)
                return true;
            if (Acl[0] < AclRevision || Acl[0] > AclRevisionDs)
                return false;

            int AceCount = BinaryPrimitives.ReadUInt16LittleEndian(Acl.Slice(4));
            int Offset = AclHeaderSize;
            for (int Index = 0; Index < AceCount; Index++)
            {
                if (Offset + AceHeaderSize > Acl.Length)
                    return false;
                int AceSize = BinaryPrimitives.ReadUInt16LittleEndian(Acl.Slice(Offset + 2));
                if (AceSize < AceHeaderSize || (AceSize & 3) != 0 || Offset + AceSize > Acl.Length)
                    return false;
                Offset += AceSize;
            }

            return true;
        }

        // A lower token never gets a write right, whatever the label policy says (SepMandatoryIntegrityCheck).
        private static uint IntegrityAllowedMask(ReadOnlySpan<byte> Sacl, uint TokenRid, in GENERIC_MAPPING Mapping, out uint ObjectRid)
        {
            ObjectRid = MediumIntegrityRid;
            uint Policy = MandatoryNoWriteUp;
            foreach (Ace Entry in new AceWalker(Sacl))
            {
                if (Entry.Type != SystemMandatoryLabelAce)
                    continue;
                if ((Entry.Flags & InheritOnlyAce) != 0)
                    break;

                ReadOnlySpan<byte> Label = Entry.Sid;
                ObjectRid = Label[1] != 0 ? SubAuthority(Label, Label[1] - 1) : 0;
                Policy = Entry.Mask;
                break;
            }

            uint ReadOnly = Mapping.GenericRead | ReadControl;
            uint ExecuteOnly = (Mapping.GenericExecute & ~Mapping.GenericRead) | Synchronize;
            if (TokenRid >= ObjectRid)
                return ReadOnly | ExecuteOnly | Mapping.GenericAll | AccessSystemSecurity | StandardRightsAll | SpecificRightsAll;

            uint Allowed = 0;
            if ((Policy & MandatoryNoReadUp) == 0)
                Allowed |= ReadOnly;
            if ((Policy & MandatoryNoExecuteUp) == 0)
                Allowed |= ExecuteOnly;
            return Allowed;
        }

        private static bool OwnerRightsAcePresent(ReadOnlySpan<byte> Dacl)
        {
            foreach (Ace Entry in new AceWalker(Dacl))
            {
                if ((Entry.Flags & InheritOnlyAce) == 0 && Entry.Sid.SequenceEqual(OwnerRightsSid))
                    return true;
            }

            return false;
        }

        // NT needs the package and capability ACEs to cover an AppContainer's access as well (SepAccessCheck).
        private static NTSTATUS EvaluateDacl(in Descriptor Captured, ref Identity Client, scoped ReadOnlySpan<byte> Self, uint Desired, uint MapAll, ref uint Granted, out bool PackageMatched)
        {
            bool Maximum = (Desired & MaximumAllowed) != 0;
            bool AppContainer = Client.Token.IsAppContainer;
            PackageMatched = false;

            if (Captured.Dacl.IsEmpty)
            {
                if (AppContainer)
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                Granted = Maximum ? MapAll | ((Granted | Desired) & ~MaximumAllowed) : Granted | Desired;
                return Granted == 0 ? NTSTATUS.STATUS_ACCESS_DENIED : NTSTATUS.STATUS_SUCCESS;
            }

            uint Requested = Desired & ~MaximumAllowed;
            uint PackageWanted = AppContainer ? (Maximum ? uint.MaxValue : Requested | Granted) : 0;
            uint Allowed = 0;
            uint Denied = 0;
            uint Remaining = Requested;
            uint PackageGranted = 0;
            foreach (Ace Entry in new AceWalker(Captured.Dacl))
            {
                if (!Maximum && Remaining == 0 && (PackageWanted & ~PackageGranted) == 0)
                    break;
                if ((Entry.Flags & InheritOnlyAce) != 0 || !Entry.AppliesToObject)
                    continue;

                // Conditions are not evaluated, so one that applies fails the check (SepNormalAccessCheck), unless every
                // right it could grant or deny is already decided.
                if (Entry.Type is AccessAllowedCallbackAce or AccessDeniedCallbackAce or AccessAllowedCallbackObjectAce or AccessDeniedCallbackObjectAce)
                {
                    if (!Entry.HasCondition)
                        continue;

                    bool Allowing = Entry.Type is AccessAllowedCallbackAce or AccessAllowedCallbackObjectAce;
                    bool Package = Allowing && PackageWanted != 0 && IsPackageOrCapabilitySid(Entry.Sid);
                    bool Applies = Package ? PackageMatches(Entry.Sid, Client.Token) : Matches(Entry.Sid, ref Client, Self, Allowing ? AllowGroups : DenyGroups);
                    uint Undecided = Package ? Entry.Mask & PackageWanted & ~PackageGranted : Entry.Mask & (Maximum ? ~(Allowed | Denied) : Remaining);
                    if (Applies && Undecided != 0)
                    {
                        Utils.LogError("[-] NtAccessCheck: a callback ACE with a condition applies to the client; conditions are not evaluated.");
                        return NTSTATUS.STATUS_NOT_IMPLEMENTED;
                    }

                    continue;
                }

                if (Entry.Allows)
                {
                    if (PackageWanted != 0 && IsPackageOrCapabilitySid(Entry.Sid))
                    {
                        if (PackageMatches(Entry.Sid, Client.Token))
                        {
                            PackageGranted |= Entry.Mask & PackageWanted;
                            PackageMatched = true;
                        }

                        continue;
                    }

                    if (Matches(Entry.Sid, ref Client, Self, AllowGroups))
                    {
                        Allowed |= Entry.Mask & ~Denied;
                        Remaining &= ~Entry.Mask;
                    }
                }
                else if (Entry.Denies && Matches(Entry.Sid, ref Client, Self, DenyGroups))
                {
                    if (!Maximum && (Entry.Mask & Remaining) != 0)
                        return NTSTATUS.STATUS_ACCESS_DENIED;
                    Denied |= Entry.Mask & ~Allowed;
                }
            }

            if (Maximum)
            {
                if (AppContainer)
                {
                    Allowed &= PackageGranted;
                    Granted &= PackageGranted;
                }

                if ((Requested & ~Allowed) != 0)
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                Granted |= Allowed;
                return Granted == 0 ? NTSTATUS.STATUS_ACCESS_DENIED : NTSTATUS.STATUS_SUCCESS;
            }

            if (Remaining != 0 || (PackageWanted & ~PackageGranted) != 0)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Granted |= Requested;
            return Granted == 0 ? NTSTATUS.STATUS_ACCESS_DENIED : NTSTATUS.STATUS_SUCCESS;
        }

        private static bool IsPackageOrCapabilitySid(ReadOnlySpan<byte> Sid)
        {
            return FirstSubAuthority(Sid, AppPackageAuthority) is AppPackageBaseRid or AppCapabilityBaseRid;
        }

        // NT matches both package groups for an AppContainer that is not less privileged (SepMatchPackage).
        private static bool PackageMatches(ReadOnlySpan<byte> AceSid, WinToken Token)
        {
            return AceSid.SequenceEqual(AllApplicationPackagesSid) || AceSid.SequenceEqual(AllRestrictedApplicationPackagesSid)
                || AceSid.SequenceEqual(Token.AppContainerSid.AsSpan()) || Token.HasCapability(AceSid);
        }

        private static bool Matches(scoped ReadOnlySpan<byte> AceSid, ref Identity Client, scoped ReadOnlySpan<byte> Self, uint GroupAttributes)
        {
            if (!Self.IsEmpty && AceSid.SequenceEqual(PrincipalSelfSid))
                AceSid = Self;

            if (AceSid.SequenceEqual(OwnerRightsSid))
                return Client.IsOwner();

            return Client.Contains(AceSid, GroupAttributes);
        }

        private readonly ref struct Ace
        {
            internal readonly byte Type;
            internal readonly byte Flags;
            internal readonly uint Mask;
            internal readonly ReadOnlySpan<byte> Sid;
            internal readonly bool AppliesToObject;
            internal readonly bool HasCondition;

            internal Ace(byte Type, byte Flags, uint Mask, ReadOnlySpan<byte> Sid, bool AppliesToObject, bool HasCondition)
            {
                this.Type = Type;
                this.Flags = Flags;
                this.Mask = Mask;
                this.Sid = Sid;
                this.AppliesToObject = AppliesToObject;
                this.HasCondition = HasCondition;
            }

            internal bool Allows => Type is AccessAllowedAce or AccessAllowedObjectAce;
            internal bool Denies => Type is AccessDeniedAce or AccessDeniedObjectAce;
        }

        // The ACL must have passed AclIsValid. With no type list, NT skips object ACEs that name an object type.
        private ref struct AceWalker
        {
            private readonly ReadOnlySpan<byte> Acl;
            private int Offset;
            private int Left;
            private Ace CurrentAce;

            internal AceWalker(ReadOnlySpan<byte> Acl)
            {
                this.Acl = Acl;
                Offset = AclHeaderSize;
                Left = Acl.IsEmpty ? 0 : BinaryPrimitives.ReadUInt16LittleEndian(Acl.Slice(4));
            }

            public AceWalker GetEnumerator() => this;

            public Ace Current => CurrentAce;

            public bool MoveNext()
            {
                while (Left > 0)
                {
                    Left--;
                    ReadOnlySpan<byte> Entry = Acl.Slice(Offset, BinaryPrimitives.ReadUInt16LittleEndian(Acl.Slice(Offset + 2)));
                    Offset += Entry.Length;
                    if (Entry.Length < AceSidOffset)
                        continue;

                    byte Type = Entry[0];
                    int SidOffset = AceSidOffset;
                    bool Applies = true;
                    if (Type is AccessAllowedObjectAce or AccessDeniedObjectAce or AccessAllowedCallbackObjectAce or AccessDeniedCallbackObjectAce)
                    {
                        if (Entry.Length < AceSidOffset + ObjectAceFlagsSize)
                            continue;
                        uint ObjectFlags = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(AceSidOffset));
                        SidOffset = AceSidOffset + ObjectAceFlagsSize + ((ObjectFlags & AceObjectTypePresent) != 0 ? ObjectTypeSize : 0)
                            + ((ObjectFlags & AceInheritedObjectTypePresent) != 0 ? ObjectTypeSize : 0);
                        Applies = (ObjectFlags & AceObjectTypePresent) == 0;
                    }
                    else if (Type is not (AccessAllowedAce or AccessDeniedAce or SystemMandatoryLabelAce or AccessAllowedCallbackAce or AccessDeniedCallbackAce))
                        continue;

                    if (SidOffset + SidLength(0) > Entry.Length)
                        continue;
                    int Length = SidLength(Entry[SidOffset + 1]);
                    if (SidOffset + Length > Entry.Length)
                        continue;

                    CurrentAce = new Ace(Type, Entry[1], BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(AceHeaderSize)), Entry.Slice(SidOffset, Length), Applies,
                        HasCondition: Entry.Length > SidOffset + Length);
                    return true;
                }

                return false;
            }
        }
    }
}
