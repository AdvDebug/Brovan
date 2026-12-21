using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Runtime.CompilerServices;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal readonly record struct TokenGroup(byte[] Sid, uint Attributes);

    // SECURITY_QUALITY_OF_SERVICE has one layout on x86 and x64.
    internal readonly record struct SecurityQos(SecurityImpersonationLevel Level, bool DynamicTracking, bool EffectiveOnly)
    {
        internal const int Size = 12;
        private const int OffLevel = 4;
        private const int OffTracking = 8;
        private const int OffEffectiveOnly = 9;
        private const byte DynamicTrackingMode = 1;

        // NT checks the tracking mode before the level (SeCaptureSecurityQos, SepCreateClientSecurityEx).
        internal static NTSTATUS Read(ReadOnlySpan<byte> Raw, out SecurityQos Qos)
        {
            Qos = default;
            if (Raw[OffTracking] > DynamicTrackingMode)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Level = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(OffLevel));
            if (Level > (uint)SecurityImpersonationLevel.SecurityDelegation)
                return NTSTATUS.STATUS_BAD_IMPERSONATION_LEVEL;

            Qos = new SecurityQos((SecurityImpersonationLevel)Level, Raw[OffTracking] == DynamicTrackingMode, Raw[OffEffectiveOnly] != 0);
            return NTSTATUS.STATUS_SUCCESS;
        }
    }

    // NT: the logon that services.exe asks lsass for, for a service with a service SID (ScLogonService). lsass keeps the
    // SYSTEM logon id and copies the SYSTEM token, so only the groups and the owner differ.
    internal sealed class ServiceLogon
    {
        internal readonly byte[] ServiceSid;
        internal readonly byte[] LogonSid;
        internal readonly TokenGroup[] Groups;

        internal ServiceLogon(byte[] ServiceSid, byte[] LogonSid)
        {
            this.ServiceSid = ServiceSid;
            this.LogonSid = LogonSid;
            Groups = NtQueryInformationToken.ServiceLogonGroups(ServiceSid, LogonSid);
        }

        // NT: S-1-5-80 and the SHA-1 of the upper-case service name, as five little-endian sub-authorities.
        internal static ServiceLogon For(string ServiceName)
        {
            Span<byte> Digest = stackalloc byte[20];
            System.Security.Cryptography.SHA1.HashData(System.Text.Encoding.Unicode.GetBytes(ServiceName.ToUpperInvariant()), Digest);
            Span<uint> Rids = stackalloc uint[6];
            Rids[0] = 80;
            for (int Index = 0; Index < 5; Index++)
                Rids[Index + 1] = BinaryPrimitives.ReadUInt32LittleEndian(Digest.Slice(Index * 4));

            ulong Logon = NtAllocateLocallyUniqueId.Allocate();
            return new ServiceLogon(NtQueryInformationToken.BuildSid(5, Rids), NtQueryInformationToken.BuildSid(5, 5, (uint)(Logon >> 32), (uint)Logon));
        }
    }

    internal sealed class NtQueryInformationToken : IWinSyscall
    {
        internal const uint SeGroupEnabled = 0x4;
        private const uint SeGroupOwner = 0x8;
        internal const uint SeGroupUseForDenyOnly = 0x10;
        private const uint SeGroupStandard = 0x7;
        private const uint SeGroupIntegrity = 0x60;
        private const uint SeGroupLogonId = 0xC0000000;

        internal const uint UntrustedIntegrityRid = 0;
        internal const uint LowIntegrityRid = 0x1000;
        internal const uint MediumIntegrityRid = 0x2000;
        internal const uint HighIntegrityRid = 0x3000;
        internal const uint SystemIntegrityRid = 0x4000;

        internal const byte SidRevision = 1;
        // An array of this size or more lands on the large object heap, so it comes from the pool.
        private const uint LargeObjectThreshold = 85000;

        internal const int MaxSubAuthorities = 15;
        internal const int MaxSidLength = 8 + 4 * MaxSubAuthorities;
        internal const byte AppPackageAuthority = 15;
        internal const byte LabelAuthority = 16;
        internal const uint AppPackageBaseRid = 2;
        internal const uint AppCapabilityBaseRid = 3;

        internal const uint DomainUsersRid = 513;
        internal const uint InteractiveUserRid = 1001;

        // The SID arrays below are shared, so callers copy them and never change them.
        internal static readonly byte[] AccountDomainSid = BuildSid(5, 21, 1000, 1000, 1000);
        internal static readonly byte[] InteractiveUserSid = AccountSid(InteractiveUserRid);
        internal static readonly byte[] DomainUsersSid = AccountSid(DomainUsersRid);
        internal static readonly string InteractiveUserSidText = FormatSid(InteractiveUserSid);

        internal static readonly byte[] EveryoneSid = BuildSid(1, 0);
        internal static readonly byte[] LocalSid = BuildSid(2, 0);
        internal static readonly byte[] ConsoleLogonSid = BuildSid(2, 1);
        internal static readonly byte[] OwnerRightsSid = BuildSid(3, 4);
        internal static readonly byte[] NetworkSid = BuildSid(5, 2);
        internal static readonly byte[] InteractiveSid = BuildSid(5, 4);
        internal static readonly byte[] AnonymousLogonSid = BuildSid(5, 7);
        internal static readonly byte[] PrincipalSelfSid = BuildSid(5, 10);
        internal static readonly byte[] AuthenticatedUsersSid = BuildSid(5, 11);
        internal static readonly byte[] RestrictedCodeSid = BuildSid(5, 12);
        internal static readonly byte[] ThisOrganizationSid = BuildSid(5, 15);
        internal static readonly byte[] LocalSystemSid = BuildSid(5, 18);
        internal static readonly byte[] LocalAccountSid = BuildSid(5, 113);
        internal static readonly byte[] LocalAccountAndAdministratorSid = BuildSid(5, 114);
        internal static readonly byte[] InteractiveLogonSid = BuildSid(5, 5, 0, (uint)WinToken.InteractiveLogonId);
        internal static readonly byte[] AdministratorsSid = BuildSid(5, 32, 544);
        internal static readonly byte[] UsersSid = BuildSid(5, 32, 545);
        internal static readonly byte[] NtlmAuthenticationSid = BuildSid(5, 64, 10);
        internal static readonly byte[] AllApplicationPackagesSid = BuildSid(15, 2, 1);
        internal static readonly byte[] AllRestrictedApplicationPackagesSid = BuildSid(15, 2, 2);
        private static readonly byte[][] LabelSids =
        {
            BuildSid(LabelAuthority, UntrustedIntegrityRid), BuildSid(LabelAuthority, LowIntegrityRid), BuildSid(LabelAuthority, MediumIntegrityRid),
            BuildSid(LabelAuthority, HighIntegrityRid), BuildSid(LabelAuthority, SystemIntegrityRid),
        };

        // A native token lists its groups in this order, with the integrity label last.
        private static readonly TokenGroup[] UserGroups =
        {
            new TokenGroup(DomainUsersSid, SeGroupStandard),
            new TokenGroup(EveryoneSid, SeGroupStandard),
            new TokenGroup(UsersSid, SeGroupStandard),
            new TokenGroup(InteractiveSid, SeGroupStandard),
            new TokenGroup(ConsoleLogonSid, SeGroupStandard),
            new TokenGroup(AuthenticatedUsersSid, SeGroupStandard),
            new TokenGroup(ThisOrganizationSid, SeGroupStandard),
            new TokenGroup(LocalAccountSid, SeGroupStandard),
            new TokenGroup(InteractiveLogonSid, SeGroupLogonId | SeGroupStandard),
            new TokenGroup(LocalSid, SeGroupStandard),
            new TokenGroup(NtlmAuthenticationSid, SeGroupStandard),
        };

        // NT keeps the administrator groups in the limited token, for deny only.
        private static readonly TokenGroup[] InteractiveGroups =
        [
            .. UserGroups.AsSpan(0, 2),
            new TokenGroup(LocalAccountAndAdministratorSid, SeGroupUseForDenyOnly),
            new TokenGroup(AdministratorsSid, SeGroupUseForDenyOnly),
            .. UserGroups.AsSpan(2),
        ];

        private static readonly TokenGroup[] ElevatedInteractiveGroups =
        [
            .. UserGroups.AsSpan(0, 2),
            new TokenGroup(LocalAccountAndAdministratorSid, SeGroupStandard),
            new TokenGroup(AdministratorsSid, SeGroupStandard | SeGroupOwner),
            .. UserGroups.AsSpan(2),
        ];

        internal static readonly byte[] ServiceLogonSid = BuildSid(5, 6);

        // NT gives the SYSTEM token's Administrators group without the mandatory bit (SeMakeSystemToken).
        private static readonly TokenGroup[] ServiceGroups =
        {
            new TokenGroup(AdministratorsSid, SeGroupEnabledOwner),
            new TokenGroup(EveryoneSid, SeGroupStandard),
            new TokenGroup(AuthenticatedUsersSid, SeGroupStandard),
        };

        private const uint SeGroupEnabledOwner = 0xE;

        // In the order the native service logon lists them, with the integrity label first.
        internal static TokenGroup[] ServiceLogonGroups(byte[] ServiceSid, byte[] LogonSid) =>
        [
            new TokenGroup(LabelSidOf(SystemIntegrityRid), SeGroupIntegrity),
            new TokenGroup(EveryoneSid, SeGroupStandard),
            new TokenGroup(UsersSid, SeGroupStandard),
            new TokenGroup(ServiceLogonSid, SeGroupStandard),
            new TokenGroup(ConsoleLogonSid, SeGroupStandard),
            new TokenGroup(AuthenticatedUsersSid, SeGroupStandard),
            new TokenGroup(ThisOrganizationSid, SeGroupStandard),
            new TokenGroup(ServiceSid, SeGroupEnabledOwner),
            new TokenGroup(LogonSid, SeGroupLogonId | SeGroupStandard | SeGroupOwner),
            new TokenGroup(LocalSid, SeGroupStandard),
            new TokenGroup(AdministratorsSid, SeGroupEnabledOwner),
        ];

        private static readonly TokenGroup[] AnonymousGroups =
        {
            new TokenGroup(EveryoneSid, SeGroupStandard),
            new TokenGroup(NetworkSid, SeGroupStandard),
        };

        private enum LogonKind
        {
            Anonymous,
            Service,
            Elevated,
            Interactive,
        }

        private static readonly TokenGroup[][] GroupSets = BuildGroupSets();

        public NTSTATUS Handle(BinaryEmulator Instance)
        {
            bool Is64 = Instance._binary.Architecture == BinaryArchitecture.x64;

            ulong TokenHandle;
            uint TokenInformationClass;
            ulong TokenInformation;
            uint TokenInformationLength;
            ulong ReturnLengthPtr;

            if (Is64)
            {
                TokenHandle = Instance.WinHelper.GetArg(0);
                TokenInformationClass = (uint)Instance.WinHelper.GetArg(1);
                TokenInformation = Instance.WinHelper.GetArg(2);
                TokenInformationLength = (uint)Instance.WinHelper.GetArg(3);
                ReturnLengthPtr = Instance.WinHelper.GetArg(4);
            }
            else
            {
                TokenHandle = (uint)Instance.WinHelper.GetArg(0);
                TokenInformationClass = (uint)Instance.WinHelper.GetArg(1);
                TokenInformation = (uint)Instance.WinHelper.GetArg(2);
                TokenInformationLength = (uint)Instance.WinHelper.GetArg(3);
                ReturnLengthPtr = (uint)Instance.WinHelper.GetArg(4);
            }

            // NT: WOW64 refuses this class for an x86 caller before the kernel sees the call (build 26300).
            if (!Is64 && (TOKEN_INFORMATION_CLASS)TokenInformationClass == TOKEN_INFORMATION_CLASS.TokenIsRestricted)
                return NTSTATUS.STATUS_INVALID_INFO_CLASS;

            if (ReturnLengthPtr != 0 && !Instance.IsRegionMapped(ReturnLengthPtr, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (TokenInformation != 0 && TokenInformationLength != 0)
            {
                if (!Instance.IsRegionMapped(TokenInformation, TokenInformationLength))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            AccessMask Access = (TOKEN_INFORMATION_CLASS)TokenInformationClass == TOKEN_INFORMATION_CLASS.TokenSource ? AccessMask.TokenQuerySource : AccessMask.TokenQuery;
            NTSTATUS ResolveStatus = ResolveToken(Instance, TokenHandle, Access, out WinToken Token);
            if (ResolveStatus != NTSTATUS.STATUS_SUCCESS)
                return ResolveStatus;

            void WriteReturnLength(uint Length)
            {
                if (ReturnLengthPtr != 0)
                    Instance._emulator.WriteMemory(ReturnLengthPtr, Length);
            }

            uint PointerSize = (uint)Instance.WinHelper.PointerSize;

            uint AlignPointer(uint Value)
            {
                uint Mask = PointerSize - 1;
                return (Value + Mask) & ~Mask;
            }

            void WritePointer(Span<byte> Buffer, int Offset, ulong Value)
            {
                if (Is64)
                    BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(Offset, 8), Value);
                else
                    BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(Offset, 4), (uint)Value);
            }

            NTSTATUS WriteUInt32Info(uint Value)
            {
                const uint RequiredSize = 4;
                WriteReturnLength(RequiredSize);

                if (TokenInformationLength < RequiredSize)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                if (!Instance._emulator.WriteMemory(TokenInformation, Value))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                return NTSTATUS.STATUS_SUCCESS;
            }

            NTSTATUS WriteByteInfo(byte Value)
            {
                const uint RequiredSize = 1;
                WriteReturnLength(RequiredSize);

                if (TokenInformationLength < RequiredSize)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                return Instance._emulator.WriteMemoryByte(TokenInformation, Value, 1) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            NTSTATUS WriteEmptyCountedInfo() => WriteUInt32Info(0);

            NTSTATUS WritePointerOnlyInfo(ulong Value = 0)
            {
                uint RequiredSize = PointerSize;
                WriteReturnLength(RequiredSize);

                if (TokenInformationLength < RequiredSize)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                Buffer.Clear();
                WritePointer(Buffer, 0, Value);

                if (!Instance.WriteMemory(TokenInformation, Buffer))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                return NTSTATUS.STATUS_SUCCESS;
            }

            NTSTATUS WritePointedInfo(ReadOnlySpan<byte> Data)
            {
                uint DataOffset = AlignPointer(PointerSize);
                uint RequiredSize = DataOffset + (uint)Data.Length;
                WriteReturnLength(RequiredSize);

                if (TokenInformationLength < RequiredSize)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                Buffer.Clear();
                WritePointer(Buffer, 0, TokenInformation + DataOffset);
                Data.CopyTo(Buffer.Slice((int)DataOffset, Data.Length));

                if (!Instance.WriteMemory(TokenInformation, Buffer))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                return NTSTATUS.STATUS_SUCCESS;
            }

            // SID_AND_ATTRIBUTES keeps the SID on an 8 byte boundary on both architectures.
            NTSTATUS WriteSidAndAttributesInfo(ReadOnlySpan<byte> Sid, uint Attributes)
            {
                uint SidOffset = (PointerSize + 4 + 7u) & ~7u;
                uint RequiredSize = SidOffset + (uint)Sid.Length;
                WriteReturnLength(RequiredSize);

                if (TokenInformationLength < RequiredSize)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                Buffer.Clear();
                WritePointer(Buffer, 0, TokenInformation + SidOffset);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice((int)PointerSize, 4), Attributes);
                Sid.CopyTo(Buffer.Slice((int)SidOffset, Sid.Length));

                if (!Instance.WriteMemory(TokenInformation, Buffer))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                return NTSTATUS.STATUS_SUCCESS;
            }

            NTSTATUS WriteSecurityAttributesInfo(ReadOnlySpan<WinTokenSecurityAttribute> Attributes)
            {
                uint RequiredSize = NtQuerySecurityAttributesToken.GetAttributesInformationSize(Attributes, Is64);
                WriteReturnLength(RequiredSize);

                if (TokenInformationLength < RequiredSize)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                NtQuerySecurityAttributesToken.WriteAttributesInformation(Buffer.Slice(0, (int)RequiredSize), TokenInformation, Attributes, Is64);

                if (!Instance.WriteMemory(TokenInformation, Buffer.Slice(0, (int)RequiredSize)))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                return NTSTATUS.STATUS_SUCCESS;
            }

            NTSTATUS WriteSidGroupsInfo(ReadOnlySpan<TokenGroup> Groups, ImmutableArray<ImmutableArray<byte>> Sids, uint SidAttributes)
            {
                int Count = Sids.IsDefault ? Groups.Length : Sids.Length;
                uint EntrySize = PointerSize * 2;
                uint ArrayOffset = PointerSize;
                uint SidOffset = ArrayOffset + EntrySize * (uint)Count;
                uint RequiredSize = SidOffset;
                for (int Index = 0; Index < Count; Index++)
                    RequiredSize += (uint)(Sids.IsDefault ? Groups[Index].Sid.Length : Sids[Index].Length);

                WriteReturnLength(RequiredSize);
                if (TokenInformationLength < RequiredSize)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                // The restricting SIDs of a token can need more than the shared buffer should grow to.
                byte[] Rented = RequiredSize >= LargeObjectThreshold ? ArrayPool<byte>.Shared.Rent((int)RequiredSize) : null;
                try
                {
                    Span<byte> Buffer = Rented != null ? Rented.AsSpan(0, (int)RequiredSize) : Instance.WinHelper.Shared.GetSpan(RequiredSize);
                    Buffer.Slice(0, (int)SidOffset).Clear();
                    BinaryPrimitives.WriteUInt32LittleEndian(Buffer, (uint)Count);

                    for (int Index = 0; Index < Count; Index++)
                    {
                        int Entry = (int)(ArrayOffset + EntrySize * (uint)Index);
                        ReadOnlySpan<byte> Sid = Sids.IsDefault ? Groups[Index].Sid : Sids[Index].AsSpan();
                        WritePointer(Buffer, Entry, TokenInformation + SidOffset);
                        BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(Entry + (int)PointerSize, 4), Sids.IsDefault ? Groups[Index].Attributes : SidAttributes);
                        Sid.CopyTo(Buffer.Slice((int)SidOffset));
                        SidOffset += (uint)Sid.Length;
                    }

                    return Instance.WriteMemory(TokenInformation, Buffer.Slice(0, (int)RequiredSize)) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
                }
                finally
                {
                    if (Rented != null)
                        ArrayPool<byte>.Shared.Return(Rented);
                }
            }

            switch ((TOKEN_INFORMATION_CLASS)TokenInformationClass)
            {
                case TOKEN_INFORMATION_CLASS.TokenCapabilities:
                    return WriteSidGroupsInfo(default, Token.CapabilitySids, SeGroupEnabled);

                case TOKEN_INFORMATION_CLASS.TokenAppContainerSid:
                    return Token.IsAppContainer ? WritePointedInfo(Token.AppContainerSid.AsSpan()) : WritePointerOnlyInfo();

                case TOKEN_INFORMATION_CLASS.TokenAppContainerNumber:
                    return WriteUInt32Info(Token.AppContainerNumber);

                case TOKEN_INFORMATION_CLASS.TokenGroups:
                    return WriteSidGroupsInfo(GroupsOf(Token), default, 0);

                case TOKEN_INFORMATION_CLASS.TokenLogonSid:
                    {
                        TokenGroup[] Groups = GroupsOf(Token);
                        int Logon = LogonSidIndex(Groups);
                        return Logon < 0 ? NTSTATUS.STATUS_NOT_FOUND : WriteSidGroupsInfo(Groups.AsSpan(Logon, 1), default, 0);
                    }

                case TOKEN_INFORMATION_CLASS.TokenRestrictedSids:
                    return Token.IsRestricted ? WriteSidGroupsInfo(default, Token.RestrictedSids, SeGroupStandard) : WriteEmptyCountedInfo();

                case TOKEN_INFORMATION_CLASS.TokenDeviceGroups:
                case TOKEN_INFORMATION_CLASS.TokenRestrictedDeviceGroups:
                    return WriteEmptyCountedInfo();

                case TOKEN_INFORMATION_CLASS.TokenPrivileges:
                    {
                        PrivilegeMasks Privileges = Token.Revision.Masks;
                        uint RequiredSize = PrivilegeArraySize(Privileges.Count);
                        WriteReturnLength(RequiredSize);
                        if (TokenInformationLength < RequiredSize)
                            return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                        Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize).Slice(0, (int)RequiredSize);
                        WritePrivilegeArray(Buffer, Privileges);
                        if (!Instance.WriteMemory(TokenInformation, Buffer))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case TOKEN_INFORMATION_CLASS.TokenOwner:
                    return WritePointedInfo(OwnerOf(Token));

                case TOKEN_INFORMATION_CLASS.TokenPrimaryGroup:
                    return WritePointedInfo(PrimaryGroupOf(Token));

                case TOKEN_INFORMATION_CLASS.TokenDefaultDacl:
                    return DefaultDaclOf(Token) is { } DefaultDacl ? WritePointedInfo(DefaultDacl) : WritePointerOnlyInfo();

                case TOKEN_INFORMATION_CLASS.TokenProcessTrustLevel:
                    return WritePointerOnlyInfo();

                case TOKEN_INFORMATION_CLASS.TokenSource:
                    {
                        const uint RequiredSize = 16;
                        WriteReturnLength(RequiredSize);

                        if (TokenInformationLength < RequiredSize)
                            return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                        Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                        Buffer.Clear();
                        "User32 "u8.CopyTo(Buffer);
                        BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(8), WinToken.InteractiveSourceId);

                        if (!Instance.WriteMemory(TokenInformation, Buffer))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case TOKEN_INFORMATION_CLASS.TokenOrigin:
                    {
                        const uint RequiredSize = 8;
                        WriteReturnLength(RequiredSize);

                        if (TokenInformationLength < RequiredSize)
                            return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                        Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                        Buffer.Clear();

                        if (!Instance.WriteMemory(TokenInformation, Buffer))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case TOKEN_INFORMATION_CLASS.TokenElevationType:
                    return WriteUInt32Info(ElevationTypeOf(Token));

                case TOKEN_INFORMATION_CLASS.TokenLinkedToken:
                    {
                        if (ElevationTypeOf(Token) == ElevationTypeDefault)
                            return NTSTATUS.STATUS_NO_SUCH_LOGON_SESSION;

                        uint RequiredSize = (uint)PointerSize;
                        WriteReturnLength(RequiredSize);
                        if (TokenInformationLength < RequiredSize)
                            return NTSTATUS.STATUS_INFO_LENGTH_MISMATCH;

                        WinHandle Linked = Instance.WinHelper.HandleManager.AddHandle(Token.OtherHalf(), AccessMask.TokenAllAccess);
                        if (!Instance.WinHelper.WritePointer(TokenInformation, Linked.Handle))
                        {
                            Instance.WinHelper.CloseHandle(Linked.Handle);
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;
                        }

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                // NT: one byte. The limited half of a logon has it from the filter that made it.
                case TOKEN_INFORMATION_CLASS.TokenHasRestrictions:
                    return WriteByteInfo((byte)(Token.Filtered || ElevationTypeOf(Token) == ElevationTypeLimited ? 1 : 0));

                case TOKEN_INFORMATION_CLASS.TokenIsRestricted:
                    return WriteUInt32Info(Token.IsRestricted || Token.WriteRestricted ? 1u : 0u);

                case TOKEN_INFORMATION_CLASS.TokenVirtualizationAllowed:
                case TOKEN_INFORMATION_CLASS.TokenVirtualizationEnabled:
                case TOKEN_INFORMATION_CLASS.TokenUIAccess:
                case TOKEN_INFORMATION_CLASS.TokenSandBoxInert:
                case TOKEN_INFORMATION_CLASS.TokenChildProcessFlags:
                case TOKEN_INFORMATION_CLASS.TokenIsLessPrivilegedAppContainer:
                case TOKEN_INFORMATION_CLASS.TokenIsSandboxed:
                case TOKEN_INFORMATION_CLASS.TokenIsAppSilo:
                    return WriteUInt32Info(0);

                case TOKEN_INFORMATION_CLASS.TokenMandatoryPolicy:
                    return WriteUInt32Info(3);

                case TOKEN_INFORMATION_CLASS.TokenSecurityAttributes:
                    return WriteSecurityAttributesInfo(Token.SecurityAttributes.AsSpan());

                case TOKEN_INFORMATION_CLASS.TokenUserClaimAttributes:
                case TOKEN_INFORMATION_CLASS.TokenDeviceClaimAttributes:
                case TOKEN_INFORMATION_CLASS.TokenRestrictedUserClaimAttributes:
                case TOKEN_INFORMATION_CLASS.TokenRestrictedDeviceClaimAttributes:
                case TOKEN_INFORMATION_CLASS.TokenSingletonAttributes:
                    return WriteSecurityAttributesInfo(default);

                case TOKEN_INFORMATION_CLASS.TokenType:
                    return WriteUInt32Info(Token.Type == TokenType.Primary ? 1u : 2u);

                case TOKEN_INFORMATION_CLASS.TokenImpersonationLevel:
                    if (Token.Type == TokenType.Primary)
                        return NTSTATUS.STATUS_INVALID_INFO_CLASS;
                    return WriteUInt32Info((uint)Token.ImpersonationLevel);

                case TOKEN_INFORMATION_CLASS.TokenIsAppContainer:
                    return WriteUInt32Info(Token.IsAppContainer ? 1u : 0u);

                case TOKEN_INFORMATION_CLASS.TokenSessionId:
                    return WriteUInt32Info(Token.SessionId);

                case TOKEN_INFORMATION_CLASS.TokenElevation:
                    return WriteUInt32Info(HoldsElevation(Token) ? 1u : 0u);

                case TOKEN_INFORMATION_CLASS.TokenBnoIsolation:
                    {
                        uint RequiredSize = (uint)(PointerSize * 2);

                        WriteReturnLength(RequiredSize);

                        if (TokenInformationLength < RequiredSize)
                            return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                        Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                        Buffer.Clear();

                        if (!Instance.WriteMemory(TokenInformation, Buffer))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case TOKEN_INFORMATION_CLASS.TokenStatistics:
                    {
                        uint RequiredSize = 56;
                        WriteReturnLength(RequiredSize);

                        if (TokenInformationLength < RequiredSize)
                            return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                        Span<byte> Buffer = Instance.WinHelper.Shared.GetSpan(RequiredSize);
                        Buffer.Clear();

                        bool Primary = Token.Type == TokenType.Primary;
                        TokenRevision Revision = Token.Revision;

                        BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x00, 8), Token.TokenId);
                        BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x08, 8), AuthenticationIdOf(Token));
                        BinaryPrimitives.WriteInt64LittleEndian(Buffer.Slice(0x10, 8), long.MaxValue);
                        BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x18, 4), Primary ? 1u : 2u);
                        BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x1C, 4), Primary ? 0u : (uint)Token.ImpersonationLevel);
                        BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x28, 4), (uint)GroupsOf(Token, Revision).Length);
                        BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(0x2C, 4), (uint)Revision.Masks.Count);
                        BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x30, 8), Revision.ModifiedId);

                        if (!Instance.WriteMemory(TokenInformation, Buffer))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;

                        return NTSTATUS.STATUS_SUCCESS;
                    }

                case TOKEN_INFORMATION_CLASS.TokenUser:
                    return WriteSidAndAttributesInfo(UserSidOf(Token), Token.UserAttributes);

                case TOKEN_INFORMATION_CLASS.TokenIntegrityLevel:
                    {
                        TokenGroup Label = LabelOf(GroupsOf(Token));
                        return WriteSidAndAttributesInfo(Label.Sid, Label.Attributes);
                    }

                case TOKEN_INFORMATION_CLASS.TokenPrivateNameSpace:
                    return WriteUInt32Info(0);

                default:
                    return NTSTATUS.STATUS_INVALID_INFO_CLASS;
            }
        }

        // NT: a pseudo-handle gives only query and query-source access (SepReferenceTokenByHandle).
        internal static NTSTATUS ResolveToken(BinaryEmulator Instance, ulong TokenHandle, AccessMask Access, out WinToken Token)
        {
            Token = null;
            if (HandleManager.IsTokenPseudoHandle(TokenHandle))
            {
                if ((Access & ~(AccessMask.TokenQuery | AccessMask.TokenQuerySource)) != 0)
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                return ResolvePseudoToken(Instance, TokenHandle, out Token);
            }

            return Instance.WinHelper.ReferenceObjectByHandle(TokenHandle, Access, out Token);
        }

        internal static NTSTATUS ResolvePseudoToken(BinaryEmulator Instance, ulong TokenHandle, out WinToken Token)
        {
            long Pseudo = HandleManager.ToSignedHandle(TokenHandle);
            WinToken ThreadToken = Pseudo == HandleManager.CurrentProcessToken ? null : CallerImpersonationToken(Instance);
            Token = null;
            if (Pseudo == HandleManager.CurrentThreadToken && ThreadToken == null)
                return NTSTATUS.STATUS_NO_TOKEN;

            Token = ThreadToken ?? Instance.WinHelper.OwnProcess?.PrimaryToken;
            return Token == null ? NTSTATUS.STATUS_INVALID_HANDLE : NTSTATUS.STATUS_SUCCESS;
        }

        private static TokenGroup[][] BuildGroupSets()
        {
            TokenGroup[][] Sets = new TokenGroup[GroupSetIndex(LogonKind.Interactive, true) + 1][];
            for (LogonKind Kind = LogonKind.Anonymous; Kind <= LogonKind.Interactive; Kind++)
            {
                TokenGroup[] Base = Kind switch
                {
                    LogonKind.Anonymous => AnonymousGroups,
                    LogonKind.Service => ServiceGroups,
                    LogonKind.Elevated => ElevatedInteractiveGroups,
                    _ => InteractiveGroups,
                };

                Sets[GroupSetIndex(Kind, false)] = [.. Base, new TokenGroup(LabelSidOf(IntegrityRidOf(Kind, false)), SeGroupIntegrity)];
                Sets[GroupSetIndex(Kind, true)] = [.. Base, new TokenGroup(LabelSidOf(IntegrityRidOf(Kind, true)), SeGroupIntegrity)];
            }

            return Sets;
        }

        private static int GroupSetIndex(LogonKind Kind, bool AppContainer) => (int)Kind * 2 + (AppContainer ? 1 : 0);

        internal static WinToken CallerImpersonationToken(BinaryEmulator Instance) => WinEmulatedThread.TryGetState(Instance.CurrentThread)?.ImpersonationToken;

        internal static WinToken EffectiveToken(BinaryEmulator Instance)
        {
            return CallerImpersonationToken(Instance) ?? Instance.WinHelper.OwnProcess?.GetPrimaryToken();
        }

        private static bool IsServiceUser(User User) => User is User.System or User.LocalService or User.WindowManager;

        // NT: SeTokenCanImpersonate and the user manager's PrivilegeCheck both ask for the privilege enabled.
        internal static bool HoldsImpersonatePrivilege(WinToken Token) => Token.Revision.Masks.IsEnabled(PrivilegeMasks.Impersonate);

        internal static bool HoldsTcbPrivilege(WinToken Token) => Token.Revision.Masks.IsEnabled(PrivilegeMasks.Tcb);

        internal static bool HoldsSecurityPrivilege(WinToken Token) => Token.Revision.Masks.IsEnabled(PrivilegeMasks.Security);

        private const int PrivilegeEntrySize = 12;

        // TOKEN_PRIVILEGES and PRIVILEGE_SET have one layout on x86 and x64. NT writes a whole first entry even for none.
        internal static uint PrivilegeArraySize(int Count) => 4 + PrivilegeEntrySize * (uint)Math.Max(Count, 1);

        // In LUID order, as NT lists them (SepConvertTokenPrivileges).
        internal static void WritePrivilegeArray(Span<byte> Buffer, PrivilegeMasks Privileges)
        {
            Buffer.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, (uint)Privileges.Count);
            int Offset = 4;
            for (uint Luid = PrivilegeMasks.MinLuid; Luid <= PrivilegeMasks.MaxLuid; Luid++)
            {
                if ((Privileges.Present & PrivilegeMasks.Bit(Luid)) == 0)
                    continue;

                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(Offset), Luid);
                BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(Offset + 8), Privileges.AttributesOf(Luid));
                Offset += PrivilegeEntrySize;
            }
        }

        internal static TokenGroup[] GroupsFor(User User) => GroupSets[GroupSetIndex(KindOf(User), false)];

        internal static byte[] UserSidOf(WinToken Token)
        {
            return KindOf(Token) switch
            {
                LogonKind.Anonymous => AnonymousLogonSid,
                LogonKind.Service => LocalSystemSid,
                _ => InteractiveUserSid,
            };
        }

        internal static byte[] PrimaryGroupOf(WinToken Token)
        {
            return KindOf(Token) switch
            {
                LogonKind.Anonymous => AnonymousLogonSid,
                LogonKind.Service => LocalSystemSid,
                _ => DomainUsersSid,
            };
        }

        private const uint ElevationTypeDefault = 1;
        private const uint ElevationTypeFull = 2;
        private const uint ElevationTypeLimited = 3;

        // NT: SepGetTokenElevation and RtlIsElevatedRid, build 26300. A token is elevated by what it holds: one of these
        // privileges, or a user or group that is neither deny only nor the label, whose first subauthority is outside
        // 80 to 111 and whose last one is one of these RIDs.
        private const ulong ElevatedPrivileges = 0x1120160684;
        private const uint FirstUnelevatedAuthority = 80;
        private const uint LastUnelevatedAuthority = 111;

        private static readonly uint[] ElevatedRids =
        {
            0x200, 0x204, 0x209, 0x1F2, 0x205, 0x206, 0x207, 0x208, 0x220, 0x223, 0x224, 0x225, 0x226, 0x227, 0x229, 0x22A, 0x22C, 0x239, 0x72,
        };

        internal static bool HoldsElevation(WinToken Token)
        {
            TokenRevision Revision = Token.Revision;
            if ((Revision.Masks.Present & ElevatedPrivileges) != 0 || IsElevated(UserSidOf(Token), Token.UserAttributes))
                return true;

            foreach (TokenGroup Group in GroupsOf(Token, Revision))
            {
                if (IsElevated(Group.Sid, Group.Attributes))
                    return true;
            }

            return false;
        }

        private static bool IsElevated(ReadOnlySpan<byte> Sid, uint Attributes)
        {
            if ((Attributes & (GroupOverlay.AttributeUseForDenyOnly | GroupOverlay.AttributeIntegrity)) != 0 || Sid[1] == 0)
                return false;

            uint First = SubAuthority(Sid, 0);
            return (First < FirstUnelevatedAuthority || First > LastUnelevatedAuthority) && ElevatedRids.AsSpan().Contains(SubAuthority(Sid, Sid[1] - 1));
        }

        private static uint ElevationTypeOf(WinToken Token)
        {
            return KindOf(Token) switch
            {
                LogonKind.Elevated => ElevationTypeFull,
                LogonKind.Interactive => ElevationTypeLimited,
                _ => ElevationTypeDefault,
            };
        }

        private static LogonKind KindOf(WinToken Token) => KindOf(Token.User);

        private static LogonKind KindOf(User User)
        {
            if (User == User.Anonymous)
                return LogonKind.Anonymous;
            if (IsServiceUser(User))
                return LogonKind.Service;
            return User == WinToken.FullHalf ? LogonKind.Elevated : LogonKind.Interactive;
        }

        private static uint IntegrityRidOf(LogonKind Kind, bool AppContainer)
        {
            return (Kind, AppContainer) switch
            {
                (LogonKind.Anonymous, _) => UntrustedIntegrityRid,
                (_, true) => LowIntegrityRid,
                (LogonKind.Service, _) => SystemIntegrityRid,
                (LogonKind.Elevated, _) => HighIntegrityRid,
                _ => MediumIntegrityRid,
            };
        }

        // NT lowers the level to identification when the server may not impersonate the client (SeTokenCanImpersonate).
        internal static SecurityImpersonationLevel PermittedImpersonationLevel(BinaryEmulator Instance, WinToken Client, SecurityImpersonationLevel Level)
        {
            WinToken Server = Instance.WinHelper.OwnProcess?.GetPrimaryToken();
            if (Level < SecurityImpersonationLevel.SecurityImpersonation || Server == null)
                return Level;

            if (CanImpersonate(Server, Client))
                return Level;

            return Client.Type == TokenType.Impersonation && Client.ImpersonationLevel < SecurityImpersonationLevel.SecurityIdentification
                ? Client.ImpersonationLevel
                : SecurityImpersonationLevel.SecurityIdentification;
        }

        private static bool CanImpersonate(WinToken Server, WinToken Client)
        {
            bool AppContainerAllows = !Server.IsAppContainer || (Client.IsAppContainer && Server.AppContainerSid.AsSpan().SequenceEqual(Client.AppContainerSid.AsSpan()));
            if (Client.IsAnonymous)
                return AppContainerAllows;

            if (HoldsImpersonatePrivilege(Server))
                return true;

            return AppContainerAllows && IntegrityRidOf(Server) >= IntegrityRidOf(Client)
                && UserSidOf(Server).AsSpan().SequenceEqual(UserSidOf(Client));
        }

        // NT: SeTokenCanImpersonate, build 26300. A thread keeps a token it may not impersonate at identification level.
        internal static SecurityImpersonationLevel LevelOnThread(WinToken ProcessToken, WinToken Token)
        {
            SecurityImpersonationLevel Level = Token.ImpersonationLevel;
            if (Level < SecurityImpersonationLevel.SecurityImpersonation || HoldsImpersonatePrivilege(ProcessToken))
                return Level;

            bool AppContainerAllows = !ProcessToken.IsAppContainer
                || (Token.IsAppContainer && ProcessToken.AppContainerSid.AsSpan().SequenceEqual(Token.AppContainerSid.AsSpan()));

            bool Keeps = IntegrityRidOf(ProcessToken) >= IntegrityRidOf(Token)
                && UserSidOf(ProcessToken).AsSpan().SequenceEqual(UserSidOf(Token))
                && AppContainerAllows
                && (!Token.IsRestricted || ProcessToken.IsRestricted);

            return Keeps ? Level : SecurityImpersonationLevel.SecurityIdentification;
        }

        internal static uint IntegrityRidOf(WinToken Token) => Token.Revision.IntegrityRid;

        internal static uint LogonIntegrityRidOf(WinToken Token) => LogonIntegrityRidOf(Token.User, Token.IsAppContainer);

        internal static uint LogonIntegrityRidOf(User User, bool AppContainer) => IntegrityRidOf(KindOf(User), AppContainer);

        internal static byte[] LabelSidOf(uint IntegrityRid)
            => (IntegrityRid & 0xFFF) == 0 && IntegrityRid >> 12 < LabelSids.Length ? LabelSids[IntegrityRid >> 12] : BuildSid(LabelAuthority, IntegrityRid);

        internal static TokenGroup[] GroupsOf(WinToken Token) => GroupsOf(Token, Token.Revision);

        // The label among the groups is the one the base set of the kind has, so a revision with another level lists its own.
        internal static TokenGroup[] GroupsOf(WinToken Token, TokenRevision Revision)
        {
            TokenGroup[] Groups = Revision.Groups?.List ?? BaseGroupsOf(Token);
            int Label = LabelIndex(Groups);
            if (Label < 0 || SubAuthority(Groups[Label].Sid, 0) == Revision.IntegrityRid)
                return Groups;

            return Revision.Relabel(Groups, Label);
        }

        internal static TokenGroup[] BaseGroupsOf(WinToken Token) => BaseGroupsOf(Token.User, Token.IsAppContainer, Token.ServiceLogon);

        internal static TokenGroup[] BaseGroupsOf(User User, bool AppContainer, ServiceLogon ServiceLogon)
            => ServiceLogon?.Groups ?? GroupSets[GroupSetIndex(KindOf(User), AppContainer)];

        private static int LabelIndex(TokenGroup[] Groups)
        {
            for (int Index = 0; Index < Groups.Length; Index++)
            {
                if ((Groups[Index].Attributes & SeGroupIntegrity) == SeGroupIntegrity)
                    return Index;
            }

            return -1;
        }

        // NT: SepCopyTokenIntegrity reports the label group as it stands, attributes included.
        private static TokenGroup LabelOf(TokenGroup[] Groups)
        {
            int Label = LabelIndex(Groups);
            return Label < 0 ? new TokenGroup(LabelSidOf(UntrustedIntegrityRid), SeGroupIntegrity) : Groups[Label];
        }

        // NT: the SYSTEM token is owned by Administrators (SeMakeSystemToken), as is the full half of an administrator, and a
        // service logon by SYSTEM. An owner group that an EffectiveOnly copy drops gives the owner back to the user.
        internal static byte[] OwnerOf(WinToken Token)
        {
            if (Token.ServiceLogon != null || (Token.User != User.System && !Token.IsElevated))
                return UserSidOf(Token);

            // NT: a filter that denies the group that owns makes the user the owner (SepFilterToken, build 26300).
            foreach (TokenGroup Group in GroupsOf(Token))
            {
                if (Group.Sid.AsSpan().SequenceEqual(AdministratorsSid))
                    return (Group.Attributes & SeGroupUseForDenyOnly) == 0 ? AdministratorsSid : UserSidOf(Token);
            }

            return UserSidOf(Token);
        }

        private static int LogonSidIndex(TokenGroup[] Groups)
        {
            for (int Index = 0; Index < Groups.Length; Index++)
            {
                if ((Groups[Index].Attributes & SeGroupLogonId) == SeGroupLogonId)
                    return Index;
            }

            return -1;
        }

        // The logon SID is the one the logon gave, whatever a later copy of the token disabled.
        internal static byte[] LogonSidOf(WinToken Token)
        {
            TokenGroup[] Groups = BaseGroupsOf(Token);
            int Logon = LogonSidIndex(Groups);
            return Logon < 0 ? null : Groups[Logon].Sid;
        }

        // NT: a logon gives its token a default DACL of the user, SYSTEM and the logon SID, in this order. The full half
        // of an administrator names Administrators in the user's place, and a package token names its package last.
        internal static NtAccessCheck.AceEntry[] DefaultAcesOf(WinToken Token)
        {
            byte[] First = Token.IsElevated ? AdministratorsSid : UserSidOf(Token);
            byte[] Logon = LogonSidOf(Token);
            bool IsSystem = First.AsSpan().SequenceEqual(LocalSystemSid);

            NtAccessCheck.AceEntry[] Aces = new NtAccessCheck.AceEntry[(IsSystem ? 1 : 2) + (Logon == null ? 0 : 1) + (Token.IsAppContainer ? 1 : 0)];
            int Count = 0;
            Aces[Count++] = NtAccessCheck.AceEntry.Allow(First, (uint)AccessMask.GenericAll);
            if (!IsSystem)
                Aces[Count++] = NtAccessCheck.AceEntry.Allow(LocalSystemSid, (uint)AccessMask.GenericAll);
            if (Logon != null)
                Aces[Count++] = NtAccessCheck.AceEntry.Allow(Logon, (uint)(AccessMask.GenericRead | AccessMask.GenericExecute));
            if (Token.IsAppContainer)
                Aces[Count] = NtAccessCheck.AceEntry.Allow([.. Token.AppContainerSid], (uint)AccessMask.GenericAll);

            return Aces;
        }

        internal static byte[] LogonDefaultDaclOf(WinToken Token) => NtAccessCheck.BuildAcl(DefaultAcesOf(Token));

        // Null for a token with no default DACL. The array is the revision's own, so a caller that changes it copies it first.
        internal static byte[] DefaultDaclOf(WinToken Token) => Token.Revision.DefaultDacl;

        internal static ulong AuthenticationIdOf(WinToken Token)
        {
            return Token.User switch
            {
                User.System => WinToken.SystemLogonId,
                User.LocalService => WinToken.LocalServiceLogonId,
                User.Anonymous => WinToken.AnonymousLogonId,
                _ => WinToken.InteractiveLogonId,
            };
        }

        internal static int SidLength(int SubAuthorityCount) => 8 + 4 * SubAuthorityCount;

        internal static bool IsValidSidHeader(byte Revision, byte SubAuthorityCount) => Revision == SidRevision && SubAuthorityCount <= MaxSubAuthorities;

        internal static bool IsValidSid(ReadOnlySpan<byte> Sid)
            => Sid.Length >= SidLength(0) && IsValidSidHeader(Sid[0], Sid[1]) && Sid.Length == SidLength(Sid[1]);

        internal static uint SubAuthority(ReadOnlySpan<byte> Sid, int Index) => BinaryPrimitives.ReadUInt32LittleEndian(Sid.Slice(SidLength(Index)));

        // The 48-bit identifier authority is big endian, after the revision and the sub-authority count.
        private static ulong AuthorityOf(ReadOnlySpan<byte> Sid) => BinaryPrimitives.ReadUInt64BigEndian(Sid) & 0xFFFF_FFFF_FFFF;

        internal static uint? FirstSubAuthority(ReadOnlySpan<byte> Sid, byte Authority)
        {
            if (Sid.Length < SidLength(1) || Sid[1] == 0 || AuthorityOf(Sid) != Authority)
                return null;

            return SubAuthority(Sid, 0);
        }

        // NT writes an authority of 2^32 or more in hex without padding (RtlConvertSidToUnicodeString).
        internal static string FormatSid(ReadOnlySpan<byte> Sid)
        {
            const int MaxLength = 24 + MaxSubAuthorities * 11;
            DefaultInterpolatedStringHandler Text = new DefaultInterpolatedStringHandler(0, 0, null, stackalloc char[MaxLength]);
            Text.AppendLiteral("S-");
            Text.AppendFormatted(Sid[0]);
            Text.AppendLiteral("-");

            ulong Authority = AuthorityOf(Sid);
            if (Authority >> 32 == 0)
            {
                Text.AppendFormatted(Authority);
            }
            else
            {
                Text.AppendLiteral("0x");
                Text.AppendFormatted(Authority, "X");
            }

            for (int Index = 0; Index < Sid[1]; Index++)
            {
                Text.AppendLiteral("-");
                Text.AppendFormatted(SubAuthority(Sid, Index));
            }

            return Text.ToStringAndClear();
        }

        private static byte[] AccountSid(uint Rid)
        {
            byte[] Sid = new byte[AccountDomainSid.Length + sizeof(uint)];
            AccountDomainSid.CopyTo(Sid, 0);
            Sid[1]++;
            BinaryPrimitives.WriteUInt32LittleEndian(Sid.AsSpan(AccountDomainSid.Length), Rid);
            return Sid;
        }

        internal static bool TryGetAccountRid(ReadOnlySpan<byte> Sid, out uint Rid)
        {
            Rid = 0;
            int DomainLength = AccountDomainSid.Length;
            if (Sid.Length != DomainLength + sizeof(uint) || Sid[1] != AccountDomainSid[1] + 1 || !Sid.Slice(2, DomainLength - 2).SequenceEqual(AccountDomainSid.AsSpan(2)))
                return false;

            Rid = BinaryPrimitives.ReadUInt32LittleEndian(Sid.Slice(DomainLength));
            return true;
        }

        internal static byte[] BuildSid(ulong IdentifierAuthority, params ReadOnlySpan<uint> SubAuthorities)
        {
            byte[] Sid = new byte[SidLength(SubAuthorities.Length)];
            BinaryPrimitives.WriteUInt64BigEndian(Sid, IdentifierAuthority);
            Sid[0] = SidRevision;
            Sid[1] = (byte)SubAuthorities.Length;

            for (int i = 0; i < SubAuthorities.Length; i++)
                BinaryPrimitives.WriteUInt32LittleEndian(Sid.AsSpan(SidLength(i)), SubAuthorities[i]);

            return Sid;
        }
    }
}