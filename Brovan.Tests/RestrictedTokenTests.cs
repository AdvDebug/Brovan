using System.Collections.Immutable;
using System.Linq;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class RestrictedTokenTests
    {
        private const uint MaximumAllowed = 0x02000000;
        private const uint ReadControl = 0x00020000;
        private const uint WriteDac = 0x00040000;
        private const uint EventQuery = 0x1;
        private const uint EventRead = 0x00020001;
        private const uint EventAll = 0x001F0003;
        private const byte AccessDenied = 1;
        private const uint UseForDenyOnly = 0x10;

        private static readonly GENERIC_MAPPING Event = NtQuerySecurityObject.GenericMappingOf(HandleType.EventHandle)!.Value;

        private static readonly byte[] UserSid = NtQueryInformationToken.InteractiveUserSid;
        private static readonly byte[] Everyone = NtQueryInformationToken.EveryoneSid;
        private static readonly byte[] System = NtQueryInformationToken.LocalSystemSid;
        private static readonly byte[] Unique = NtQueryInformationToken.BuildSid(5, 21, 1, 2, 3, 4);

        private static readonly WinToken Restricted = new WinToken
        {
            User = User.Standard,
            RestrictedSids = [[.. NtQueryInformationToken.UsersSid], [.. Everyone], [.. NtQueryInformationToken.RestrictedCodeSid], [.. Unique]],
        };

        private static NtAccessCheck.AceEntry Allow(byte[] Sid, uint Mask) => NtAccessCheck.AceEntry.Allow(Sid, Mask);

        private static uint Access(WinToken Token, byte[] Owner, uint Desired, params NtAccessCheck.AceEntry[] Aces)
        {
            byte[] Descriptor = NtAccessCheck.BuildSelfRelative(Owner, System, NtAccessCheck.BuildAcl(Aces), default);
            return NtAccessCheck.CheckHost(Descriptor, Token, default, Desired, Event, out uint Granted) == NTSTATUS.STATUS_SUCCESS ? Granted : 0;
        }

        [Fact]
        public void BothPassesMustGrantARight()
        {
            Assert.Equal(EventRead, Access(Restricted, System, EventRead, Allow(Everyone, EventAll)));
            Assert.Equal(0u, Access(Restricted, System, EventRead, Allow(UserSid, EventAll)));
            Assert.Equal(EventRead, Access(Restricted, System, EventRead, Allow(UserSid, EventAll), Allow(Unique, EventAll)));
            Assert.Equal(0u, Access(Restricted, System, EventAll, Allow(UserSid, EventQuery), Allow(Unique, EventAll)));
            Assert.Equal(0u, Access(Restricted, System, EventRead, Allow(NtQueryInformationToken.RestrictedCodeSid, EventAll)));
        }

        [Fact]
        public void MaximumAllowedIsWhatBothPassesGrant()
        {
            Assert.Equal(EventAll, Access(Restricted, System, MaximumAllowed, Allow(Everyone, EventAll)));
            Assert.Equal(EventQuery, Access(Restricted, System, MaximumAllowed, Allow(UserSid, EventAll), Allow(Unique, EventQuery)));
            Assert.Equal(0u, Access(Restricted, System, MaximumAllowed, Allow(UserSid, EventRead), Allow(Unique, WriteDac)));
        }

        [Fact]
        public void TheOwnerHasItsRightsInTheSecondPassOnlyAsARestrictingSid()
        {
            Assert.Equal(0u, Access(Restricted, UserSid, ReadControl));
            Assert.Equal(ReadControl, Access(Restricted, Everyone, ReadControl));
            Assert.Equal(0u, Access(Restricted, UserSid, ReadControl | WriteDac, Allow(Everyone, ReadControl)));
            Assert.Equal(EventQuery, Access(Restricted, UserSid, MaximumAllowed, Allow(NtQueryInformationToken.OwnerRightsSid, ReadControl), Allow(Everyone, EventQuery)));
        }

        [Fact]
        public void TheTokenFormCarriesWhatAFilterAndASetLeave()
        {
            TokenGroup[] Base = NtQueryInformationToken.BaseGroupsOf(User.Standard, false, null);
            byte[] Indexes = new byte[Base.Length];
            uint[] Attributes = new uint[Base.Length];
            for (int Index = 0; Index < Base.Length; Index++)
            {
                Indexes[Index] = (byte)Index;
                Attributes[Index] = Base[Index].Attributes;
            }

            Attributes[0] = UseForDenyOnly;
            WinToken Token = new WinToken
            {
                User = User.Standard,
                SessionId = WinToken.InteractiveSessionId,
                RestrictedSids = Restricted.RestrictedSids,
                UserAttributes = UseForDenyOnly,
                InitialGroups = GroupOverlay.Create(Base, Indexes, Attributes),
                InitialIntegrityRid = NtQueryInformationToken.LowIntegrityRid,
                InitialDefaultDacl = null,
            };

            Assert.True(TokenTransfer.TryRead(TokenTransfer.Write(Token), 1, out WinToken Read));

            Assert.Equal(NtQueryInformationToken.LowIntegrityRid, NtQueryInformationToken.IntegrityRidOf(Read));
            Assert.Null(NtQueryInformationToken.DefaultDaclOf(Read));
            Assert.Equal(UseForDenyOnly, Read.UserAttributes);
            Assert.Equal(UseForDenyOnly, NtQueryInformationToken.GroupsOf(Read)[0].Attributes);
            Assert.Equal(Token.RestrictedSids.Length, Read.RestrictedSids.Length);
            for (int Index = 0; Index < Token.RestrictedSids.Length; Index++)
                Assert.True(Token.RestrictedSids[Index].AsSpan().SequenceEqual(Read.RestrictedSids[Index].AsSpan()));
        }

        [Fact]
        public void TheTokenFormRefusesALevelAboveTheLogons()
        {
            static byte[] Form(uint IntegrityRid)
                => TokenTransfer.Write(new WinToken { User = User.Standard, SessionId = WinToken.InteractiveSessionId, InitialIntegrityRid = IntegrityRid });

            Assert.NotNull(Form(NtQueryInformationToken.MediumIntegrityRid));
            Assert.Null(Form(NtQueryInformationToken.HighIntegrityRid));
        }

        private static ImmutableArray<ImmutableArray<byte>> Sids(params byte[][] List) => [.. List.Select(Sid => ImmutableArray.Create(Sid))];

        [Fact]
        public void AFilterOfARestrictedTokenTakesTheNewSidsItAlreadyHas()
        {
            byte[] Other = NtQueryInformationToken.BuildSid(5, 21, 9, 9, 9, 9);

            WinToken Kept = Restricted.Filter(Sids(), PrivilegeMasks.ValidBits, Sids(Unique, Other, Everyone), false);

            Assert.Equal(2, Kept.RestrictedSids.Length);
            Assert.True(Kept.RestrictedSids[0].AsSpan().SequenceEqual(Unique));
            Assert.True(Kept.RestrictedSids[1].AsSpan().SequenceEqual(Everyone));
            Assert.Null(Restricted.Filter(Sids(), PrivilegeMasks.ValidBits, Sids(Other), false));
            Assert.Null(Restricted.Filter(Sids(), PrivilegeMasks.ValidBits, Sids(), false));
        }

        [Fact]
        public void AFilterDeniesOnlyTheSidsTheTokenHolds()
        {
            const uint LogonBits = 0xC0000000;
            byte[] Held = NtQueryInformationToken.AuthenticatedUsersSid;
            byte[] Logon = NtQueryInformationToken.InteractiveLogonSid;
            WinToken Source = new WinToken { User = User.Standard, InitialPrivileges = PrivilegeMasks.AtLogon(PrivilegeMasks.ValidBits) };
            TokenGroup[] Before = NtQueryInformationToken.GroupsOf(Source);
            byte[] Label = Before[^1].Sid;

            WinToken Filtered = Source.Filter(Sids(UserSid, Held, Logon, Label, Unique), PrivilegeMasks.Bit(PrivilegeMasks.ChangeNotify), Sids(), false);

            TokenGroup[] After = NtQueryInformationToken.GroupsOf(Filtered);
            Assert.Equal(Before.Length, After.Length);
            for (int Index = 0; Index < Before.Length; Index++)
            {
                ReadOnlySpan<byte> Sid = Before[Index].Sid;
                uint Expected = Sid.SequenceEqual(Held) ? UseForDenyOnly : Sid.SequenceEqual(Logon) ? LogonBits | UseForDenyOnly : Before[Index].Attributes;
                Assert.Equal(Expected, After[Index].Attributes);
            }

            Assert.Contains(After, Group => Group.Sid.AsSpan().SequenceEqual(Held) && Group.Attributes == UseForDenyOnly);
            Assert.Equal(UseForDenyOnly, Filtered.UserAttributes);
            Assert.False(Filtered.IsRestricted);
            Assert.Equal(PrivilegeMasks.Bit(PrivilegeMasks.ChangeNotify), Filtered.Revision.Masks.Present);
            Assert.NotEqual(Source.ModifiedId, Filtered.ModifiedId);
            Assert.Equal(0u, Source.UserAttributes);
        }

        [Fact]
        public void ADeniedLogonSidCrossesToAChild()
        {
            WinToken Source = new WinToken { User = User.Standard, SessionId = WinToken.InteractiveSessionId };
            WinToken Filtered = Source.Filter(Sids(NtQueryInformationToken.InteractiveLogonSid), PrivilegeMasks.ValidBits, Sids(), false);

            Assert.True(TokenTransfer.TryRead(TokenTransfer.Write(Filtered), 1, out WinToken Read));

            TokenGroup[] Sent = NtQueryInformationToken.GroupsOf(Filtered);
            TokenGroup[] Got = NtQueryInformationToken.GroupsOf(Read);
            for (int Index = 0; Index < Sent.Length; Index++)
                Assert.Equal(Sent[Index].Attributes, Got[Index].Attributes);
        }

        [Fact]
        public void AFilterMarksTheCopyOnlyWhenItChangesIt()
        {
            WinToken Source = new WinToken { User = User.Admin, SessionId = WinToken.InteractiveSessionId, InitialPrivileges = PrivilegeMasks.AtLogon(PrivilegeMasks.ValidBits) };

            Assert.False(Source.Filter(Sids(Unique), PrivilegeMasks.ValidBits, Sids(), false).Filtered);
            Assert.True(Source.Filter(Sids(NtQueryInformationToken.UsersSid), PrivilegeMasks.ValidBits, Sids(), false).Filtered);
            Assert.True(Source.Filter(Sids(UserSid), PrivilegeMasks.ValidBits, Sids(), false).Filtered);
            Assert.True(Source.Filter(Sids(), PrivilegeMasks.Bit(PrivilegeMasks.ChangeNotify), Sids(), false).Filtered);
            Assert.True(Source.Filter(Sids(), PrivilegeMasks.ValidBits, Sids(Everyone), false).Filtered);

            WinToken Marked = Source.Filter(Sids(NtQueryInformationToken.UsersSid), PrivilegeMasks.ValidBits, Sids(), true);
            Assert.True(Marked.Filter(Sids(Unique), PrivilegeMasks.ValidBits, Sids(), false).Filtered);
            Assert.True(Marked.Duplicate(TokenType.Impersonation, SecurityImpersonationLevel.SecurityImpersonation, false).WriteRestricted);
            Assert.False(Marked.IsRestricted);

            Assert.True(TokenTransfer.TryRead(TokenTransfer.Write(Marked), 1, out WinToken Read));
            Assert.True(Read.Filtered);
            Assert.True(Read.WriteRestricted);
        }

        [Fact]
        public void ElevationFollowsWhatTheTokenHolds()
        {
            ImmutableArray<ImmutableArray<byte>> Administrators = Sids(NtQueryInformationToken.AdministratorsSid, NtQueryInformationToken.LocalAccountAndAdministratorSid);
            ulong OnePrivilege = PrivilegeMasks.Bit(PrivilegeMasks.ChangeNotify);
            WinToken Full = new WinToken { User = User.Admin, InitialPrivileges = PrivilegeMasks.AtLogon(PrivilegeMasks.ValidBits) };
            WinToken Limited = new WinToken { User = User.Standard, InitialPrivileges = PrivilegeMasks.AtLogon(OnePrivilege) };

            Assert.True(NtQueryInformationToken.HoldsElevation(Full));
            Assert.False(NtQueryInformationToken.HoldsElevation(Limited));
            Assert.False(NtQueryInformationToken.HoldsElevation(Full.Filter(Administrators, OnePrivilege, Sids(), false)));
            Assert.True(NtQueryInformationToken.HoldsElevation(Full.Filter(Administrators, PrivilegeMasks.ValidBits, Sids(), false)));
            Assert.True(NtQueryInformationToken.HoldsElevation(Full.Filter(Sids(), OnePrivilege, Sids(), false)));
            Assert.True(NtQueryInformationToken.HoldsElevation(
                new WinToken { User = User.Standard, InitialPrivileges = PrivilegeMasks.AtLogon(OnePrivilege | PrivilegeMasks.Bit(PrivilegeMasks.Tcb)) }));
        }

        [Fact]
        public void ADeniedUserMatchesOnlyDenyEntries()
        {
            WinToken Denied = new WinToken { User = User.Standard, UserAttributes = UseForDenyOnly };

            Assert.Equal(0u, Access(Denied, System, EventRead, Allow(UserSid, EventAll)));
            Assert.Equal(EventRead, Access(Denied, System, EventRead, Allow(Everyone, EventAll)));
            Assert.Equal(0u, Access(Denied, System, EventRead, new NtAccessCheck.AceEntry(AccessDenied, UserSid, EventAll), Allow(Everyone, EventAll)));
        }
    }
}
