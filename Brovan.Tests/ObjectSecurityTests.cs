using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class ObjectSecurityTests
    {
        private const uint GenericRead = 0x80000000;
        private const uint Synchronize = 0x00100000;
        private const int AclHeaderSize = 8;

        private const AccessMask Query = (AccessMask)0x1;
        private const AccessMask MapWrite = (AccessMask)0x2;
        private const AccessMask MapRead = (AccessMask)0x4;
        private const AccessMask MapExecute = (AccessMask)0x8;
        private const AccessMask ReadControl = (AccessMask)0x00020000;
        private const AccessMask WriteDac = (AccessMask)0x00040000;
        private const AccessMask WriteOwner = (AccessMask)0x00080000;
        private const AccessMask AccessSystemSecurity = (AccessMask)0x01000000;
        private const uint ReservedBit = 0x00200000;

        private static readonly GENERIC_MAPPING Section = NtQuerySecurityObject.GenericMappingOf(HandleType.SectionHandle)!.Value;
        private static readonly WinToken Limited = new WinToken { User = User.Standard };

        private static readonly ObjectSecurity.TypeRights SectionRights = ObjectSecurity.TypeRightsOf(HandleType.SectionHandle)!.Value;
        private static readonly AccessMask Full = (AccessMask)Section.GenericAll;

        private static NTSTATUS Duplicate(byte[] Descriptor, WinToken Token, AccessMask Held, AccessMask Asked, out AccessMask Target)
            => ObjectSecurity.CheckDuplicate(0, Held, (uint)Asked, SectionRights, Descriptor, Token, out Target);

        private static bool MayWiden(byte[] Descriptor, WinToken Token, AccessMask Held, AccessMask Asked)
            => Duplicate(Descriptor, Token, Held, Asked, out _) == NTSTATUS.STATUS_SUCCESS;

        private static byte[] EmptyAcl(int Size = AclHeaderSize)
        {
            byte[] Acl = new byte[Size];
            Acl[0] = 2;
            BinaryPrimitives.WriteUInt16LittleEndian(Acl.AsSpan(2), (ushort)Size);
            return Acl;
        }

        private static byte[] Compose(byte[] Owner, byte[] Group, byte[] Dacl, bool DaclPresent, WinToken Token)
        {
            NtAccessCheck.Descriptor Captured = new NtAccessCheck.Descriptor(Owner, Group, Dacl, default, DaclPresent);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, ObjectSecurity.Compose(Captured, Token, Section, out byte[] Descriptor));
            return Descriptor;
        }

        [Fact]
        public void MissingOwnerAndGroupComeFromTheCreatorsToken()
        {
            WinToken Full = new WinToken { User = User.Admin };

            Assert.True(NtAccessCheck.TryParseSelfRelative(Compose(null, null, EmptyAcl(), true, Full), out NtAccessCheck.Descriptor Kept));

            Assert.True(Kept.Owner.SequenceEqual(NtQueryInformationToken.AdministratorsSid));
            Assert.True(Kept.Group.SequenceEqual(NtQueryInformationToken.DomainUsersSid));
        }

        [Fact]
        public void NamedOwnerAndGroupStay()
        {
            byte[] Descriptor = Compose(NtQueryInformationToken.LocalSystemSid, NtQueryInformationToken.EveryoneSid, null, false, Limited);

            Assert.True(NtAccessCheck.TryParseSelfRelative(Descriptor, out NtAccessCheck.Descriptor Kept));
            Assert.True(Kept.Owner.SequenceEqual(NtQueryInformationToken.LocalSystemSid));
            Assert.True(Kept.Group.SequenceEqual(NtQueryInformationToken.EveryoneSid));
        }

        [Fact]
        public void EntryRightsAreMappedToTheTypeAndCutToIt()
        {
            byte[] Dacl = NtAccessCheck.BuildAcl(NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.EveryoneSid, GenericRead | Synchronize));

            Assert.True(NtAccessCheck.TryParseSelfRelative(Compose(null, null, Dacl, true, Limited), out NtAccessCheck.Descriptor Kept));

            Assert.Equal(Dacl.Length, Kept.Dacl.Length);
            Assert.Equal(Section.GenericRead, BinaryPrimitives.ReadUInt32LittleEndian(Kept.Dacl.Slice(AclHeaderSize + 4)));
        }

        [Theory]
        [InlineData(true)]
        [InlineData(false)]
        public void EmptyAndNullDaclsStayApart(bool WithAcl)
        {
            Assert.True(NtAccessCheck.TryParseSelfRelative(Compose(null, null, WithAcl ? EmptyAcl() : null, true, Limited), out NtAccessCheck.Descriptor Kept));

            Assert.True(Kept.DaclPresent);
            Assert.Equal(WithAcl ? AclHeaderSize : 0, Kept.Dacl.Length);
        }

        [Fact]
        public void MissingDaclBecomesTheDefaultOfTheCreatorsToken()
        {
            byte[] Descriptor = Compose(null, null, null, false, Limited);

            Assert.True(NtAccessCheck.TryParseSelfRelative(Descriptor, out NtAccessCheck.Descriptor Kept));
            Assert.True(Kept.DaclPresent);
            Assert.True(Kept.Dacl.SequenceEqual(NtQuerySecurityObject.DaclOf(Limited, Section)));
            Assert.True(MayWiden(Descriptor, Limited, MapRead, MapWrite));
            Assert.False(MayWiden(Descriptor, new WinToken { User = User.Anonymous }, MapRead, MapWrite));
        }

        [Fact]
        public void EmptyDaclRefusesAnAskWithARightTheSourceLacks()
        {
            byte[] Descriptor = Compose(null, null, EmptyAcl(), true, Limited);

            Assert.False(MayWiden(Descriptor, Limited, MapRead, MapWrite));
            Assert.False(MayWiden(Descriptor, Limited, MapRead, MapRead | MapWrite));
            Assert.True(MayWiden(Descriptor, Limited, MapRead | Query, MapRead));
            Assert.True(MayWiden(Descriptor, Limited, Full, MapWrite));
            Assert.True(MayWiden(Descriptor, Limited, AccessMask.GenericAll, MapWrite));
        }

        [Fact]
        public void WholeAskIsCheckedOnceTheSourceLacksOneRight()
        {
            byte[] Empty = Compose(null, null, EmptyAcl(), true, Limited);
            byte[] WriteOnly = Compose(null, null,
                NtAccessCheck.BuildAcl(NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.EveryoneSid, (uint)MapWrite)), true, Limited);

            Assert.True(MayWiden(Empty, Limited, MapRead, ReadControl));
            Assert.False(MayWiden(Empty, Limited, MapRead, MapRead | ReadControl));
            Assert.False(MayWiden(Empty, Limited, MapRead, AccessMask.GenericRead));
            Assert.True(MayWiden(WriteOnly, Limited, MapRead, MapWrite));
            Assert.False(MayWiden(WriteOnly, Limited, MapRead, MapRead | MapWrite));
        }

        [Fact]
        public void OwnerAddsReadControlAndWriteDacAndNothingElse()
        {
            byte[] Descriptor = Compose(null, null, EmptyAcl(), true, Limited);

            Assert.True(MayWiden(Descriptor, Limited, MapRead, ReadControl | WriteDac));
            Assert.False(MayWiden(Descriptor, Limited, MapRead, WriteOwner));
            Assert.False(MayWiden(Descriptor, new WinToken { User = User.Anonymous }, MapRead, ReadControl));
        }

        [Fact]
        public void AskedAndHeldGenericRightsAreMappedBeforeTheyAreCompared()
        {
            byte[] Descriptor = Compose(null, null, EmptyAcl(), true, Limited);
            WinToken Other = new WinToken { User = User.Anonymous };

            Assert.True(MayWiden(Descriptor, Other, (AccessMask)Section.GenericRead, AccessMask.GenericRead));
            Assert.True(MayWiden(Descriptor, Other, AccessMask.GenericRead, MapRead | Query | ReadControl));
            Assert.False(MayWiden(Descriptor, Other, MapRead | Query, AccessMask.GenericRead));
        }

        [Fact]
        public void AllowEntryGrantsItsMappedRights()
        {
            byte[] Dacl = NtAccessCheck.BuildAcl(NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.EveryoneSid, (uint)AccessMask.GenericWrite));
            byte[] Descriptor = Compose(null, null, Dacl, true, Limited);

            Assert.True(MayWiden(Descriptor, Limited, MapRead, MapWrite));
            Assert.False(MayWiden(Descriptor, Limited, MapRead, MapExecute));
        }

        [Fact]
        public void RefusedWidenAnswersTheStatusOfTheAccessCheck()
        {
            byte[] Descriptor = Compose(null, null, EmptyAcl(), true, Limited);

            Assert.Equal(NTSTATUS.STATUS_ACCESS_DENIED, Duplicate(Descriptor, Limited, MapRead, MapWrite, out _));
            Assert.Equal(NTSTATUS.STATUS_PRIVILEGE_NOT_HELD, Duplicate(Descriptor, Limited, Full, AccessSystemSecurity, out _));
            Assert.Equal(NTSTATUS.STATUS_PRIVILEGE_NOT_HELD, Duplicate(Descriptor, Limited, AccessMask.MaximumAllowed, AccessSystemSecurity, out _));
        }

        [Fact]
        public void AskedAccessIsMappedAndCutToTheRightsOfTheType()
        {
            byte[] Descriptor = Compose(null, null, EmptyAcl(), true, Limited);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Duplicate(Descriptor, Limited, MapRead, AccessMask.MaximumAllowed, out AccessMask Target));
            Assert.Equal(AccessMask.None, Target);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Duplicate(Descriptor, Limited, Full, MapRead | (AccessMask)0x20, out Target));
            Assert.Equal(MapRead, Target);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Duplicate(Descriptor, Limited, Full, AccessMask.GenericRead | AccessMask.MaximumAllowed, out Target));
            Assert.Equal((AccessMask)Section.GenericRead, Target);
            Assert.False(MayWiden(Descriptor, Limited, AccessMask.None, MapRead));
            Assert.True(MayWiden(Descriptor, Limited, AccessMask.MaximumAllowed, MapWrite));
        }

        [Fact]
        public void SameAccessCopiesTheSourceAndAsksNothing()
        {
            byte[] Descriptor = Compose(null, null, EmptyAcl(), true, Limited);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, ObjectSecurity.CheckDuplicate(DuplicateFlags.DUPLICATE_SAME_ACCESS, MapRead, (uint)MapWrite | ReservedBit,
                SectionRights, Descriptor, Limited, out AccessMask Target));
            Assert.Equal(MapRead, Target);
        }

        [Fact]
        public void ReservedBitIsRefusedBeforeAnythingElse()
        {
            Assert.Equal(NTSTATUS.STATUS_ACCESS_DENIED, ObjectSecurity.CheckDuplicate(0, Full, (uint)MapRead | ReservedBit, SectionRights, default, null, out _));
            Assert.Equal(NTSTATUS.STATUS_ACCESS_DENIED, ObjectSecurity.CheckDuplicate(0, Full, ReservedBit, null, default, null, out _));
        }

        [Fact]
        public void TypeWithItsOwnSecurityMethodNeverWidens()
        {
            ObjectSecurity.TypeRights File = ObjectSecurity.TypeRightsOf(HandleType.FileHandle)!.Value;
            const uint ReadData = 0x1, WriteData = 0x2;

            Assert.Equal(NTSTATUS.STATUS_ACCESS_DENIED, ObjectSecurity.CheckDuplicate(0, (AccessMask)ReadData, ReadData | WriteData, File, default, null, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, ObjectSecurity.CheckDuplicate(0, AccessMask.GenericRead, ReadData | Synchronize, File, default, null, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, ObjectSecurity.CheckDuplicate(0, MapRead, (uint)MapWrite, SectionRights, default, null, out _));
        }

        [Fact]
        public void TypeWithNoRowOnlyLosesMaximumAllowed()
        {
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, ObjectSecurity.CheckDuplicate(0, AccessMask.None, (uint)AccessMask.MaximumAllowed | 0x21, null, default, null,
                out AccessMask Target));
            Assert.Equal((AccessMask)0x21, Target);
        }

        [Fact]
        public void EveryTypeWithAMappingHasAValidMaskThatHoldsItsRights()
        {
            foreach (HandleType Type in Enum.GetValues<HandleType>())
            {
                GENERIC_MAPPING? Mapping = NtQuerySecurityObject.GenericMappingOf(Type);
                uint? Valid = NtQuerySecurityObject.ValidAccessMaskOf(Type);

                Assert.Equal(Mapping.HasValue, Valid.HasValue);
                if (Mapping is { } Row)
                    Assert.Equal(0u, (Row.GenericRead | Row.GenericWrite | Row.GenericExecute | Row.GenericAll) & ~Valid.Value);
            }
        }

        [Fact]
        public void QueryNeedsReadControlOnItsHandleAfterTheGenericBitsAreMapped()
        {
            Assert.False(NtQuerySecurityObject.HoldsReadControl(MapRead | Query, Section));
            Assert.True(NtQuerySecurityObject.HoldsReadControl(AccessMask.GenericRead, Section));
            Assert.True(NtQuerySecurityObject.HoldsReadControl(AccessMask.MaximumAllowed, Section));
            Assert.True(NtQuerySecurityObject.HoldsReadControl(MapRead, null));
        }

        [Fact]
        public void RecordDescriptorNeedsItsOwnerItsGroupAndItsWholeLength()
        {
            byte[] Descriptor = Compose(null, null, EmptyAcl(), true, Limited);

            Assert.True(ObjectSecurity.IsKeepable(Descriptor));
            Assert.False(ObjectSecurity.IsKeepable(Descriptor.AsSpan(0, Descriptor.Length - 1)));
            Assert.False(ObjectSecurity.IsKeepable(NtAccessCheck.BuildSelfRelative(default, default, EmptyAcl(), default)));
            Assert.False(ObjectSecurity.IsKeepable(NtAccessCheck.BuildSelfRelative(NtQueryInformationToken.LocalSystemSid, NtQueryInformationToken.LocalSystemSid,
                EmptyAcl(), EmptyAcl())));
        }

        [Fact]
        public void ATokenWithNoDefaultDaclLeavesTheObjectNoDaclPart()
        {
            WinToken Bare = new WinToken { User = User.Standard, InitialDefaultDacl = null };

            byte[] Descriptor = Compose(null, null, null, false, Bare);

            Assert.True(NtAccessCheck.TryParseSelfRelative(Descriptor, out NtAccessCheck.Descriptor Kept));
            Assert.False(Kept.DaclPresent);
            Assert.True(ObjectSecurity.IsKeepable(Descriptor));
            Assert.True(MayWiden(Descriptor, Limited, Query, Full));
            Assert.True(NtAccessCheck.TryParseSelfRelative(Compose(null, null, null, false, Limited), out Kept));
            Assert.True(Kept.DaclPresent);
            Assert.True(NtAccessCheck.TryParseSelfRelative(Compose(null, null, null, true, Bare), out Kept));
            Assert.True(Kept.DaclPresent);
        }

        [Fact]
        public void TheLongestDefaultDaclFitsADescriptorAndTheTokenForm()
        {
            WinToken Holder = new WinToken
            {
                User = User.Admin,
                SessionId = WinToken.InteractiveSessionId,
                InitialDefaultDacl = EmptyAcl(ObjectSecurity.MaxDefaultDaclBytes),
            };

            Assert.True(NtAccessCheck.TryParseSelfRelative(Compose(null, null, null, false, Holder), out NtAccessCheck.Descriptor Kept));
            Assert.Equal(ObjectSecurity.MaxDefaultDaclBytes, Kept.Dacl.Length);
            Assert.True(TokenTransfer.TryRead(TokenTransfer.Write(Holder), 1, out WinToken Read));
            Assert.Equal(ObjectSecurity.MaxDefaultDaclBytes, NtQueryInformationToken.DefaultDaclOf(Read).Length);

            WinToken Longer = new WinToken
            {
                User = User.Admin,
                SessionId = WinToken.InteractiveSessionId,
                InitialDefaultDacl = EmptyAcl(ObjectSecurity.MaxDefaultDaclBytes + 4),
            };
            Assert.Null(TokenTransfer.Write(Longer));
        }

        [Fact]
        public void DescriptorPastTheLimitIsRefused()
        {
            int Fixed = NtAccessCheck.SelfRelativeHeaderSize + NtQueryInformationToken.OwnerOf(Limited).Length + NtQueryInformationToken.PrimaryGroupOf(Limited).Length;
            int Largest = ObjectSecurity.MaxDescriptorBytes - Fixed;

            Assert.Equal(ObjectSecurity.MaxDescriptorBytes, Compose(null, null, EmptyAcl(Largest), true, Limited).Length);

            NtAccessCheck.Descriptor TooLarge = new NtAccessCheck.Descriptor(default, default, EmptyAcl(Largest + 4), default, true);
            Assert.Equal(NTSTATUS.STATUS_INSUFFICIENT_RESOURCES, ObjectSecurity.Compose(TooLarge, Limited, Section, out byte[] Descriptor));
            Assert.Empty(Descriptor);
        }
    }
}
