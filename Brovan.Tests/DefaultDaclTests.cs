using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class DefaultDaclTests
    {
        private const uint GenericAll = 0x10000000;
        private const uint GenericReadExecute = 0xA0000000;
        private const byte AccessAllowed = 0;

        private readonly record struct Ace(byte Type, byte Flags, uint Mask, byte[] Sid);

        private static List<Ace> AcesOf(byte[] Acl)
        {
            Assert.Equal(2, Acl[0]);
            Assert.Equal(0, Acl[1]);
            Assert.Equal(Acl.Length, BinaryPrimitives.ReadUInt16LittleEndian(Acl.AsSpan(2)));
            int Count = BinaryPrimitives.ReadUInt16LittleEndian(Acl.AsSpan(4));
            Assert.Equal(0, BinaryPrimitives.ReadUInt16LittleEndian(Acl.AsSpan(6)));

            List<Ace> Aces = new List<Ace>(Count);
            int Offset = 8;
            for (int Index = 0; Index < Count; Index++)
            {
                int Size = BinaryPrimitives.ReadUInt16LittleEndian(Acl.AsSpan(Offset + 2));
                byte[] Sid = Acl.AsSpan(Offset + 8, Size - 8).ToArray();
                Assert.True(NtQueryInformationToken.IsValidSid(Sid));
                Aces.Add(new Ace(Acl[Offset], Acl[Offset + 1], BinaryPrimitives.ReadUInt32LittleEndian(Acl.AsSpan(Offset + 4)), Sid));
                Offset += Size;
            }

            Assert.Equal(Acl.Length, Offset);
            return Aces;
        }

        private static void AssertAce(Ace Entry, byte[] Sid, uint Mask)
        {
            Assert.Equal(AccessAllowed, Entry.Type);
            Assert.Equal(0, Entry.Flags);
            Assert.Equal(Mask, Entry.Mask);
            Assert.Equal(Sid, Entry.Sid);
        }

        [Fact]
        public void LimitedTokenNamesTheUserThenSystemThenTheLogon()
        {
            List<Ace> Aces = AcesOf(NtQueryInformationToken.DefaultDaclOf(new WinToken { User = User.Standard }));

            Assert.Equal(3, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.InteractiveUserSid, GenericAll);
            AssertAce(Aces[1], NtQueryInformationToken.LocalSystemSid, GenericAll);
            AssertAce(Aces[2], NtQueryInformationToken.InteractiveLogonSid, GenericReadExecute);
        }

        [Fact]
        public void ElevatedTokenNamesAdministratorsInTheUsersPlace()
        {
            List<Ace> Aces = AcesOf(NtQueryInformationToken.DefaultDaclOf(new WinToken { User = User.Admin }));

            Assert.Equal(3, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.AdministratorsSid, GenericAll);
            AssertAce(Aces[1], NtQueryInformationToken.LocalSystemSid, GenericAll);
            AssertAce(Aces[2], NtQueryInformationToken.InteractiveLogonSid, GenericReadExecute);
        }

        [Fact]
        public void InteractiveTokenHasTheseBytes()
        {
            byte[] Expected =
            {
                0x02, 0x00, 0x5C, 0x00, 0x03, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x24, 0x00, 0x00, 0x00, 0x00, 0x10,
                0x01, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x15, 0x00, 0x00, 0x00, 0xE8, 0x03, 0x00, 0x00,
                0xE8, 0x03, 0x00, 0x00, 0xE8, 0x03, 0x00, 0x00, 0xE9, 0x03, 0x00, 0x00,
                0x00, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x10,
                0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x12, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x1C, 0x00, 0x00, 0x00, 0x00, 0xA0,
                0x01, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00, 0x05, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0xB4, 0xF1, 0x02, 0x00,
            };

            Assert.Equal(Expected, NtQueryInformationToken.DefaultDaclOf(new WinToken { User = User.Standard }));
        }

        [Fact]
        public void PackageTokenNamesItsPackageLast()
        {
            byte[] Package = NtQueryInformationToken.BuildSid(15, 2, 1, 2, 3, 4, 5, 6, 7);
            List<Ace> Aces = AcesOf(NtQueryInformationToken.DefaultDaclOf(new WinToken { User = User.Standard, AppContainerSid = [.. Package] }));

            Assert.Equal(4, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.InteractiveUserSid, GenericAll);
            AssertAce(Aces[1], NtQueryInformationToken.LocalSystemSid, GenericAll);
            AssertAce(Aces[2], NtQueryInformationToken.InteractiveLogonSid, GenericReadExecute);
            AssertAce(Aces[3], Package, GenericAll);
        }

        // The SYSTEM, service and anonymous tokens were not measured. A test named UnmeasuredRule holds the rule of the
        // user's token applied to one of them, not a fact of NT.
        [Fact]
        public void UnmeasuredRuleNamesSystemOnceForTheSystemToken()
        {
            List<Ace> Aces = AcesOf(NtQueryInformationToken.DefaultDaclOf(new WinToken { User = User.System }));

            Assert.Single(Aces);
            AssertAce(Aces[0], NtQueryInformationToken.LocalSystemSid, GenericAll);
        }

        [Fact]
        public void UnmeasuredRuleAddsTheLogonSidOfAServiceLogon()
        {
            ServiceLogon Logon = ServiceLogon.For("Probe");
            List<Ace> Aces = AcesOf(NtQueryInformationToken.DefaultDaclOf(new WinToken { User = User.System, ServiceLogon = Logon }));

            Assert.Equal(2, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.LocalSystemSid, GenericAll);
            AssertAce(Aces[1], Logon.LogonSid, GenericReadExecute);
        }

        [Fact]
        public void UnmeasuredRuleGivesTheAnonymousTokenNoLogonSid()
        {
            List<Ace> Aces = AcesOf(NtQueryInformationToken.DefaultDaclOf(new WinToken { User = User.Anonymous }));

            Assert.Equal(2, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.AnonymousLogonSid, GenericAll);
            AssertAce(Aces[1], NtQueryInformationToken.LocalSystemSid, GenericAll);
        }

        [Theory]
        [InlineData(HandleType.ProcessHandle, 0x00020410u, 0x00020BEAu, 0x00121001u, 0x001FFFFFu)]
        [InlineData(HandleType.ThreadHandle, 0x00020048u, 0x00020437u, 0x00121800u, 0x001FFFFFu)]
        [InlineData(HandleType.TokenHandle, 0x0002001Au, 0x000201E0u, 0x00020005u, 0x000F01FFu)]
        [InlineData(HandleType.JobHandle, 0x00020004u, 0x0002000Bu, 0x00120000u, 0x001F003Fu)]
        [InlineData(HandleType.MutexHandle, 0x00020001u, 0x00020000u, 0x00120000u, 0x001F0001u)]
        [InlineData(HandleType.EventHandle, 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u)]
        [InlineData(HandleType.TimerHandle, 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u)]
        [InlineData(HandleType.SemaphoreHandle, 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u)]
        [InlineData(HandleType.SectionHandle, 0x00020005u, 0x00020002u, 0x00020008u, 0x000F001Fu)]
        [InlineData(HandleType.IoCompletionHandle, 0x00020001u, 0x00020002u, 0x00120000u, 0x001F0003u)]
        [InlineData(HandleType.FileHandle, 0x00120089u, 0x00120116u, 0x001200A0u, 0x001F01FFu)]
        [InlineData(HandleType.RegistryKeyHandle, 0x00020019u, 0x00020006u, 0x00020039u, 0x000F003Fu)]
        [InlineData(HandleType.DirectoryHandle, 0x00020003u, 0x0002000Cu, 0x00020003u, 0x000F000Fu)]
        [InlineData(HandleType.WindowStationHandle, 0x00020303u, 0x0002001Cu, 0x00020060u, 0x000F037Fu)]
        [InlineData(HandleType.DesktopHandle, 0x00020041u, 0x000200BEu, 0x00020100u, 0x000F01FFu)]
        public void TypeHasTheMappingOfItsNtType(HandleType Type, uint Read, uint Write, uint Execute, uint All)
        {
            GENERIC_MAPPING Mapping = Assert.NotNull(NtQuerySecurityObject.GenericMappingOf(Type));

            Assert.Equal((Read, Write, Execute, All), (Mapping.GenericRead, Mapping.GenericWrite, Mapping.GenericExecute, Mapping.GenericAll));
        }

        [Theory]
        [InlineData(HandleType.PortHandle)]
        [InlineData(HandleType.WorkerFactoryHandle)]
        [InlineData(HandleType.WaitCompletionPacketHandle)]
        public void TypeWithNoRowHasNoMapping(HandleType Type)
        {
            Assert.Null(NtQuerySecurityObject.GenericMappingOf(Type));
        }

        [Fact]
        public void NamedEventGetsTheEventRights()
        {
            GENERIC_MAPPING Event = NtQuerySecurityObject.GenericMappingOf(HandleType.EventHandle).Value;
            List<Ace> Aces = AcesOf(NtQuerySecurityObject.DaclOf(new WinToken { User = User.Standard }, Event));

            Assert.Equal(3, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.InteractiveUserSid, 0x001F0003);
            AssertAce(Aces[1], NtQueryInformationToken.LocalSystemSid, 0x001F0003);
            AssertAce(Aces[2], NtQueryInformationToken.InteractiveLogonSid, 0x00120001);
        }

        [Theory]
        [InlineData(User.Standard, NtQuerySecurityObject.FileAceFlags, 0x10)]
        [InlineData(User.Standard, NtQuerySecurityObject.FolderAceFlags, 0x13)]
        [InlineData(User.Admin, NtQuerySecurityObject.FileAceFlags, 0x10)]
        [InlineData(User.Admin, NtQuerySecurityObject.FolderAceFlags, 0x13)]
        public void FileAndFolderGetTheInheritedEntriesOfAProfileFolder(User User, byte AceFlags, byte Expected)
        {
            List<Ace> Aces = AcesOf(NtQuerySecurityObject.FileDaclOf(new WinToken { User = User }, AceFlags));

            Assert.Equal(3, Aces.Count);
            Assert.All(Aces, Entry => Assert.Equal((AccessAllowed, Expected, 0x001F01FFu), (Entry.Type, Entry.Flags, Entry.Mask)));
            Assert.Equal(NtQueryInformationToken.InteractiveUserSid, Aces[0].Sid);
            Assert.Equal(NtQueryInformationToken.LocalSystemSid, Aces[1].Sid);
            Assert.Equal(NtQueryInformationToken.AdministratorsSid, Aces[2].Sid);
        }

        [Fact]
        public void UnmeasuredRuleNamesSystemOnceForAFileOfTheSystemToken()
        {
            List<Ace> Aces = AcesOf(NtQuerySecurityObject.FileDaclOf(new WinToken { User = User.System }, NtQuerySecurityObject.FileAceFlags));

            Assert.Equal(2, Aces.Count);
            Assert.Equal(NtQueryInformationToken.LocalSystemSid, Aces[0].Sid);
            Assert.Equal(NtQueryInformationToken.AdministratorsSid, Aces[1].Sid);
        }

        [Fact]
        public void MappedDaclKeepsTheSizeAndOrderOfTheDefaultDacl()
        {
            WinToken Token = new WinToken { User = User.Standard };
            byte[] Default = NtQueryInformationToken.DefaultDaclOf(Token);
            byte[] Mapped = NtQuerySecurityObject.DaclOf(Token, NtCreateFile.FileGenericMapping);

            Assert.Equal(Default.Length, Mapped.Length);
            Assert.Equal(AcesOf(Default).Select(Entry => Entry.Sid), AcesOf(Mapped).Select(Entry => Entry.Sid));
            Assert.Equal(new[] { 0x001F01FFu, 0x001F01FFu, 0x001200A9u }, AcesOf(Mapped).Select(Entry => Entry.Mask));
        }

        [Fact]
        public void ObjectNamedInTheSessionDirectoryGetsEveryRightOfItsType()
        {
            GENERIC_MAPPING Event = NtQuerySecurityObject.GenericMappingOf(HandleType.EventHandle).Value;
            List<Ace> Aces = AcesOf(NtQuerySecurityObject.SessionNamedDaclOf(new WinToken { User = User.Standard }, Event));

            Assert.Equal(3, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.LocalSystemSid, 0x001F0003);
            AssertAce(Aces[1], NtQueryInformationToken.InteractiveUserSid, 0x001F0003);
            AssertAce(Aces[2], NtQueryInformationToken.InteractiveLogonSid, 0x001F0003);
        }

        [Fact]
        public void SessionDirectoryNamesTheOwnerOfTheFullHalf()
        {
            GENERIC_MAPPING Event = NtQuerySecurityObject.GenericMappingOf(HandleType.EventHandle).Value;
            List<Ace> Aces = AcesOf(NtQuerySecurityObject.SessionNamedDaclOf(new WinToken { User = User.Admin }, Event));

            Assert.Equal(3, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.LocalSystemSid, 0x001F0003);
            AssertAce(Aces[1], NtQueryInformationToken.AdministratorsSid, 0x001F0003);
            AssertAce(Aces[2], NtQueryInformationToken.InteractiveLogonSid, 0x001F0003);
        }

        [Fact]
        public void SessionDirectoryNamesTheLogonSidOfTheSessionForEveryToken()
        {
            GENERIC_MAPPING Mutant = NtQuerySecurityObject.GenericMappingOf(HandleType.MutexHandle).Value;
            ServiceLogon Service = ServiceLogon.For("Probe");
            List<Ace> OfSystem = AcesOf(NtQuerySecurityObject.SessionNamedDaclOf(new WinToken { User = User.System }, Mutant));
            List<Ace> OfService = AcesOf(NtQuerySecurityObject.SessionNamedDaclOf(new WinToken { User = User.System, ServiceLogon = Service }, Mutant));

            Assert.Equal(3, OfSystem.Count);
            AssertAce(OfSystem[0], NtQueryInformationToken.LocalSystemSid, 0x001F0001);
            AssertAce(OfSystem[1], NtQueryInformationToken.AdministratorsSid, 0x001F0001);
            AssertAce(OfSystem[2], NtQueryInformationToken.InteractiveLogonSid, 0x001F0001);

            Assert.Equal(2, OfService.Count);
            AssertAce(OfService[0], NtQueryInformationToken.LocalSystemSid, 0x001F0001);
            AssertAce(OfService[1], NtQueryInformationToken.InteractiveLogonSid, 0x001F0001);
        }

        [Fact]
        public void PipeGetsTheDaclRtlDefaultNpAclBuilds()
        {
            List<Ace> Aces = AcesOf(NtQuerySecurityObject.PipeDaclOf(new WinToken { User = User.Standard }));

            Assert.Equal(5, Aces.Count);
            AssertAce(Aces[0], NtQueryInformationToken.LocalSystemSid, 0x001F01FF);
            AssertAce(Aces[1], NtQueryInformationToken.AdministratorsSid, 0x001F01FF);
            AssertAce(Aces[2], NtQueryInformationToken.InteractiveUserSid, 0x001F01FF);
            AssertAce(Aces[3], NtQueryInformationToken.EveryoneSid, 0x00120089);
            AssertAce(Aces[4], NtQueryInformationToken.AnonymousLogonSid, 0x00120089);
        }

        [Fact]
        public void PipeNamesAdministratorsTwiceForTheFullHalf()
        {
            List<Ace> Aces = AcesOf(NtQuerySecurityObject.PipeDaclOf(new WinToken { User = User.Admin }));

            Assert.Equal(5, Aces.Count);
            AssertAce(Aces[1], NtQueryInformationToken.AdministratorsSid, 0x001F01FF);
            AssertAce(Aces[2], NtQueryInformationToken.AdministratorsSid, 0x001F01FF);
        }

        [Fact]
        public void PipeNamesThePackageBeforeTheOwner()
        {
            byte[] Package = NtQueryInformationToken.BuildSid(15, 2, 1, 2, 3, 4, 5, 6, 7);
            List<Ace> Aces = AcesOf(NtQuerySecurityObject.PipeDaclOf(new WinToken { User = User.Standard, AppContainerSid = [.. Package] }));

            Assert.Equal(6, Aces.Count);
            AssertAce(Aces[1], NtQueryInformationToken.AdministratorsSid, 0x001F01FF);
            AssertAce(Aces[2], Package, 0x001F01FF);
            AssertAce(Aces[3], NtQueryInformationToken.InteractiveUserSid, 0x001F01FF);
            AssertAce(Aces[4], NtQueryInformationToken.EveryoneSid, 0x00120089);
        }

        [Fact]
        public void OnlyAPipeWithNoNameTakesTheTokenDefault()
        {
            WinFile Anonymous = new WinFile { Device = true, Pipe = GuestNamedPipe.CreatePrefix(GuestNamedPipe.NextAnonymousPath()) };
            WinFile Named = new WinFile { Device = true, Pipe = GuestNamedPipe.CreatePrefix(GuestNamedPipe.DeviceName + "\\Probe") };
            WinFile Stream = new WinFile { Device = true, HostStream = HostStreamKind.Output };
            WinFile Device = new WinFile { Device = true };

            Assert.False(NtQuerySecurityObject.AnswersPipeDacl(Anonymous));
            Assert.True(NtQuerySecurityObject.AnswersPipeDacl(Named));
            Assert.True(NtQuerySecurityObject.AnswersPipeDacl(Stream));
            Assert.False(NtQuerySecurityObject.AnswersPipeDacl(Device));
        }

        [Fact]
        public void MappingLeavesNoGenericRightAndNoRightOutsideTheType()
        {
            GENERIC_MAPPING Section = NtQuerySecurityObject.GenericMappingOf(HandleType.SectionHandle).Value;
            byte[] Acl = NtAccessCheck.BuildAcl(NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.EveryoneSid, 0xF01F0000));

            NtAccessCheck.MapAclRights(Acl, Section);

            Assert.Equal(0x000F001Fu, AcesOf(Acl)[0].Mask);
        }

        [Fact]
        public void FullHalfIsOwnedByAdministratorsAndTheLimitedHalfByTheUser()
        {
            Assert.Equal(NtQueryInformationToken.AdministratorsSid, NtQueryInformationToken.OwnerOf(new WinToken { User = User.Admin }));
            Assert.Equal(NtQueryInformationToken.InteractiveUserSid, NtQueryInformationToken.OwnerOf(new WinToken { User = User.Standard }));
            Assert.Equal(NtQueryInformationToken.AdministratorsSid, NtQueryInformationToken.OwnerOf(new WinToken { User = User.System }));
        }

        [Fact]
        public void DefaultDaclGrantsTheOwnerOfBothHalves()
        {
            foreach (User User in new[] { User.Standard, User.Admin })
            {
                WinToken Token = new WinToken { User = User };
                AssertAce(AcesOf(NtQueryInformationToken.DefaultDaclOf(Token))[0], NtQueryInformationToken.OwnerOf(Token), GenericAll);
            }
        }

        [Fact]
        public void DisabledGroupsDoNotChangeIt()
        {
            WinToken Token = new WinToken { User = User.Standard };
            WinToken EffectiveOnly = Token.Duplicate(TokenType.Impersonation, SecurityImpersonationLevel.SecurityImpersonation, true);

            Assert.Equal(NtQueryInformationToken.DefaultDaclOf(Token), NtQueryInformationToken.DefaultDaclOf(EffectiveOnly));
        }
    }
}
