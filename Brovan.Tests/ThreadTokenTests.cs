using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class ThreadTokenTests
    {
        private const SecurityImpersonationLevel Impersonation = SecurityImpersonationLevel.SecurityImpersonation;
        private const SecurityImpersonationLevel Identification = SecurityImpersonationLevel.SecurityIdentification;

        private static readonly byte[] Package = NtQueryInformationToken.BuildSid(15, 2, 1, 2, 3, 4, 5, 6, 7);
        private static readonly byte[] OtherPackage = NtQueryInformationToken.BuildSid(15, 2, 7, 6, 5, 4, 3, 2, 1);

        private static readonly ulong ImpersonateBit = PrivilegeMasks.Bit(PrivilegeMasks.Impersonate);

        private static WinToken Primary(uint IntegrityRid = NtQueryInformationToken.MediumIntegrityRid)
            => new WinToken { User = User.Standard, InitialIntegrityRid = IntegrityRid };

        private static WinToken Given(uint IntegrityRid = NtQueryInformationToken.MediumIntegrityRid, User User = User.Standard,
            SecurityImpersonationLevel Level = Impersonation)
            => new WinToken { Type = TokenType.Impersonation, User = User, ImpersonationLevel = Level, InitialIntegrityRid = IntegrityRid };

        private static WinToken Restricted(TokenType Type, uint IntegrityRid) => new WinToken
        {
            Type = Type,
            User = User.Standard,
            RestrictedSids = [[.. NtQueryInformationToken.EveryoneSid]],
            InitialIntegrityRid = IntegrityRid,
        };

        private static WinToken Packaged(TokenType Type, byte[] Sid) => new WinToken { Type = Type, User = User.Standard, AppContainerSid = [.. Sid] };

        private static SecurityImpersonationLevel Level(WinToken ProcessToken, WinToken Token) => NtQueryInformationToken.LevelOnThread(ProcessToken, Token);

        [Fact]
        public void TheProcessMustDominateTheTokensIntegrityLevel()
        {
            Assert.Equal(Impersonation, Level(Primary(), Given()));
            Assert.Equal(Impersonation, Level(Primary(), Given(NtQueryInformationToken.LowIntegrityRid)));
            Assert.Equal(Identification, Level(Primary(NtQueryInformationToken.LowIntegrityRid), Given()));
        }

        [Fact]
        public void TheProcessMustHaveTheTokensUser()
        {
            Assert.Equal(Identification, Level(Primary(), Given(NtQueryInformationToken.LowIntegrityRid, User.System)));
        }

        [Fact]
        public void ARestrictedTokenGoesOnlyToARestrictedProcess()
        {
            WinToken Token = Restricted(TokenType.Impersonation, NtQueryInformationToken.LowIntegrityRid);

            Assert.Equal(Identification, Level(Primary(), Token));
            Assert.Equal(Impersonation, Level(Restricted(TokenType.Primary, NtQueryInformationToken.LowIntegrityRid), Token));
            Assert.Equal(Impersonation, Level(Restricted(TokenType.Primary, NtQueryInformationToken.MediumIntegrityRid), Given()));
        }

        [Fact]
        public void AProcessInAPackageTakesOnlyATokenOfItsPackage()
        {
            WinToken Token = Packaged(TokenType.Impersonation, Package);

            Assert.Equal(Impersonation, Level(Packaged(TokenType.Primary, Package), Token));
            Assert.Equal(Identification, Level(Packaged(TokenType.Primary, OtherPackage), Token));
            Assert.Equal(Identification, Level(Packaged(TokenType.Primary, Package), Given(NtQueryInformationToken.LowIntegrityRid)));
            Assert.Equal(Impersonation, Level(Primary(), Token));
        }

        [Fact]
        public void TheEnabledPrivilegeKeepsAnyLevel()
        {
            WinToken Token = Given(NtQueryInformationToken.SystemIntegrityRid, User.System, SecurityImpersonationLevel.SecurityDelegation);
            WinToken Enabled = new WinToken { User = User.Standard, InitialPrivileges = new PrivilegeMasks(ImpersonateBit, ImpersonateBit, 0) };
            WinToken Disabled = new WinToken { User = User.Standard, InitialPrivileges = new PrivilegeMasks(ImpersonateBit, 0, 0) };

            Assert.Equal(SecurityImpersonationLevel.SecurityDelegation, Level(Enabled, Token));
            Assert.Equal(Identification, Level(Disabled, Token));
        }

        [Fact]
        public void ACopyAtAnotherLevelKeepsTheModifiedId()
        {
            WinToken Source = new WinToken { Type = TokenType.Impersonation, User = User.Standard, InitialPrivileges = PrivilegeMasks.AtLogon(PrivilegeMasks.ValidBits) };

            foreach (bool EffectiveOnly in new[] { false, true })
            {
                WinToken Copy = Source.Duplicate(TokenType.Impersonation, Identification, EffectiveOnly);

                Assert.Equal(Source.ModifiedId, Copy.ModifiedId);
                Assert.NotEqual(Source.TokenId, Copy.TokenId);
            }
        }

        [Fact]
        public void ALevelBelowImpersonationIsNotChecked()
        {
            WinToken Low = Primary(NtQueryInformationToken.LowIntegrityRid);

            Assert.Equal(Identification, Level(Low, Given(Level: Identification)));
            Assert.Equal(SecurityImpersonationLevel.SecurityAnonymous, Level(Low, Given(Level: SecurityImpersonationLevel.SecurityAnonymous)));
        }
    }
}
