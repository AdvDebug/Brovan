using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class LaunchAdmissionTests
    {
        private static LaunchRequest RequestFor(string ImagePath, string CommandLine = "")
            => new LaunchRequest(ImagePath, CommandLine, "", false, null, null, 0);

        [Fact]
        public void AMissingProgramIsRefusedBeforeAnyRecordIsBuilt()
        {
            string Missing = @"C:\brovan-" + Guid.NewGuid().ToString("N") + @"\missing.exe";

            Assert.False(GuestProcessLauncher.TryAdmit(RequestFor(Missing), out _, out NTSTATUS Status));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND, Status);

            bool Built = false;
            Assert.False(GuestProcessLauncher.TryStart(RequestFor(Missing), (uint _, byte[] _, out NTSTATUS Refusal) =>
            {
                Built = true;
                Refusal = NTSTATUS.STATUS_UNSUCCESSFUL;
                return null;
            }, out _, out Status));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND, Status);
            Assert.False(Built);
        }

        [Fact]
        public void APathWithNoDriveIsRefused()
        {
            Assert.False(GuestProcessLauncher.TryAdmit(RequestFor(@"\\server\share\program.exe"), out _, out NTSTATUS Status));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_PATH_SYNTAX_BAD, Status);
        }

        [Theory]
        [InlineData(ProcessInheritance.StdHandleRequestDuplicate, false, true)]
        [InlineData(ProcessInheritance.StdHandleAlwaysDuplicate, false, true)]
        [InlineData(ProcessInheritance.StdHandleRequestDuplicate, true, false)]
        [InlineData(ProcessInheritance.StdHandleAlwaysDuplicate, true, false)]
        [InlineData(0u, false, false)]
        [InlineData(0u, true, false)]
        public void StandardHandlesAreDuplicatedOnlyWhenNothingIsInherited(uint StdHandleState, bool InheritHandles, bool Duplicated)
        {
            Assert.Equal(Duplicated, ProcessInheritance.DuplicatesStandardHandles(StdHandleState, InheritHandles));
        }

        [Fact]
        public void AnEmptyPathIsRefused()
        {
            Assert.False(GuestProcessLauncher.TryAdmit(RequestFor(" "), out _, out NTSTATUS Status));
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, Status);
        }
    }
}
