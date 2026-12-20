using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Xunit;

namespace Brovan.Tests
{
    public sealed class WindowStationTests
    {
        private static readonly uint[] SharedSection = { 1024, 20480, 768 };

        private const AccessMask GenericRead = AccessMask.GenericRead;
        private const AccessMask CreateDesktop = (AccessMask)0x8;

        [Theory]
        [InlineData(0x2F1B4ul, "Service-0x0-2f1b4$")]
        [InlineData(0x3E7ul, "Service-0x0-3e7$")]
        [InlineData(0x1_0000_00AAul, "Service-0x1-aa$")]
        public void GeneratedNameCarriesTheLogonId(ulong LogonId, string Expected)
        {
            Assert.Equal(Expected, WinWindowStation.ServiceName(LogonId));
        }

        [Fact]
        public void InteractiveLogonGetsWinSta0InItsSession()
        {
            WinWindowStation Station = WinWindowStation.ForLogon(WinToken.InteractiveLogonId, SharedSection);

            Assert.Equal("WinSta0", Station.Name);
            Assert.Equal(WinToken.InteractiveSessionDirectory + "\\Windows\\WindowStations", Station.Directory);
            Assert.Equal(Station.Directory + "\\WinSta0", Station.FullName);
            Assert.True(Station.Interactive);
            Assert.NotNull(Station.DefaultDesktop);
            Assert.Equal(20480u, Station.DefaultDesktop.HeapKilobytes);
        }

        [Fact]
        public void ServiceLogonGetsItsGeneratedNameInSessionZero()
        {
            WinWindowStation Station = WinWindowStation.ForLogon(WinToken.SystemLogonId, SharedSection);

            Assert.Equal(WinWindowStation.ServiceName(WinToken.SystemLogonId), Station.Name);
            Assert.Equal("\\Windows\\WindowStations\\Service-0x0-3e7$", Station.FullName);
            Assert.False(Station.Interactive);
            Assert.Equal(768u, Station.DefaultDesktop.HeapKilobytes);
        }

        [Fact]
        public void CreatedStationTakesNoInputAndHasNoDesktop()
        {
            WinWindowStation Logon = WinWindowStation.ForLogon(WinToken.InteractiveLogonId, SharedSection);
            WinWindowStation Created = WinWindowStation.Create(WinWindowStation.ServiceName(WinToken.InteractiveLogonId), Logon.Directory, SharedSection[2]);

            Assert.Equal(Logon.Directory + "\\Service-0x0-2f1b4$", Created.FullName);
            Assert.Equal(Created.FullName, Created.ObjectId);
            Assert.Equal(HandleType.WindowStationHandle, Created.ObjectType);
            Assert.False(Created.Interactive);
            Assert.Null(Created.UserSid);
            Assert.Null(Created.DefaultDesktop);
        }

        [Fact]
        public void StationAccessFollowsTheTypeMapping()
        {
            Assert.Equal((AccessMask)0x0002030B, StationAccess(GenericRead | CreateDesktop));
            Assert.Equal((AccessMask)0x0002001C, StationAccess(AccessMask.GenericWrite));
            Assert.Equal((AccessMask)0x00020060, StationAccess(AccessMask.GenericExecute));
            Assert.Equal(WinWindowStation.AllAccess, StationAccess(AccessMask.GenericAll));
            Assert.Equal(WinWindowStation.AllAccess, StationAccess(AccessMask.MaximumAllowed));
            Assert.Equal(WinWindowStation.ReadAttributes | CreateDesktop, StationAccess(WinWindowStation.ReadAttributes | CreateDesktop));
        }

        [Fact]
        public void StationCreateRefusesARightTheTypeDoesNotHave()
        {
            Assert.False(WinWindowStation.TryMapAccess(WinWindowStation.AllAccess | AccessMask.Synchronize, out _));
            Assert.False(WinWindowStation.TryMapAccess(AccessMask.GenericAll | AccessMask.Synchronize, out _));
            Assert.False(WinWindowStation.TryMapAccess(WinWindowStation.AllAccess | (AccessMask)0x80, out _));
            Assert.False(WinWindowStation.TryMapAccess(WinWindowStation.AllAccess | (AccessMask)0x400, out _));
            Assert.True(WinWindowStation.TryMapAccess(WinWindowStation.AllAccess, out AccessMask Granted));
            Assert.Equal(WinWindowStation.AllAccess, Granted);
            Assert.Equal(WinWindowStation.AllAccess, StationAccess(AccessMask.MaximumAllowed | WinWindowStation.AllAccess));
        }

        private static AccessMask StationAccess(AccessMask Desired)
        {
            Assert.True(WinWindowStation.TryMapAccess(Desired, out AccessMask Granted));
            return Granted;
        }

        [Fact]
        public void LogonStationListsItsDefaultDesktop()
        {
            WinWindowStation Station = WinWindowStation.ForLogon(WinToken.InteractiveLogonId, SharedSection);

            Assert.Same(Station.DefaultDesktop, Station.CreateOrOpenDesktop("default", OpenIf: true));
            Assert.Equal(Station.FullName + "\\Default", Station.DefaultDesktop.ObjectId);
            Assert.True(Station.DefaultDesktop.IsInputDesktop);
        }

        [Fact]
        public void DesktopBelongsToTheStationItWasCreatedOn()
        {
            WinWindowStation Logon = WinWindowStation.ForLogon(WinToken.InteractiveLogonId, SharedSection);
            WinWindowStation Alternate = WinWindowStation.Create("Service-0x0-2f1b4$", Logon.Directory, SharedSection[2]);

            WinDesktop Desktop = Alternate.CreateOrOpenDesktop("sbox_alternate_desktop_0x1A2B", OpenIf: true);

            Assert.Same(Alternate, Desktop.Station);
            Assert.Equal("sbox_alternate_desktop_0x1A2B", Desktop.Name);
            Assert.Equal(HandleType.DesktopHandle, Desktop.ObjectType);
            Assert.Equal(768u, Desktop.HeapKilobytes);
            Assert.False(Desktop.IsInputDesktop);
            Assert.NotNull(Logon.CreateOrOpenDesktop(Desktop.Name, OpenIf: false));
        }

        [Fact]
        public void DesktopsOfOneNameOnTwoStationsHaveTwoIds()
        {
            WinWindowStation Logon = WinWindowStation.ForLogon(WinToken.InteractiveLogonId, SharedSection);
            WinWindowStation Alternate = WinWindowStation.Create("Service-0x0-2f1b4$", Logon.Directory, SharedSection[2]);

            WinDesktop Desktop = Alternate.CreateOrOpenDesktop(WinDesktop.DefaultName, OpenIf: true);

            Assert.Equal(Alternate.FullName + "\\Default", Desktop.ObjectId);
            Assert.NotEqual(Logon.DefaultDesktop.ObjectId, Desktop.ObjectId);
        }

        [Fact]
        public void SecondCreateOpensTheDesktopOnlyWithOpenIf()
        {
            WinWindowStation Station = WinWindowStation.Create("Station", WinWindowStation.DirectoryName, SharedSection[2]);
            WinDesktop First = Station.CreateOrOpenDesktop("Work", OpenIf: false);

            Assert.Same(First, Station.CreateOrOpenDesktop("WORK", OpenIf: true));
            Assert.Null(Station.CreateOrOpenDesktop("work", OpenIf: false));
        }

        [Fact]
        public void NewDesktopOnTheInteractiveStationIsNotTheInputDesktop()
        {
            WinWindowStation Station = WinWindowStation.ForLogon(WinToken.InteractiveLogonId, SharedSection);

            WinDesktop Desktop = Station.CreateOrOpenDesktop("Second", OpenIf: true);

            Assert.False(Desktop.IsInputDesktop);
            Assert.Equal(20480u, Desktop.HeapKilobytes);
        }

        [Fact]
        public void DesktopKeepsTheHeapSizeItWasCreatedWith()
        {
            WinWindowStation Station = WinWindowStation.ForLogon(WinToken.InteractiveLogonId, SharedSection);

            WinDesktop Sized = Station.CreateOrOpenDesktop("Sized", OpenIf: true, HeapKilobytes: 4096);

            Assert.Equal(4096u, Sized.HeapKilobytes);
            Assert.Same(Sized, Station.CreateOrOpenDesktop("Sized", OpenIf: true, HeapKilobytes: 8192));
            Assert.Equal(4096u, Sized.HeapKilobytes);
            Assert.Equal(20480u, Station.CreateOrOpenDesktop("Plain", OpenIf: true, HeapKilobytes: 0).HeapKilobytes);
        }

        [Fact]
        public void LastCloseForgetsTheDesktopButNotTheDefault()
        {
            WinWindowStation Station = WinWindowStation.ForLogon(WinToken.InteractiveLogonId, SharedSection);
            WinDesktop Desktop = Station.CreateOrOpenDesktop("Second", OpenIf: true);

            Station.DesktopClosed(Desktop);
            Station.DesktopClosed(Station.DefaultDesktop);

            Assert.NotNull(Station.CreateOrOpenDesktop("Second", OpenIf: false));
            Assert.Same(Station.DefaultDesktop, Station.CreateOrOpenDesktop(WinDesktop.DefaultName, OpenIf: true));
        }

        [Fact]
        public void LateCloseOfAnOldDesktopKeepsItsSuccessor()
        {
            WinWindowStation Station = WinWindowStation.Create("Station", WinWindowStation.DirectoryName, SharedSection[2]);
            WinDesktop Old = Station.CreateOrOpenDesktop("Work", OpenIf: true);
            Station.DesktopClosed(Old);
            WinDesktop Successor = Station.CreateOrOpenDesktop("Work", OpenIf: true);

            Station.DesktopClosed(Old);

            Assert.NotSame(Old, Successor);
            Assert.Same(Successor, Station.CreateOrOpenDesktop("Work", OpenIf: true));
        }

        [Fact]
        public void DesktopAccessFollowsTheTypeMapping()
        {
            Assert.Equal((AccessMask)0x00020041, WinDesktop.MapAccess(GenericRead));
            Assert.Equal((AccessMask)0x000200BE, WinDesktop.MapAccess(AccessMask.GenericWrite));
            Assert.Equal((AccessMask)0x00020100, WinDesktop.MapAccess(AccessMask.GenericExecute));
            Assert.Equal(WinDesktop.AllAccess, WinDesktop.MapAccess(AccessMask.GenericAll));
            Assert.Equal(WinDesktop.AllAccess, WinDesktop.MapAccess(AccessMask.MaximumAllowed));
            Assert.Equal((AccessMask)0x000E0003, WinDesktop.MapAccess((AccessMask)0x000E0003));
            Assert.Equal((AccessMask)0x2, WinDesktop.MapAccess((AccessMask)0x2));
        }

        [Fact]
        public void DesktopCreateDropsARightTheTypeDoesNotHave()
        {
            Assert.Equal(WinDesktop.AllAccess, WinDesktop.MapAccess(AccessMask.GenericAll | AccessMask.Synchronize));
            Assert.Equal(WinDesktop.AllAccess, WinDesktop.MapAccess(AccessMask.MaximumAllowed | AccessMask.Synchronize));
            Assert.Equal(WinDesktop.AllAccess, WinDesktop.MapAccess(WinDesktop.AllAccess | (AccessMask)0x200));
            Assert.Equal(WinDesktop.AllAccess, WinDesktop.MapAccess(AccessMask.MaximumAllowed | WinDesktop.AllAccess));
        }
    }
}
