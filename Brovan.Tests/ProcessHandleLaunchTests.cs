using System.Text;
using Brovan.Core.Emulation.OS.Windows;
using Xunit;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Tests
{
    public sealed class ProcessHandleLaunchTests : IDisposable
    {
        private readonly List<RemoteGuestProcess> _watched = new List<RemoteGuestProcess>();

        // The watch list and the release queue are static, so a test takes out what it put in.
        public void Dispose()
        {
            foreach (RemoteGuestProcess Remote in _watched)
            {
                Remote.Detach();
                Remote.Unwatch();
            }

            GuestSession.DrainQueuedReleases();
        }

        private RemoteGuestProcess Watched(uint ProcessId, in MemberIncarnation Member, long Cell, ulong PebAddress = 0, ulong ProcessParameters = 0)
        {
            RemoteGuestProcess Remote = RemoteGuestProcess.Adopt(ProcessId, Member, Cell, null, null, PebAddress, ProcessParameters);
            if (!_watched.Contains(Remote))
                _watched.Add(Remote);

            return Remote;
        }

        private static readonly MemberIncarnation Creator = new MemberIncarnation(1, 0x1111_0000_2222, 7);
        private static readonly MemberIncarnation Sibling = new MemberIncarnation(3, 0x3333_0000_4444, 9);
        private const string SiblingPath = @"C:\Programs\sibling.exe";
        private const long SiblingCreated = 0x01DC_0000_1234_5678;

        private const string CreatorPath = @"C:\Programs\creator.exe";
        private const long CreatorCreated = 0x01DC_0000_0000_1000;

        private static WinProcess OwnProcess() => new WinProcess
        {
            PID = 0x1200,
            PPID = 0x44,
            Name = "creator.exe",
            Path = CreatorPath,
            CreationTime = CreatorCreated,
            Arch = BinaryArchitecture.x86,
            MainThreadId = 0x1204,
        };

        private WinProcess LiveSibling()
            => new WinProcess
            {
                PID = 0x2300,
                PPID = 0x1200,
                Name = "sibling.exe",
                Path = SiblingPath,
                CreationTime = SiblingCreated,
                Arch = BinaryArchitecture.x64,
                MainThreadId = 0x2304,
                Remote = Watched(0x2300, Sibling, GuestSession.NoCell, 0x7FF0_0000, 0x1_0000),
            };

        private static ProcessHandleSubject RoundTrip(in ProcessHandleSubject Subject)
        {
            using MemoryStream Buffer = new MemoryStream();
            using (BinaryWriter Writer = new BinaryWriter(Buffer, Encoding.UTF8, true))
                Subject.Write(Writer);

            Buffer.Position = 0;
            using BinaryReader Reader = new BinaryReader(Buffer, Encoding.UTF8);
            ProcessHandleSubject Read = ProcessHandleSubject.Read(Reader);
            Assert.Equal(Buffer.Length, Buffer.Position);
            return Read;
        }

        [Fact]
        public void ALiveSubjectCrossesAsItsIncarnation()
        {
            WinProcess Subject = LiveSibling();
            Assert.True(ProcessHandleLaunch.TryDescribe(Subject, OwnProcess(), Creator, 0x1000, 0x2000, out ProcessHandleSubject Described));

            long Cell = (5L << 32) | 12;
            ProcessHandleSubject Read = RoundTrip(Described with { DeliveryCell = Cell });

            Assert.Equal(Sibling, Read.Member);
            Assert.Equal(0x2300u, Read.ProcessId);
            Assert.Equal(0x1200u, Read.ParentProcessId);
            Assert.Equal("sibling.exe", Read.ImageName);
            Assert.Equal(SiblingPath, Read.ImagePath);
            Assert.Equal(SiblingCreated, Read.CreationTime);
            Assert.Equal((uint)BinaryArchitecture.x64, Read.Architecture);
            Assert.Equal(0x2304u, Read.MainThreadId);
            Assert.Equal(0x7FF0_0000ul, Read.PebAddress);
            Assert.Equal(0x1_0000ul, Read.ProcessParameters);
            Assert.Equal(Cell, Read.DeliveryCell);
            Assert.False(Read.Ended);
        }

        [Fact]
        public void TheCreatorCrossesAsItsOwnIncarnation()
        {
            WinProcess Own = OwnProcess();
            Assert.True(ProcessHandleLaunch.TryDescribe(Own, Own, Creator, 0x1000, 0x2000, out ProcessHandleSubject Described));

            ProcessHandleSubject Read = RoundTrip(Described);

            Assert.Equal(Creator, Read.Member);
            Assert.Equal(0x1200u, Read.ProcessId);
            Assert.Equal(0x44u, Read.ParentProcessId);
            Assert.Equal("creator.exe", Read.ImageName);
            Assert.Equal(CreatorPath, Read.ImagePath);
            Assert.Equal(CreatorCreated, Read.CreationTime);
            Assert.Equal((uint)BinaryArchitecture.x86, Read.Architecture);
            Assert.Equal(0x1000ul, Read.PebAddress);
            Assert.Equal(0x2000ul, Read.ProcessParameters);
            Assert.Equal(GuestSession.NoCell, Read.DeliveryCell);
            Assert.False(Read.Ended);
        }

        [Fact]
        public void AnEndedSubjectKeepsItsExitCode()
        {
            ProcessHandleSubject Ended = new ProcessHandleSubject(Sibling, 0x2300, 0x1200, "sibling.exe", SiblingPath, SiblingCreated, (uint)BinaryArchitecture.x64, 0x2304, 0x7FF0_0000, 0x1_0000,
                GuestSession.NoCell, true, 9);

            ProcessHandleSubject Read = RoundTrip(Ended);

            Assert.Equal(Ended, Read);
            Assert.True(Read.Ended);
            Assert.Equal(9u, Read.ExitCode);
        }

        [Fact]
        public void AnEndedSubjectIsDescribedFromItsLatch()
        {
            WinProcess Subject = new WinProcess
            {
                PID = 0x2300,
                Name = "sibling.exe",
                Arch = BinaryArchitecture.x64,
                Remote = RemoteGuestProcess.AdoptEnded(0x2300, Sibling, 9, null, 0x7FF0_0000, 0x1_0000),
            };

            Assert.True(ProcessHandleLaunch.TryDescribe(Subject, OwnProcess(), Creator, 0x1000, 0x2000, out ProcessHandleSubject Described));
            ProcessHandleSubject Read = RoundTrip(Described);

            Assert.Equal(Sibling, Read.Member);
            Assert.True(Read.Ended);
            Assert.Equal(9u, Read.ExitCode);
            Assert.Equal(GuestSession.NoCell, Read.DeliveryCell);
        }

        private static ProcessHandleSubject Delivered()
            => new ProcessHandleSubject(Sibling, 0x2300, 0x1200, "sibling.exe", SiblingPath, SiblingCreated, (uint)BinaryArchitecture.x64, 0x2304, 0x7FF0_0000, 0x1_0000, GuestSession.NoCell, false, 0);

        [Fact]
        public void ASubjectThatExitedArrivesEndedWithItsCode()
        {
            RemoteGuestProcess Remote = ProcessHandleLaunch.Build(null, Delivered(), DeliveredMember.Exited, GuestSession.NoCell, 9);

            Assert.True(Remote.EndLatched);
            Assert.True(Remote.HasExited);
            Assert.Equal(9u, Remote.ExitCode);
            Assert.Equal(Sibling, Remote.Incarnation);
            Assert.True(Remote.EndObject.IsSignaledFor(null, null));
            Assert.Equal(NTSTATUS.STATUS_PROCESS_IS_TERMINATING, Remote.Terminate(1));
            Assert.Equal(9u, Remote.ExitCode);
        }

        [Fact]
        public void AHostThatPublishedNoCodeArrivesEndedAbnormally()
        {
            RemoteGuestProcess Remote = ProcessHandleLaunch.Build(null, Delivered(), DeliveredMember.Ended, GuestSession.NoCell, 0);

            Assert.True(Remote.EndLatched);
            Assert.Equal(RemoteGuestProcess.AbnormalExitCode, Remote.ExitCode);
        }

        [Fact]
        public void ARunningSubjectArrivesWithTheReceiversCell()
        {
            long Cell = (6L << 32) | 3;
            RemoteGuestProcess Remote = ProcessHandleLaunch.Build(null, Delivered(), DeliveredMember.Running, Cell, 0);
            _watched.Add(Remote);

            Assert.False(Remote.EndLatched);
            Assert.Equal(Sibling, Remote.Incarnation);
            Assert.Equal(0x7FF0_0000ul, Remote.PebAddress);
            Assert.Equal(SharedElement.Process(Sibling, 6), Remote.WaitElement);
        }

        [Fact]
        public void ASubjectTheSessionCannotNameGetsNoProxy()
        {
            Assert.Null(ProcessHandleLaunch.Build(null, Delivered(), DeliveredMember.Unknown, GuestSession.NoCell, 0));
            Assert.Null(ProcessHandleLaunch.Build(null, Delivered(), DeliveredMember.Busy, GuestSession.NoCell, 0));
        }

        [Fact]
        public void OneIncarnationHasOneProxy()
        {
            WinProcess Own = OwnProcess();
            WinProcess Proxy = LiveSibling();
            WinProcess SameIdLater = new WinProcess
            {
                PID = Proxy.PID,
                Remote = Watched(Proxy.PID, Sibling with { Epoch = Sibling.Epoch + 1 }, GuestSession.NoCell),
            };
            WinProcess LocalWithTheId = new WinProcess { PID = Proxy.PID };
            List<WinProcess> Processes = new List<WinProcess> { Own, LocalWithTheId, SameIdLater, Proxy };

            Assert.Same(Proxy, ProcessHandleLaunch.FindProxy(Own, Processes, Sibling, Creator));
            Assert.Same(SameIdLater, ProcessHandleLaunch.FindProxy(Own, Processes, Sibling with { Epoch = Sibling.Epoch + 1 }, Creator));
            Assert.Null(ProcessHandleLaunch.FindProxy(Own, Processes, Sibling with { Holder = Sibling.Holder + 1 }, Creator));
        }

        [Fact]
        public void AnEndedProxyIsReusedForItsIncarnation()
        {
            WinProcess Own = OwnProcess();
            WinProcess Ended = new WinProcess { PID = 0x2300, Remote = RemoteGuestProcess.AdoptEnded(0x2300, Sibling, 9, null, 0, 0) };
            List<WinProcess> Processes = new List<WinProcess> { Own, Ended };

            Assert.Same(Ended, ProcessHandleLaunch.FindProxy(Own, Processes, Sibling, Creator));
        }

        [Fact]
        public void TheOwnIncarnationIsTheOwnProcess()
        {
            WinProcess Own = OwnProcess();
            List<WinProcess> Processes = new List<WinProcess> { Own, LiveSibling() };

            Assert.Same(Own, ProcessHandleLaunch.FindProxy(Own, Processes, Creator, Creator));
        }

        [Fact]
        public void AnEndedProxyDoesNotHideALiveProcessWithItsId()
        {
            WinProcess Ended = new WinProcess { PID = 0x2300, Remote = RemoteGuestProcess.AdoptEnded(0x2300, Sibling, 9, null, 0, 0) };
            WinProcess Live = new WinProcess { PID = 0x2300 };
            List<WinProcess> Processes = new List<WinProcess> { Ended, Live };

            Assert.Same(Live, WinSysHelper.FindProcessById(Processes, 0x2300, out WinProcess Hidden));
            Assert.Null(Hidden);

            Processes.Remove(Live);
            Assert.Null(WinSysHelper.FindProcessById(Processes, 0x2300, out Hidden));
            Assert.Same(Ended, Hidden);
        }

        [Fact]
        public void AnEndedProxyAnswersAsAnEndedProcess()
        {
            WinProcess Ended = new WinProcess { PID = 0x2300, Remote = RemoteGuestProcess.AdoptEnded(0x2300, Sibling, 9, null, 0, 0) };

            Assert.False(WinSysHelper.IsProcessAlive(Ended));
            Assert.True(Ended.Remote.EndObject.IsSignaledFor(null, null));
            Assert.Equal(SharedElement.Process(Sibling, -1), Ended.Remote.WaitElement);
            Assert.Equal(NTSTATUS.STATUS_PROCESS_IS_TERMINATING, Ended.Remote.Terminate(0));
            Assert.Equal(9u, Ended.Remote.ExitCode);
        }

        [Fact]
        public void TwoProxiesWithOneIdEndApart()
        {
            RemoteGuestProcess Old = RemoteGuestProcess.AdoptEnded(0x2300, Sibling, 9, null, 0, 0);
            RemoteGuestProcess New = Watched(0x2300, Sibling with { Epoch = Sibling.Epoch + 1 }, GuestSession.NoCell);

            Assert.NotSame(Old.EndObject, New.EndObject);
            Assert.True(Old.EndLatched);
            Assert.False(New.EndLatched);
            Assert.NotEqual(Old.WaitElement, New.WaitElement);
        }

        [Fact]
        public void TheLastCloseFreesTheCellOfAProxy()
        {
            MemberIncarnation Member = new MemberIncarnation(5, 0x5151_0000_0001, 21);
            RemoteGuestProcess Remote = Watched(0x2500, Member, (6L << 32) | 3, 0x7FF0_0000, 0x1_0000);
            Assert.Equal(SharedElement.Process(Member, 6), Remote.WaitElement);

            Remote.Detach();

            Assert.Equal(SharedElement.Process(Member, -1), Remote.WaitElement);
            Assert.False(Remote.EndLatched);
        }

        [Fact]
        public void ANewHandleTakesTheDetachedProxyOfItsIncarnation()
        {
            MemberIncarnation Member = new MemberIncarnation(5, 0x5151_0000_0002, 22);
            RemoteGuestProcess First = Watched(0x2500, Member, (6L << 32) | 3, 0x7FF0_0000, 0x1_0000);
            First.Detach();

            RemoteGuestProcess Again = Watched(0x2500, Member, (7L << 32) | 4, 0x7FF0_0000, 0x1_0000);

            Assert.Same(First, Again);
            Assert.Same(First.EndObject, Again.EndObject);
            Assert.Equal(SharedElement.Process(Member, 7), Again.WaitElement);

            RemoteGuestProcess Second = Watched(0x2500, Member, GuestSession.NoCell, 0x7FF0_0000, 0x1_0000);
            Assert.NotSame(First, Second);
        }

        [Fact]
        public void ADetachedProxyIsNotTakenForAnotherIncarnation()
        {
            MemberIncarnation Member = new MemberIncarnation(5, 0x5151_0000_0003, 23);
            RemoteGuestProcess Old = Watched(0x2500, Member, GuestSession.NoCell);
            Old.Detach();

            RemoteGuestProcess New = Watched(0x2500, Member with { Epoch = Member.Epoch + 1 }, GuestSession.NoCell);

            Assert.NotSame(Old, New);
            Assert.Equal(Member, Old.Incarnation);
        }

        [Fact]
        public void AnUnwatchedProxyIsNotTakenAgain()
        {
            MemberIncarnation Member = new MemberIncarnation(5, 0x5151_0000_0005, 25);
            RemoteGuestProcess Old = Watched(0x2500, Member, GuestSession.NoCell);
            Old.Detach();
            Old.Unwatch();

            Assert.NotSame(Old, Watched(0x2500, Member, GuestSession.NoCell));
        }

        [Fact]
        public void AProxyWithAHandleStaysWatched()
        {
            MemberIncarnation Member = new MemberIncarnation(5, 0x5151_0000_0006, 26);
            RemoteGuestProcess Held = Watched(0x2500, Member, GuestSession.NoCell);
            Held.Unwatch();
            Held.Detach();

            Assert.Same(Held, Watched(0x2500, Member, GuestSession.NoCell));
        }

        [Fact]
        public void AnEndedProxyKeepsItsCodeAtTheLastClose()
        {
            MemberIncarnation Member = new MemberIncarnation(5, 0x5151_0000_0004, 24);
            RemoteGuestProcess Ended = RemoteGuestProcess.AdoptEnded(0x2500, Member, 9, null, 0, 0);

            Ended.Detach();

            Assert.True(Ended.EndLatched);
            Assert.Equal(9u, Ended.ExitCode);
            Assert.NotSame(Ended, Watched(0x2500, Member, GuestSession.NoCell));
        }

        [Fact]
        public void ForgettingAProxyLeavesANewerProcessWithItsId()
        {
            WinProcess Old = new WinProcess { PID = 0x2300, MainThreadId = 0x2304 };
            WinProcess New = new WinProcess { PID = 0x2300, MainThreadId = 0x2308 };
            List<WinProcess> Processes = new List<WinProcess> { new WinProcess { PID = 4 }, Old, New };
            HashSet<uint> Ids = new HashSet<uint> { 4, 0x2300, 0x2304, 0x2308 };

            Assert.True(WinSysHelper.ForgetProcess(Processes, Ids, Old, 0x44));

            Assert.DoesNotContain(Old, Processes);
            Assert.Contains(New, Processes);
            Assert.Contains(0x2300u, Ids);
            Assert.DoesNotContain(0x2304u, Ids);
            Assert.Contains(0x2308u, Ids);
            Assert.False(WinSysHelper.ForgetProcess(Processes, Ids, Old, 0x44));
        }

        [Fact]
        public void ForgettingTheLastProxyFreesItsIds()
        {
            WinProcess Proxy = new WinProcess { PID = 0x2300, MainThreadId = 0x2304 };
            List<WinProcess> Processes = new List<WinProcess> { Proxy };
            HashSet<uint> Ids = new HashSet<uint> { 0x2300, 0x2304 };

            Assert.True(WinSysHelper.ForgetProcess(Processes, Ids, Proxy, 0x44));

            Assert.Empty(Processes);
            Assert.Empty(Ids);
        }

        [Fact]
        public void ForgettingTheParentsProxyKeepsTheParentsId()
        {
            WinProcess Parent = new WinProcess { PID = 0x44, MainThreadId = 0x48 };
            List<WinProcess> Processes = new List<WinProcess> { Parent };
            HashSet<uint> Ids = new HashSet<uint> { 0x44, 0x48 };

            Assert.True(WinSysHelper.ForgetProcess(Processes, Ids, Parent, 0x44));

            Assert.Contains(0x44u, Ids);
            Assert.DoesNotContain(0x48u, Ids);
        }

        [Fact]
        public void ACreatorWithNoSlotDoesNotCross()
        {
            WinProcess Own = OwnProcess();
            Assert.False(ProcessHandleLaunch.TryDescribe(Own, Own, new MemberIncarnation(-1, 0, 0), 0x1000, 0x2000, out _));
        }

        [Fact]
        public void AProcessOutsideTheSessionDoesNotCross()
        {
            WinProcess Listed = new WinProcess { PID = 4, Name = "System", Arch = BinaryArchitecture.x64 };
            Assert.False(ProcessHandleLaunch.TryDescribe(Listed, OwnProcess(), Creator, 0x1000, 0x2000, out _));
            Assert.False(ProcessHandleLaunch.TryDescribe(null, OwnProcess(), Creator, 0x1000, 0x2000, out _));
        }

        [Fact]
        public void AProcessWithTheCreatorsIdIsNotTheCreator()
        {
            WinProcess Own = OwnProcess();
            WinProcess SameId = new WinProcess { PID = Own.PID, Name = "creator.exe", Arch = BinaryArchitecture.x86 };
            Assert.False(ProcessHandleLaunch.TryDescribe(SameId, Own, Creator, 0x1000, 0x2000, out _));
        }

        [Fact]
        public void TheReaderRefusesASubjectThatNamesNoMember()
        {
            ProcessHandleSubject Good = new ProcessHandleSubject(Sibling, 0x2300, 0, "sibling.exe", SiblingPath, SiblingCreated, (uint)BinaryArchitecture.x64, 0, 0, 0, GuestSession.NoCell, false, 0);

            Assert.Throws<FormatException>(() => RoundTrip(Good with { Member = new MemberIncarnation(GuestSession.SlotCount, 1, 1) }));
            Assert.Throws<FormatException>(() => RoundTrip(Good with { Member = new MemberIncarnation(-1, 1, 1) }));
            Assert.Throws<FormatException>(() => RoundTrip(Good with { Member = new MemberIncarnation(3, 0, 1) }));
            Assert.Throws<FormatException>(() => RoundTrip(Good with { ProcessId = 0 }));
            Assert.Throws<FormatException>(() => RoundTrip(Good with { Architecture = (uint)BinaryArchitecture.Unknown }));
        }

        [Fact]
        public void ASubjectWithNoPathCrossesWithNone()
        {
            WinProcess Subject = LiveSibling();
            Subject.Path = null;
            Assert.True(ProcessHandleLaunch.TryDescribe(Subject, OwnProcess(), Creator, 0x1000, 0x2000, out ProcessHandleSubject Described));

            Assert.Equal(string.Empty, RoundTrip(Described).ImagePath);
        }

        [Fact]
        public void APathNoStringHoldsCrossesAsNone()
        {
            ProcessHandleSubject Long = Delivered() with { ImagePath = new string('a', 40000) };

            Assert.Equal(string.Empty, RoundTrip(Long).ImagePath);
        }

        [Fact]
        public void ALongImageNameIsCut()
        {
            ProcessHandleSubject Long = new ProcessHandleSubject(Sibling, 0x2300, 0, new string('a', 400), SiblingPath, SiblingCreated, (uint)BinaryArchitecture.x64, 0, 0, 0, GuestSession.NoCell, false, 0);
            Assert.Equal(260, RoundTrip(Long).ImageName.Length);
        }

        [Fact]
        public void OneLaunchHoldsOneCellForEachProcess()
        {
            LaunchHolds Holds = new LaunchHolds();
            long Cell = (2L << 32) | 5;
            Holds.Cells.Add((Sibling, Cell));

            Assert.True(Holds.TryFindCell(Sibling, out long Found));
            Assert.Equal(Cell, Found);
            Assert.False(Holds.TryFindCell(Sibling with { Epoch = Sibling.Epoch + 1 }, out long Missing));
            Assert.Equal(GuestSession.NoCell, Missing);
        }
    }
}
