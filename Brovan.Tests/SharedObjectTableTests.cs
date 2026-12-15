using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SharedObjectTableTests
    {
        private const string Name = @"\BaseNamedObjects\Global\_Test";

        private static readonly MemberIncarnation Parent = new MemberIncarnation(0, 0x10, 1);
        private static readonly MemberIncarnation Child = new MemberIncarnation(1, 0x20, 2);
        private static readonly SharedOwner ParentMain = new SharedOwner(Parent, 100, 1000);
        private static readonly SharedOwner ParentOther = new SharedOwner(Parent, 100, 1001);
        private static readonly SharedOwner ChildMain = new SharedOwner(Child, 200, 2000);
        private const ulong ParentMainSequence = 11;
        private const ulong ParentOtherSequence = 12;
        private const ulong ChildMainSequence = 21;
        private const ulong ChildReusedSequence = 22;

        private long _now = 1000;
        private readonly List<MemberIncarnation> _rung = new();
        private readonly SharedObjectTable _table;

        public SharedObjectTableTests()
        {
            _table = new SharedObjectTable(() => _now, 8);
            _table.ResultAdded = Member => _rung.Add(Member);
        }

        private (int Id, uint Generation) Open(in SharedOwner Caller, SharedDisposition Disposition = SharedDisposition.OpenIf, bool Own = false,
            NTSTATUS Expected = NTSTATUS.STATUS_SUCCESS)
        {
            NTSTATUS Status = _table.CreateOrOpen(Caller, SharedObjectKind.Mutex, Name, true, Disposition, Own, out int Id, out uint Generation,
                out ulong Reservation);
            Assert.Equal(Expected, Status);
            _table.Commit(Caller.Member, Reservation);
            return (Id, Generation);
        }

        [Fact]
        public void OpenFindsAnotherProcessesName()
        {
            var Created = Open(ParentMain, Own: true);
            var Opened = Open(ChildMain, SharedDisposition.Open);
            Assert.Equal(Created, Opened);
            Open(ChildMain, SharedDisposition.OpenIf, Expected: NTSTATUS.STATUS_OBJECT_NAME_EXISTS);
        }

        [Fact]
        public void CreateOfAnExistingNameWithoutOpenIfCollides()
        {
            Open(ParentMain);
            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_COLLISION,
                _table.CreateOrOpen(ChildMain, SharedObjectKind.Mutex, Name, true, SharedDisposition.Create, false, out _, out _, out _));
        }

        [Fact]
        public void CaseFollowsTheAttribute()
        {
            Open(ParentMain);
            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND,
                _table.CreateOrOpen(ChildMain, SharedObjectKind.Mutex, Name.ToUpperInvariant(), false, SharedDisposition.Open, false, out _, out _, out _));
            Assert.Equal(SharedObjectKind.Mutex, _table.LookupKind(Name.ToUpperInvariant(), true));
        }

        [Fact]
        public void ReleaseByNonOwnerFails()
        {
            var M = Open(ParentMain, Own: true);
            Assert.Equal(NTSTATUS.STATUS_MUTANT_NOT_OWNED, _table.Release(ChildMain, M.Id, M.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_MUTANT_NOT_OWNED, _table.Release(ParentOther, M.Id, M.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Release(ParentMain, M.Id, M.Generation, out int Previous));
            Assert.Equal(0, Previous);
        }

        [Fact]
        public void OwnerQueryNamesTheOwnersProcess()
        {
            var M = Open(ParentMain, Own: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ChildMain, M.Id, M.Generation, out SharedMutexState State));
            Assert.Equal(100u, State.OwnerProcessId);
            Assert.Equal(1000u, State.OwnerThreadId);
            Assert.False(State.OwnedByCaller);
            Assert.Equal(0, State.CurrentCount);
        }

        [Fact]
        public void ReleaseGivesTheMutexToTheParkedWaiterAtOnce()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ChildMain, ChildMainSequence, 7, new[] { M }, false, long.MaxValue));

            _table.Release(ParentMain, M.Id, M.Generation, out _);

            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentMain, new[] { M }, false));
            Assert.Equal(new[] { Child }, _rung);
            List<SharedResult> Results = new();
            _table.Collect(Child, 0, 16, Results);
            Assert.Equal(7ul, Assert.Single(Results).WaitSequence);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Results[0].Status);
        }

        [Fact]
        public void RecursionPastAQueuedWaiter()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 1, new[] { M }, false, long.MaxValue);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, new[] { M }, false));
            _table.Release(ParentMain, M.Id, M.Generation, out int Previous);
            Assert.Equal(-1, Previous);
            Assert.Empty(_rung);
            _table.Release(ParentMain, M.Id, M.Generation, out _);
            Assert.Single(_rung);
        }

        [Fact]
        public void ThreadEndAbandonsAndTheWaiterSeesItOnce()
        {
            var M = Open(ChildMain, Own: true);
            Open(ParentMain, SharedDisposition.Open);
            _table.Wait(ParentMain, ParentMainSequence, 3, new[] { M }, false, long.MaxValue);

            _table.ThreadEnd(Child, ChildMain.ThreadId, ChildMainSequence);

            List<SharedResult> Results = new();
            _table.Collect(Parent, 0, 16, Results);
            Assert.Equal(NTSTATUS.STATUS_ABANDONED_WAIT_0, Assert.Single(Results).Status);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ChildMain, M.Id, M.Generation, out SharedMutexState State));
            Assert.Equal(100u, State.OwnerProcessId);
            Assert.False(State.Abandoned);
        }

        [Fact]
        public void SweepAbandonsWhatADeadMemberOwned()
        {
            var M = Open(ChildMain, Own: true);
            Open(ParentMain, SharedDisposition.Open);
            _table.Sweep(Child);
            Assert.Equal(NTSTATUS.STATUS_ABANDONED_WAIT_0, _table.TryWait(ParentMain, new[] { M }, false));
        }

        [Fact]
        public void DeadlineDecidesBeforeALateRelease()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 9, new[] { M }, false, _now + 50);
            _now += 100;

            _table.Release(ParentMain, M.Id, M.Generation, out _);

            List<SharedResult> Results = new();
            _table.Collect(Child, 0, 16, Results);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Assert.Single(Results).Status);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, new[] { M }, false));
        }

        [Fact]
        public void ExpiredRegistrationNeverQueues()
        {
            var M = Open(ParentMain, Own: true);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.Wait(ChildMain, ChildMainSequence, 1, new[] { M }, false, _now));
        }

        [Fact]
        public void CancelLosesToAGrant()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);
            _table.Release(ParentMain, M.Id, M.Generation, out _);

            Assert.Equal(SharedCancel.Decided, _table.Cancel(ChildMain, ChildMainSequence, 4, out SharedResult Won));
            Assert.Equal(new SharedResult(1, 4, NTSTATUS.STATUS_SUCCESS), Won);

            List<SharedResult> Results = new();
            _table.Collect(Child, 0, 16, Results);
            Assert.Equal(Won, Assert.Single(Results));
        }

        [Fact]
        public void CancelEndsAPendingWaitOnce()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue));

            Assert.Equal(SharedCancel.Cancelled, _table.Cancel(ChildMain, ChildMainSequence, 4, out _));
            Assert.Equal(SharedCancel.Unknown, _table.Cancel(ChildMain, ChildMainSequence, 4, out _));

            _table.Release(ParentMain, M.Id, M.Generation, out _);
            Assert.Empty(_rung);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ChildMain, M.Id, M.Generation, out SharedMutexState State));
            Assert.Equal(1, State.CurrentCount);
        }

        [Fact]
        public void CancelOfAWaitTheTableNeverHadIsUnknown()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);

            Assert.Equal(SharedCancel.Unknown, _table.Cancel(ChildMain, ChildMainSequence, 99, out SharedResult Won));
            Assert.Equal(default, Won);
            Assert.Equal(SharedCancel.Unknown, _table.Cancel(ParentMain, ParentMainSequence, 4, out _));
            Assert.Equal(SharedCancel.Cancelled, _table.Cancel(ChildMain, ChildMainSequence, 4, out _));
        }

        [Fact]
        public void CancelAfterTheResultWasCollectedIsUnknown()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);
            _table.Release(ParentMain, M.Id, M.Generation, out _);

            List<SharedResult> Results = new();
            _table.Collect(Child, 1, 16, Results);
            Assert.Empty(Results);
            Assert.Equal(SharedCancel.Unknown, _table.Cancel(ChildMain, ChildMainSequence, 4, out _));
        }

        [Fact]
        public void CancelAfterTheMemberWasSweptIsUnknown()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);
            _table.Sweep(Child);

            Assert.Equal(SharedCancel.Unknown, _table.Cancel(ChildMain, ChildMainSequence, 4, out _));
            _table.Release(ParentMain, M.Id, M.Generation, out _);
            Assert.Empty(_rung);
        }

        [Fact]
        public void CancelOfAWaitThatTimedOutIsDecided()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, 1500);
            _now = 1500;
            _table.Expire();

            Assert.Equal(SharedCancel.Decided, _table.Cancel(ChildMain, ChildMainSequence, 4, out SharedResult Won));
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Won.Status);
        }

        [Fact]
        public void ACancelledWaitSurvivesNoHandover()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);
            _table.Wait(ChildMain, ChildMainSequence, 5, new[] { M }, false, long.MaxValue);
            Assert.Equal(SharedCancel.Cancelled, _table.Cancel(ChildMain, ChildMainSequence, 4, out _));

            SharedObjectTable Loaded = Reload();
            Assert.Equal(SharedCancel.Unknown, Loaded.Cancel(ChildMain, ChildMainSequence, 4, out _));
            Assert.Equal(SharedCancel.Cancelled, Loaded.Cancel(ChildMain, ChildMainSequence, 5, out _));
        }

        [Fact]
        public void ThreadEndLeavesTheWaitOfALaterThreadWithTheSameId()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);
            _table.Wait(ChildMain, ChildReusedSequence, 5, new[] { M }, false, long.MaxValue);

            _table.ThreadEnd(Child, ChildMain.ThreadId, ChildMainSequence);

            Assert.Equal(SharedCancel.Unknown, _table.Cancel(ChildMain, ChildMainSequence, 4, out _));
            _table.Release(ParentMain, M.Id, M.Generation, out _);
            List<SharedResult> Results = new();
            _table.Collect(Child, 0, 16, Results);
            Assert.Equal(new SharedResult(1, 5, NTSTATUS.STATUS_SUCCESS), Assert.Single(Results));
        }

        [Fact]
        public void ThreadEndLeavesTheWaitsOfOtherThreadsAndMembers()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            SharedOwner ChildOther = new SharedOwner(Child, 200, 2001);
            _table.Wait(ChildOther, 23, 4, new[] { M }, false, long.MaxValue);
            _table.Wait(ParentOther, ParentOtherSequence, 4, new[] { M }, false, long.MaxValue);

            _table.ThreadEnd(Child, ChildMain.ThreadId, ChildMainSequence);
            _table.ThreadEnd(Child, ParentOther.ThreadId, ParentOtherSequence);

            Assert.Equal(SharedCancel.Cancelled, _table.Cancel(ChildOther, 23, 4, out _));
            Assert.Equal(SharedCancel.Cancelled, _table.Cancel(ParentOther, ParentOtherSequence, 4, out _));
        }

        [Fact]
        public void CancelFromAnotherThreadIncarnationIsUnknown()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);

            Assert.Equal(SharedCancel.Unknown, _table.Cancel(ChildMain, ChildReusedSequence, 4, out _));
            Assert.Equal(SharedCancel.Unknown, _table.Cancel(new SharedOwner(Child, 200, 2001), ChildMainSequence, 4, out _));
            Assert.Equal(SharedCancel.Cancelled, _table.Cancel(ChildMain, ChildMainSequence, 4, out _));
        }

        [Fact]
        public void ADecidedWaitAnswersItsResultToAnyThreadOfTheMember()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);
            _table.Release(ParentMain, M.Id, M.Generation, out _);

            Assert.Equal(SharedCancel.Decided, _table.Cancel(ChildMain, ChildReusedSequence, 4, out SharedResult Won));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Won.Status);
        }

        [Fact]
        public void ALoadedWaitMatchesItsThreadByIdAlone()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);
            _table.Wait(ChildMain, ChildMainSequence, 5, new[] { M }, false, long.MaxValue);

            SharedObjectTable Loaded = Reload();
            Assert.Equal(SharedCancel.Unknown, Loaded.Cancel(new SharedOwner(Child, 200, 2001), ChildMainSequence, 4, out _));
            Assert.Equal(SharedCancel.Cancelled, Loaded.Cancel(ChildMain, ChildReusedSequence, 4, out _));

            Loaded.ThreadEnd(Child, ChildMain.ThreadId, ChildReusedSequence);
            Assert.Equal(SharedCancel.Unknown, Loaded.Cancel(ChildMain, ChildMainSequence, 5, out _));
        }

        [Fact]
        public void AWaitQueuedAfterAHandoverKeepsItsThreadIncarnation()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);

            SharedObjectTable Loaded = Reload();
            Loaded.Wait(ChildMain, ChildReusedSequence, 6, new[] { M }, false, long.MaxValue);
            Loaded.ThreadEnd(Child, ChildMain.ThreadId, ChildMainSequence);

            Assert.Equal(SharedCancel.Cancelled, Loaded.Cancel(ChildMain, ChildReusedSequence, 6, out _));
        }

        [Fact]
        public void WaitAllTakesAllOrNothing()
        {
            var A = Open(ParentMain, Own: true);
            _table.CreateOrOpen(ParentMain, SharedObjectKind.Mutex, Name + "2", true, SharedDisposition.Create, false, out int Id, out uint Generation, out ulong Reservation);
            _table.Commit(Parent, Reservation);
            var B = (Id, Generation);

            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ChildMain, ChildMainSequence, 5, new[] { A, B }, true, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentOther, new[] { B }, false));
            _table.Release(ParentMain, A.Id, A.Generation, out _);
            Assert.Empty(_rung);
            _table.Release(ParentOther, B.Id, B.Generation, out _);
            Assert.Single(_rung);
        }

        [Fact]
        public void NameGoesWithTheLastHolderAndStaleIdsFail()
        {
            var M = Open(ParentMain);
            Open(ChildMain, SharedDisposition.Open);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, M.Id, M.Generation));
            Assert.Equal(SharedObjectKind.Mutex, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, M.Id, M.Generation));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
            Assert.Equal(0, _table.Count);

            var Again = Open(ParentMain);
            Assert.Equal(M.Id, Again.Id);
            Assert.NotEqual(M.Generation, Again.Generation);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Release(ParentMain, M.Id, M.Generation, out _));
        }

        [Fact]
        public void RollbackReleasesOnlyItsOwnReservation()
        {
            var First = Open(ParentMain);
            _table.CreateOrOpen(ParentMain, SharedObjectKind.Mutex, Name, true, SharedDisposition.Open, false, out _, out _, out ulong Second);
            _table.Unreserve(Parent, Second);
            Assert.Equal(SharedObjectKind.Mutex, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, First.Id, First.Generation));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
        }

        [Fact]
        public void AnotherMembersReservationIsNotTouched()
        {
            _table.CreateOrOpen(ParentMain, SharedObjectKind.Mutex, Name, true, SharedDisposition.Create, false, out _, out _, out ulong Reservation);
            _table.Unreserve(Child, Reservation);
            _table.Commit(Child, Reservation);
            Assert.Equal(SharedObjectKind.Mutex, _table.LookupKind(Name, true));
            _table.Unreserve(Parent, Reservation);
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
        }

        [Fact]
        public void AWaitKeepsTheObjectAfterItsNameIsGone()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 2, new[] { M }, false, long.MaxValue);
            _table.Close(Child, M.Id, M.Generation);
            _table.Close(Parent, M.Id, M.Generation);
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
            Assert.Equal(1, _table.Count);
        }

        [Fact]
        public void WaitsPastTheBoundFail()
        {
            var M = Open(ParentMain, Own: true);
            for (ulong Sequence = 1; Sequence <= 8; Sequence++)
                Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ChildMain, ChildMainSequence, Sequence, new[] { M }, false, long.MaxValue));

            Assert.Equal(NTSTATUS.STATUS_INSUFFICIENT_RESOURCES, _table.Wait(ChildMain, ChildMainSequence, 9, new[] { M }, false, long.MaxValue));
        }

        [Fact]
        public void CollectAcknowledgesAndPages()
        {
            var M = Open(ParentMain, Own: true);
            for (ulong Sequence = 1; Sequence <= 3; Sequence++)
                _table.Wait(new SharedOwner(Child, 200, (uint)(2000 + Sequence)), 30 + Sequence, Sequence, new[] { M }, false, _now + 10);

            _now += 20;
            _table.Expire();
            List<SharedResult> Page = new();
            _table.Collect(Child, 0, 2, Page);
            Assert.Equal(2, Page.Count);
            Page.Clear();
            _table.Collect(Child, 2, 2, Page);
            Assert.Equal(3ul, Assert.Single(Page).ResultSequence);
            Page.Clear();
            _table.Collect(Child, 3, 2, Page);
            Assert.Empty(Page);
            Assert.Equal(3ul, _table.LastResult(Child));
        }

        private SharedObjectTable Reload()
        {
            using MemoryStream Stream = new MemoryStream();
            using (BinaryWriter Writer = new BinaryWriter(Stream, System.Text.Encoding.UTF8, true))
                _table.Save(Writer);

            Stream.Position = 0;
            using BinaryReader Reader = new BinaryReader(Stream);
            SharedObjectTable? Loaded = SharedObjectTable.Load(Reader, () => _now, 8);
            Assert.NotNull(Loaded);
            Loaded!.ResultAdded = Member => _rung.Add(Member);
            return Loaded;
        }

        [Fact]
        public void HandoverKeepsOwnersQueuesAndResults()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 1, new[] { M }, false, long.MaxValue);
            _table.Wait(new SharedOwner(Child, 200, 2001), 23, 2, new[] { M }, false, _now + 10);
            _table.Wait(new SharedOwner(Child, 200, 2002), 24, 3, new[] { M }, false, _now + 5);
            _now += 6;
            _table.Expire();

            SharedObjectTable Loaded = Reload();
            Assert.Equal(SharedObjectKind.Mutex, Loaded.LookupKind(Name, true));
            Assert.Equal(1ul, Loaded.LastResult(Child));

            Loaded.Release(ParentMain, M.Id, M.Generation, out _);
            List<SharedResult> Results = new();
            Loaded.Collect(Child, 1, 16, Results);
            Assert.Equal(new SharedResult(2, 1, NTSTATUS.STATUS_SUCCESS), Assert.Single(Results));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Query(ChildMain, M.Id, M.Generation, out SharedMutexState State));
            Assert.True(State.OwnedByCaller);
        }

        [Fact]
        public void DamagedHandoverIsRefused()
        {
            Open(ParentMain, Own: true);
            using MemoryStream Stream = new MemoryStream();
            using (BinaryWriter Writer = new BinaryWriter(Stream, System.Text.Encoding.UTF8, true))
                _table.Save(Writer);

            byte[] Cut = Stream.ToArray()[..^6];
            using BinaryReader Reader = new BinaryReader(new MemoryStream(Cut));
            Assert.Null(SharedObjectTable.Load(Reader, () => _now, 8));
        }

        [Fact]
        public void ATableAfterALostHomeNeverMatchesOldReferences()
        {
            var Old = Open(ParentMain, Own: true);
            SharedObjectTable Next = new SharedObjectTable(() => _now, 8, 2);
            Next.CreateOrOpen(ParentMain, SharedObjectKind.Mutex, Name, true, SharedDisposition.Create, false, out int Id, out uint Generation, out _);
            Assert.Equal(Old.Id, Id);
            Assert.NotEqual(Old.Generation, Generation);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, Next.Release(ParentMain, Old.Id, Old.Generation, out _));
        }
    }
}
