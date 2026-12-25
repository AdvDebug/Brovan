using Brovan.Core.Emulation;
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
            _table = new SharedObjectTable(() => _now, ReadEnds, 8);
            _table.ResultAdded = Member => _rung.Add(Member);
        }

        // The session as the home reads it. A turn that does not get the session lock sees no end.
        private readonly HashSet<SharedElement> _ended = new();
        private bool _sessionRead = true;
        private int _endReads;

        private bool ReadEnds(ReadOnlySpan<SharedObjectTable.QueuedWait> Waits)
        {
            _endReads++;
            if (!_sessionRead)
                return false;

            foreach (SharedObjectTable.QueuedWait Wait in Waits)
                Wait.FirstEnded = Array.FindIndex(Wait.Processes, _ended.Contains);
            return true;
        }

        private static ulong SequenceOf(in SharedOwner Caller)
        {
            if (Caller == ParentMain)
                return ParentMainSequence;
            if (Caller == ParentOther)
                return ParentOtherSequence;
            return Caller == ChildMain ? ChildMainSequence : 0;
        }

        private SharedElement Open(in SharedOwner Caller, SharedDisposition Disposition = SharedDisposition.OpenIf, bool Own = false,
            NTSTATUS Expected = NTSTATUS.STATUS_SUCCESS)
        {
            NTSTATUS Status = _table.CreateOrOpen(Caller, SequenceOf(Caller), SharedObjectKind.Mutex, Name, true, Disposition, new SharedCreation(Own),
                out SharedObjectTable.Record Found, out ulong Reservation);
            Assert.Equal(Expected, Status);
            _table.Commit(Caller.Member, Reservation);
            return new SharedElement(SharedObjectKind.Mutex, Found.Id, Found.Generation);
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
                _table.CreateOrOpen(ChildMain, SequenceOf(ChildMain), SharedObjectKind.Mutex, Name, true, SharedDisposition.Create, default, out _, out _));
        }

        [Fact]
        public void CaseFollowsTheAttribute()
        {
            Open(ParentMain);
            Assert.Equal(NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND,
                _table.CreateOrOpen(ChildMain, SequenceOf(ChildMain), SharedObjectKind.Mutex, Name.ToUpperInvariant(), false, SharedDisposition.Open, default, out _, out _));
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

            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { M }, false));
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
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { M }, false));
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
            Assert.Equal(NTSTATUS.STATUS_ABANDONED_WAIT_0, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { M }, false));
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
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { M }, false));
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
        public void ALoadedWaitKeepsItsThreadIncarnation()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildMainSequence, 4, new[] { M }, false, long.MaxValue);
            _table.Wait(ChildMain, ChildMainSequence, 5, new[] { M }, false, long.MaxValue);

            SharedObjectTable Loaded = Reload();
            Assert.Equal(SharedCancel.Unknown, Loaded.Cancel(new SharedOwner(Child, 200, 2001), ChildMainSequence, 4, out _));
            Assert.Equal(SharedCancel.Unknown, Loaded.Cancel(ChildMain, ChildReusedSequence, 4, out _));
            Assert.Equal(SharedCancel.Cancelled, Loaded.Cancel(ChildMain, ChildMainSequence, 4, out _));

            Loaded.ThreadEnd(Child, ChildMain.ThreadId, ChildReusedSequence);
            Assert.Equal(SharedCancel.Cancelled, Loaded.Cancel(ChildMain, ChildMainSequence, 5, out _));
        }

        [Fact]
        public void AThreadEndLeavesTheMutexOfALaterThreadWithTheSameId()
        {
            var M = Open(ChildMain);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ChildMain, ChildReusedSequence, new[] { M }, false));

            _table.ThreadEnd(Child, ChildMain.ThreadId, ChildMainSequence);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ChildMain, M.Id, M.Generation, out SharedMutexState State));
            Assert.True(State.OwnedByCaller);
            Assert.False(State.Abandoned);

            _table.ThreadEnd(Child, ChildMain.ThreadId, ChildReusedSequence);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ChildMain, M.Id, M.Generation, out State));
            Assert.True(State.Abandoned);
        }

        [Fact]
        public void ALoadedOwnerKeepsItsThreadIncarnation()
        {
            var M = Open(ChildMain, Own: true);
            Open(ParentMain, SharedDisposition.Open);

            SharedObjectTable Loaded = Reload();
            Loaded.ThreadEnd(Child, ChildMain.ThreadId, ChildReusedSequence);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Loaded.TryWait(ParentMain, ParentMainSequence, new[] { M }, false));

            Loaded.ThreadEnd(Child, ChildMain.ThreadId, ChildMainSequence);
            Assert.Equal(NTSTATUS.STATUS_ABANDONED_WAIT_0, Loaded.TryWait(ParentMain, ParentMainSequence, new[] { M }, false));
        }

        [Fact]
        public void AGrantedWaitOwnsWithTheSequenceOfItsThread()
        {
            var M = Open(ParentMain, Own: true);
            Open(ChildMain, SharedDisposition.Open);
            _table.Wait(ChildMain, ChildReusedSequence, 1, new[] { M }, false, long.MaxValue);
            _table.Release(ParentMain, M.Id, M.Generation, out _);

            _table.ThreadEnd(Child, ChildMain.ThreadId, ChildMainSequence);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentMain, ParentMainSequence, new[] { M }, false));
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
            _table.CreateOrOpen(ParentMain, SequenceOf(ParentMain), SharedObjectKind.Mutex, Name + "2", true, SharedDisposition.Create, default,
                out SharedObjectTable.Record Second, out ulong Reservation);
            _table.Commit(Parent, Reservation);
            var B = new SharedElement(SharedObjectKind.Mutex, Second.Id, Second.Generation);

            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ChildMain, ChildMainSequence, 5, new[] { A, B }, true, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentOther, SequenceOf(ParentOther), new[] { B }, false));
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
            _table.CreateOrOpen(ParentMain, SequenceOf(ParentMain), SharedObjectKind.Mutex, Name, true, SharedDisposition.Open, default, out _, out ulong Second);
            _table.Unreserve(Parent, Second);
            Assert.Equal(SharedObjectKind.Mutex, _table.LookupKind(Name, true));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, First.Id, First.Generation));
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(Name, true));
        }

        [Fact]
        public void AnotherMembersReservationIsNotTouched()
        {
            _table.CreateOrOpen(ParentMain, SequenceOf(ParentMain), SharedObjectKind.Mutex, Name, true, SharedDisposition.Create, default, out _, out ulong Reservation);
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

        private SharedElement NewEvent(bool ManualReset, bool Signaled = false)
        {
            _table.CreateEvent(Parent, ManualReset, Signaled, out int Id, out uint Generation);
            return new SharedElement(SharedObjectKind.Event, Id, Generation);
        }

        private List<SharedResult> Collected(in MemberIncarnation Member)
        {
            List<SharedResult> Results = new();
            _table.Collect(Member, 0, 16, Results);
            return Results;
        }

        [Fact]
        public void SetAndResetReportTheStateBefore()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, E.Id, E.Generation, true, out bool Previous));
            Assert.False(Previous);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, E.Id, E.Generation, true, out Previous));
            Assert.True(Previous);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, E.Id, E.Generation, false, out Previous));
            Assert.True(Previous);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, E.Id, E.Generation, false, out Previous));
            Assert.False(Previous);
        }

        [Fact]
        public void AManualResetEventStaysSetForEveryWait()
        {
            var E = NewEvent(ManualReset: true, Signaled: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { E }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Wait(ParentOther, ParentOtherSequence, 1, new[] { E }, false, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, E.Id, E.Generation, false, out bool Previous));
            Assert.True(Previous);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { E }, false));
        }

        [Fact]
        public void AWaitTakesAnAutoResetEvent()
        {
            var E = NewEvent(ManualReset: false, Signaled: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { E }, false));
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { E }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, E.Id, E.Generation, true, out bool Previous));
            Assert.False(Previous);
        }

        [Fact]
        public void ASetWakesEveryQueuedWaitOnAManualResetEvent()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ParentMain, ParentMainSequence, 1, new[] { E }, false, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ParentOther, ParentOtherSequence, 2, new[] { E }, false, long.MaxValue));

            _table.SetEvent(Parent, E.Id, E.Generation, true, out _);

            List<SharedResult> Results = Collected(Parent);
            Assert.Equal(new ulong[] { 1, 2 }, Results.Select(Result => Result.WaitSequence));
            Assert.All(Results, Result => Assert.Equal(NTSTATUS.STATUS_SUCCESS, Result.Status));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { E }, false));
        }

        [Fact]
        public void ASetGivesAnAutoResetEventToTheOldestWaitOnly()
        {
            var E = NewEvent(ManualReset: false);
            _table.Wait(ParentMain, ParentMainSequence, 1, new[] { E }, false, long.MaxValue);
            _table.Wait(ParentOther, ParentOtherSequence, 2, new[] { E }, false, long.MaxValue);

            _table.SetEvent(Parent, E.Id, E.Generation, true, out _);
            Assert.Equal(1ul, Assert.Single(Collected(Parent)).WaitSequence);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { E }, false));

            _table.SetEvent(Parent, E.Id, E.Generation, true, out bool Previous);
            Assert.False(Previous);
            Assert.Equal(new ulong[] { 1, 2 }, Collected(Parent).Select(Result => Result.WaitSequence));
        }

        [Fact]
        public void ASetWithNoWaitLeavesAnAutoResetEventSetForTheNextWait()
        {
            var E = NewEvent(ManualReset: false);
            _table.SetEvent(Parent, E.Id, E.Generation, true, out _);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Wait(ParentMain, ParentMainSequence, 1, new[] { E }, false, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ParentOther, ParentOtherSequence, 2, new[] { E }, false, long.MaxValue));
        }

        [Fact]
        public void AResetEndsNoWaitAndTheDeadlineStillDoes()
        {
            var E = NewEvent(ManualReset: true);
            _table.Wait(ParentMain, ParentMainSequence, 1, new[] { E }, false, _now + 10);
            _table.SetEvent(Parent, E.Id, E.Generation, false, out _);
            Assert.Empty(Collected(Parent));

            _now += 20;
            _table.Expire();
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void AWaitAnyReportsTheIndexOfTheEventThatIsSet()
        {
            var First = NewEvent(ManualReset: true);
            var Second = NewEvent(ManualReset: false);
            _table.Wait(ParentMain, ParentMainSequence, 1, new[] { First, Second }, false, long.MaxValue);

            _table.SetEvent(Parent, Second.Id, Second.Generation, true, out _);

            Assert.Equal((NTSTATUS)1, Assert.Single(Collected(Parent)).Status);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentOther, SequenceOf(ParentOther), new[] { Second }, false));
        }

        [Fact]
        public void AWaitAllTakesAnEventAndAMutexTogether()
        {
            var M = Open(ParentMain, Own: true);
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ParentOther, ParentOtherSequence, 1, new[] { M, E }, true, long.MaxValue));

            _table.SetEvent(Parent, E.Id, E.Generation, true, out _);
            Assert.Empty(Collected(Parent));
            _table.Release(ParentMain, M.Id, M.Generation, out _);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Assert.Single(Collected(Parent)).Status);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, E.Id, E.Generation, true, out bool Previous));
            Assert.False(Previous);
        }

        [Fact]
        public void OnlyAHolderReachesAnEvent()
        {
            var E = NewEvent(ManualReset: true, Signaled: true);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.SetEvent(Child, E.Id, E.Generation, false, out _));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.TryWait(ChildMain, SequenceOf(ChildMain), new[] { E }, false));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Wait(ChildMain, ChildMainSequence, 1, new[] { E }, false, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, SequenceOf(ParentMain), new[] { E }, false));
        }

        [Fact]
        public void AnEventAndAMutexRefuseEachOthersRequests()
        {
            var E = NewEvent(ManualReset: true);
            var M = Open(ParentMain, Own: true);
            Assert.Equal(NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH, _table.Release(ParentMain, E.Id, E.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH, _table.Query(ParentMain, E.Id, E.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH, _table.SetEvent(Parent, M.Id, M.Generation, true, out _));
        }

        [Fact]
        public void AnEventHasNoNameInTheTable()
        {
            NewEvent(ManualReset: true);
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(string.Empty, true));
            Assert.Equal(1, _table.Count);
        }

        private SharedObjectTable Reload()
        {
            using MemoryStream Stream = new MemoryStream();
            using (BinaryWriter Writer = new BinaryWriter(Stream, System.Text.Encoding.UTF8, true))
                _table.Save(Writer);

            Stream.Position = 0;
            using BinaryReader Reader = new BinaryReader(Stream);
            SharedObjectTable? Loaded = SharedObjectTable.Load(Reader, () => _now, ReadEnds, 8);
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
        public void HandoverKeepsEventsAndTheirWaits()
        {
            var Manual = NewEvent(ManualReset: true, Signaled: true);
            var Auto = NewEvent(ManualReset: false);
            _table.Wait(ParentMain, ParentMainSequence, 1, new[] { Auto }, false, long.MaxValue);
            _table.Wait(ParentOther, ParentOtherSequence, 2, new[] { Auto }, false, long.MaxValue);

            SharedObjectTable Loaded = Reload();
            Assert.Equal(2, Loaded.Count);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.TryWait(ParentMain, ParentMainSequence, new[] { Manual }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.TryWait(ParentMain, ParentMainSequence, new[] { Manual }, false));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, Loaded.SetEvent(Child, Auto.Id, Auto.Generation, true, out _));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.SetEvent(Parent, Auto.Id, Auto.Generation, true, out bool Previous));
            Assert.False(Previous);
            List<SharedResult> Results = new();
            Loaded.Collect(Parent, 0, 16, Results);
            Assert.Equal(1ul, Assert.Single(Results).WaitSequence);
            Assert.Equal(SharedCancel.Cancelled, Loaded.Cancel(ParentOther, ParentOtherSequence, 2, out _));
        }

        private const uint Launch = 0x51;

        private ulong Ticket(in SharedElement Event, uint ForLaunch = Launch, long Deadline = long.MaxValue)
        {
            ulong[] Issued = new ulong[1];
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Export(Parent, TicketRecipient.OfLaunch(ForLaunch), Deadline, new[] { Event }, Issued));
            Assert.NotEqual(0ul, Issued[0]);
            return Issued[0];
        }

        [Fact]
        public void ATicketGivesTheLaunchedMemberAHold()
        {
            var E = NewEvent(ManualReset: true);
            ulong Issued = Ticket(E);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.SetEvent(Child, E.Id, E.Generation, true, out _));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Child, E.Id, E.Generation, true, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, ParentMainSequence, new[] { E }, false));
        }

        [Fact]
        public void ATicketIsUsedOnce()
        {
            var E = NewEvent(ManualReset: true);
            ulong Issued = Ticket(E);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
        }

        [Fact]
        public void ATicketOfAnotherLaunchOrRecordStaysForItsOwn()
        {
            var E = NewEvent(ManualReset: true);
            var Other = NewEvent(ManualReset: true);
            ulong Issued = Ticket(E);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch + 1, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch, Issued, Other.Id, Other.Generation));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation + 1));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
        }

        [Fact]
        public void ExportIsAllOrNothing()
        {
            var E = NewEvent(ManualReset: true);
            ulong[] Issued = new ulong[2];
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Export(Parent, TicketRecipient.OfLaunch(Launch), long.MaxValue, new[] { E, new SharedElement(SharedObjectKind.Event, 9, 1) }, Issued));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Export(Child, TicketRecipient.OfLaunch(Launch), long.MaxValue, new[] { E }, Issued));
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, _table.Export(Parent, TicketRecipient.OfLaunch(0), long.MaxValue, new[] { E }, Issued));

            // No ticket was issued, so the record ends with its one holder.
            _table.Close(Parent, E.Id, E.Generation);
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ATicketKeepsTheRecordAfterTheWritersLastClose()
        {
            var E = NewEvent(ManualReset: true, Signaled: true);
            ulong Issued = Ticket(E);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, E.Id, E.Generation));
            Assert.Equal(1, _table.Count);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ChildMain, ChildMainSequence, new[] { E }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, E.Id, E.Generation));
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ATicketEndsAtItsDeadline()
        {
            var E = NewEvent(ManualReset: true);
            ulong Issued = Ticket(E, Deadline: _now + 10);
            ulong Late = Ticket(E, Launch + 1, _now + 30);
            Assert.Equal(_now + 10, _table.Expire());

            _now += 10;
            Assert.Equal(_now + 20, _table.Expire());
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));

            // A ticket that no expiry pass has seen yet is refused by its own deadline.
            _now += 20;
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch + 1, Late, E.Id, E.Generation));
            _table.Close(Parent, E.Id, E.Generation);
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void TheWriterEndsItsOwnLaunchOnly()
        {
            var E = NewEvent(ManualReset: true);
            ulong Unused = Ticket(E);
            ulong Other = Ticket(E, Launch + 1);

            _table.EndLaunch(Child, Launch);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Unused, E.Id, E.Generation));

            ulong Second = Ticket(E);
            _table.EndLaunch(Parent, Launch);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch, Second, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch + 1, Other, E.Id, E.Generation));
        }

        [Fact]
        public void TheEndOfALaunchFreesARecordThatOnlyItsTicketKept()
        {
            var E = NewEvent(ManualReset: true);
            Ticket(E);
            _table.Close(Parent, E.Id, E.Generation);
            Assert.Equal(1, _table.Count);

            _table.EndLaunch(Parent, Launch);
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void TheEndOfTheWriterDropsItsTickets()
        {
            var E = NewEvent(ManualReset: true);
            ulong Issued = Ticket(E);
            HashSet<MemberIncarnation> Known = new();
            _table.Close(Parent, E.Id, E.Generation);
            _table.ListMembers(Known);
            Assert.Contains(Parent, Known);

            _table.Sweep(Parent);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void HandoverKeepsTickets()
        {
            var E = NewEvent(ManualReset: false, Signaled: true);
            ulong Issued = Ticket(E, Deadline: _now + 10);
            _table.Close(Parent, E.Id, E.Generation);

            SharedObjectTable Loaded = Reload();
            Assert.False(Loaded.IsEmpty);
            Assert.Equal(_now + 10, Loaded.Expire());
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Redeem(Child, Launch, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.TryWait(ChildMain, ChildMainSequence, new[] { E }, false));
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Loaded.TryWait(ChildMain, ChildMainSequence, new[] { E }, false));

            // A ticket issued after the handover never repeats an earlier one.
            ulong[] Next = new ulong[1];
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Export(Child, TicketRecipient.OfLaunch(Launch), long.MaxValue, new[] { E }, Next));
            Assert.True(Next[0] > Issued);
        }

        private static readonly MemberIncarnation Third = new MemberIncarnation(2, 0x30, 3);

        private ulong MemberTicket(in SharedElement Event, in MemberIncarnation Target, long Deadline = long.MaxValue)
        {
            ulong[] Issued = new ulong[1];
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Export(Parent, TicketRecipient.OfMember(Target), Deadline, new[] { Event }, Issued));
            return Issued[0];
        }

        [Fact]
        public void ATicketForAMemberGivesOnlyThatMemberAHold()
        {
            var E = NewEvent(ManualReset: true);
            ulong Issued = MemberTicket(E, Child);

            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Third, 0, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child with { Epoch = Child.Epoch + 1 }, 0, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.SetEvent(Child, E.Id, E.Generation, true, out _));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, 0, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Child, E.Id, E.Generation, true, out _));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, 0, Issued, E.Id, E.Generation));
        }

        [Fact]
        public void ATicketForALaunchIsNotTakenWithoutItsLaunch()
        {
            var E = NewEvent(ManualReset: true);
            ulong Issued = Ticket(E);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, 0, Issued, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
        }

        [Fact]
        public void ATicketNeedsARecipient()
        {
            var E = NewEvent(ManualReset: true);
            ulong[] Issued = new ulong[1];
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, _table.Export(Parent, TicketRecipient.OfMember(default), long.MaxValue, new[] { E }, Issued));
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER,
                _table.Export(Parent, TicketRecipient.OfMember(new MemberIncarnation(-1, 0x20, 2)), long.MaxValue, new[] { E }, Issued));

            _table.Close(Parent, E.Id, E.Generation);
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void TheWriterEndsOneTicketOfAMember()
        {
            var E = NewEvent(ManualReset: true);
            ulong First = MemberTicket(E, Child);
            ulong Second = MemberTicket(E, Child);
            _table.Close(Parent, E.Id, E.Generation);

            _table.EndTicket(Child, First);
            _table.EndLaunch(Parent, 0);
            _table.EndTicket(Parent, First);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, 0, First, E.Id, E.Generation));
            Assert.Equal(1, _table.Count);

            _table.EndTicket(Parent, Second);
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ATicketForAMemberEndsAtItsDeadlineAndWithItsWriter()
        {
            var E = NewEvent(ManualReset: true);
            ulong Late = MemberTicket(E, Child, _now + 10);
            ulong Orphan = MemberTicket(E, Third);

            _now += 10;
            _table.Expire();
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, 0, Late, E.Id, E.Generation));

            _table.Sweep(Parent);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Third, 0, Orphan, E.Id, E.Generation));
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ADeliveredTicketOutlivesItsWriter()
        {
            var E = NewEvent(ManualReset: true);
            ulong Arrived = MemberTicket(E, Child);
            ulong InFlight = MemberTicket(E, Third);

            // Only the writer says that the handle arrived.
            _table.Deliver(Third, InFlight);
            _table.Deliver(Parent, Arrived);
            _table.Sweep(Parent);

            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Third, 0, InFlight, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, 0, Arrived, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Child, E.Id, E.Generation, true, out _));

            _table.Close(Child, E.Id, E.Generation);
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ADeliveredTicketStillEndsAtItsDeadline()
        {
            var E = NewEvent(ManualReset: true);
            ulong Arrived = MemberTicket(E, Child, _now + 10);
            _table.Deliver(Parent, Arrived);
            _table.Sweep(Parent);
            Assert.False(_table.IsEmpty);

            // The writer is gone, so the home no longer looks for its end because of this ticket.
            HashSet<MemberIncarnation> Members = new();
            _table.ListMembers(Members);
            Assert.DoesNotContain(Parent, Members);

            _now += 10;
            _table.Expire();
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, 0, Arrived, E.Id, E.Generation));
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void ATicketForAMemberEndsWithThatMember()
        {
            var E = NewEvent(ManualReset: true);
            ulong Arrived = MemberTicket(E, Child);
            ulong InFlight = MemberTicket(E, Third);
            _table.Deliver(Parent, Arrived);

            // The home looks for the end of the member a ticket names, also once its writer is gone.
            _table.Sweep(Parent);
            HashSet<MemberIncarnation> Members = new();
            _table.ListMembers(Members);
            Assert.Contains(Child, Members);
            Assert.DoesNotContain(Third, Members);

            _table.Sweep(Child);
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void TheEndOfItsMemberLeavesTheOtherTicketsOfARecord()
        {
            var E = NewEvent(ManualReset: true);
            ulong Gone = MemberTicket(E, Child);
            ulong Kept = MemberTicket(E, Third);

            _table.Sweep(Child);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, 0, Gone, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Third, 0, Kept, E.Id, E.Generation));
        }

        [Fact]
        public void ATicketForALaunchIsNeverDelivered()
        {
            var E = NewEvent(ManualReset: true);
            ulong Issued = Ticket(E);
            _table.Deliver(Parent, Issued);
            _table.Sweep(Parent);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Redeem(Child, Launch, Issued, E.Id, E.Generation));
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void HandoverKeepsADeliveredTicket()
        {
            var E = NewEvent(ManualReset: true);
            ulong Arrived = MemberTicket(E, Child);
            ulong InFlight = MemberTicket(E, Third);
            _table.Deliver(Parent, Arrived);

            SharedObjectTable Loaded = Reload();
            Loaded.Sweep(Parent);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, Loaded.Redeem(Third, 0, InFlight, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Redeem(Child, 0, Arrived, E.Id, E.Generation));
        }

        [Fact]
        public void WaitAllReportsAbandonmentForTheWholeSetAndTakesEveryObject()
        {
            var First = NewEvent(ManualReset: false, Signaled: true);
            var Mutex = NewMutex(ParentMain, Recursion: 0, Abandoned: true);
            var Last = NewEvent(ManualReset: false, Signaled: true);

            Assert.Equal(NTSTATUS.STATUS_ABANDONED_WAIT_0, _table.TryWait(ParentMain, ParentMainSequence, new[] { First, Mutex, Last }, true));
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentMain, ParentMainSequence, new[] { First, Last }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Release(ParentMain, Mutex.Id, Mutex.Generation, out _));
        }

        private SharedElement NewMutex(in SharedOwner Owner, int Recursion, bool Abandoned = false)
        {
            _table.CreateMutex(Owner, Recursion > 0 ? SequenceOf(Owner) : 0, Recursion, Abandoned, out int Id, out uint Generation);
            return new SharedElement(SharedObjectKind.Mutex, Id, Generation);
        }

        [Fact]
        public void AnUnnamedMutexKeepsTheOwnerItHad()
        {
            var M = NewMutex(ParentOther, Recursion: 2);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ParentOther, M.Id, M.Generation, out SharedMutexState State));
            Assert.Equal(new SharedMutexState(-1, true, false, ParentOther.ProcessId, ParentOther.ThreadId), State);

            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ParentMain, ParentMainSequence, new[] { M }, false));
            Assert.Equal(NTSTATUS.STATUS_MUTANT_NOT_OWNED, _table.Release(ParentMain, M.Id, M.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Release(ParentOther, M.Id, M.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Release(ParentOther, M.Id, M.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, ParentMainSequence, new[] { M }, false));

            // It has no name, so nothing opens it, and it goes with its last holder.
            Assert.Equal(SharedObjectKind.None, _table.LookupKind(string.Empty, true));
            _table.Release(ParentMain, M.Id, M.Generation, out _);
            _table.Close(Parent, M.Id, M.Generation);
            Assert.True(_table.IsEmpty);
        }

        [Fact]
        public void AnUnnamedMutexIsServedOnlyToAMemberThatHoldsIt()
        {
            var M = NewMutex(ParentMain, Recursion: 1);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.TryWait(ChildMain, ChildMainSequence, new[] { M }, false));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Wait(ChildMain, ChildMainSequence, 1, new[] { M }, false, _now + 10));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Release(ChildMain, M.Id, M.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Query(ChildMain, M.Id, M.Generation, out _));
            Assert.Empty(Collected(Child));

            ulong Issued = MemberTicket(M, Child);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, 0, Issued, M.Id, M.Generation));
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ChildMain, ChildMainSequence, new[] { M }, false));
            Assert.Equal(NTSTATUS.STATUS_MUTANT_NOT_OWNED, _table.Release(ChildMain, M.Id, M.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ChildMain, M.Id, M.Generation, out SharedMutexState State));
            Assert.False(State.OwnedByCaller);

            // The hold goes with the close.
            _table.Close(Child, M.Id, M.Generation);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.TryWait(ChildMain, ChildMainSequence, new[] { M }, false));
        }

        [Fact]
        public void ANamedMutexIsStillReachedBeforeItsOpenIsCommitted()
        {
            var Created = Open(ParentMain, Own: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.CreateOrOpen(ChildMain, ChildMainSequence, SharedObjectKind.Mutex, Name, true, SharedDisposition.Open, default,
                out SharedObjectTable.Record Found, out _));
            int Id = Found.Id;
            uint Generation = Found.Generation;
            var Opened = new SharedElement(SharedObjectKind.Mutex, Id, Generation);
            Assert.Equal(Created, Opened);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ChildMain, ChildMainSequence, new[] { Opened }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ChildMain, Id, Generation, out _));
        }

        [Fact]
        public void AnUnnamedMutexKeepsItsAbandonment()
        {
            var M = NewMutex(ParentMain, Recursion: 0, Abandoned: true);
            Assert.Equal(NTSTATUS.STATUS_ABANDONED_WAIT_0, _table.TryWait(ParentMain, ParentMainSequence, new[] { M }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Release(ParentMain, M.Id, M.Generation, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, ParentMainSequence, new[] { M }, false));
        }

        [Fact]
        public void ATicketCarriesAnOwnedMutexToAMember()
        {
            var M = NewMutex(ParentOther, Recursion: 1);
            ulong Issued = MemberTicket(M, Child);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.TryWait(ChildMain, ChildMainSequence, new[] { M }, false));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, 0, Issued, M.Id, M.Generation));

            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ChildMain, ChildMainSequence, new[] { M }, false));
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ChildMain, ChildMainSequence, 1, new[] { M }, false, _now + 100));

            // The end of the thread that owned it in its creator abandons it for the member that waits.
            _table.ThreadEnd(Parent, ParentOther.ThreadId, ParentOtherSequence);
            Assert.Equal(NTSTATUS.STATUS_ABANDONED_WAIT_0, Assert.Single(Collected(Child)).Status);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Query(ChildMain, M.Id, M.Generation, out SharedMutexState State));
            Assert.True(State.OwnedByCaller);
        }

        [Fact]
        public void TheEndOfItsCreatorAbandonsAMutexItsMemberHolds()
        {
            var M = NewMutex(ParentMain, Recursion: 1);
            ulong Issued = MemberTicket(M, Child);
            _table.Deliver(Parent, Issued);
            _table.Sweep(Parent);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, 0, Issued, M.Id, M.Generation));
            Assert.Equal(NTSTATUS.STATUS_ABANDONED_WAIT_0, _table.TryWait(ChildMain, ChildMainSequence, new[] { M }, false));
        }

        [Fact]
        public void ALaunchTicketCarriesAMutexWithItsOwner()
        {
            var M = NewMutex(ParentMain, Recursion: 1);
            ulong[] Issued = new ulong[1];
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Export(Parent, TicketRecipient.OfLaunch(Launch), long.MaxValue, new[] { M }, Issued));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Issued[0], M.Id, M.Generation));

            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, _table.TryWait(ChildMain, ChildMainSequence, new[] { M }, false));
        }

        [Fact]
        public void HandoverKeepsTheLaunchTicketsOfAMutexAndASemaphore()
        {
            var M = NewMutex(ParentMain, Recursion: 1);
            _table.CreateSemaphore(Parent, 5, out int Id, out uint Generation);
            var S = new SharedElement(SharedObjectKind.Semaphore, Id, Generation);
            ulong[] Issued = new ulong[2];
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Export(Parent, TicketRecipient.OfLaunch(Launch), long.MaxValue, new[] { M, S }, Issued));

            SharedObjectTable Loaded = Reload();
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Redeem(Child, Launch, Issued[0], M.Id, M.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Redeem(Child, Launch, Issued[1], S.Id, S.Generation));
        }

        [Fact]
        public void HandoverKeepsAnUnnamedMutexAndItsTicket()
        {
            var M = NewMutex(ParentOther, Recursion: 3);
            ulong Issued = MemberTicket(M, Child);

            SharedObjectTable Loaded = Reload();
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Redeem(Child, 0, Issued, M.Id, M.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Query(ParentOther, M.Id, M.Generation, out SharedMutexState State));
            Assert.Equal(-2, State.CurrentCount);
            Assert.True(State.OwnedByCaller);
        }

        [Fact]
        public void HandoverKeepsTheRecipientOfATicket()
        {
            var E = NewEvent(ManualReset: true);
            ulong ForMember = MemberTicket(E, Child);
            ulong ForLaunch = Ticket(E);

            SharedObjectTable Loaded = Reload();
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, Loaded.Redeem(Third, 0, ForMember, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, Loaded.Redeem(Child, 0, ForLaunch, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Redeem(Child, 0, ForMember, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.Redeem(Third, Launch, ForLaunch, E.Id, E.Generation));
        }

        [Fact]
        public void AnEventRecordEndsAtTheLastCloseOfItsLastMember()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(E), E.Id, E.Generation));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, E.Id, E.Generation));
            Assert.Equal(1, _table.Count);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.SetEvent(Parent, E.Id, E.Generation, true, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Child, E.Id, E.Generation, true, out _));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Child, E.Id, E.Generation));
            Assert.True(_table.IsEmpty);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.SetEvent(Child, E.Id, E.Generation, true, out _));
        }

        [Fact]
        public void ASecondCloseOfOneMemberTakesNoHoldOfAnother()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(E), E.Id, E.Generation));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Close(Parent, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Child, E.Id, E.Generation, true, out _));
        }

        [Fact]
        public void AQueuedWaitKeepsAnEventRecordAfterTheLastClose()
        {
            var E = NewEvent(ManualReset: true);
            _table.Wait(ParentMain, ParentMainSequence, 1, new[] { E }, false, _now + 10);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, E.Id, E.Generation));
            Assert.Equal(1, _table.Count);

            _now += 20;
            _table.Expire();
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Assert.Single(Collected(Parent)).Status);
            Assert.Equal(0, _table.Count);
        }

        [Fact]
        public void TheEndOfAMemberEndsTheEventRecordsThatOnlyItHeld()
        {
            var Both = NewEvent(ManualReset: true);
            var Own = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(Both), Both.Id, Both.Generation));

            _table.Sweep(Parent);
            Assert.Equal(1, _table.Count);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Child, Both.Id, Both.Generation, true, out _));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.SetEvent(Child, Own.Id, Own.Generation, true, out _));
        }

        private static readonly SharedElement ChildProcess = SharedElement.Process(Child, 3);

        private NTSTATUS WaitAny(ulong Sequence, long Deadline, params SharedElement[] Objects)
            => _table.Wait(ParentMain, ParentMainSequence, Sequence, Objects, false, Deadline);

        // NT: a WaitAny answers the index of the object that ended it.
        private static NTSTATUS AtIndex(uint Index) => (NTSTATUS)Index;

        private void Set(in SharedElement Event) => Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, Event.Id, Event.Generation, true, out _));

        [Fact]
        public void AProcessIsDecidedOnlyInAWaitAnyNextToManualResetEvents()
        {
            var M = Open(ParentMain);
            var Manual = NewEvent(ManualReset: true);
            var Auto = NewEvent(ManualReset: false, Signaled: true);
            _ended.Add(ChildProcess);

            Assert.Equal(NTSTATUS.STATUS_NOT_SUPPORTED, WaitAny(1, long.MaxValue, M, ChildProcess));
            Assert.Equal(NTSTATUS.STATUS_NOT_SUPPORTED, WaitAny(1, long.MaxValue, ChildProcess, Auto));
            Assert.Equal(NTSTATUS.STATUS_NOT_SUPPORTED, WaitAny(1, long.MaxValue, ChildProcess, Manual, Auto));
            Assert.Equal(NTSTATUS.STATUS_NOT_SUPPORTED, WaitAny(1, long.MaxValue, ChildProcess));
            Assert.Equal(NTSTATUS.STATUS_NOT_SUPPORTED, _table.Wait(ParentMain, ParentMainSequence, 1, new[] { ChildProcess, Manual }, true, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_NOT_SUPPORTED, _table.TryWait(ParentMain, ParentMainSequence, new[] { ChildProcess, Manual }, false));

            Assert.Equal(0, _endReads);
            Assert.Empty(Collected(Parent));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.TryWait(ParentMain, ParentMainSequence, new[] { Auto }, false));
        }

        [Fact]
        public void ARecordThatTheCallerDoesNotHoldIsRefusedNextToAProcess()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE,
                _table.Wait(ChildMain, ChildMainSequence, 1, new[] { ChildProcess, E }, false, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE,
                WaitAny(1, long.MaxValue, ChildProcess, new SharedElement(SharedObjectKind.Event, E.Id, E.Generation + 1)));
        }

        [Fact]
        public void AnEndBeforeTheRegisterIsAResult()
        {
            var First = NewEvent(ManualReset: true);
            var Second = NewEvent(ManualReset: true);
            _ended.Add(ChildProcess);

            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, First, Second));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, First, Second, ChildProcess));

            List<SharedResult> Results = Collected(Parent);
            Assert.Equal(new ulong[] { 1, 2 }, Results.Select(Result => Result.WaitSequence));
            Assert.Equal(new[] { AtIndex(0), AtIndex(2) }, Results.Select(Result => Result.Status));
            Assert.Equal(new[] { Parent, Parent }, _rung);
        }

        [Fact]
        public void ASetEventBeforeTheRegisterAnswersTheRequest()
        {
            var First = NewEvent(ManualReset: true);
            var Second = NewEvent(ManualReset: true, Signaled: true);

            Assert.Equal(AtIndex(2), WaitAny(1, long.MaxValue, ChildProcess, First, Second));
            Assert.Empty(Collected(Parent));
            Assert.Equal(1, _endReads);
        }

        [Fact]
        public void AtTheRegisterTheLowestSignalledIndexWins()
        {
            var E = NewEvent(ManualReset: true, Signaled: true);
            _ended.Add(ChildProcess);

            Assert.Equal(AtIndex(0), WaitAny(1, long.MaxValue, E, ChildProcess));
            Assert.Empty(Collected(Parent));

            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, ChildProcess, E));
            SharedResult Result = Assert.Single(Collected(Parent));
            Assert.Equal(new SharedResult(Result.ResultSequence, 2, AtIndex(0)), Result);
        }

        [Fact]
        public void ASetDecidesAnArmedWaitThatHoldsAProcess()
        {
            var First = NewEvent(ManualReset: true);
            var Second = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, First, Second));
            Assert.Empty(Collected(Parent));

            Set(Second);

            Assert.Equal(AtIndex(2), Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void ASetAndAnEndInOneTurnGoToTheLowestIndex()
        {
            var First = NewEvent(ManualReset: true);
            var Second = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, First, Second));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, First, ChildProcess, Second));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(3, long.MaxValue, Second, ChildProcess));
            _ended.Add(ChildProcess);
            int Reads = _endReads;

            Set(Second);

            List<SharedResult> Results = Collected(Parent);
            Assert.Equal(new ulong[] { 1, 2, 3 }, Results.Select(Result => Result.WaitSequence));
            Assert.Equal(new[] { AtIndex(0), AtIndex(1), AtIndex(0) }, Results.Select(Result => Result.Status));

            Assert.Equal(Reads + 1, _endReads);
        }

        private void Reset(in SharedElement Event) => Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Parent, Event.Id, Event.Generation, false, out _));

        [Theory]
        [InlineData(true, 0u)]
        [InlineData(false, 1u)]
        public void ARegisterThatCannotReadTheEndsLeavesTheDecisionToTheNextPass(bool ProcessEnded, uint Expected)
        {
            var E = NewEvent(ManualReset: true, Signaled: true);
            if (ProcessEnded)
                _ended.Add(ChildProcess);
            _sessionRead = false;

            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, E));
            Assert.Equal(1, _table.UnreadEnds);
            Assert.Empty(Collected(Parent));

            // NT satisfies the wait at the set, so a later reset does not take the index back.
            Reset(E);
            Assert.Empty(Collected(Parent));

            _sessionRead = true;
            _table.Rescan();

            Assert.Equal(AtIndex(Expected), Assert.Single(Collected(Parent)).Status);
            Assert.Equal(0, _table.UnreadEnds);
        }

        [Theory]
        [InlineData(true, 0u)]
        [InlineData(false, 1u)]
        public void ASetThatCannotReadTheEndsLeavesTheDecisionToTheNextPass(bool ProcessEnded, uint Expected)
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, E));
            Assert.Equal(0, _table.UnreadEnds);
            if (ProcessEnded)
                _ended.Add(ChildProcess);
            _sessionRead = false;

            Set(E);
            Assert.Equal(1, _table.UnreadEnds);
            Assert.Empty(Collected(Parent));

            Reset(E);
            _table.Rescan();
            Assert.Empty(Collected(Parent));

            _sessionRead = true;
            _table.Rescan();

            Assert.Equal(AtIndex(Expected), Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void AnEventBelowEveryProcessIsDecidedWithoutTheEnds()
        {
            var First = NewEvent(ManualReset: true, Signaled: true);
            var Second = NewEvent(ManualReset: true);
            _ended.Add(ChildProcess);
            _sessionRead = false;

            Assert.Equal(AtIndex(0), WaitAny(1, long.MaxValue, First, ChildProcess));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, Second, ChildProcess));

            Set(Second);

            Assert.Equal(new SharedResult(1, 2, AtIndex(0)), Assert.Single(Collected(Parent)));
        }

        [Fact]
        public void TheLookThatReadsTheEndsTakesTheLowestOfTheEndsAndTheKeptEvent()
        {
            var E = NewEvent(ManualReset: true);
            var Other = SharedElement.Process(Child, 4);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, E, Other));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, Other, E, ChildProcess));
            _sessionRead = false;
            Set(E);
            Reset(E);
            Assert.Empty(Collected(Parent));

            _ended.Add(Other);
            _sessionRead = true;
            _table.Rescan();

            List<SharedResult> Results = Collected(Parent);
            Assert.Equal(new ulong[] { 1, 2 }, Results.Select(Result => Result.WaitSequence));
            Assert.Equal(new[] { AtIndex(1), AtIndex(0) }, Results.Select(Result => Result.Status));
        }

        [Theory]
        [InlineData(false, false, 0x102u)]
        [InlineData(true, false, 0u)]
        [InlineData(false, true, 1u)]
        [InlineData(true, true, 0u)]
        public void APollThatCannotReadTheEndsWaitsForTheLookThatReadsThem(bool ProcessEnded, bool EventSet, uint Expected)
        {
            var E = NewEvent(ManualReset: true, Signaled: EventSet);
            if (ProcessEnded)
                _ended.Add(ChildProcess);
            _sessionRead = false;

            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, _now, ChildProcess, E));
            _now += 10;
            Assert.Equal(long.MaxValue, _table.Expire());
            _table.Rescan();
            Assert.Empty(Collected(Parent));

            _sessionRead = true;
            _table.Rescan();

            Assert.Equal((NTSTATUS)Expected, Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void ADeadlineDoesNotEndAWaitWhoseEndsAreUnread()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, _now + 5, ChildProcess, E));
            _ended.Add(ChildProcess);
            _sessionRead = false;
            _table.Rescan();
            Assert.Equal(_now + 5, _table.Expire());

            _now += 10;
            Assert.Equal(long.MaxValue, _table.Expire());
            _table.Rescan();
            Assert.Empty(Collected(Parent));

            _sessionRead = true;
            _table.Rescan();

            Assert.Equal(AtIndex(0), Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void ATurnThatFlagsAWaitAsksForALookOnce()
        {
            int Asked = 0;
            _table.WaitFlagged = () => Asked++;
            var E = NewEvent(ManualReset: true);
            _sessionRead = false;

            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, E));
            Assert.Equal(1, Asked);

            _table.Rescan();
            Assert.Equal(1, Asked);

            _sessionRead = true;
            _table.Rescan();
            Assert.Empty(Collected(Parent));
            Assert.Equal(1, Asked);

            _sessionRead = false;
            Set(E);
            Assert.Equal(2, Asked);

            Reset(E);
            Set(E);
            _table.Rescan();
            Assert.Equal(2, Asked);
            Assert.Empty(Collected(Parent));

            _sessionRead = true;
            _table.Rescan();
            Assert.Equal(AtIndex(1), Assert.Single(Collected(Parent)).Status);
            Assert.Equal(2, Asked);
        }

        [Fact]
        public void ATurnThatDecidesWithoutTheEndsAsksForNoLook()
        {
            int Asked = 0;
            _table.WaitFlagged = () => Asked++;
            var First = NewEvent(ManualReset: true, Signaled: true);
            var Second = NewEvent(ManualReset: true);
            _sessionRead = false;

            Assert.Equal(AtIndex(0), WaitAny(1, long.MaxValue, First, ChildProcess));
            Assert.Equal(0, Asked);

            _sessionRead = true;
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, Second, ChildProcess));
            _sessionRead = false;
            Set(Second);

            Assert.Equal(AtIndex(0), Assert.Single(Collected(Parent)).Status);
            Assert.Equal(0, Asked);
        }

        [Fact]
        public void APollThatIsFlaggedAsksForALook()
        {
            int Asked = 0;
            _table.WaitFlagged = () => Asked++;
            var E = NewEvent(ManualReset: true);
            _sessionRead = false;

            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, _now, ChildProcess, E));

            Assert.Equal(1, Asked);
        }

        [Fact]
        public void HandoverKeepsTheEventOfAWaitWhoseEndsAreUnread()
        {
            var E = NewEvent(ManualReset: true, Signaled: true);
            _sessionRead = false;
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, E));
            Reset(E);

            SharedObjectTable Loaded = Reload();
            Loaded.Rescan();
            _sessionRead = true;
            Loaded.Rescan();

            List<SharedResult> Results = new();
            Loaded.Collect(Parent, 0, 16, Results);
            Assert.Equal(AtIndex(1), Assert.Single(Results).Status);
        }

        [Fact]
        public void ADecisionThatNamesAProcessIsNotChangedLater()
        {
            var E = NewEvent(ManualReset: true);
            _ended.Add(ChildProcess);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, _now + 5, ChildProcess, E));
            int Reads = _endReads;

            Set(E);
            _now += 10;
            _table.Expire();

            Assert.Equal(AtIndex(0), Assert.Single(Collected(Parent)).Status);
            Assert.Equal(Reads, _endReads);
        }

        [Fact]
        public void ACancelAgainstADecisionThatNamesAProcessLoses()
        {
            var E = NewEvent(ManualReset: true);
            _ended.Add(ChildProcess);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, E, ChildProcess));

            Assert.Equal(SharedCancel.Decided, _table.Cancel(ParentMain, ParentMainSequence, 1, out SharedResult Won));

            Assert.Equal(AtIndex(1), Won.Status);
            Assert.Equal(Won, Assert.Single(Collected(Parent)));
        }

        [Fact]
        public void ACancelEndsAnArmedWaitThatHoldsAProcess()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, E));

            Assert.Equal(SharedCancel.Cancelled, _table.Cancel(ParentMain, ParentMainSequence, 1, out _));
            _ended.Add(ChildProcess);
            int Reads = _endReads;
            Set(E);

            Assert.Empty(Collected(Parent));
            Assert.Equal(Reads, _endReads);
        }

        [Fact]
        public void TheDeadlineEndsAnArmedWaitThatHoldsAProcess()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, _now + 5, ChildProcess, E));

            _now += 5;
            _table.Expire();

            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void APollThatHoldsAProcessAnswersLikeAWait()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, WaitAny(1, _now, ChildProcess, E));
            Assert.Empty(Collected(Parent));

            _ended.Add(ChildProcess);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, _now, ChildProcess, E));
            Assert.Equal(new SharedResult(1, 2, AtIndex(0)), Assert.Single(Collected(Parent)));
        }

        [Fact]
        public void TheWaitBoundCoversADecisionThatNamesAProcess()
        {
            var E = NewEvent(ManualReset: true);
            _ended.Add(ChildProcess);
            for (ulong Sequence = 1; Sequence <= 8; Sequence++)
                Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(Sequence, long.MaxValue, ChildProcess, E));

            Assert.Equal(NTSTATUS.STATUS_INSUFFICIENT_RESOURCES, WaitAny(9, long.MaxValue, ChildProcess, E));
            Assert.Equal(8, Collected(Parent).Count);
        }

        [Fact]
        public void HandoverKeepsAnArmedWaitThatHoldsAProcess()
        {
            var First = NewEvent(ManualReset: true);
            var Second = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, First, ChildProcess, Second));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, Second, First));

            SharedObjectTable Loaded = Reload();
            _ended.Add(ChildProcess);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Loaded.SetEvent(Parent, Second.Id, Second.Generation, true, out _));

            List<SharedResult> Results = new();
            Loaded.Collect(Parent, 0, 16, Results);
            Assert.Equal(new ulong[] { 1, 2 }, Results.Select(Result => Result.WaitSequence));
            Assert.Equal(new[] { AtIndex(1), AtIndex(0) }, Results.Select(Result => Result.Status));
        }

        [Fact]
        public void TheRescanFindsAnEndAfterTheRegister()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, E, ChildProcess));
            Assert.True(_table.HoldsProcess);

            _table.Rescan();
            Assert.Empty(Collected(Parent));

            _ended.Add(ChildProcess);
            _table.Rescan();

            Assert.Equal(AtIndex(1), Assert.Single(Collected(Parent)).Status);
            Assert.False(_table.HoldsProcess);
        }

        [Fact]
        public void OneRescanReadsEveryWaitThatHoldsAProcessInOneLook()
        {
            var E = NewEvent(ManualReset: true);
            var Other = SharedElement.Process(Child, 4);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, E, ChildProcess));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, Other, E));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(3, long.MaxValue, E, Other, ChildProcess));
            int Reads = _endReads;

            _ended.Add(Other);
            _table.Rescan();

            Assert.Equal(Reads + 1, _endReads);
            List<SharedResult> Results = Collected(Parent);
            Assert.Equal(new ulong[] { 2, 3 }, Results.Select(Result => Result.WaitSequence));
            Assert.Equal(new[] { AtIndex(0), AtIndex(1) }, Results.Select(Result => Result.Status));
            Assert.True(_table.HoldsProcess);
        }

        [Fact]
        public void ARepeatedSequenceCannotReplaceAnotherPendingWait()
        {
            var First = NewEvent(ManualReset: true);
            var Second = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, First));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, ChildProcess, First));
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, WaitAny(1, long.MaxValue, ChildProcess, Second));
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, WaitAny(2, long.MaxValue, Second));

            Set(Second);
            Assert.Empty(Collected(Parent));
            Set(First);
            Assert.Equal(new[] { new SharedResult(1, 1, AtIndex(0)), new SharedResult(2, 2, AtIndex(1)) }, Collected(Parent));
            Assert.False(_table.HoldsProcess);
        }

        [Fact]
        public void RescanKeepsProcessIndicesAcrossTwoFullWaitSets()
        {
            var E = NewEvent(ManualReset: true);
            var First = new SharedElement[SharedObjectHome.MaxWaitObjects];
            var Second = new SharedElement[First.Length];
            First[0] = Second[0] = E;
            for (int Index = 1; Index < First.Length; Index++)
            {
                First[Index] = SharedElement.Process(Child, Index);
                Second[Index] = SharedElement.Process(Child, Index + First.Length);
            }

            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, First));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, Second));
            int Reads = _endReads;

            _ended.Add(First[^1]);
            _table.Rescan();
            Assert.Equal(Reads + 1, _endReads);
            Assert.Equal(new SharedResult(1, 1, AtIndex((uint)First.Length - 1)), Assert.Single(Collected(Parent)));

            _ended.Add(Second[1]);
            _table.Rescan();
            List<SharedResult> Remaining = new();
            _table.Collect(Parent, 1, 16, Remaining);
            Assert.Equal(new SharedResult(2, 2, AtIndex(1)), Assert.Single(Remaining));
        }

        [Fact]
        public void AFailedEndReadIsFlaggedAndReadAgain()
        {
            var E = NewEvent(ManualReset: true);
            _ended.Add(ChildProcess);
            _sessionRead = false;
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, E, ChildProcess));
            Assert.Equal(1, _table.UnreadEnds);

            _table.Rescan();
            Assert.Equal(1, _table.UnreadEnds);
            Assert.Empty(Collected(Parent));

            _sessionRead = true;
            _table.Rescan();

            Assert.Equal(0, _table.UnreadEnds);
            Assert.Equal(AtIndex(1), Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void ARescanThatReadsTheSessionClearsTheFlag()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, E, ChildProcess));
            Assert.Equal(0, _table.UnreadEnds);

            _sessionRead = false;
            _table.Rescan();
            Assert.Equal(1, _table.UnreadEnds);

            _sessionRead = true;
            _table.Rescan();
            Assert.Equal(0, _table.UnreadEnds);
            Assert.Empty(Collected(Parent));
        }

        [Fact]
        public void ALateSetCannotReviveAnExpiredWaitWhenTheSessionIsBusy()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, _now + 5, ChildProcess, E));

            _now += 10;
            _sessionRead = false;
            Set(E);
            _sessionRead = true;
            _table.Rescan();

            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void TheRescanAppliesTheDeadlineBeforeAnEnd()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, _now + 5, E, ChildProcess));

            _ended.Add(ChildProcess);
            _now += 5;
            _table.Rescan();

            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void ARescanWithoutAProcessReadsNothing()
        {
            var E = NewEvent(ManualReset: true);
            _table.Wait(ParentMain, SequenceOf(ParentMain), 1, new[] { E }, false, long.MaxValue);

            _table.Rescan();

            Assert.False(_table.HoldsProcess);
            Assert.Equal(0, _endReads);
        }

        [Fact]
        public void AWaitThatCameWithTheHandoverIsFlaggedUntilItsFirstRescan()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, E, ChildProcess));
            _ended.Add(ChildProcess);

            SharedObjectTable Loaded = Reload();
            Assert.True(Loaded.HoldsProcess);
            Assert.Equal(1, Loaded.UnreadEnds);

            Loaded.Rescan();

            Assert.Equal(0, Loaded.UnreadEnds);
            List<SharedResult> Results = new();
            Loaded.Collect(Parent, 0, 16, Results);
            Assert.Equal(AtIndex(1), Assert.Single(Results).Status);
        }

        [Fact]
        public void AMembersRescanReadsOnlyItsOwnWaits()
        {
            var E = NewEvent(ManualReset: true);
            _table.CreateEvent(Child, true, false, out int Id, out uint Generation);
            var Other = SharedElement.Process(Parent, 5);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, E, ChildProcess));
            Assert.Equal(NTSTATUS.STATUS_PENDING,
                _table.Wait(ChildMain, ChildMainSequence, 1, new[] { new SharedElement(SharedObjectKind.Event, Id, Generation), Other }, false, long.MaxValue));
            _ended.Add(ChildProcess);
            _ended.Add(Other);
            int Reads = _endReads;

            _table.Rescan(Child);

            Assert.Equal(Reads + 1, _endReads);
            Assert.Empty(Collected(Parent));
            Assert.Equal(AtIndex(1), Assert.Single(Collected(Child)).Status);

            _table.Rescan(Child);
            Assert.Equal(Reads + 1, _endReads);

            _table.Rescan(Parent);
            Assert.Equal(AtIndex(1), Assert.Single(Collected(Parent)).Status);
        }

        private byte[] CollectedBytes(ulong Applied)
        {
            List<SharedResult> Results = new();
            _table.Collect(Parent, Applied, 16, Results);
            byte[] Answer = new byte[Results.Count * SharedObjectHome.ResultSize];
            for (int Index = 0; Index < Results.Count; Index++)
                SharedObjectHome.EncodeResult(Answer.AsSpan(Index * SharedObjectHome.ResultSize), Results[Index]);
            return Answer;
        }

        [Fact]
        public void ADecisionThatNamesAProcessIsKeptUntilTheLatch()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, E));
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(2, long.MaxValue, E, ChildProcess));
            _ended.Add(ChildProcess);
            _table.Rescan();
            Set(E);

            bool Latched = false;
            List<SharedResult> Completed = new();
            bool Apply(BinaryEmulator _, SharedResult Result)
            {
                if (!Latched && Result.Status == AtIndex(0))
                    return false;

                Completed.Add(Result);
                return true;
            }

            ulong Applied = SharedObjectClient.ApplyCollected(null, CollectedBytes(0), 0, Apply);
            Assert.Equal(0ul, Applied);
            Assert.Empty(Completed);

            // The home sends a kept result again, and the results behind it wait.
            Applied = SharedObjectClient.ApplyCollected(null, CollectedBytes(Applied), Applied, Apply);
            Assert.Equal(0ul, Applied);
            Assert.Empty(Completed);

            Latched = true;
            Applied = SharedObjectClient.ApplyCollected(null, CollectedBytes(Applied), Applied, Apply);

            Assert.Equal(new ulong[] { 1, 2 }, Completed.Select(Result => Result.WaitSequence));
            Assert.Equal(new[] { AtIndex(0), AtIndex(1) }, Completed.Select(Result => Result.Status));
            Assert.Empty(CollectedBytes(Applied));
        }

        [Fact]
        public void AMemberThatEndedTakesItsWaitsOnAProcessWithIt()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, WaitAny(1, long.MaxValue, ChildProcess, E));
            _table.CreateEvent(Child, true, false, out int Kept, out uint KeptGeneration);

            _table.Sweep(Parent);
            int Reads = _endReads;
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Child, Kept, KeptGeneration, true, out _));

            Assert.Empty(Collected(Parent));
            Assert.Equal(Reads, _endReads);
        }

        [Fact]
        public void AnElementMustNameTheKindOfItsRecord()
        {
            var M = Open(ParentMain);
            var E = NewEvent(ManualReset: true, Signaled: true);
            SharedElement[] AsEvent = { new SharedElement(SharedObjectKind.Event, M.Id, M.Generation) };
            SharedElement[] AsMutex = { new SharedElement(SharedObjectKind.Mutex, E.Id, E.Generation) };
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.TryWait(ParentMain, ParentMainSequence, AsEvent, false));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Wait(ParentMain, ParentMainSequence, 1, AsMutex, false, long.MaxValue));
        }

        private const ulong PacketSequence = 31;

        private NTSTATUS Associate(in SharedOwner Caller, in SharedElement Event, ulong Sequence = PacketSequence)
            => _table.Associate(Caller, Sequence, Event.Id, Event.Generation);

        private NTSTATUS Poll(in SharedElement Event) => _table.TryWait(ParentMain, ParentMainSequence, new[] { Event }, false);

        [Fact]
        public void APacketOnASetManualResetEventIsGrantedAtTheRegister()
        {
            var E = NewEvent(ManualReset: true, Signaled: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Associate(ParentMain, E));
            Assert.Empty(Collected(Parent));
            Assert.Empty(_rung);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Poll(E));
        }

        [Fact]
        public void APacketGrantedAtTheRegisterTakesAnAutoResetEvent()
        {
            var E = NewEvent(ManualReset: false, Signaled: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Associate(ParentMain, E));
            Assert.Empty(Collected(Parent));
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Poll(E));
        }

        [Fact]
        public void APacketOnAClearEventIsArmedUnderItsSequence()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));
            Assert.Empty(Collected(Parent));
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, Associate(ParentMain, E));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E, PacketSequence + 1));
        }

        [Fact]
        public void APacketNeedsAnEventThatItsMemberHolds()
        {
            var E = NewEvent(ManualReset: false, Signaled: true);
            var M = Open(ParentMain);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, Associate(ChildMain, E));
            Assert.Equal(NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH, Associate(ParentMain, M));
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, _table.Associate(ParentMain, PacketSequence, E.Id, E.Generation + 1));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Poll(E));
        }

        [Fact]
        public void TheBoundRefusesAPacketBeforeItTakes()
        {
            var Clear = NewEvent(ManualReset: false);
            var Ready = NewEvent(ManualReset: false, Signaled: true);
            for (ulong Sequence = 1; Sequence <= 8; Sequence++)
                Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, Clear, Sequence));

            Assert.Equal(NTSTATUS.STATUS_INSUFFICIENT_RESOURCES, Associate(ParentMain, Ready));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Poll(Ready));
        }

        [Fact]
        public void AnArmedPacketBelongsToNoThread()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));

            _table.ThreadEnd(Parent, ParentMain.ThreadId, ParentMainSequence);
            _table.ThreadEnd(Parent, 0, 0);
            Assert.Equal(SharedCancel.Unknown, _table.Cancel(ParentMain, ParentMainSequence, PacketSequence, out _));
            Assert.Equal(SharedCancel.Unknown, _table.Cancel(new SharedOwner(Parent, 100, 0), 0, PacketSequence, out _));

            Set(E);
            Assert.Equal(PacketSequence, Assert.Single(Collected(Parent)).WaitSequence);
        }

        [Fact]
        public void ASetGrantsAnArmedPacketBeforeItAnswers()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(E), E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, E));
            Assert.Equal(0ul, _table.LastResult(Child));

            Set(E);
            Assert.Equal(new[] { Child }, _rung);
            Assert.Equal(1ul, _table.LastResult(Child));
            SharedResult Granted = Assert.Single(Collected(Child));
            Assert.Equal(PacketSequence, Granted.WaitSequence);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Granted.Status);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Poll(E));
        }

        [Fact]
        public void ASetGrantsEveryPacketOnAManualResetEvent()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E, 1));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E, 2));

            Set(E);
            Assert.Equal(new ulong[] { 1, 2 }, Collected(Parent).Select(Result => Result.WaitSequence));
        }

        [Fact]
        public void TheGrantAtASetTakesAnAutoResetEventOnce()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E, 1));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E, 2));

            Set(E);
            Assert.Equal(1ul, Assert.Single(Collected(Parent)).WaitSequence);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Poll(E));

            Set(E);
            Assert.Equal(new ulong[] { 1, 2 }, Collected(Parent).Select(Result => Result.WaitSequence));
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Poll(E));

            Set(E);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Poll(E));
        }

        [Fact]
        public void AnOlderWaitTakesAnAutoResetEventBeforeAPacket()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ParentOther, ParentOtherSequence, 1, new[] { E }, false, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E, 2));

            Set(E);
            Assert.Equal(1ul, Assert.Single(Collected(Parent)).WaitSequence);

            Set(E);
            Assert.Equal(new ulong[] { 1, 2 }, Collected(Parent).Select(Result => Result.WaitSequence));
        }

        [Fact]
        public void AnArmedPacketHasNoDeadline()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));

            _now = long.MaxValue - 1;
            Assert.Equal(long.MaxValue, _table.Expire());
            Set(E);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Assert.Single(Collected(Parent)).Status);
        }

        [Fact]
        public void ACancelBeforeTheSetLeavesTheEventSet()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));
            Assert.Equal(SharedCancel.Cancelled, _table.CancelPacket(Parent, PacketSequence, out _));

            Set(E);
            Assert.Empty(Collected(Parent));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Poll(E));
            Assert.Equal(SharedCancel.Unknown, _table.CancelPacket(Parent, PacketSequence, out _));
        }

        [Fact]
        public void ACancelAgainstAGrantLosesAndGivesNothingBack()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));
            Set(E);

            Assert.Equal(SharedCancel.Decided, _table.CancelPacket(Parent, PacketSequence, out SharedResult Won));
            Assert.Equal(PacketSequence, Won.WaitSequence);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Won.Status);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Poll(E));
            Assert.Equal(Won, Assert.Single(Collected(Parent)));
        }

        [Fact]
        public void ACancelAfterTheGrantWasAcknowledgedIsUnknown()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));
            Set(E);

            _table.Collect(Parent, _table.LastResult(Parent), 16, new List<SharedResult>());
            Assert.Equal(SharedCancel.Unknown, _table.CancelPacket(Parent, PacketSequence, out _));
        }

        [Fact]
        public void APacketCancelEndsNoWaitOfAThread()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ParentMain, ParentMainSequence, 1, new[] { E }, false, long.MaxValue));
            Assert.Equal(SharedCancel.Unknown, _table.CancelPacket(Parent, 1, out _));

            Set(E);
            Assert.Equal(1ul, Assert.Single(Collected(Parent)).WaitSequence);
        }

        [Fact]
        public void TheEndOfAMemberDropsItsPackets()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(E), E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, E));

            _table.Sweep(Child);
            Set(E);
            Assert.Empty(_rung);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Poll(E));
            Assert.Equal(SharedCancel.Unknown, _table.CancelPacket(Child, PacketSequence, out _));
        }

        [Fact]
        public void AMemberEndDropsItsPacketsSoALaterSetStays()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(E), E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, E));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, E, PacketSequence + 1));

            Assert.Equal(2, _table.EndPackets(Child));
            Set(E);
            Assert.Empty(_rung);
            Assert.Empty(Collected(Child));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Poll(E));
            Assert.Equal(SharedCancel.Unknown, _table.CancelPacket(Child, PacketSequence, out _));
            Assert.Equal(0, _table.EndPackets(Child));
        }

        [Fact]
        public void AMemberEndGivesTheSetToThePacketBehind()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(E), E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, E));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E, PacketSequence + 1));

            Assert.Equal(1, _table.EndPackets(Child));
            Set(E);
            Assert.Equal(new[] { Parent }, _rung);
            Assert.Equal(PacketSequence + 1, Assert.Single(Collected(Parent)).WaitSequence);
        }

        [Fact]
        public void AMemberEndKeepsTheWaitsTheHoldsAndTheGrantsOfTheMember()
        {
            var Granted = NewEvent(ManualReset: false);
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(Granted), Granted.Id, Granted.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(E), E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, Granted));
            Set(Granted);
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Wait(ChildMain, ChildMainSequence, 2, new[] { E }, false, long.MaxValue));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, E, PacketSequence + 1));

            Assert.Equal(1, _table.EndPackets(Child));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Child, E.Id, E.Generation, true, out _));
            Assert.Equal(new ulong[] { PacketSequence, 2 }, Collected(Child).Select(Result => Result.WaitSequence));
        }

        [Fact]
        public void AMemberEndOfAnUnknownMemberDropsNothing()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));

            Assert.Equal(0, _table.EndPackets(Child));
            Set(E);
            Assert.Equal(PacketSequence, Assert.Single(Collected(Parent)).WaitSequence);
        }

        [Fact]
        public void AReusedSlotStartsItsWordBeforeItsFirstResult()
        {
            Dictionary<int, ulong> Words = new();
            void Publish(MemberIncarnation Member)
            {
                if (_table.TryGetResultWord(Member, out ulong Word))
                    Words[Member.Slot] = Word;
            }

            _table.ResultAdded = Publish;
            _table.MemberAdded = Publish;

            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Redeem(Child, Launch, Ticket(E), E.Id, E.Generation));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, E));
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ChildMain, E, PacketSequence + 1));
            Set(E);
            ulong Left = Words[Child.Slot];
            Assert.Equal(_table.LastResult(Child), Left);

            MemberIncarnation Next = new MemberIncarnation(Child.Slot, Child.Holder + 1, Child.Epoch + 1);
            SharedOwner NextMain = new SharedOwner(Next, 300, 3000);
            _table.CreateEvent(Next, false, false, out int Id, out uint Generation);
            Assert.Equal(Left, Words[Child.Slot]);
            Assert.Equal(NTSTATUS.STATUS_PENDING, _table.Associate(NextMain, PacketSequence, Id, Generation));
            Assert.NotEqual(Left, Words[Next.Slot]);
            Assert.Equal(_table.LastResult(Next), Words[Next.Slot]);

            Set(E);
            Assert.Equal(Left + 1, _table.LastResult(Child));
            Assert.False(_table.TryGetResultWord(Child, out _));
            Assert.Equal(_table.LastResult(Next), Words[Next.Slot]);

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.SetEvent(Next, Id, Generation, true, out _));
            Assert.Equal(Left, Words[Next.Slot]);
            Assert.Equal(_table.LastResult(Next), Words[Next.Slot]);
        }

        [Fact]
        public void AMemberWithoutStateHasNoResultWord()
        {
            Assert.False(_table.TryGetResultWord(Child, out _));
            List<MemberIncarnation> Added = new();
            _table.MemberAdded = Added.Add;

            Assert.Empty(Collected(Child));
            Assert.Empty(Collected(Child));
            Assert.Equal(new[] { Child }, Added);
            Assert.True(_table.TryGetResultWord(Child, out ulong Word));
            Assert.Equal(_table.LastResult(Child), Word);
        }

        [Fact]
        public void AnArmedPacketKeepsItsEventUntilTheCancel()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, _table.Close(Parent, E.Id, E.Generation));
            Assert.Equal(1, _table.Count);

            Assert.Equal(SharedCancel.Cancelled, _table.CancelPacket(Parent, PacketSequence, out _));
            Assert.Equal(0, _table.Count);
        }

        [Fact]
        public void HandoverKeepsAnArmedPacketOfItsMember()
        {
            var E = NewEvent(ManualReset: false);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));

            SharedObjectTable Next = Reload();
            Next.ThreadEnd(Parent, 0, 0);
            Assert.Equal(SharedCancel.Unknown, Next.Cancel(new SharedOwner(Parent, 100, 0), 0, PacketSequence, out _));
            Assert.Equal(NTSTATUS.STATUS_INVALID_PARAMETER, Next.Associate(ParentMain, PacketSequence, E.Id, E.Generation));

            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Next.SetEvent(Parent, E.Id, E.Generation, true, out _));
            List<SharedResult> Results = new();
            Next.Collect(Parent, 0, 16, Results);
            Assert.Equal(PacketSequence, Assert.Single(Results).WaitSequence);
            Assert.Equal(NTSTATUS.STATUS_TIMEOUT, Next.TryWait(ParentMain, ParentMainSequence, new[] { E }, false));
        }

        [Fact]
        public void HandoverKeepsTheCancelOfAnArmedPacket()
        {
            var E = NewEvent(ManualReset: true);
            Assert.Equal(NTSTATUS.STATUS_PENDING, Associate(ParentMain, E));

            SharedObjectTable Next = Reload();
            Assert.Equal(SharedCancel.Cancelled, Next.CancelPacket(Parent, PacketSequence, out _));
            Assert.Equal(NTSTATUS.STATUS_SUCCESS, Next.SetEvent(Parent, E.Id, E.Generation, true, out _));
            Assert.Empty(_rung);
        }

        [Fact]
        public void AnImageOfAnotherVersionIsRefused()
        {
            Open(ParentMain, Own: true);
            using MemoryStream Stream = new MemoryStream();
            using (BinaryWriter Writer = new BinaryWriter(Stream, System.Text.Encoding.UTF8, true))
                _table.Save(Writer);

            byte[] Image = Stream.ToArray();
            Assert.Equal(7, BitConverter.ToInt32(Image, 0));
            Image[0] = 6;
            using BinaryReader Reader = new BinaryReader(new MemoryStream(Image));
            Assert.Null(SharedObjectTable.Load(Reader, () => _now, ReadEnds, 8));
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
            Assert.Null(SharedObjectTable.Load(Reader, () => _now, ReadEnds, 8));
        }

        [Fact]
        public void ATableAfterALostHomeNeverMatchesOldReferences()
        {
            var Old = Open(ParentMain, Own: true);
            SharedObjectTable Next = new SharedObjectTable(() => _now, ReadEnds, 8, 2);
            Next.CreateOrOpen(ParentMain, SequenceOf(ParentMain), SharedObjectKind.Mutex, Name, true, SharedDisposition.Create, default,
                out SharedObjectTable.Record Found, out _);
            Assert.Equal(Old.Id, Found.Id);
            Assert.NotEqual(Old.Generation, Found.Generation);
            Assert.Equal(NTSTATUS.STATUS_INVALID_HANDLE, Next.Release(ParentMain, Old.Id, Old.Generation, out _));
        }
    }
}
