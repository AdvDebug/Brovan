using Brovan.Core.Emulation.OS.Windows;
using Xunit;

namespace Brovan.Tests
{
    public sealed class SharedObjectClientTests
    {
        private static byte[] Encode(params SharedResult[] Results)
        {
            byte[] Answer = new byte[Results.Length * SharedObjectHome.ResultSize];
            for (int Index = 0; Index < Results.Length; Index++)
                SharedObjectHome.EncodeResult(Answer.AsSpan(Index * SharedObjectHome.ResultSize), Results[Index]);
            return Answer;
        }

        private static readonly SharedResult First = new SharedResult(5, 40, NTSTATUS.STATUS_SUCCESS);
        private static readonly SharedResult Second = new SharedResult(6, 41, NTSTATUS.STATUS_TIMEOUT);
        private static readonly SharedResult Third = new SharedResult(7, 42, NTSTATUS.STATUS_ABANDONED_WAIT_0);

        [Fact]
        public void EveryCompletedResultMovesTheCursor()
        {
            List<SharedResult> Seen = new();
            ulong Applied = SharedObjectClient.ApplyCollected(null, Encode(First, Second, Third), 4, (_, Result) =>
            {
                Seen.Add(Result);
                return true;
            });

            Assert.Equal(7ul, Applied);
            Assert.Equal(new[] { First, Second, Third }, Seen);
        }

        [Fact]
        public void TheCursorStopsBeforeAResultThatWasNotCompleted()
        {
            List<SharedResult> Seen = new();
            ulong Applied = SharedObjectClient.ApplyCollected(null, Encode(First, Second, Third), 4, (_, Result) =>
            {
                Seen.Add(Result);
                return Result.ResultSequence != 6;
            });

            Assert.Equal(5ul, Applied);
            Assert.Equal(new[] { First, Second }, Seen);
        }

        [Fact]
        public void AKeptResultIsOfferedAgainOnTheNextCollect()
        {
            byte[] Answer = Encode(First, Second, Third);
            ulong Applied = SharedObjectClient.ApplyCollected(null, Answer, 4, (_, Result) => Result.ResultSequence != 6);

            List<SharedResult> Seen = new();
            Applied = SharedObjectClient.ApplyCollected(null, Answer, Applied, (_, Result) =>
            {
                Seen.Add(Result);
                return true;
            });

            Assert.Equal(7ul, Applied);
            Assert.Equal(new[] { Second, Third }, Seen);
        }

        [Fact]
        public void ResultsAtOrBelowTheCursorAreNotAppliedAgain()
        {
            List<SharedResult> Seen = new();
            ulong Applied = SharedObjectClient.ApplyCollected(null, Encode(First, Second), 5, (_, Result) =>
            {
                Seen.Add(Result);
                return true;
            });

            Assert.Equal(6ul, Applied);
            Assert.Equal(new[] { Second }, Seen);
        }

        [Fact]
        public void ACancelledWaitEndsAsAlerted()
        {
            Assert.True(SharedObjectClient.TryEndFromCancel(SharedObjectHome.CancelStatus(SharedCancel.Cancelled), 0, out NTSTATUS Ending));
            Assert.Equal(NTSTATUS.STATUS_USER_APC, Ending);
        }

        [Theory]
        [InlineData(NTSTATUS.STATUS_SUCCESS)]
        [InlineData(NTSTATUS.STATUS_TIMEOUT)]
        [InlineData(NTSTATUS.STATUS_ABANDONED_WAIT_0)]
        public void ADecidedWaitTakesItsDecision(NTSTATUS Decision)
        {
            Assert.True(SharedObjectClient.TryEndFromCancel(SharedObjectHome.CancelStatus(SharedCancel.Decided), (uint)Decision, out NTSTATUS Ending));
            Assert.Equal(Decision, Ending);
        }

        [Fact]
        public void AnUnknownCancelLeavesTheWaitParked()
        {
            Assert.False(SharedObjectClient.TryEndFromCancel(SharedObjectHome.CancelStatus(SharedCancel.Unknown), 0, out _));
        }

        [Theory]
        [InlineData(NTSTATUS.STATUS_INVALID_HANDLE)]
        [InlineData(NTSTATUS.STATUS_INVALID_PARAMETER)]
        public void AFailedCancelEndsTheWaitWithTheFailure(NTSTATUS Failure)
        {
            Assert.True(SharedObjectClient.TryEndFromCancel(Failure, 0, out NTSTATUS Ending));
            Assert.Equal(Failure, Ending);
        }

        [Fact]
        public void TheThreeCancelAnswersAreDistinctOnTheWire()
        {
            NTSTATUS[] Answers =
            {
                SharedObjectHome.CancelStatus(SharedCancel.Cancelled), SharedObjectHome.CancelStatus(SharedCancel.Decided),
                SharedObjectHome.CancelStatus(SharedCancel.Unknown),
            };
            Assert.Equal(3, Answers.Distinct().Count());
            Assert.DoesNotContain(NTSTATUS.STATUS_RETRY, Answers);
            Assert.DoesNotContain(NTSTATUS.STATUS_INVALID_HANDLE, Answers);
        }

        [Fact]
        public void EveryThreadStateGetsItsOwnCreationSequence()
        {
            WindowsThreadState First = new WindowsThreadState();
            WindowsThreadState Second = new WindowsThreadState();

            Assert.NotEqual(0ul, First.CreationSequence);
            Assert.True(Second.CreationSequence > First.CreationSequence);
        }

        [Fact]
        public void CreationSequencesAreNeverGivenTwiceAcrossHostThreads()
        {
            ulong[][] Seen = new ulong[4][];
            Parallel.For(0, Seen.Length, Index =>
            {
                Seen[Index] = new ulong[500];
                for (int Each = 0; Each < Seen[Index].Length; Each++)
                    Seen[Index][Each] = new WindowsThreadState().CreationSequence;
            });

            ulong[] All = Seen.SelectMany(Each => Each).ToArray();
            Assert.Equal(All.Length, All.Distinct().Count());
        }

        [Fact]
        public void AnAnswerWithNoResultKeepsTheCursor()
        {
            Assert.Equal(9ul, SharedObjectClient.ApplyCollected(null, ReadOnlySpan<byte>.Empty, 9, (_, _) => true));
        }

        [Fact]
        public void AWaitRequestKeepsTheTypeOfEveryElement()
        {
            SharedElement[] Objects =
            {
                new SharedElement(SharedObjectKind.Mutex, 3, 0x100001),
                new SharedElement(SharedObjectKind.Event, 4, 0x100002),
                SharedElement.Process(new MemberIncarnation(5, 0x1122334455667788, 0x99AABBCCDDEEFF00), 7),
            };
            byte[] Body = new byte[SharedObjectHome.ObjectsSize(Objects.Length)];
            Assert.Equal(Body.Length, SharedObjectHome.EncodeObjects(Body, true, 42, 9000, Objects));

            Assert.True(SharedObjectHome.TryReadObjects(Body, out bool All, out ulong Sequence, out long Deadline, out SharedElement[] Read));
            Assert.True(All);
            Assert.Equal(42ul, Sequence);
            Assert.Equal(9000, Deadline);
            Assert.Equal(Objects, Read);
        }

        [Fact]
        public void AWaitRequestWithAnUnknownElementTypeIsRefused()
        {
            SharedElement[] Objects = { new SharedElement(SharedObjectKind.Mutex, 3, 0x100001) };
            byte[] Body = new byte[SharedObjectHome.ObjectsSize(1)];
            SharedObjectHome.EncodeObjects(Body, false, 1, 0, Objects);
            Body[SharedObjectHome.ObjectsHeaderBytes] = 0;
            Assert.False(SharedObjectHome.TryReadObjects(Body, out _, out _, out _, out _));
            Body[SharedObjectHome.ObjectsHeaderBytes] = 9;
            Assert.False(SharedObjectHome.TryReadObjects(Body, out _, out _, out _, out _));
        }

        [Fact]
        public void AWaitRequestCutShortIsRefused()
        {
            SharedElement[] Objects = { new SharedElement(SharedObjectKind.Event, 3, 1), new SharedElement(SharedObjectKind.Event, 4, 1) };
            byte[] Body = new byte[SharedObjectHome.ObjectsSize(2)];
            SharedObjectHome.EncodeObjects(Body, false, 1, 0, Objects);
            Assert.False(SharedObjectHome.TryReadObjects(Body.AsSpan(0, Body.Length - 1), out _, out _, out _, out _));
            Assert.Equal(-1, SharedObjectHome.EncodeObjects(Body.AsSpan(0, Body.Length - 1), false, 1, 0, Objects));
        }
    }
}
