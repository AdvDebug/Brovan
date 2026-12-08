using Brovan.Core.Emulation.OS.Windows;
using Xunit;

[assembly: CollectionBehavior(DisableTestParallelization = true)]

namespace Brovan.Tests
{
    // Two mappings of one file stand for the sender and the target process.
    public sealed unsafe class MailboxLaneTests : IDisposable
    {
        private const int Lane = 0;
        private const int Length = 0x10000;

        private static readonly MemberIncarnation Sender = new MemberIncarnation(1, 0x1111, 7);
        private static readonly MemberIncarnation Target = new MemberIncarnation(2, 0x2222, 9);

        private readonly string _path = Path.Combine(Path.GetTempPath(), "brovan-lane-" + Guid.NewGuid().ToString("N") + ".bin");
        private readonly SessionMapping _sender;
        private readonly SessionMapping _target;

        public MailboxLaneTests()
        {
            _sender = SessionMapping.OpenFile(_path, FileMode.CreateNew, Length);
            _target = SessionMapping.OpenFile(_path, FileMode.Open, Length);
            MailboxLane.Pause = null;
        }

        public void Dispose()
        {
            MailboxLane.Pause = null;
            _sender.Dispose();
            _target.Dispose();
            File.Delete(_path);
        }

        private static Span<byte> Payload(SessionMapping Mapping) => new(Mapping.Base + Lane + MailboxLane.HeaderSize, Length - MailboxLane.HeaderSize);

        private MailboxLane.State StateNow => MailboxLane.StateOf(MailboxLane.Claim(_sender, Lane));

        private ulong Post(byte Fill = 0x5A)
        {
            byte[] Input = { Fill, Fill, Fill, Fill };
            Assert.True(MailboxLane.TryPost(_sender, Lane, Sender, Target, SessionOperation.WriteMemory, 0x1000, 4, Input, Input.Length, Payload(_sender),
                out ulong Token));
            return Token;
        }

        private ulong Begin()
        {
            Assert.True(MailboxLane.TryBegin(_target, Lane, Target, out ulong Token, out _, out SessionOperation Operation, out _, out _, out int Got));
            Assert.Equal(SessionOperation.WriteMemory, Operation);
            Assert.Equal(4, Got);
            return Token;
        }

        private MailboxLane.Take Take(ulong Token, out NTSTATUS Status, out byte[] Answer)
        {
            Answer = new byte[8];
            return MailboxLane.TryTake(_sender, Lane, Token, Payload(_sender), Answer, out Status, out _, out _);
        }

        [Fact]
        public void AnswerReachesSender()
        {
            ulong Token = Post();
            Assert.Equal(Token, Begin());
            Payload(_target)[0] = 0xA5;
            Assert.True(MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_ACCESS_DENIED, 3, 1));

            Assert.Equal(MailboxLane.Take.Ran, Take(Token, out NTSTATUS Status, out byte[] Answer));
            Assert.Equal(NTSTATUS.STATUS_ACCESS_DENIED, Status);
            Assert.Equal(0xA5, Answer[0]);
            Assert.Equal(MailboxLane.State.Free, StateNow);
        }

        [Fact]
        public void TokensNeverRepeat()
        {
            ulong First = Post();
            Assert.Equal(MailboxLane.Take.NotRun, MailboxLane.Abandon(_sender, Lane, First, Payload(_sender), new byte[8], out _, out _, out _));
            ulong Second = Post();
            Assert.True(Second > First);
        }

        [Fact]
        public void PostWaitsForFreeLane()
        {
            Post();
            Assert.False(MailboxLane.TryPost(_sender, Lane, Sender, Target, SessionOperation.WriteMemory, 0, 0, ReadOnlySpan<byte>.Empty, 0,
                Payload(_sender), out _));
        }

        [Fact]
        public void OtherIncarnationNeverReceives()
        {
            Post();
            MemberIncarnation Successor = new MemberIncarnation(Target.Slot, 0x3333, Target.Epoch + 1);
            Assert.False(MailboxLane.TryBegin(_target, Lane, Successor, out _, out _, out _, out _, out _, out _));
        }

        [Fact]
        public void WithdrawBeforeRunIsNotRun()
        {
            ulong Token = Post();
            Assert.Equal(MailboxLane.Take.NotRun, MailboxLane.Abandon(_sender, Lane, Token, Payload(_sender), new byte[8], out _, out _, out _));
            Assert.False(MailboxLane.TryBegin(_target, Lane, Target, out _, out _, out _, out _, out _, out _));
            Assert.Equal(MailboxLane.State.Free, StateNow);
        }

        [Fact]
        public void GiveUpWhileRunningMayHaveRunAndTargetUndoes()
        {
            ulong Token = Post();
            Begin();
            Assert.Equal(MailboxLane.Take.MayHaveRun, MailboxLane.Abandon(_sender, Lane, Token, Payload(_sender), new byte[8], out _, out _, out _));
            Assert.Equal(MailboxLane.State.Abandoned, StateNow);
            Assert.False(MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0));
            Assert.Equal(MailboxLane.State.Abandoned, StateNow);
            Assert.False(MailboxLane.TryPost(_sender, Lane, Sender, Target, SessionOperation.WriteMemory, 0, 0, ReadOnlySpan<byte>.Empty, 0,
                Payload(_sender), out _));
            MailboxLane.EndAbandoned(_target, Lane, Token);
            Assert.Equal(MailboxLane.State.Free, StateNow);
        }

        [Fact]
        public void ReclaimedSharedLaneIsReported()
        {
            ulong Token = Post();
            Begin();
            MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0);
            MailboxLane.ReclaimStale(_sender, Lane, 0);
            Post();
            Assert.Equal(MailboxLane.Take.Reclaimed, Take(Token, out _, out _));
        }

        [Fact]
        public void GiveUpAfterAnswerTakesIt()
        {
            ulong Token = Post();
            Begin();
            Assert.True(MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0));
            Assert.Equal(MailboxLane.Take.Ran, MailboxLane.Abandon(_sender, Lane, Token, Payload(_sender), new byte[8], out _, out _, out _));
        }

        [Fact]
        public void AnswerOutlivesTargetFence()
        {
            ulong Token = Post();
            Begin();
            Assert.True(MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0));
            Assert.False(MailboxLane.FenceTarget(_sender, Lane, Target, true));
            Assert.Equal(MailboxLane.Take.Ran, Take(Token, out _, out _));
        }

        [Fact]
        public void TargetFenceOnPostedIsNotRun()
        {
            ulong Token = Post();
            Assert.True(MailboxLane.FenceTarget(_sender, Lane, Target, false));
            Assert.Equal(MailboxLane.Take.NotRun, Take(Token, out _, out _));
        }

        [Fact]
        public void RetiredFenceLeavesRunningAlone()
        {
            Post();
            Begin();
            Assert.False(MailboxLane.FenceTarget(_sender, Lane, Target, false));
            Assert.Equal(MailboxLane.State.Running, StateNow);
        }

        [Fact]
        public void DeadFenceOnRunningIsMayHaveRun()
        {
            ulong Token = Post();
            Begin();
            Assert.True(MailboxLane.FenceTarget(_sender, Lane, Target, true));
            Assert.False(MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0));
            Assert.Equal(MailboxLane.Take.MayHaveRun, Take(Token, out _, out _));
            Assert.Equal(MailboxLane.State.Free, StateNow);
        }

        [Fact]
        public void DeadFenceFreesAbandoned()
        {
            ulong Token = Post();
            Begin();
            MailboxLane.Abandon(_sender, Lane, Token, Payload(_sender), new byte[8], out _, out _, out _);
            Assert.True(MailboxLane.FenceTarget(_sender, Lane, Target, true));
            Assert.Equal(MailboxLane.State.Free, StateNow);
        }

        [Fact]
        public void FenceOfAnotherIncarnationMovesNothing()
        {
            Post();
            MemberIncarnation Other = new MemberIncarnation(Target.Slot, Target.Holder, Target.Epoch + 1);
            Assert.False(MailboxLane.FenceTarget(_sender, Lane, Other, true));
            Assert.Equal(MailboxLane.State.Posted, StateNow);
        }

        [Fact]
        public void SenderFenceFreesItsLanes()
        {
            Post();
            Assert.True(MailboxLane.FenceSender(_target, Lane, Sender));
            Assert.Equal(MailboxLane.State.Free, StateNow);

            ulong Token = Post();
            Begin();
            Assert.True(MailboxLane.FenceSender(_target, Lane, Sender));
            Assert.Equal(MailboxLane.State.Abandoned, StateNow);
            Assert.False(MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0));
            MailboxLane.EndAbandoned(_target, Lane, Token);
            Assert.Equal(MailboxLane.State.Free, StateNow);

            Token = Post();
            Begin();
            MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0);
            Assert.True(MailboxLane.FenceSender(_target, Lane, Sender));
            Assert.Equal(MailboxLane.State.Free, StateNow);
        }

        [Fact]
        public void GiveUpDuringAnswerPublication()
        {
            ulong Token = Post();
            Begin();

            bool Completed = true;
            RunPaused("answer", () => Completed = MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0), () =>
            {
                Assert.Equal(MailboxLane.Take.MayHaveRun,
                    MailboxLane.Abandon(_sender, Lane, Token, Payload(_sender), new byte[8], out _, out _, out _));
            });

            Assert.False(Completed);
            MailboxLane.EndAbandoned(_target, Lane, Token);
            Assert.Equal(MailboxLane.State.Free, StateNow);
        }

        [Fact]
        public void CopiedAnswerIsDroppedWhenTheLaneMoves()
        {
            ulong Token = Post();
            Begin();
            MailboxLane.Complete(_target, Lane, Token, NTSTATUS.STATUS_SUCCESS, 0, 0);

            MailboxLane.Take Ended = MailboxLane.Take.Pending;
            RunPaused("copy", () => Ended = Take(Token, out _, out _), () => Assert.True(MailboxLane.FenceSender(_target, Lane, Sender)));

            Assert.Equal(MailboxLane.Take.MayHaveRun, Ended);
        }

        [Fact]
        public void FenceDuringReceiveDecidesOnce()
        {
            ulong Token = Post();

            bool Began = false;
            RunPaused("fence-target", () => MailboxLane.FenceTarget(_sender, Lane, Target, true), () =>
            {
                Began = MailboxLane.TryBegin(_target, Lane, Target, out _, out _, out _, out _, out _, out _);
            });

            // The fence saw Posted first. A begin that won makes the fence retry on Running.
            MailboxLane.Take Ended = Take(Token, out _, out _);
            Assert.Equal(Began ? MailboxLane.Take.MayHaveRun : MailboxLane.Take.NotRun, Ended);
        }

        // Runs Work on a thread, stops it at Step, runs Meanwhile, then lets Work finish.
        private static void RunPaused(string Step, Action Work, Action Meanwhile)
        {
            using ManualResetEventSlim Reached = new ManualResetEventSlim();
            using ManualResetEventSlim Resume = new ManualResetEventSlim();
            Thread Worker = null;
            MailboxLane.Pause = Name =>
            {
                if (Name == Step && Thread.CurrentThread == Worker && !Reached.IsSet)
                {
                    Reached.Set();
                    Resume.Wait();
                }
            };

            Exception Failure = null;
            Worker = new Thread(() =>
            {
                try
                {
                    Work();
                }
                catch (Exception Error)
                {
                    Failure = Error;
                }
            });

            Worker.Start();
            Assert.True(Reached.Wait(5000));
            try
            {
                Meanwhile();
            }
            finally
            {
                Resume.Set();
                Assert.True(Worker.Join(5000));
                MailboxLane.Pause = null;
            }

            if (Failure != null)
                throw Failure;
        }
    }
}
