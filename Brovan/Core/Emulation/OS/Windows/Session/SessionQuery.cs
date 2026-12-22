using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // One question to every other running process of the session, under KernelLock. A process that ends, refuses or does
    // not answer in time is left out.
    internal abstract class SessionQuery<T>
    {
        // A suspended host process holds the guest thread that asks for this long, and for the short time from then on.
        private const int AnswerMilliseconds = 1000;
        private const int SilentAnswerMilliseconds = 50;

        private readonly TaskCompletionSource<List<T>> Done = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int Open;

        protected readonly List<T> Answers = new();

        internal Task<List<T>> Answered => Done.Task;

        protected abstract SessionOperation Operation { get; }

        protected abstract ulong Subject { get; }

        /// <returns>The argument of the next page, or 0 after the last one.</returns>
        protected abstract ulong Take(uint ProcessId, ulong Result, ReadOnlySpan<byte> Page);

        // The end of the last call completes Answered, and RemoteCalls bumps WakeSignal after each end.
        internal void Start(BinaryEmulator Instance)
        {
            Open = 1;
            List<SessionMember> Members = new(GuestSession.SlotCount);
            GuestSession.ListLive(Members);
            foreach (SessionMember Member in Members)
            {
                if (Member.Started && Member.Incarnation != GuestSession.OwnIncarnation)
                    Ask(Instance, RemoteGuestProcess.ForQuery(Member.Process.ProcessId, Member.Incarnation, Instance), 0);
            }

            Close();
        }

        private void Ask(BinaryEmulator Instance, RemoteGuestProcess Target, ulong Argument)
        {
            Open++;
            RemoteCalls.Post(Instance, new Question(this, Target, Argument));
        }

        private void Close()
        {
            if (--Open == 0)
                Done.SetResult(Answers);
        }

        private sealed class Question : RemoteCall
        {
            private readonly SessionQuery<T> Query;

            internal Question(SessionQuery<T> Query, RemoteGuestProcess Target, ulong Argument)
                : base(Target, Query.Operation, Query.Subject, Argument, Array.Empty<byte>(), GuestSessionMailbox.MaxPayloadBytes)
            {
                this.Query = Query;
            }

            internal override int TimeoutMilliseconds => RemoteCalls.IsSilent(Target!.Incarnation) ? SilentAnswerMilliseconds : AnswerMilliseconds;

            internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            {
                try
                {
                    if (Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_SUCCESS)
                    {
                        ulong Next = Query.Take(Target!.ProcessId, Result, Answer);
                        if (Next > Argument)
                            Query.Ask(Instance, Target, Next);
                    }
                }
                finally
                {
                    Query.Close();
                }

                return NTSTATUS.STATUS_SUCCESS;
            }
        }
    }
}
