using System.Diagnostics;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal abstract class RemoteCall : ParkedIoRequest
    {
        internal readonly RemoteGuestProcess Target;
        internal readonly SessionOperation Operation;
        internal readonly ulong Address;
        internal readonly ulong Argument;
        internal readonly byte[] Input;
        internal readonly byte[] Output;

        internal long Deadline;
        internal ulong Sequence;
        internal bool Posted;

        // Waits for an end while the target lives, and never gives the request up on the timer.
        internal bool NoDeadline;

        internal MailboxCertainty Certainty;

        protected RemoteCall(RemoteGuestProcess Target, SessionOperation Operation, ulong Address, ulong Argument, byte[] Input, int OutputBytes)
        {
            this.Target = Target;
            this.Operation = Operation;
            this.Address = Address;
            this.Argument = Argument;
            this.Input = Input;
            Output = OutputBytes == 0 ? Array.Empty<byte>() : new byte[OutputBytes];
        }

        internal override WinFile File => null;

        internal override string WaitLabel => "remote-call";

        internal virtual NTSTATUS ExitedStatus => NTSTATUS.STATUS_INVALID_CID;

        // A target that only looks gone, because the session lock was not taken, is not reported as exited.
        internal NTSTATUS StatusOf(MailboxOutcome Outcome, NTSTATUS Answered)
            => Outcome == MailboxOutcome.TargetGone && Target.HasExited ? ExitedStatus : RemoteGuestProcess.StatusOf(Outcome, Answered);

        // Runs under KernelLock when the call ends, also after its thread has ended.
        internal abstract NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer);
    }

    internal static class RemoteCalls
    {
        private const int PollMilliseconds = 1;

        // Answers often arrive well within one poll interval, so a synchronous sender spins first.
        private static readonly long SpinTicks = Stopwatch.Frequency / 5000;

        private static readonly List<RemoteCall> Pending = new List<RemoteCall>();

        internal static bool HasPending => Pending.Count != 0;

        internal static NTSTATUS Start(BinaryEmulator Instance, RemoteCall Call)
        {
            // Without a session slot no doorbell wakes a parked thread, so the call runs at once.
            if (GuestSession.OwnSlot < 0)
            {
                MailboxOutcome Outcome = Send(Instance, Call.Target, Call.Operation, Call.Address, Call.Argument, Call.Input, Call.Output,
                    out NTSTATUS Status, out int OutputLength, out ulong Result);
                return Conclude(Instance, Call, Outcome, Status, Result, OutputLength);
            }

            Call.Deadline = Environment.TickCount64 + GuestSessionMailbox.ResponseTimeoutMilliseconds;
            Pending.Add(Call);
            Instance.WinHelper.ParkForIoRequest(Call);
            Service(Instance);
            return NTSTATUS.STATUS_PENDING;
        }

        internal static void Service(BinaryEmulator Instance)
        {
            long Now = Environment.TickCount64;
            for (int Index = 0; Index < Pending.Count;)
            {
                RemoteCall Call = Pending[Index];
                if (Advance(Instance, Call, Index, Now))
                    Pending.RemoveAt(Index);
                else
                    Index++;
            }
        }

        internal static MailboxOutcome Send(BinaryEmulator? Instance, RemoteGuestProcess Target, SessionOperation Operation, ulong Address,
            ulong Argument, ReadOnlySpan<byte> Input, Span<byte> Output, out NTSTATUS Status, out int OutputLength, out ulong Result)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            OutputLength = 0;
            Result = 0;

            long Deadline = Environment.TickCount64 + GuestSessionMailbox.ResponseTimeoutMilliseconds;
            int Slot = Target.Incarnation.Slot;
            Backoff Wait = Backoff.Start(Slot);
            ulong Sequence;

            while (true)
            {
                long Seen = SessionPump.Deliveries;

                // A parked call to the same target holds the lane, so its answer is taken first.
                if (Instance != null)
                    ServiceTarget(Instance, Target);

                // Try the claim at the deadline to distinguish a departed target from a timeout.
                int FreeIn = GuestSessionMailbox.LaneFreeIn(Target.Incarnation, Input.Length, Output.Length);
                bool Raced = false;
                if (FreeIn == 0 || Environment.TickCount64 >= Deadline)
                {
                    GuestSessionMailbox.Claim Claimed = GuestSessionMailbox.TryPost(Target.Incarnation, Operation, Address, Argument, Input, Output.Length,
                        out Sequence);
                    if (Claimed == GuestSessionMailbox.Claim.Claimed)
                        break;
                    if (Claimed != GuestSessionMailbox.Claim.Busy)
                        return Refusal(Claimed);
                    Raced = true;
                }

                if (Late(Target, Deadline, Environment.TickCount64, false) is MailboxOutcome Reason)
                    return Reason;

                Wait.Pause(Seen, Raced, Deadline, FreeIn);
            }

            Wait = Backoff.Start(Slot);
            while (true)
            {
                long Seen = SessionPump.Deliveries;
                if (TryFinish(Target, Sequence, Deadline, Environment.TickCount64, false, Output, out MailboxOutcome Outcome, out _, out Status,
                        out OutputLength, out Result, out bool Answered))
                    return Outcome;

                Wait.Pause(Seen, Answered, Deadline, int.MaxValue);
            }
        }

        private static bool TryFinish(RemoteGuestProcess Target, ulong Sequence, long Deadline, long Now, bool NoDeadline, Span<byte> Output,
            out MailboxOutcome Outcome, out MailboxCertainty Certainty, out NTSTATUS Status, out int OutputLength, out ulong Result, out bool Answered)
        {
            if (GuestSessionMailbox.TryTakeAnswer(Target.Incarnation, Sequence, Output, out Outcome, out Certainty, out Status, out OutputLength, out Result,
                    out Answered))
                return true;

            if (Late(Target, Deadline, Now, NoDeadline) is not MailboxOutcome Reason)
                return false;

            Outcome = GuestSessionMailbox.Abandon(Target.Incarnation, Sequence, Reason, Output, out Certainty, out Status, out OutputLength, out Result);
            return true;
        }

        // A call without a deadline ends only by an answer or a fence on its lane.
        private static MailboxOutcome? Late(RemoteGuestProcess Target, long Deadline, long Now, bool NoDeadline)
        {
            if (NoDeadline)
                return null;

            if (Target.HasExited)
                return MailboxOutcome.TargetGone;

            return Now >= Deadline ? MailboxOutcome.TimedOut : null;
        }

        private static MailboxOutcome Refusal(GuestSessionMailbox.Claim Claimed) => Claimed switch
        {
            GuestSessionMailbox.Claim.TooLarge => MailboxOutcome.TooLarge,
            GuestSessionMailbox.Claim.TargetGone => MailboxOutcome.TargetGone,
            _ => MailboxOutcome.Unavailable,
        };

        private static void ServiceTarget(BinaryEmulator Instance, RemoteGuestProcess Target)
        {
            long Now = Environment.TickCount64;
            for (int Index = 0; Index < Pending.Count; Index++)
            {
                RemoteCall Call = Pending[Index];
                if (Call.Target.Incarnation.Slot != Target.Incarnation.Slot || !Call.Posted)
                    continue;

                if (Advance(Instance, Call, Index, Now))
                    Pending.RemoveAt(Index);
                return;
            }
        }

        private static bool Advance(BinaryEmulator Instance, RemoteCall Call, int Index, long Now)
        {
            if (!Call.Posted)
            {
                if (HasEarlierCall(Call.Target, Index))
                    return EndIfLate(Instance, Call, Now);

                GuestSessionMailbox.Claim Claimed = GuestSessionMailbox.TryPost(Call.Target.Incarnation, Call.Operation, Call.Address, Call.Argument, Call.Input,
                    Call.Output.Length, out Call.Sequence);
                switch (Claimed)
                {
                    case GuestSessionMailbox.Claim.Claimed:
                        Call.Posted = true;
                        return false;
                    case GuestSessionMailbox.Claim.Busy:
                        return EndIfLate(Instance, Call, Now);
                    default:
                        return End(Instance, Call, Refusal(Claimed));
                }
            }

            if (!TryFinish(Call.Target, Call.Sequence, Call.Deadline, Now, Call.NoDeadline, Call.Output, out MailboxOutcome Outcome,
                    out Call.Certainty, out NTSTATUS Status, out int OutputLength, out ulong Result, out _))
                return false;

            return End(Instance, Call, Outcome, Status, Result, OutputLength);
        }

        private static bool HasEarlierCall(RemoteGuestProcess Target, int Index)
        {
            for (int Earlier = 0; Earlier < Index; Earlier++)
            {
                if (Pending[Earlier].Target.Incarnation.Slot == Target.Incarnation.Slot)
                    return true;
            }

            return false;
        }

        private static bool EndIfLate(BinaryEmulator Instance, RemoteCall Call, long Now)
            => Late(Call.Target, Call.Deadline, Now, Call.NoDeadline) is MailboxOutcome Reason && End(Instance, Call, Reason);

        // Every caller ends a call that was never posted.
        private static bool End(BinaryEmulator Instance, RemoteCall Call, MailboxOutcome Outcome)
        {
            Call.Certainty = MailboxCertainty.NotRun;
            return End(Instance, Call, Outcome, NTSTATUS.STATUS_SUCCESS, 0, 0);
        }

        private static bool End(BinaryEmulator Instance, RemoteCall Call, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, int OutputLength)
        {
            Call.Complete(Instance, Conclude(Instance, Call, Outcome, Status, Result, OutputLength));
            return true;
        }

        private static NTSTATUS Conclude(BinaryEmulator Instance, RemoteCall Call, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, int OutputLength)
        {
            try
            {
                return Call.Ended(Instance, Outcome, Status, Result, Call.Output.AsSpan(0, Math.Min(OutputLength, Call.Output.Length)));
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[RemoteCalls] Ending {Call.Operation} failed: {Ex.Message}");
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }
        }

        internal static void Release(BinaryEmulator Instance)
        {
            while (Pending.Count != 0)
            {
                RemoteCall Call = Pending[Pending.Count - 1];
                Pending.RemoveAt(Pending.Count - 1);

                if (!Call.Posted)
                {
                    End(Instance, Call, MailboxOutcome.Unavailable);
                    continue;
                }

                MailboxOutcome Outcome = GuestSessionMailbox.Abandon(Call.Target.Incarnation, Call.Sequence, MailboxOutcome.Unavailable, Call.Output,
                    out Call.Certainty, out NTSTATUS Status, out int OutputLength, out ulong Result);
                End(Instance, Call, Outcome, Status, Result, OutputLength);
            }
        }

        private struct Backoff
        {
            private long _spinEnd;
            private SpinWait _spinner;
            private int _slot;

            public static Backoff Start(int Slot) => new() { _spinEnd = Stopwatch.GetTimestamp() + SpinTicks, _slot = Slot };

            public void Pause(long Seen, bool Contended, long Deadline, int CapMilliseconds)
            {
                if (_spinEnd != 0 && Stopwatch.GetTimestamp() < _spinEnd)
                {
                    _spinner.SpinOnce(sleep1Threshold: -1);
                    return;
                }

                _spinEnd = 0;
                SessionPump.WaitForDelivery(Seen, _slot, Contended, Deadline, CapMilliseconds, PollMilliseconds, CancellationToken.None);
            }
        }
    }
}
