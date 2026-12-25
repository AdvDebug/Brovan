using System.Diagnostics;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal abstract class RemoteCall : ParkedIoRequest
    {
        // Null while an ordered call has no home to go to yet.
        internal RemoteGuestProcess? Target;
        internal readonly SessionOperation Operation;
        internal ulong Address { get; private set; }
        internal readonly ulong Argument;
        internal byte[] Input { get; private set; }

        // What goes to the target. A call that gathers more until it is posted has its own.
        internal virtual ReadOnlySpan<byte> Payload => Input;

        // Nobody waits for this call, and what it tells must be there when the end of this process can be seen.
        internal virtual bool MustArrive => false;

        internal byte[] Output { get; private set; }

        internal virtual int TimeoutMilliseconds => GuestSessionMailbox.ResponseTimeoutMilliseconds;

        internal long Deadline;
        internal ulong Sequence;
        internal bool Posted;

        // Waits for an end while the target lives, and never gives the request up on the timer.
        internal bool NoDeadline;

        internal MailboxCertainty Certainty;

        // Set by an Ended that hands its thread to a later call, which completes this one.
        internal bool EndsLater;

        // Set by AskAgain. The status of that Ended is not used.
        internal bool AsksAgain;

        protected RemoteCall(RemoteGuestProcess Target, SessionOperation Operation, ulong Address, ulong Argument, byte[] Input, int OutputBytes)
        {
            this.Target = Target;
            this.Operation = Operation;
            this.Address = Address;
            this.Argument = Argument;
            this.Input = Input;
            Output = OutputBytes == 0 ? Array.Empty<byte>() : new byte[OutputBytes];
        }

        // For an Ended with a part of its work left. The call goes again behind the others, and its thread stays parked.
        private protected void AskAgain(ulong Address, byte[] Input, int OutputBytes)
        {
            this.Address = Address;
            this.Input = Input;
            if (Output.Length != OutputBytes)
                Output = new byte[OutputBytes];
            AsksAgain = true;
        }

        // The thread ended while it was parked, and its stack can be gone. A call that never parked has no thread.
        private protected bool LostThread => Thread != null && !IsLive;

        internal override WinFile File => null;

        internal override string WaitLabel => "remote-call";

        internal virtual NTSTATUS ExitedStatus => NTSTATUS.STATUS_INVALID_CID;

        // A target that only looks gone, because the session lock was not taken, is not reported as exited.
        internal NTSTATUS StatusOf(MailboxOutcome Outcome, NTSTATUS Answered)
            => Outcome == MailboxOutcome.TargetGone && Target.HasExited ? ExitedStatus : RemoteGuestProcess.StatusOf(Outcome, Answered);

        // Runs under KernelLock when the call ends, also after its thread has ended.
        internal abstract NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer);

        // Ordered calls keep one order across targets, so a call sent again never passes a later one.
        internal virtual bool Ordered => false;

        internal virtual bool TryServeHere(BinaryEmulator Instance, out NTSTATUS Status, out ulong Result, out int OutputLength)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            Result = 0;
            OutputLength = 0;
            return false;
        }

        // True when the call did not run and goes again, to the target this sets.
        internal virtual bool TryRetarget(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status) => false;
    }

    internal static class RemoteCalls
    {
        private const int PollMilliseconds = 1;

        // Answers often arrive well within one poll interval, so a synchronous sender spins first.
        private static readonly long SpinTicks = Stopwatch.Frequency / 5000;

        private static readonly List<RemoteCall> Pending = new List<RemoteCall>();

        internal static bool HasPending => Pending.Count != 0;

        // The answer of a posted call rings, so only the first call that still waits for a lane is tried on every pass.
        private static readonly AnnouncedWork Posted = new("remote calls");
        private static long _nextDeadline = long.MaxValue;
        private static bool _hasUnposted;

        // Nothing rings when a lane or the session lock becomes free.
        internal static bool HasUnposted => Volatile.Read(ref _hasUnposted);

        internal static int DelayMs(WakeSignal Wake)
        {
            if (!HasPending)
                return HostWorkDelay.Quiet;

            if (Volatile.Read(ref _hasUnposted) || !SessionPump.CanWait(SessionPump.AnySlot))
                return HostWorkDelay.Due;

            return Math.Min(Posted.DelayMs(Wake), HostWorkDelay.Until(Volatile.Read(ref _nextDeadline), Environment.TickCount64));
        }

        private static void PublishDelay()
        {
            long Next = long.MaxValue;
            bool Unposted = false;
            ulong Taken = 0;
            bool HasOrdered = false;
            foreach (RemoteCall Call in Pending)
            {
                // The end of the earlier call rings, so a call that HasEarlierCall holds back is not tried until then.
                ulong Lane = Call.Target == null ? 0 : GuestSession.MaskOf(Call.Target.Incarnation.Slot);
                Unposted |= !Call.Posted && !(Call.Ordered ? HasOrdered : (Taken & Lane) != 0);
                Taken |= Lane;
                HasOrdered |= Call.Ordered;
                if (!Call.NoDeadline)
                    Next = Math.Min(Next, Call.Deadline);
            }

            Volatile.Write(ref _nextDeadline, Next);
            Volatile.Write(ref _hasUnposted, Unposted);
        }

        // By slot, a member whose last call ended on the timer.
        private static readonly MemberIncarnation?[] Silent = new MemberIncarnation?[GuestSession.SlotCount];

        internal static bool IsSilent(in MemberIncarnation Member) => Silent[Member.Slot] == Member;

        internal static NTSTATUS Start(BinaryEmulator Instance, RemoteCall Call)
        {
            // Without a session slot no doorbell wakes a parked thread, so the call runs at once.
            if (GuestSession.OwnSlot < 0)
            {
                NTSTATUS Final;
                do
                {
                    Call.AsksAgain = false;
                    MailboxOutcome Outcome = Send(Instance, Call.Target, Call.Operation, Call.Address, Call.Argument, Call.Payload, Call.Output,
                        out NTSTATUS Status, out int OutputLength, out ulong Result);
                    Final = Conclude(Instance, Call, Outcome, Status, Result, OutputLength);
                }
                while (Call.AsksAgain);

                return Final;
            }

            Call.Deadline = Environment.TickCount64 + Call.TimeoutMilliseconds;
            Pending.Add(Call);
            Instance.WinHelper.ParkForIoRequest(Call);
            Service(Instance);
            return NTSTATUS.STATUS_PENDING;
        }

        // Queues a call that no thread waits on. Its Ended runs when it ends.
        internal static void Post(BinaryEmulator Instance, RemoteCall Call)
        {
            Call.Deadline = Environment.TickCount64 + Call.TimeoutMilliseconds;
            Pending.Add(Call);
            Service(Instance);
        }

        // An Ended that posts a call adds it behind the one ending, and the outer pass reaches it.
        internal static void Service(BinaryEmulator Instance)
        {
            if (_servicing)
                return;

            _servicing = true;
            Posted.BeginTry(Instance.WakeSignal);
            try
            {
                long Now = Environment.TickCount64;
                for (int Index = 0; Index < Pending.Count;)
                {
                    RemoteCall Call = Pending[Index];
                    if (Advance(Instance, Call, Index, Now))
                        Pending.RemoveAt(Index);
                    else if (!TryMoveBack(Call, Index))
                        Index++;
                }

                Posted.EndTry(Instance);
            }
            finally
            {
                PublishDelay();
                _servicing = false;
            }
        }

        private static bool _servicing;

        internal static bool IsServicing => _servicing;

        internal static bool IsLastFor(RemoteCall Call)
        {
            for (int Index = Pending.Count - 1; Index >= 0; Index--)
            {
                if (Pending[Index].Target?.Incarnation.Slot == Call.Target.Incarnation.Slot)
                    return Pending[Index] == Call;
            }

            return false;
        }

        // A target answers on its next pass, so only one that does not run needs this long.
        internal const int EndMilliseconds = 1000;
        private static bool _ranDown;

        private static bool HasUnarrived()
        {
            foreach (RemoteCall Call in Pending)
            {
                if (Call.MustArrive && (Call.Target == null || !Call.Target.HasExited && !GuestSession.IsSlotEnding(Call.Target.Incarnation.Slot)))
                    return true;
            }

            return false;
        }

        // Under KernelLock, before the end of this process can be seen. Two processes can end at the same time, so each still answers the other.
        internal static void RunDown(BinaryEmulator Instance)
        {
            if (_ranDown || _servicing)
                return;

            _ranDown = true;
            long Deadline = Environment.TickCount64 + EndMilliseconds;
            while (HasUnarrived())
            {
                long Seen = SessionPump.Deliveries;
                RemoteProcessRequests.Drain(Instance);
                Service(Instance);
                if (!HasUnarrived())
                    return;

                if (Environment.TickCount64 >= Deadline)
                {
                    Utils.LogError("[-] A process ended before another one took all that it was told.");
                    return;
                }

                SessionPump.WaitForDelivery(Seen, SessionPump.AnySlot, HasUnposted, Deadline, EndMilliseconds, PollMilliseconds, CancellationToken.None);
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
            if (_servicing)
                return;

            _servicing = true;
            try
            {
                long Now = Environment.TickCount64;
                for (int Index = 0; Index < Pending.Count; Index++)
                {
                    RemoteCall Call = Pending[Index];
                    if (Call.Target == null || Call.Target.Incarnation.Slot != Target.Incarnation.Slot || !Call.Posted)
                        continue;

                    if (Advance(Instance, Call, Index, Now))
                        Pending.RemoveAt(Index);
                    else
                        TryMoveBack(Call, Index);
                    return;
                }
            }
            finally
            {
                PublishDelay();
                _servicing = false;
            }
        }

        private static bool Advance(BinaryEmulator Instance, RemoteCall Call, int Index, long Now)
        {
            if (!Call.Posted)
            {
                if (HasEarlierCall(Call, Index))
                    return EndIfLate(Instance, Call, Now);

                if (Call.TryServeHere(Instance, out NTSTATUS Here, out ulong HereResult, out int HereLength))
                {
                    Call.Certainty = MailboxCertainty.Ran;
                    return End(Instance, Call, MailboxOutcome.Answered, Here, HereResult, HereLength);
                }

                if (Call.Target == null)
                    return false;

                GuestSessionMailbox.Claim Claimed = GuestSessionMailbox.TryPost(Call.Target.Incarnation, Call.Operation, Call.Address, Call.Argument, Call.Payload,
                    Call.Output.Length, out Call.Sequence);
                switch (Claimed)
                {
                    case GuestSessionMailbox.Claim.Claimed:
                        Call.Posted = true;
                        return false;
                    case GuestSessionMailbox.Claim.Busy:
                        return EndIfLate(Instance, Call, Now);
                    default:
                        return !Call.TryRetarget(Instance, Refusal(Claimed), NTSTATUS.STATUS_SUCCESS) && End(Instance, Call, Refusal(Claimed));
                }
            }

            if (!TryFinish(Call.Target, Call.Sequence, Call.Deadline, Now, Call.NoDeadline, Call.Output, out MailboxOutcome Outcome,
                    out Call.Certainty, out NTSTATUS Status, out int OutputLength, out ulong Result, out _))
                return false;

            bool NotServed = Call.Certainty == MailboxCertainty.NotRun || (Outcome == MailboxOutcome.Answered && Status == NTSTATUS.STATUS_RETRY);
            if (NotServed && Call.TryRetarget(Instance, Outcome, Status))
            {
                Call.Posted = false;
                return false;
            }

            return End(Instance, Call, Outcome, Status, Result, OutputLength);
        }

        private static bool TryMoveBack(RemoteCall Call, int Index)
        {
            if (!Call.AsksAgain)
                return false;

            Call.AsksAgain = false;
            Call.Posted = false;
            Call.Deadline = Environment.TickCount64 + Call.TimeoutMilliseconds;
            Pending.RemoveAt(Index);
            Pending.Add(Call);
            return true;
        }

        private static bool HasEarlierCall(RemoteCall Call, int Index)
        {
            for (int Earlier = 0; Earlier < Index; Earlier++)
            {
                RemoteCall Other = Pending[Earlier];
                if (Call.Ordered ? Other.Ordered : Other.Target != null && Call.Target != null && Other.Target.Incarnation.Slot == Call.Target.Incarnation.Slot)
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
            if (Call.Target != null && Outcome is MailboxOutcome.TimedOut or MailboxOutcome.Answered)
                Silent[Call.Target!.Incarnation.Slot] = Outcome == MailboxOutcome.TimedOut ? Call.Target.Incarnation : null;

            NTSTATUS Final = Conclude(Instance, Call, Outcome, Status, Result, OutputLength);
            if (Call.AsksAgain)
                return false;

            if (!Call.EndsLater)
                Call.Complete(Instance, Final);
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
            // The outcome is a failure or the last answer, so a call that would ask again stops here.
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
