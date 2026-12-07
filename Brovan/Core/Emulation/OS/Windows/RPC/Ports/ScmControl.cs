using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    internal abstract class ServiceControlWaiter : ServiceWaiter
    {
        internal uint Code;
        internal uint Accept;
        internal uint Reason;

        // Nonzero when only this start attempt may take the control.
        internal ulong OnlyAttempt;

        // The claim commit writes Sequence. The scheduler pass reads it.
        internal ulong Sequence;
        internal bool Claiming;

        internal abstract void Complete(BinaryEmulator Instance, uint Result, in ServiceResult Answer);
    }

    internal sealed class SessionStopWaiter : ServiceControlWaiter
    {
        internal string Name;

        internal override void Complete(BinaryEmulator Instance, uint Result, in ServiceResult Answer)
        {
            if (Result is ScmRun.ErrorDependentServicesRunning or ScmRun.ErrorInvalidServiceControl or ScmRun.ErrorNotEnoughMemory
                || (Result == ScmRun.ErrorCannotAcceptControl && Answer.Landed == 0))
                Instance.WinHelper.Services.SessionStopSent = false;
            else if (Result != ScmRun.ErrorSuccess && Result != ScmRun.ErrorServiceNotActive)
                Utils.LogError($"[-] SCM: {Name} did not take the STOP sent at the end of its session: error {Result}.");
        }
    }

    internal static partial class ScmRun
    {
        internal const uint ErrorDependentServicesRunning = 1051;
        internal const uint ErrorInvalidServiceControl = 1052;
        internal const uint ErrorCannotAcceptControl = 1061;
        internal const uint ErrorServiceNotActive = 1062;

        internal const uint AnsweredWithoutSend = uint.MaxValue - 1;

        internal const uint ControlStop = 1;
        internal const uint ControlInterrogate = 4;
        internal const uint AcceptStop = 0x1;

        // NT: the one STOP refusal that keeps the service alive. Don't ask why it is this number.
        private const uint StopKeptHandlerResult = 0x80000000;

        internal readonly record struct PollAnswer(ulong Answered, ulong Sequence, ulong StartSequence, uint Status, uint HandlerResult, long Arrived,
            ulong Ticket)
        {
            internal bool Carries => Sequence != 0 || Answered != 0;

            internal bool Answers => Answered != 0 || (Sequence != 0 && Sequence == StartSequence);
        }

        // NT: ScControlService check order.
        internal static uint CheckControl(uint State, uint Accepted, uint Code, uint Accept)
        {
            if (State == ServiceState.Stopped)
                return ErrorServiceNotActive;
            if (State == ServiceState.StopPending)
                return ErrorCannotAcceptControl;
            if (State == ServiceState.StartPending && Code != ControlStop)
                return Code == ControlInterrogate ? AnsweredWithoutSend : ErrorCannotAcceptControl;
            return (Accepted & Accept) == Accept ? ErrorSuccess : ErrorInvalidServiceControl;
        }

        // Caller holds KernelLock.
        internal static bool Control(BinaryEmulator Instance, ServiceControlWaiter Waiter)
        {
            HostJobs Jobs = Instance.WinHelper.HostJobs;
            if (!Jobs.TryReserveCleanup())
                return false;

            if (!TryClaim(Instance, Waiter))
            {
                Jobs.ReturnCleanup();
                return false;
            }

            Waiter.HoldsCleanup = true;
            ScmServices Services = Instance.WinHelper.Services;
            Services.Controls.Add(Waiter);
            UpdatePending(Services);
            return true;
        }

        // Caller holds KernelLock.
        private static bool SendSessionStop(BinaryEmulator Instance, ServiceAttempt Own)
        {
            if (!ScmPortHandler.HasWaiterRoom(Instance.WinHelper.Services))
                return false;

            SessionStopWaiter Waiter = new SessionStopWaiter
            {
                Record = Own.Record,
                Lifetime = Own.Lifetime,
                OnlyAttempt = Own.Attempt,
                Code = ControlStop,
                Accept = AcceptStop,
                Name = Own.Name,
            };
            return Control(Instance, Waiter);
        }

        private static bool TryClaim(BinaryEmulator Instance, ServiceControlWaiter Waiter)
        {
            Waiter.Retry = false;
            Waiter.Claiming = StartCommit(Instance, Database => Claim(Database, Waiter), (Done, Result) => Claimed(Done, Waiter, Result),
                ReadsHive: Waiter.Code == ControlStop);
            return Waiter.Claiming;
        }

        private static void Claimed(BinaryEmulator Instance, ServiceControlWaiter Waiter, uint Result)
        {
            Waiter.Claiming = false;
            ulong Sequence = Volatile.Read(ref Waiter.Sequence);
            if (Waiter.Ended)
            {
                ReleaseResult(Instance, Waiter, ServiceResultKind.Control, Sequence, Detach);
                return;
            }

            if (Sequence != 0)
                return;

            if (Result == ErrorRetry)
                Waiter.Retry = true;
            else if (Result == AnsweredWithoutSend)
                FinishControl(Instance, Waiter, ErrorSuccess);
            else
                FinishControl(Instance, Waiter, Result != ErrorSuccess ? Result : ErrorNotEnoughMemory);
        }

        // Caller holds the hive lock.
        // NT: ScSendControl lets a second caller wait for the channel without its own deadline.
        private static uint Claim(ScmDatabase Database, ServiceControlWaiter Waiter)
        {
            if (Volatile.Read(ref Waiter.Ended))
                return ErrorSuccess;

            int Record = Waiter.Record;
            if ((uint)Record >= (uint)Database.Capacity || Database.LifetimeOf(Record) != Waiter.Lifetime)
                return ErrorInvalidHandle;

            ReconcileDead(Database, Record);
            EndStaleExchange(Database, Record, Own: false);
            ServiceRun Run = Database.Current(Record).Run;
            if (Waiter.OnlyAttempt != 0 && (Run.Attempt != Waiter.OnlyAttempt || Run.Phase == ServiceRunPhase.None))
                return ErrorServiceNotActive;

            uint State = Run.Phase == ServiceRunPhase.None ? ServiceState.Stopped : Run.State;
            uint Refused = CheckControl(State, Run.ControlsAccepted, Waiter.Code, Waiter.Accept);
            if (Refused != ErrorSuccess)
                return Refused;

            if (Waiter.Code == ControlStop && HasRunningDependent(Database, Database.NameOf(Record)))
                return ErrorDependentServicesRunning;

            if (Run.Phase != ServiceRunPhase.Running || Run.Exchange.Sequence != 0)
                return ErrorRetry;
            if (Run.ChannelOpen == 0)
                return ErrorProcessAborted;

            ReapResults(Database, Record);
            int Slot = ControlSlots(Database.Current(Record).Run) < ServiceRun.ResultCount - 1 ? FindFreeResult(Database, Record) : -1;
            if (Slot < 0)
                return ErrorRetry;

            ulong Sequence = Database.NextSequence();
            ref ServiceRun Edit = ref Database.Edit(Record).Run;
            Edit.Exchange = new ServiceExchange
            {
                Sequence = Sequence,
                Ticket = Edit.PollTicket,
                Holder = Edit.Holder,
                Deadline = Now + ControlTimeout(Database),
                Code = Waiter.Code,
                Reason = Waiter.Reason,
            };
            Edit.PollTicket = 0;
            Edit.Results[Slot] = new ServiceResult { Kind = ServiceResultKind.Control, Owner = GuestSession.OwnHolder, Key = Sequence };
            Volatile.Write(ref Waiter.Sequence, Sequence);
            return ErrorSuccess;
        }

        private static int ControlSlots(in ServiceRun Run)
        {
            int Count = 0;
            for (int Index = 0; Index < ServiceRun.ResultCount; Index++)
            {
                if (Run.Results[Index].Kind == ServiceResultKind.Control)
                    Count++;
            }

            return Count;
        }

        // NT: AreDependentsStopped.
        private static bool HasRunningDependent(ScmDatabase Database, string Name)
        {
            for (int Other = 0; Other < Database.Capacity; Other++)
            {
                if (Database.LifetimeOf(Other) == 0 || Database.Current(Other).Run.Phase == ServiceRunPhase.None)
                    continue;

                ReconcileDead(Database, Other);
                if (Database.Current(Other).Run.Phase == ServiceRunPhase.None
                    || !TryReadMultiString(Database, Database.NameOf(Other), "DependOnService", out string[] Dependencies))
                    continue;

                foreach (string Dependency in Dependencies)
                {
                    if (string.Equals(Dependency, Name, StringComparison.OrdinalIgnoreCase))
                        return true;
                }
            }

            return false;
        }

        private static void EndStaleExchange(ScmDatabase Database, int Record, bool Own)
        {
            ServiceExchange Exchange = Database.Current(Record).Run.Exchange;
            if (Exchange.Sequence == 0)
                return;

            if (!GuestSession.MayHolderBeAlive(Exchange.Holder))
                EndExchange(Database, ref Database.Edit(Record).Run, ErrorBrokenPipe, 0);
            else if (Own && Now >= Exchange.Deadline)
                EndExchange(Database, ref Database.Edit(Record).Run, ErrorRequestTimeout, 0);
        }

        private static void EndExchange(ScmDatabase Database, ref ServiceRun Run, uint Result, uint HandlerResult)
        {
            ServiceExchange Ended = Run.Exchange;
            LandResult(ref Run, ServiceResultKind.Control, Ended.Sequence, Result, HandlerResult);
            Run.Exchange = default;
            if (Ended.Code != ControlStop || Result == ErrorSuccess || Run.Phase == ServiceRunPhase.None
                || (Result == ErrorCannotAcceptControl && HandlerResult == StopKeptHandlerResult))
                return;

            ulong Attempt = Run.Attempt;
            RemoveInstance(Database, ref Run);
            ref ServiceResult Landed = ref FindResult(ref Run, ServiceResultKind.Control, Ended.Sequence, out bool Found);
            if (Found)
                Landed.Removed = Attempt;
        }

        // NT: ScRemoveService clears accepted controls, checkpoint and wait hint after a failed STOP.
        private static void RemoveInstance(ScmDatabase Database, ref ServiceRun Run)
        {
            Run.ControlsAccepted = 0;
            Run.CheckPoint = 0;
            Run.WaitHint = 0;
            FinishStop(ref Run, ControlTimeout(Database));
        }

        // NT: ScControlService answers a failed STOP after the process exits or its exit deadline passes.
        private static bool IsRemoving(in ServiceRun Run, ulong Attempt, out ServiceDeparture Departure)
        {
            for (int Index = 0; Index < ServiceRun.DepartureCount; Index++)
            {
                Departure = Run.Departing[Index];
                if (Attempt != 0 && Departure.Holder != 0 && Departure.Attempt == Attempt && Now < Departure.Deadline + RecheckMilliseconds)
                    return true;
            }

            Departure = default;
            return false;
        }

        private static uint FinishQueuedStop(ScmDatabase Database, ServiceAttempt Own)
        {
            if (!IsOwn(Database, Own, ServiceRunPhase.Running))
                return ErrorSuccess;

            ref ServiceRun Run = ref Database.Edit(Own.Record).Run;
            if (Run.StopQueued != 0 && Run.Exchange.Sequence == 0)
                FinishStop(ref Run, ControlTimeout(Database));
            return ErrorSuccess;
        }

        private static uint ExpireExchange(ScmDatabase Database, int Record, ulong Lifetime, ulong Sequence)
        {
            if (Database.LifetimeOf(Record) != Lifetime)
                return ErrorSuccess;

            ReconcileDead(Database, Record);
            if (Database.Current(Record).Run.Exchange.Sequence == Sequence)
                EndStaleExchange(Database, Record, Own: true);
            return ErrorSuccess;
        }

        internal static uint AnswerPoll(ScmDatabase Database, ServiceAttempt Own, in PollAnswer Answer)
        {
            if (!IsOwn(Database, Own))
                return ErrorSuccess;

            if (Answer.Sequence != 0 && Answer.Sequence == Answer.StartSequence)
                EndStart(Database, Own, Answer.Status, Answer.Arrived);

            ref ServiceRun Run = ref Database.Edit(Own.Record).Run;
            if (Answer.Answered != 0 && Run.Exchange.Sequence == Answer.Answered)
            {
                if (Answer.Arrived >= Run.Exchange.Deadline)
                    EndExchange(Database, ref Run, ErrorRequestTimeout, 0);
                else if (Answer.Sequence == Answer.Answered)
                    EndExchange(Database, ref Run, Answer.Status, Answer.HandlerResult);
                else if (Answer.Sequence == 0 || Answer.Sequence > Answer.Answered)
                    EndExchange(Database, ref Run, ErrorSequenceMismatch, 0);
            }

            if (Answer.Ticket <= Run.LastTicket || Run.Phase != ServiceRunPhase.Running)
                return ErrorSuccess;

            Run.LastTicket = Answer.Ticket;
            if (Run.Exchange.Sequence != 0 && Run.Exchange.Ticket == 0)
                Run.Exchange.Ticket = Answer.Ticket;
            else
                Run.PollTicket = Answer.Ticket;
            return ErrorSuccess;
        }

        // A withdrawn ticket stays invalid even if its poll commit runs later.
        internal static uint WithdrawPoll(ScmDatabase Database, ServiceAttempt Own, ulong Ticket, bool Closed, long Ended)
        {
            if (!IsOwn(Database, Own))
                return ErrorSuccess;

            ref ServiceRun Run = ref Database.Edit(Own.Record).Run;
            Run.LastTicket = Math.Max(Run.LastTicket, Ticket);
            if (Closed || (Ticket != 0 && Run.PollTicket == Ticket))
                Run.PollTicket = 0;
            if (Closed)
                Run.ChannelOpen = 0;
            if (Run.Exchange.Sequence != 0 && (Closed || (Ticket != 0 && Run.Exchange.Ticket == Ticket)))
                EndExchange(Database, ref Run, Ended >= Run.Exchange.Deadline ? ErrorRequestTimeout : ErrorProcessAborted, 0);
            return ErrorSuccess;
        }

        // Caller holds KernelLock. The pass leaves the channel alone during a commit.
        internal static void CommitChannel(BinaryEmulator Instance, Func<ScmDatabase, uint> Body, Action<bool> Then)
        {
            ScmServices Services = Instance.WinHelper.Services;
            bool Started = StartCommit(Instance, Body, (_, Result) =>
            {
                Services.ChannelCommits--;
                Volatile.Write(ref Services.DueAt, 0);
                Then?.Invoke(Result == ErrorSuccess);
            });

            if (Started)
                Services.ChannelCommits++;
            else
                Then?.Invoke(false);
        }

        // Caller holds KernelLock. Keep the answer on the channel until its commit succeeds.
        internal static void SettlePoll(BinaryEmulator Instance, ServiceChannel Channel, PollAnswer Answer)
        {
            ScmServices Services = Instance.WinHelper.Services;
            ServiceAttempt Own = Services.Own;
            if (Answer.Answers)
            {
                Channel.Pending = Answer;
                Channel.PendingCommitting = true;
            }

            CommitChannel(Instance, Database => AnswerPoll(Database, Own, Answer), Done =>
            {
                if (!Answer.Answers || Channel.Pending != Answer)
                    return;

                Channel.PendingCommitting = false;
                if (Done)
                    Channel.Pending = null;
            });
        }

        private static bool RetryPending(BinaryEmulator Instance, ScmServices Services)
        {
            ServiceChannel Channel = Services.Channel;
            if (Channel?.Pending is not PollAnswer Pending)
                return false;

            if (!Channel.PendingCommitting)
                SettlePoll(Instance, Channel, Pending with { Ticket = Channel.PollTicket });
            return true;
        }

        private static void SettleChannel(BinaryEmulator Instance, ScmServices Services, in ServiceRun Run)
        {
            if (Services.ChannelCommits != 0 || RetryClose(Instance, Services) || RetryPending(Instance, Services))
                return;

            ServiceAttempt Own = Services.Own;
            ServiceChannel Channel = Services.Channel;
            if (Channel == null)
            {
                if (Run.ChannelOpen != 0 || Run.PollTicket != 0 || Run.Exchange.Sequence != 0 || Services.ClosedAnswer != null)
                    CloseRecord(Instance, Services);
                return;
            }

            ServiceExchange Exchange = Run.Exchange;
            if (Exchange.Sequence != 0 && Exchange.Ticket != 0 && Exchange.Ticket != Channel.DeliveredTicket && Now < Exchange.Deadline)
            {
                if (Exchange.Ticket == Channel.PollTicket
                    && ScmPortHandler.SendToPoll(Instance, Channel, Own.Name, Exchange.Code, Exchange.Sequence, Channel.HandlerTimeout, null, Exchange.Reason))
                {
                    Channel.Delivered = Exchange.Sequence;
                    Channel.DeliveredTicket = Exchange.Ticket;
                    return;
                }

                ulong Gone = Exchange.Ticket;
                long Ended = Now;
                CommitChannel(Instance, Database => WithdrawPoll(Database, Own, Gone, Closed: false, Ended), null);
                return;
            }

            if (Run.PollTicket != 0 && Run.PollTicket != Channel.PollTicket)
            {
                ulong Stale = Run.PollTicket;
                long Ended = Now;
                CommitChannel(Instance, Database => WithdrawPoll(Database, Own, Stale, Closed: false, Ended), null);
            }
            else if (Channel.PollTicket > Run.LastTicket)
            {
                SettlePoll(Instance, Channel, new PollAnswer(0, 0, 0, 0, 0, Now, Channel.PollTicket));
            }
        }

        // Caller holds KernelLock. Commit the pending answer before closing the channel.
        internal static void CloseRecord(BinaryEmulator Instance, ScmServices Services)
        {
            ServiceAttempt Own = Services.Own;
            PollAnswer? Answer = Services.ClosedAnswer;
            long ClosedAt = Services.ClosedAt;
            CommitChannel(Instance, Database =>
            {
                if (Answer is PollAnswer Taken)
                    AnswerPoll(Database, Own, Taken with { Ticket = 0 });
                return WithdrawPoll(Database, Own, 0, Closed: true, ClosedAt);
            }, Done =>
            {
                if (!Done)
                    return;

                Services.ClosePending = false;
                Services.ClosedAnswer = null;
            });
        }

        private static bool RetryClose(BinaryEmulator Instance, ScmServices Services)
        {
            if (!Services.ClosePending)
                return false;

            if (Services.ChannelCommits == 0)
                CloseRecord(Instance, Services);
            return true;
        }

        internal static PollAnswer? KeptAnswer(ScmServices Services) => Services.Channel?.Pending ?? Services.ClosedAnswer;

        // A pending answer or an in-time close takes precedence over a timeout.
        private static long ExpireOwnExchange(BinaryEmulator Instance, ScmServices Services, in ServiceExchange Exchange)
        {
            long Recheck = Now + RecheckMilliseconds;
            if (Exchange.Sequence == 0)
                return Recheck;
            if (Now < Exchange.Deadline)
                return Math.Min(Recheck, Exchange.Deadline);

            bool Answered = (Services.ClosePending && Services.ClosedAt < Exchange.Deadline)
                || (Services.Channel?.Pending is PollAnswer Pending && Pending.Answered == Exchange.Sequence);
            if (!Services.ExpiringExchange && !Answered)
            {
                ServiceAttempt Own = Services.Own;
                ulong Sequence = Exchange.Sequence;
                Services.ExpiringExchange = StartCommit(Instance, Commit => ExpireExchange(Commit, Own.Record, Own.Lifetime, Sequence),
                    (_, _) => Services.ExpiringExchange = false);
            }

            return Recheck;
        }

        private static long AdvanceControls(BinaryEmulator Instance, ScmServices Services, ScmDatabase Database)
        {
            long Due = long.MaxValue;
            for (int Index = Services.Controls.Count - 1; Index >= 0; Index--)
            {
                if (Index >= Services.Controls.Count)
                    continue;

                ServiceControlWaiter Waiter = Services.Controls[Index];
                if (Waiter.Claiming)
                    continue;

                if (Waiter.Retry)
                {
                    if (!TryClaim(Instance, Waiter))
                        FinishControl(Instance, Waiter, ErrorNotEnoughMemory);
                    continue;
                }

                ulong Sequence = Volatile.Read(ref Waiter.Sequence);
                if (Sequence == 0 || Database == null || !Database.TryRead(Waiter.Record, out ServiceEntry Entry))
                    continue;

                ref ServiceRun Run = ref Entry.Run;
                ref ServiceResult Result = ref FindResult(ref Run, ServiceResultKind.Control, Sequence, out bool Found);
                if (!Found || Entry.Lifetime != Waiter.Lifetime)
                {
                    FinishControl(Instance, Waiter, ErrorNotEnoughMemory);
                    continue;
                }

                if (Result.Landed != 0)
                {
                    if (IsRemoving(Run, Result.Removed, out ServiceDeparture Departure))
                    {
                        Due = Math.Min(Due, Departure.Deadline + RecheckMilliseconds);
                        ProbeHolder(Instance, Services, Waiter.Record, Waiter.Lifetime, Departure.Holder);
                    }
                    else
                    {
                        FinishControl(Instance, Waiter, Result, Sequence);
                    }
                    continue;
                }

                if (Run.Exchange.Sequence == Sequence)
                    ProbeHolder(Instance, Services, Waiter.Record, Waiter.Lifetime, Run.Exchange.Holder);
            }

            return Due;
        }

        private static void FinishControl(BinaryEmulator Instance, ServiceControlWaiter Waiter, uint Error)
        {
            if (!End(Instance, Waiter))
                return;

            Waiter.Complete(Instance, Error, default);
            ReleaseResult(Instance, Waiter, ServiceResultKind.Control, Volatile.Read(ref Waiter.Sequence), Detach);
        }

        private static void FinishControl(BinaryEmulator Instance, ServiceControlWaiter Waiter, in ServiceResult Answer, ulong Sequence)
        {
            if (!End(Instance, Waiter))
                return;

            Waiter.Complete(Instance, Answer.Value, Answer);
            ReleaseResult(Instance, Waiter, ServiceResultKind.Control, Sequence, FreeResult);
        }

        // Caller holds KernelLock. The control continues after the caller leaves.
        internal static void Abandon(BinaryEmulator Instance, ServiceControlWaiter Waiter)
        {
            if (!End(Instance, Waiter) || Waiter.Claiming)
                return;

            ReleaseResult(Instance, Waiter, ServiceResultKind.Control, Volatile.Read(ref Waiter.Sequence), Detach);
        }
    }
}
