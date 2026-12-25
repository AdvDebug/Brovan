using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum SessionOperation : uint
    {
        None = 0,
        ReadMemory = 1,
        WriteMemory = 2,
        AllocateMemory = 3,
        CreateThread = 4,
        ResumeProcess = 5,
        QueryMemory = 6,
        FreeMemory = 7,
        ProtectMemory = 8,
        ReceiveHandle = 9,
        SetThreadToken = 32,
        OpenThreadToken = 33,

        // Served by the shared-object home (SharedObjectHome).
        ObjectCreateOrOpen = 10,
        ObjectLookupKind = 11,
        ObjectCommit = 12,
        ObjectUnreserve = 13,
        ObjectClose = 14,
        ObjectRelease = 15,
        ObjectQuery = 16,
        ObjectTryWait = 17,
        ObjectWait = 18,
        ObjectCancel = 19,
        ObjectCollect = 20,
        ObjectThreadEnd = 21,
        ObjectSetEvent = 22,
        ObjectResetEvent = 23,
        ObjectPublish = 24,
        ObjectExport = 25,
        ObjectRedeem = 26,
        ObjectEndTickets = 27,
        ObjectRescan = 28,
        ObjectAssociatePacket = 29,
        ObjectCancelPacket = 30,
        ObjectEndPackets = 31,
        ObjectReleaseSemaphore = 34,
        ObjectQuerySemaphore = 35,
        ObjectKeepEvent = 36,
        ObjectDropEvent = 37,

        TakeHandle = 38,
        ReleaseTakenHandle = 39,

        ListEndpoints = 40,
        QueryThread = 41,

        // A message to a window of the target, and what its procedure returned (RemoteWindowSend).
        SendWindowMessage = 42,
        AnswerWindowMessage = 43,

        QueryWindowArea = 44,
        DrawWindow = 45,

        ObjectPulseEvent = 46,

        // The parent or the position of a window of the target, or a message that asks if its queue takes it (RemoteWindowChange).
        ChangeWindow = 47,

        // A frame of a window of the caller for the process of its root, and that it is on the screen (ForeignFrames).
        ShowFrame = 48,
        FrameShown = 49,

        // Messages for the queues of the target (RemoteWindowPost).
        PostWindowMessages = 50,

        // The console of the target, for an attach to it (ConsoleAttach).
        QueryConsole = 51,
    }

    internal enum MailboxOutcome
    {
        Answered,
        TooLarge,
        Unavailable,
        TimedOut,
        TargetGone,
    }

    /// <summary>
    /// Requests to other guest processes of the session. Each process has one lane into every other process.
    /// Senders without a session slot share the last lane.
    /// </summary>
    internal static class GuestSessionMailbox
    {
        internal const int MaxPayloadBytes = LaneSize - MailboxLane.HeaderSize;

        private const string FileName = "mailboxes.bin";

        private const int LaneCount = GuestSession.SlotCount + 1;
        internal const int SharedLane = GuestSession.SlotCount;
        internal const int LaneSize = 0x10000;

        private const int HeadSize = (GuestSession.SlotCount * LaneCount + 0xFFF) & ~0xFFF;

        internal const int ResponseTimeoutMilliseconds = 5000;

        private static SessionParts? _mapping;
        private static SessionParts? _detached;
        private static int _leases;
        private static bool _unavailable;
        private static volatile bool _admissionStopped;

        // Guards the mapping and its leases. A lease keeps a detached mapping until its last access ends.
        private static readonly object Lifetime = new();

        private static int _nextLane;
        private static int _activeSender = -1;
        private static int _activeLane;
        private static ulong _activeToken;
        private static SessionParts? _activeMapping;

        // Requests between receive and their end. Retirement waits for none.
        private static int _inService;

        internal enum Claim
        {
            Claimed,
            Busy,
            Unavailable,
            TooLarge,
            TargetGone,
        }

        internal static Claim TryPost(in MemberIncarnation Target, SessionOperation Operation, ulong Address, ulong Argument, ReadOnlySpan<byte> Input,
            int OutputLength, out ulong Token)
        {
            Token = 0;
            if (Input.Length > MaxPayloadBytes || OutputLength > MaxPayloadBytes)
                return Claim.TooLarge;
            if (_admissionStopped)
                return Claim.Unavailable;

            using SessionLock Lock = GuestSession.TryAcquire();
            if (!Lock.Held)
                return Claim.Busy;
            if (!TryOpen())
                return Claim.Unavailable;

            SessionParts? Lanes = Lease();
            if (Lanes == null)
                return Claim.Unavailable;

            try
            {
                if (!GuestSession.HasIncarnationLocked(Target, true))
                    return Claim.TargetGone;
                if (!GuestSession.HasMailboxLocked(Target))
                    return Claim.Unavailable;

                int Sender = GuestSession.OwnSlot;
                int Index = LaneIndex(Target.Slot, Sender);
                if (!Lanes.TryPlace(Index))
                    return Claim.Unavailable;

                SessionMapping Mapping = Lanes.Mapping;
                int Lane = LaneOffset(Lanes, Index);
                if (Sender < 0)
                    MailboxLane.ReclaimStale(Mapping, Lane, ResponseTimeoutMilliseconds);

                int Length = Operation == SessionOperation.ReadMemory ? OutputLength : Input.Length;
                if (!MailboxLane.TryPost(Mapping, Lane, GuestSession.OwnIncarnation, Target, Operation, Address, Argument, Input, Length,
                        PayloadSpan(Mapping, Lane), out Token))
                    return Claim.Busy;
            }
            finally
            {
                Release();
            }

            SessionPump.Ring(Target.Slot);
            return Claim.Claimed;
        }

        // Answered with a false return means the request has not ended yet.
        internal static bool TryTakeAnswer(in MemberIncarnation Target, ulong Token, Span<byte> Output, out MailboxOutcome Outcome,
            out MailboxCertainty Certainty, out NTSTATUS Status, out int OutputLength, out ulong Result, out bool Answered)
        {
            Outcome = MailboxOutcome.Unavailable;
            Certainty = MailboxCertainty.MayHaveRun;
            Status = NTSTATUS.STATUS_SUCCESS;
            OutputLength = 0;
            Result = 0;
            Answered = false;

            SessionParts? Lanes = Lease();
            if (Lanes == null)
                return true;

            try
            {
                SessionMapping Mapping = Lanes.Mapping;
                int Lane = LaneOffset(Lanes, LaneIndex(Target.Slot, GuestSession.OwnSlot));
                MailboxLane.Take Ended = MailboxLane.TryTake(Mapping, Lane, Token, PayloadSpan(Mapping, Lane), Output, out Status, out OutputLength,
                    out Result);
                if (Ended == MailboxLane.Take.Pending)
                    return false;

                Answered = true;
                Settle(Ended, MailboxOutcome.TargetGone, out Outcome, out Certainty);
            }
            finally
            {
                Release();
            }

            SessionPump.PulseDeliveries();
            return true;
        }

        // The sender checks the lane before trying to post. A lane its previous request still holds is never free.
        internal static int LaneFreeIn(in MemberIncarnation Target, int InputLength, int OutputLength)
        {
            if (InputLength > MaxPayloadBytes || OutputLength > MaxPayloadBytes)
                return 0;

            SessionParts? Lanes = Lease();
            if (Lanes == null)
                return 0;

            try
            {
                int Index = LaneIndex(Target.Slot, GuestSession.OwnSlot);
                if (!Lanes.IsPlaced(Index))
                    return 0;

                MailboxLane.State Current = MailboxLane.StateOf(MailboxLane.Claim(Lanes.Mapping, LaneOffset(Lanes, Index)));
                return Current == MailboxLane.State.Free || GuestSession.OwnSlot < 0 ? 0 : int.MaxValue;
            }
            finally
            {
                Release();
            }
        }

        // An end that already arrived is still taken. Otherwise the target undoes what it made for the request.
        internal static MailboxOutcome Abandon(in MemberIncarnation Target, ulong Token, MailboxOutcome Reason, Span<byte> Output, out MailboxCertainty Certainty,
            out NTSTATUS Status, out int OutputLength, out ulong Result)
        {
            Certainty = MailboxCertainty.MayHaveRun;
            Status = NTSTATUS.STATUS_SUCCESS;
            OutputLength = 0;
            Result = 0;

            SessionParts? Lanes = Lease();
            if (Lanes == null)
                return Reason;

            MailboxOutcome Outcome;
            try
            {
                SessionMapping Mapping = Lanes.Mapping;
                int Lane = LaneOffset(Lanes, LaneIndex(Target.Slot, GuestSession.OwnSlot));
                MailboxLane.Take Ended = MailboxLane.Abandon(Mapping, Lane, Token, PayloadSpan(Mapping, Lane), Output, out Status, out OutputLength,
                    out Result);
                Settle(Ended, Reason, out Outcome, out Certainty);
            }
            finally
            {
                Release();
            }

            SessionPump.PulseDeliveries();
            return Outcome;
        }

        /// <summary>
        /// <paramref name="Length"/> is how many bytes the sender wants back for
        /// <see cref="SessionOperation.ReadMemory"/>, and how many it sent otherwise.
        /// </summary>
        /// <param name="Payload">The lane's payload area. It holds the request, and the answer is written over it.</param>
        internal static bool TryReceive(out MemberIncarnation Sender, out SessionOperation Operation, out ulong Address, out ulong Argument, out int Length,
            out Span<byte> Payload)
        {
            Sender = default;
            Operation = SessionOperation.None;
            Address = 0;
            Argument = 0;
            Length = 0;
            Payload = Span<byte>.Empty;

            MemberIncarnation Own = GuestSession.OwnIncarnation;
            if (Own.Slot < 0 || _activeSender >= 0)
                return false;

            // Pairs with StopAdmission: either this sees the stop or retirement sees this request.
            Interlocked.Increment(ref _inService);
            SessionParts? Lanes = _admissionStopped ? null : Lease();
            if (Lanes == null)
            {
                Interlocked.Decrement(ref _inService);
                return false;
            }

            int Slots = GuestSession.Observed.SlotsEverTaken;
            for (int i = 0; i <= Slots; i++)
            {
                int From = SenderAt(_nextLane + i, Slots);
                int Index = LaneIndex(Own.Slot, From);
                int Lane = LaneOffset(Lanes, Index);
                if (!Lanes.IsPlaced(Index)
                    || !MailboxLane.TryBegin(Lanes.Mapping, Lane, Own, out ulong Token, out Sender, out Operation, out Address, out Argument, out Length))
                    continue;

                Length = Math.Min(Length, MaxPayloadBytes);
                Payload = PayloadSpan(Lanes.Mapping, Lane);
                _activeSender = From;
                _activeLane = Lane;
                _activeToken = Token;
                _activeMapping = Lanes;
                _nextLane = (_nextLane + i + 1) % (Slots + 1);
                return true;
            }

            Release();
            Interlocked.Decrement(ref _inService);
            return false;
        }

        // False when the sender gave the request up. The caller then undoes what it made and calls EndAbandoned.
        internal static bool Complete(NTSTATUS Status, ulong Result, int Length)
        {
            SessionMapping? Mapping = _activeMapping?.Mapping;
            int Sender = _activeSender;
            if (Mapping == null || Sender < 0)
                return false;

            if (!MailboxLane.Complete(Mapping, _activeLane, _activeToken, Status, Result, Math.Min(Length, MaxPayloadBytes)))
                return false;

            EndActive();
            if (Sender < GuestSession.SlotCount)
                SessionPump.Ring(Sender);

            return true;
        }

        internal static void EndAbandoned()
        {
            SessionMapping? Mapping = _activeMapping?.Mapping;
            if (Mapping == null || _activeSender < 0)
                return;

            MailboxLane.EndAbandoned(Mapping, _activeLane, _activeToken);
            EndActive();
        }

        private static void EndActive()
        {
            _activeSender = -1;
            _activeMapping = null;
            Release();
            Interlocked.Decrement(ref _inService);
        }

        // Under the session lock. False when the lanes could not be reached, so the fence stays to be finished.
        internal static bool ApplyFence(in MemberIncarnation Member, bool Dead)
        {
            if (!TryOpen())
                return false;

            SessionParts? Lanes = Lease();
            if (Lanes == null)
                return false;

            bool Moved = false;
            try
            {
                int Slots = GuestSession.SlotsEverTakenLocked;
                for (int Other = -1; Other < Slots; Other++)
                {
                    int Index = LaneIndex(Member.Slot, Other);
                    Moved |= Lanes.IsPlaced(Index) && MailboxLane.FenceTarget(Lanes.Mapping, LaneOffset(Lanes, Index), Member, Dead);
                    if (Other < 0)
                        continue;

                    Index = LaneIndex(Other, Member.Slot);
                    Moved |= Lanes.IsPlaced(Index) && MailboxLane.FenceSender(Lanes.Mapping, LaneOffset(Lanes, Index), Member);
                }
            }
            finally
            {
                Release();
            }

            if (Moved)
                SessionPump.RingAll();

            return true;
        }

        // The caller holds the session lock. A member can receive only once its mailbox is mapped.
        internal static bool TryOpenForMember() => TryOpen();

        // Stops receiving and posting. True when no request is in service, so the mailbox can retire.
        internal static bool StopAdmission()
        {
            _admissionStopped = true;
            Interlocked.MemoryBarrier();
            return Volatile.Read(ref _inService) == 0;
        }

        internal static void Close()
        {
            lock (Lifetime)
            {
                SessionParts? Lanes = _mapping;
                _mapping = null;
                if (Lanes == null)
                    return;

                if (_leases == 0)
                    Lanes.Dispose();
                else
                    _detached = Lanes;
            }
        }

        private static void Settle(MailboxLane.Take Ended, MailboxOutcome Reason, out MailboxOutcome Outcome, out MailboxCertainty Certainty)
        {
            switch (Ended)
            {
                case MailboxLane.Take.Ran:
                    Outcome = MailboxOutcome.Answered;
                    Certainty = MailboxCertainty.Ran;
                    return;
                case MailboxLane.Take.NotRun:
                    Outcome = Reason;
                    Certainty = MailboxCertainty.NotRun;
                    return;
                case MailboxLane.Take.Reclaimed:
                    Outcome = MailboxOutcome.TimedOut;
                    Certainty = MailboxCertainty.MayHaveRun;
                    return;
                default:
                    Outcome = Reason;
                    Certainty = MailboxCertainty.MayHaveRun;
                    return;
            }
        }

        private static SessionParts? Lease()
        {
            lock (Lifetime)
            {
                if (_mapping == null)
                    return null;

                _leases++;
                return _mapping;
            }
        }

        private static void Release()
        {
            lock (Lifetime)
            {
                if (--_leases == 0 && _detached != null)
                {
                    _detached.Dispose();
                    _detached = null;
                }
            }
        }

        private static bool TryOpen()
        {
            lock (Lifetime)
            {
                if (_mapping != null)
                    return true;

                if (_unavailable || _detached != null)
                    return false;

                try
                {
                    System.IO.Directory.CreateDirectory(GuestSession.Directory);
                }
                catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
                {
                    Utils.LogError($"[GuestSessionMailbox] Unavailable: {Error.Message}");
                    _unavailable = true;
                    return false;
                }

                _mapping = SessionParts.Open(Path.Combine(GuestSession.Directory, FileName), HeadSize, LaneSize, GuestSession.SlotCount * LaneCount);
                if (_mapping == null)
                    _unavailable = true;

                return _mapping != null;
            }
        }

        private static unsafe Span<byte> PayloadSpan(SessionMapping Mapping, int Lane) => new(Mapping.Base + Lane + MailboxLane.HeaderSize, MaxPayloadBytes);

        private static int LaneIndex(int Target, int Sender) => Target * LaneCount + (Sender >= 0 ? Sender : SharedLane);

        private static int LaneOffset(SessionParts Lanes, int Index) => (int)Lanes.OffsetOf(Index);

        // Each step names another sender: the slots that were ever taken, and the senders without one.
        internal static int SenderAt(int Step, int Slots)
        {
            int Place = Step % (Slots + 1);
            return Place < Slots ? Place : SharedLane;
        }
    }
}
