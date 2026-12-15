using System.Buffers.Binary;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// A mutex whose state the home keeps. It is never signalled locally, so every wait on it goes to the home.
    /// </summary>
    internal sealed class WinSharedMutex : WinMutex
    {
        internal int RecordId;
        internal uint RecordGeneration;
        internal ulong TableEpoch;

        // The home that knew the record was lost, so the name no longer finds this proxy.
        internal bool Stale;

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread) => false;

        internal override bool TryAcquireFor(BinaryEmulator Instance, EmulatedThread Thread, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            return false;
        }
    }

    /// <summary>
    /// One request to the home. Ordered, so a request sent again after NotRun never passes a later one.
    /// </summary>
    internal sealed class SharedObjectCall : RemoteCall
    {
        internal delegate NTSTATUS Completion(BinaryEmulator Instance, SharedObjectCall Call, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer);

        private readonly Completion Done;

        internal SharedObjectCall(SessionOperation Operation, ulong Address, ulong Argument, byte[] Input, int OutputBytes, Completion Done)
            : base(null, Operation, Address, Argument, Input, OutputBytes)
        {
            this.Done = Done;
            NoDeadline = true;
        }

        internal override string WaitLabel => "shared-object";

        internal override bool Ordered => true;

        // The thread that made the call has ended, so its outputs have no reader.
        internal bool CallerGone => Thread != null && !IsLive;

        internal override bool TryServeHere(BinaryEmulator Instance, out NTSTATUS Status, out ulong Result, out int OutputLength)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            Result = 0;
            OutputLength = 0;
            if (Target == null && !SharedObjectClient.Resolve(Instance, this))
                return false;

            if (!SharedObjectHome.IsHome)
                return false;

            Status = SharedObjectHome.Serve(Instance, GuestSession.OwnIncarnation, Operation, Address, Argument, Input, Output, out Result, out OutputLength);
            return Status != NTSTATUS.STATUS_RETRY;
        }

        internal override bool TryRetarget(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status)
        {
            if (Outcome == MailboxOutcome.TooLarge)
                return false;

            Target = null;
            if (Outcome != MailboxOutcome.Answered)
                SharedObjectHome.TryClaim(Instance);

            SharedObjectClient.Resolve(Instance, this);
            return true;
        }

        // A call that may have run on a home that crashed is never sent again.
        internal override NTSTATUS Ended(BinaryEmulator Instance, MailboxOutcome Outcome, NTSTATUS Status, ulong Result, ReadOnlySpan<byte> Answer)
            => Done(Instance, this, Outcome == MailboxOutcome.Answered ? Status : NTSTATUS.STATUS_INVALID_HANDLE, Result, Answer);
    }

    /// <summary>
    /// A wait that the home decides. A collected result or a cancel answer completes it, so it parks as an I/O request.
    /// </summary>
    internal sealed class SharedWait : ParkedIoRequest
    {
        internal readonly ulong Sequence;
        internal readonly bool Alertable;

        // The wait's own copy, in the order of the call. The thread's list is cleared when the wait starts.
        internal readonly WaitEntry[] Objects;

        // The table that queued the wait. Zero until the home answers.
        internal ulong Epoch;

        // Set under SchedulerLock when an APC reaches the alertable wait. The pump sends the cancel.
        internal volatile bool CancelRequested;
        internal bool CancelSent;

        internal readonly bool HoldsProcess;

        internal NTSTATUS? Kept;

        internal SharedWait(ulong Sequence, bool Alertable, WaitEntry[] Objects, bool HoldsProcess = false)
        {
            this.Sequence = Sequence;
            this.Alertable = Alertable;
            this.Objects = Objects;
            this.HoldsProcess = HoldsProcess;
        }

        internal override WinFile File => null;

        internal override string WaitLabel => "shared-object-wait";
    }

    internal static class SharedObjectClient
    {
        private const int CallerBytes = 8;
        private const int OpenAnswerBytes = 24;
        private const int CollectResults = 64;

        // A lost ring costs at most this long.
        private const int CheckMilliseconds = 50;

        private static readonly Dictionary<ulong, SharedWait> Waits = new Dictionary<ulong, SharedWait>();
        private static ulong _nextWaitSequence;
        private static volatile int _waitCount;

        private static volatile int _processWaits;
        private static ulong _seenSessionEpoch;
        private static long _seenHostExits;

        private static volatile int _kept;
        private static long _seenLatches;

        // Results applied, and results the home knows were applied. The home frees results up to the second.
        private static ulong _applied;
        private static ulong _acknowledged;
        private static bool _collecting;
        private static ulong _seenWord;
        private static volatile bool _used;
        private static volatile bool _cancelDue;
        private static long _nextCheck;
        private static uint _checks;
        private const uint ClaimEveryChecks = 20;
        private static ulong _knownEpoch;
        private static readonly Dictionary<WinSharedMutex, SharedObjectCall> Closing = new Dictionary<WinSharedMutex, SharedObjectCall>();
        private static volatile bool _endsDue;
        private static readonly List<EmulatedThread> EndedThreads = new List<EmulatedThread>();
        private static RemoteGuestProcess? _homeTarget;

        internal static readonly SharedObjectCall.Completion Ignore = static (_, _, Status, _, _) => Status;
        private static readonly Func<BinaryEmulator, SharedResult, bool> ApplyResult =
            static (Instance, Result) => Apply(Instance, Result.WaitSequence, Result.Status);

        internal static readonly Func<NTSTATUS> NotFound = static () => NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

        // One create or open per name at a time in this process, so a kind lookup and a mutex create never both win a name.
        private static readonly Dictionary<string, TaskCompletionSource> PendingNames = new Dictionary<string, TaskCompletionSource>(StringComparer.OrdinalIgnoreCase);

        // Names in these directories are the session's, as in NT, where every process sees one namespace.
        internal static bool Covers(BinaryEmulator Instance, string? FullName)
        {
            if (string.IsNullOrEmpty(FullName) || SharedObjectHome.Disabled || GuestSession.OwnSlot < 0)
                return false;

            WinSysHelper Helper = Instance.WinHelper;
            return IsUnder(FullName, Helper.GlobalNamedObjects.Path) || IsUnder(FullName, Helper.SessionNamedObjects.Path)
                || IsUnder(FullName, Helper.AppContainerNamedObjects.Path);
        }

        private static bool IsUnder(string FullName, string Directory)
            => FullName.Length > Directory.Length + 1 && FullName[Directory.Length] == '\\' && FullName.StartsWith(Directory, StringComparison.OrdinalIgnoreCase);

        /// <summary>
        /// Creates or opens a shared mutex. The answer installs the proxy and writes the handle. Parks the caller behind an
        /// earlier create or open of the same name.
        /// </summary>
        internal static NTSTATUS CreateOrOpen(BinaryEmulator Instance, string FullName, uint Attributes, SharedDisposition Disposition, bool InitialOwner,
            AccessMask Access, ulong HandlePtr)
        {
            if (TryWaitForName(Instance, FullName, out NTSTATUS Parked))
                return Parked;

            string? Shadow = Disposition == SharedDisposition.Open ? SharedShadow(Instance, FullName) : null;
            if (!TryEncodeName(Instance, SharedObjectKind.Mutex, Disposition, Attributes, InitialOwner, FullName, ref Shadow, out byte[] Input))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            // A thread that may own a shared mutex tells the home when it ends, also when the answer never arrives.
            if (InitialOwner && Instance.CurrentThread != null)
                WinEmulatedThread.GetState(Instance.CurrentThread).UsesSharedObjects = true;

            ObjectHandleFlags Flags = WinSysHelper.NewHandleFlagsOf(Attributes);
            BeginName(FullName);
            return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectCreateOrOpen, CreationSequenceOf(Instance.CurrentThread), 0, Input, OpenAnswerBytes,
                (Instance, Call, Status, Result, Answer) =>
                {
                    try
                    {
                        return Install(Instance, Call, Status, Result == 1 ? Shadow! : FullName, Access, Flags, HandlePtr, Answer);
                    }
                    finally
                    {
                        EndName(Instance, FullName);
                    }
                }));
        }

        /// <summary>
        /// Runs a local create or open of another kind once the home says no shared mutex has the name.
        /// <paramref name="Local"/> runs under the KernelLock hold that took the answer, before the name is free again.
        /// </summary>
        internal static NTSTATUS CheckKind(BinaryEmulator Instance, string FullName, uint Attributes, bool Open, Func<NTSTATUS> Local)
        {
            if (TryWaitForName(Instance, FullName, out NTSTATUS Parked))
                return Parked;

            string? Shadow = Open ? SharedShadow(Instance, FullName) : null;
            if (!TryEncodeName(Instance, SharedObjectKind.Mutex, SharedDisposition.Open, Attributes, false, FullName, ref Shadow, out byte[] Input))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            BeginName(FullName);
            return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectLookupKind, 0, 0, Input, 0,
                (Instance, Call, Status, Result, _) =>
                {
                    try
                    {
                        if (Status != NTSTATUS.STATUS_SUCCESS || Call.CallerGone)
                            return Status;

                        return (SharedObjectKind)Result == SharedObjectKind.Mutex ? NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH : Local();
                    }
                    finally
                    {
                        EndName(Instance, FullName);
                    }
                }));
        }

        // One request about one record, which the caller parks on.
        internal static NTSTATUS Call(BinaryEmulator Instance, SessionOperation Operation, WinSharedMutex Proxy, int OutputBytes, SharedObjectCall.Completion Done)
            => RemoteCalls.Start(Instance, new SharedObjectCall(Operation, (uint)Proxy.RecordId, Proxy.RecordGeneration, Request(Instance, 0, out _), OutputBytes, Done));

        internal static NTSTATUS SetEvent(BinaryEmulator Instance, SharedEventKey Key, bool Signaled, ulong PreviousStatePtr)
            => RemoteCalls.Start(Instance, new SharedObjectCall(Signaled ? SessionOperation.ObjectSetEvent : SessionOperation.ObjectResetEvent,
                (uint)Key.RecordId, Key.RecordGeneration, Request(Instance, 0, out _), 0, (Instance, Call, Status, Result, _) =>
                {
                    // NT ignores a fault on this write once the event has changed.
                    if (Status == NTSTATUS.STATUS_SUCCESS && PreviousStatePtr != 0 && !Call.CallerGone)
                        Instance._emulator.WriteMemory(PreviousStatePtr, (uint)Result);
                    return Status;
                }));

        // The last local handle closed. The proxy leaves this process, and the home drops its holder after every earlier request.
        internal static void Closed(BinaryEmulator Instance, WinSharedMutex Proxy)
        {
            SharedObjectCall Call = new SharedObjectCall(SessionOperation.ObjectClose, (uint)Proxy.RecordId, Proxy.RecordGeneration,
                Request(Instance, 0, out _), 0, (_, _, _, _, _) =>
                {
                    Closing.Remove(Proxy);
                    return NTSTATUS.STATUS_SUCCESS;
                });
            Closing[Proxy] = Call;
            RemoteCalls.Post(Instance, Call);
        }

        // A shared event has no name, so the close does not wait for the answer. A handle that arrived after the removal
        // keeps the hold for its own last close.
        internal static void Closed(BinaryEmulator Instance, WinEvent Event)
        {
            if (Event.Shared is not SharedEventKey Key || Instance.WinHelper.HandleManager.HasHandleToObject(Event))
                return;

            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectClose, (uint)Key.RecordId, Key.RecordGeneration, Request(Instance, 0, out _), 0, Ignore));
        }

        // NT: the name is gone when NtClose of the last handle returns, so the syscall parks until the home drops the holder.
        internal static SharedObjectCall? TakeClose(WinSharedMutex Proxy) => Closing.Remove(Proxy, out SharedObjectCall? Call) ? Call : null;

        // Runs under SchedulerLock, where a thread end is published. The pump tells the home under KernelLock.
        internal static void QueueThreadEnd(EmulatedThread Thread, WindowsThreadState State)
        {
            if (!State.UsesSharedObjects)
                return;

            lock (EndedThreads)
                EndedThreads.Add(Thread);
            _endsDue = true;
        }

        private static void SendThreadEnds(BinaryEmulator Instance)
        {
            EmulatedThread[] Ended;
            lock (EndedThreads)
            {
                _endsDue = false;
                Ended = EndedThreads.ToArray();
                EndedThreads.Clear();
            }

            foreach (EmulatedThread Thread in Ended)
                ThreadEnded(Instance, Thread);
        }

        // A table that started over after its home was lost knows none of the earlier records or waits.
        private static void DropStale(BinaryEmulator Instance, ulong Epoch)
        {
            _knownEpoch = Epoch;
            List<ulong>? Lost = null;
            foreach (SharedWait Wait in Waits.Values)
            {
                // A kept result is a decision of the home that was lost, and it stands.
                if (Wait.Epoch != 0 && Wait.Epoch != Epoch && Wait.Kept == null)
                    (Lost ??= new List<ulong>()).Add(Wait.Sequence);
            }

            if (Lost != null)
            {
                foreach (ulong Sequence in Lost)
                    Apply(Instance, Sequence, NTSTATUS.STATUS_INVALID_HANDLE);
            }

            foreach (WinMutex Mutex in Instance.WinHelper.WinMutexes)
            {
                if (Mutex is WinSharedMutex { Stale: false } Proxy && Proxy.TableEpoch != Epoch)
                {
                    Proxy.Stale = true;
                    Instance.WinHelper.RemoveNamedObject(Proxy);
                }
            }
        }

        internal static int CountShared(WindowsThreadState State)
        {
            int Count = 0;
            for (int Index = 0; Index < State.WaitObjectCount; Index++)
            {
                if (TryGetRecord(State.WaitObjects[Index].Object, out _))
                    Count++;
            }

            return Count;
        }

        internal static bool TryGetRecord(IHandleObject? Object, out SharedElement Record)
        {
            switch (Object)
            {
                case WinSharedMutex Proxy:
                    Record = new SharedElement(SharedObjectKind.Mutex, Proxy.RecordId, Proxy.RecordGeneration);
                    return true;

                case WinEvent { Shared: SharedEventKey Key }:
                    Record = new SharedElement(SharedObjectKind.Event, Key.RecordId, Key.RecordGeneration);
                    return true;
            }

            Record = default;
            return false;
        }

        internal static bool GoesToHome(WindowsThreadState State, bool WaitAll, int Shared)
        {
            int Count = State.WaitObjectCount;
            if (Shared == 0)
                return false;

            if (Shared == Count)
                return true;

            if (WaitAll)
                return false;

            for (int Index = 0; Index < Count; Index++)
            {
                switch (State.WaitObjects[Index].Object)
                {
                    case WinProcess { Remote: not null }:
                    case WinEvent { IsShared: true, EventType: not AutoResetEvent }:
                        continue;

                    default:
                        return false;
                }
            }

            return true;
        }

        // NT: EVENT_TYPE SynchronizationEvent.
        private const uint AutoResetEvent = 1;

        // The home applies the deadline, so the thread parks without one.
        internal static NTSTATUS Wait(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State, bool WaitAll, bool Alertable, long? Timeout)
        {
            long Deadline = Instance.WinHelper.ParseRelativeDeadlineMs(Timeout);
            long Now = Instance.EmulatedTickCount64;
            long HostDeadline = Deadline < 0 ? long.MaxValue : Environment.TickCount64 + Math.Max(0, Deadline - Now);
            bool Polling = Deadline == Now;

            // A poll does not park on a wait that an APC can cancel, so it looks once here.
            if (Polling && Instance.WinHelper.TryEndWaitWithUserApc(Thread, Alertable))
            {
                State.ClearWaitObjects();
                return NTSTATUS.STATUS_USER_APC;
            }

            // Sample before registration so a concurrent exit still triggers a rescan.
            SessionMoved(out ulong SessionEpoch, out long HostExits);

            int Count = State.WaitObjectCount;
            SharedElement[] Objects = new SharedElement[Count];
            bool HoldsProcess = false;
            for (int Index = 0; Index < Count; Index++)
            {
                if (State.WaitObjects[Index].Object is WinProcess { Remote: RemoteGuestProcess Remote })
                {
                    Objects[Index] = Remote.WaitElement;
                    HoldsProcess = true;
                }
                else
                {
                    TryGetRecord(State.WaitObjects[Index].Object, out Objects[Index]);
                }
            }

            // Even a poll needs a registration to deliver the process exit code.
            if (HoldsProcess)
                Polling = false;

            ulong Sequence = Polling ? 0 : ++_nextWaitSequence;
            WaitEntry[] Kept = Polling ? Array.Empty<WaitEntry>() : State.WaitObjects.AsSpan(0, Count).ToArray();
            State.ClearWaitObjects();
            State.UsesSharedObjects = true;

            byte[] Input = Request(Instance, Thread, SharedObjectHome.ObjectsSize(Count), out Span<byte> Body);
            SharedObjectHome.EncodeObjects(Body, WaitAll, Sequence, HostDeadline, Objects);

            if (Polling)
                return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectTryWait, State.CreationSequence, 0, Input, 0, Ignore));

            SharedWait Parked = new SharedWait(Sequence, Alertable, Kept, HoldsProcess);
            if (HoldsProcess && _processWaits == 0)
            {
                Volatile.Write(ref _seenSessionEpoch, SessionEpoch);
                Volatile.Write(ref _seenHostExits, HostExits);
            }

            Waits[Sequence] = Parked;
            _waitCount = Waits.Count;
            if (HoldsProcess)
                _processWaits++;
            if (!Instance.WinHelper.TryParkForIoRequest(Parked, Alertable))
            {
                RemoveWait(Parked);
                return NTSTATUS.STATUS_USER_APC;
            }

            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectWait, State.CreationSequence, Sequence, Input, 0, (Instance, _, Status, Result, _) =>
            {
                if (Status != NTSTATUS.STATUS_PENDING)
                    Apply(Instance, Sequence, Status);
                else if (Result != SharedObjectHome.TableEpoch)
                    Apply(Instance, Sequence, NTSTATUS.STATUS_INVALID_HANDLE);
                else if (Waits.TryGetValue(Sequence, out SharedWait? Queued))
                    Queued.Epoch = Result;
                return Status;
            }));
            return NTSTATUS.STATUS_PENDING;
        }

        // Runs under SchedulerLock. A queued APC ends an alertable shared wait only through the home's cancel answer.
        internal static void RequestCancel(SharedWait Wait)
        {
            if (!Wait.Alertable || Wait.Completed)
                return;

            Wait.CancelRequested = true;
            _cancelDue = true;
        }

        // The home cancels the thread's waits and abandons what it owns, after every earlier request of this process.
        private static void ThreadEnded(BinaryEmulator Instance, EmulatedThread Thread)
        {
            List<SharedWait>? Ended = null;
            foreach (SharedWait Wait in Waits.Values)
            {
                if (Wait.Thread == Thread)
                    (Ended ??= new List<SharedWait>()).Add(Wait);
            }

            if (Ended != null)
            {
                foreach (SharedWait Wait in Ended)
                    RemoveWait(Wait);
            }

            byte[] Input = new byte[CallerBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Input, Instance.WinHelper.PID);
            BinaryPrimitives.WriteUInt32LittleEndian(Input.AsSpan(4), Thread.ThreadId);
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectThreadEnd, CreationSequenceOf(Thread), 0, Input, 0, Ignore));
        }

        internal static bool HasWaits => _waitCount != 0;

        private static void RemoveWait(SharedWait Wait)
        {
            if (!Waits.Remove(Wait.Sequence))
                return;

            _waitCount = Waits.Count;
            if (Wait.HoldsProcess)
                _processWaits--;
            if (Wait.Kept != null)
                _kept--;
        }

        private static bool SessionMoved(out ulong SessionEpoch, out long HostExits)
        {
            SessionEpoch = GuestSession.Observed.Epoch;
            HostExits = GuestSession.HostExitGeneration;
            return SessionEpoch != Volatile.Read(ref _seenSessionEpoch) || HostExits != Volatile.Read(ref _seenHostExits);
        }

        internal static bool IsDue
        {
            get
            {
                if (!_used)
                    return false;

                if (_cancelDue || _endsDue || SharedEventLaunch.EndsDue || (_waitCount != 0 && Environment.TickCount64 >= Volatile.Read(ref _nextCheck)))
                    return true;

                ulong Epoch = SharedObjectHome.TableEpoch;
                if (Epoch != 0 && Epoch != _knownEpoch)
                    return true;

                if (_processWaits != 0 && SessionMoved(out _, out _))
                    return true;

                if (_kept != 0 && RemoteGuestProcess.LatchCount != Volatile.Read(ref _seenLatches))
                    return true;

                return !_collecting && (_applied > _acknowledged || SharedObjectHome.ResultWord(GuestSession.OwnSlot) != _seenWord);
            }
        }

        // Runs under KernelLock. Sends the cancels APCs asked for, and one collect when results wait or need acknowledging.
        internal static void Pump(BinaryEmulator Instance)
        {
            bool Ticked = _waitCount != 0 && Environment.TickCount64 >= Volatile.Read(ref _nextCheck);
            Volatile.Write(ref _nextCheck, Environment.TickCount64 + CheckMilliseconds);

            if (_endsDue)
                SendThreadEnds(Instance);

            if (SharedEventLaunch.EndsDue)
                SharedEventLaunch.SendEnds(Instance);

            // Sample before delivery so a concurrent latch makes the pump due again.
            Volatile.Write(ref _seenLatches, RemoteGuestProcess.LatchCount);
            if (_kept != 0 && DeliverKept(Instance, Ticked))
                Ticked = true;

            ulong Epoch = SharedObjectHome.TableEpoch;
            if (Epoch != 0 && Epoch != _knownEpoch)
                DropStale(Instance, Epoch);

            // Waits need a home to decide them. A home that ended without a word is found by the mailbox check in the claim.
            if (_waitCount != 0 && !SharedObjectHome.IsHome
                && (++_checks % ClaimEveryChecks == 0 || (SharedObjectHome.TryReadHome(out _, out _, out uint HomeState, out _) && HomeState != SharedObjectHome.StateServing)))
                SharedObjectHome.TryClaim(Instance);

            if (_cancelDue)
            {
                _cancelDue = false;
                foreach (SharedWait Wait in Waits.Values)
                {
                    if (Wait.CancelRequested && !Wait.CancelSent)
                        SendCancel(Instance, Wait);
                }
            }

            if (_processWaits != 0 && SessionMoved(out ulong SessionEpoch, out long HostExits))
            {
                Volatile.Write(ref _seenSessionEpoch, SessionEpoch);
                Volatile.Write(ref _seenHostExits, HostExits);
                RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectRescan, 0, 0, Request(Instance, 0, out _), 0, Ignore));
            }

            // The word of a reused slot can hold another incarnation's sequence, so any change asks, and so does each tick of a wait.
            ulong Word = SharedObjectHome.ResultWord(GuestSession.OwnSlot);
            if (_collecting || (_applied <= _acknowledged && Word == _seenWord && !Ticked))
                return;

            _collecting = true;
            _seenWord = Word;
            ulong Sent = _applied;
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectCollect, 0, Sent, Request(Instance, 0, out _),
                CollectResults * SharedObjectHome.ResultSize, (Instance, _, Status, _, Answer) =>
                {
                    _collecting = false;
                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        return Status;

                    _acknowledged = Math.Max(_acknowledged, Sent);
                    _applied = ApplyCollected(Instance, Answer, _applied, ApplyResult);
                    return Status;
                }));
        }

        /// <summary>
        /// Applies collected results in order, and stops at the first one that <paramref name="Apply"/> keeps for later.
        /// The home frees only the results up to the returned sequence, so it sends a kept result again.
        /// </summary>
        /// <returns>The sequence of the last result applied, or <paramref name="Applied"/> when none was.</returns>
        internal static ulong ApplyCollected(BinaryEmulator Instance, ReadOnlySpan<byte> Answer, ulong Applied, Func<BinaryEmulator, SharedResult, bool> Apply)
        {
            for (int Offset = 0; Offset + SharedObjectHome.ResultSize <= Answer.Length; Offset += SharedObjectHome.ResultSize)
            {
                SharedObjectHome.DecodeResult(Answer.Slice(Offset), out SharedResult Result);
                if (Result.ResultSequence <= Applied)
                    continue;

                if (!Apply(Instance, Result))
                    break;

                Applied = Result.ResultSequence;
            }

            return Applied;
        }

        private static void SendCancel(BinaryEmulator Instance, SharedWait Wait)
        {
            Wait.CancelSent = true;
            ulong Sequence = Wait.Sequence;
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectCancel, CreationSequenceOf(Wait.Thread), Sequence,
                Request(Instance, Wait.Thread, 0, out _), 0,
                (Instance, _, Status, Result, _) =>
                {
                    if (TryEndFromCancel(Status, Result, out NTSTATUS Ending))
                        Apply(Instance, Sequence, Ending);
                    else if (Waits.ContainsKey(Sequence))
                        Utils.LogError($"[SharedObjectClient] The home does not know wait {Sequence}, so it stays parked until its result.");
                    return Status;
                }));
        }

        /// <returns>
        /// False when the home does not know the wait. Nothing was cancelled, so the wait stays parked until its result or a
        /// table that started over ends it.
        /// </returns>
        internal static bool TryEndFromCancel(NTSTATUS Status, ulong Result, out NTSTATUS Ending)
        {
            Ending = Status switch
            {
                NTSTATUS.STATUS_CANCELLED => NTSTATUS.STATUS_USER_APC,
                NTSTATUS.STATUS_SUCCESS => (NTSTATUS)(uint)Result,
                _ => Status,
            };
            return Status != NTSTATUS.STATUS_NOT_FOUND;
        }

        internal static bool WaitsForLatch(SharedWait Wait, NTSTATUS Status)
            => (uint)Status < (uint)Wait.Objects.Length && Wait.Objects[(int)(uint)Status].Object is WinProcess { Remote: RemoteGuestProcess Remote } && !Remote.EndLatched;

        private static bool DeliverKept(BinaryEmulator Instance, bool Ticked)
        {
            List<SharedWait>? Latched = null;
            bool Waiting = false;
            foreach (SharedWait Wait in Waits.Values)
            {
                if (Wait.Kept is not NTSTATUS Status)
                    continue;

                if (Wait.IsLive && WaitsForLatch(Wait, Status))
                    Waiting = true;
                else
                    (Latched ??= new List<SharedWait>()).Add(Wait);
            }

            if (Waiting && Ticked)
                GuestSession.PollMembersNow();

            if (Latched == null)
                return false;

            foreach (SharedWait Wait in Latched)
                Apply(Instance, Wait.Sequence, Wait.Kept!.Value);
            return true;
        }

        // STATUS_USER_APC leaves the APC queued for dispatch.
        private static bool Apply(BinaryEmulator Instance, ulong Sequence, NTSTATUS Status)
        {
            if (!Waits.TryGetValue(Sequence, out SharedWait? Wait))
                return true;

            if (Wait.Kept is NTSTATUS Decided)
                Status = Decided;

            if (Wait.IsLive && WaitsForLatch(Wait, Status))
            {
                if (Wait.Kept == null)
                    _kept++;

                Wait.Kept = Status;
                GuestSession.PollMembersNow();
                return false;
            }

            RemoveWait(Wait);
            if (Wait.IsLive)
                Wait.Complete(Instance, Status);
            return true;
        }

        private static NTSTATUS Install(BinaryEmulator Instance, SharedObjectCall Call, NTSTATUS Status, string Name, AccessMask Access, ObjectHandleFlags Flags, ulong HandlePtr,
            ReadOnlySpan<byte> Answer)
        {
            if (Status != NTSTATUS.STATUS_SUCCESS && Status != NTSTATUS.STATUS_OBJECT_NAME_EXISTS)
                return Status;

            if (Answer.Length < OpenAnswerBytes)
            {
                Utils.LogError($"[SharedObjectClient] Open of {Name} answered {Answer.Length} bytes.");
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }

            int Id = BinaryPrimitives.ReadInt32LittleEndian(Answer);
            uint Generation = BinaryPrimitives.ReadUInt32LittleEndian(Answer.Slice(4));
            ulong Reservation = BinaryPrimitives.ReadUInt64LittleEndian(Answer.Slice(8));
            ulong Epoch = BinaryPrimitives.ReadUInt64LittleEndian(Answer.Slice(16));

            // An answer the lost home gave before a new home started over names a record nobody keeps.
            if (Epoch != SharedObjectHome.TableEpoch)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Call.CallerGone)
            {
                PostReservation(Instance, SessionOperation.ObjectUnreserve, Reservation);
                return Status;
            }

            WinSharedMutex? Proxy = FindProxy(Instance, Id, Generation);
            if (Proxy == null)
            {
                Proxy = new WinSharedMutex { Name = Name, RecordId = Id, RecordGeneration = Generation, TableEpoch = Epoch };
                Instance.WinHelper.WinMutexes.Add(Proxy);
                Instance.WinHelper.AddNamedObject(Proxy);
            }

            WinHandle Handle = Instance.WinHelper.OpenObjectHandle(Proxy, Access, Flags);
            PostReservation(Instance, SessionOperation.ObjectCommit, Reservation);
            if (Instance.WinHelper.WritePointer(HandlePtr, Handle.Handle))
                return Status;

            Instance.WinHelper.CloseHandle(Handle.Handle);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        private static void PostReservation(BinaryEmulator Instance, SessionOperation Operation, ulong Reservation)
            => RemoteCalls.Post(Instance, new SharedObjectCall(Operation, 0, Reservation, Request(Instance, 0, out _), 0, Ignore));

        private static string? SharedShadow(BinaryEmulator Instance, string FullName)
        {
            string? Shadow = Instance.WinHelper.GetShadowObjectName(FullName);
            return Covers(Instance, Shadow) ? Shadow : null;
        }

        private static bool TryEncodeName(BinaryEmulator Instance, SharedObjectKind Kind, SharedDisposition Disposition, uint Attributes, bool InitialOwner,
            string FullName, ref string? Shadow, out byte[] Input)
        {
            int Limit = GuestSessionMailbox.MaxPayloadBytes - CallerBytes;
            if (Shadow != null && SharedObjectHome.NameSize(FullName, Shadow) > Limit)
                Shadow = null;

            if (SharedObjectHome.NameSize(FullName, Shadow) > Limit)
            {
                Utils.LogError($"[SharedObjectClient] The name {FullName.Length} characters long does not fit one request.");
                Input = Array.Empty<byte>();
                return false;
            }

            bool IgnoreCase = (Attributes & WinSysHelper.OBJ_CASE_INSENSITIVE) != 0;
            Input = Request(Instance, SharedObjectHome.NameSize(FullName, Shadow), out Span<byte> Body);
            SharedObjectHome.EncodeName(Body, Kind, Disposition, IgnoreCase, InitialOwner, FullName, Shadow);
            return true;
        }

        private static bool TryWaitForName(BinaryEmulator Instance, string FullName, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (!PendingNames.TryGetValue(FullName, out TaskCompletionSource? Earlier))
                return false;

            Status = Instance.WinHelper.TryRetrySyscallWhenDone(Earlier.Task) ? NTSTATUS.STATUS_PENDING : NTSTATUS.STATUS_UNSUCCESSFUL;
            return true;
        }

        private static void BeginName(string FullName)
            => PendingNames[FullName] = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        private static void EndName(BinaryEmulator Instance, string FullName)
        {
            if (!PendingNames.Remove(FullName, out TaskCompletionSource? Entry))
                return;

            Entry.TrySetResult();
            Instance.WakeSignal.Bump();
        }

        // Sets the call's target to the home, or claims the role when the session has none.
        internal static bool Resolve(BinaryEmulator Instance, SharedObjectCall Call)
        {
            if (SharedObjectHome.IsHome)
            {
                Call.Target = null;
                return true;
            }

            // A word that stays unreadable has a writer that died while writing it. The claim takes the session lock first.
            if (!SharedObjectHome.TryReadHome(out MemberIncarnation Home, out uint ProcessId, out uint State, out _))
                return SharedObjectHome.TryClaim(Instance);

            if (State != SharedObjectHome.StateServing || Home == GuestSession.OwnIncarnation)
                return SharedObjectHome.TryClaim(Instance);

            Call.Target = FindMember(Instance, ProcessId, Home);
            return Call.Target != null;
        }

        // Every request goes behind the ends of threads that already ended, so the home abandons first, as NT does.
        internal static byte[] Request(BinaryEmulator Instance, int BodyBytes, out Span<byte> Body)
            => Request(Instance, Instance.CurrentThread, BodyBytes, out Body);

        // A request about a wait names the waiting thread, which is not the current thread when the pump sends it.
        private static byte[] Request(BinaryEmulator Instance, EmulatedThread? Thread, int BodyBytes, out Span<byte> Body)
        {
            _used = true;
            if (_endsDue)
                SendThreadEnds(Instance);
            byte[] Input = new byte[CallerBytes + BodyBytes];
            BinaryPrimitives.WriteUInt32LittleEndian(Input, Instance.WinHelper.PID);
            BinaryPrimitives.WriteUInt32LittleEndian(Input.AsSpan(4), (uint)(Thread?.ThreadId ?? 0));
            Body = Input.AsSpan(CallerBytes);
            return Input;
        }

        private static ulong CreationSequenceOf(EmulatedThread? Thread) => WinEmulatedThread.TryGetState(Thread)?.CreationSequence ?? 0;

        // The local proxy of a record, so a process holds each record through one object.
        internal static WinSharedMutex? FindProxy(BinaryEmulator Instance, int Id, uint Generation)
        {
            foreach (WinMutex Mutex in Instance.WinHelper.WinMutexes)
            {
                if (Mutex is WinSharedMutex Proxy && Proxy.RecordId == Id && Proxy.RecordGeneration == Generation)
                    return Proxy;
            }

            return null;
        }

        internal static RemoteGuestProcess? FindMember(BinaryEmulator Instance, uint ProcessId, in MemberIncarnation Home)
        {
            foreach (WinProcess Process in Instance.WinHelper.WinProcesses)
            {
                if (Process.PID == ProcessId && Process.Remote != null && Process.Remote.Incarnation == Home)
                    return Process.Remote;
            }

            // The mailbox needs only the incarnation, so the home is reached without the session lock.
            if (_homeTarget == null || _homeTarget.Incarnation != Home)
                _homeTarget = RemoteGuestProcess.Adopt(ProcessId, Home, GuestSession.NoCell, null, Instance, 0, 0);
            return _homeTarget;
        }
    }
}
