using System.Buffers.Binary;
using Brovan.Core.Emulation.OS.Windows.Win32k;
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
        internal readonly int[]? Watched;

        internal readonly uint? WakeMask;
        private int LocalIndex = -1;
        private NTSTATUS LocalStatus;
        private WinIoCompletionEntry? QueuePacket;
        internal bool HasLocal => LocalIndex >= 0;
        internal bool WatchesHere => Watched != null || WakeMask != null;

        // The table that queued the wait. Zero until the home answers.
        internal ulong Epoch;

        // Set under SchedulerLock. The pump sends the cancel under KernelLock.
        internal volatile bool CancelRequested;

        internal readonly bool HoldsProcess;

        internal NTSTATUS? Kept;

        internal SharedWait(ulong Sequence, bool Alertable, WaitEntry[] Objects, bool HoldsProcess = false,
            int[]? Watched = null, uint? WakeMask = null)
        {
            this.WakeMask = WakeMask;
            this.Sequence = Sequence;
            this.Alertable = Alertable;
            this.Objects = Objects;
            this.HoldsProcess = HoldsProcess;
            this.Watched = Watched;
        }

        internal void ReserveLocal(int Index, NTSTATUS Status)
        {
            LocalIndex = Index;
            LocalStatus = Status;
            if (Objects[Index].Waitable is WinSemaphore Semaphore)
                Semaphore.ReservedCount++;
        }

        // NT: the index of the queue is the one behind the objects.
        internal void ReserveMessage(WinIoCompletionEntry? Packet)
        {
            LocalIndex = Objects.Length;
            LocalStatus = NTSTATUS.STATUS_SUCCESS;
            QueuePacket = Packet;
        }

        private bool HoldsWatched;

        // Until the end of the wait, so after TakeLocal or UndoLocal.
        internal void HoldObjects()
        {
            HoldsWatched = true;
            foreach (int Local in Watched ?? Array.Empty<int>())
                Objects[Local].Waitable?.HoldAtHost();
        }

        internal void EndHolds()
        {
            if (!HoldsWatched)
                return;

            HoldsWatched = false;
            foreach (int Local in Watched ?? Array.Empty<int>())
                Objects[Local].Waitable?.EndHoldAtHost();
        }

        private WaitableHandleObject? LocalObject => LocalIndex < Objects.Length ? Objects[LocalIndex].Waitable : null;

        internal NTSTATUS TakeLocal(BinaryEmulator? Instance)
        {
            if (LocalObject is WinSemaphore Semaphore)
                Semaphore.ReservedCount--;
            if (QueuePacket != null && WinEmulatedThread.TryGetState(Thread)?.QueuePort is WinIoCompletion Port)
                Instance?.RemoveIoCompletionEntry(Port, QueuePacket);

            int Index = LocalIndex;
            LocalIndex = -1;
            QueuePacket = null;
            return LocalStatus + (uint)Index;
        }

        internal void UndoLocal()
        {
            if (!HasLocal)
                return;

            WaitableHandleObject? Object = LocalObject;
            LocalIndex = -1;
            QueuePacket = null;
            switch (Object)
            {
                case WinEvent { EventType: 1 } Event:
                    Event.Exchange(true);
                    break;
                case WinSemaphore Semaphore:
                    Semaphore.ReturnReserved();
                    break;
                case WinMutex Mutex:
                    if (--Mutex.RecursionCount == 0)
                    {
                        Mutex.Abandoned = LocalStatus == NTSTATUS.STATUS_ABANDONED_WAIT_0;
                        Mutex.OwnerThreadId = 0;
                        Mutex.Signaled = true;
                    }
                    break;
                case WinTimer { TimerType: TIMER_TYPE.SynchronizationTimer } Timer:
                    Timer.Signaled = true;
                    break;
                case WinRegKey Key:
                    Key.NotifySignaled = true;
                    break;
            }
        }

        internal override WinFile File => null;

        internal override string WaitLabel => WakeMask != null ? "shared-message-wait" : "shared-object-wait";
    }

    internal static class SharedObjectClient
    {
        private const int CallerBytes = 8;
        private const int CollectResults = 64;

        // A home can be lost without a move of the result word.
        private const int CheckMilliseconds = 1000;

        // No word announces the latch of a kept result, a failed collect or a home that gave the role up.
        private const int UrgentCheckMilliseconds = 50;

        // A home that is busy answers within a few scheduler passes. One that takes longer keeps the packets until its sweep,
        // and the exit goes on.
        internal const int EndMilliseconds = 250;

        private static readonly Dictionary<ulong, SharedWait> Waits = new Dictionary<ulong, SharedWait>();

        // The packets on a shared event that the home has not granted. The epoch is zero until the home has armed the packet.
        private static readonly Dictionary<ulong, (WinWaitCompletionPacket Packet, ulong Epoch)> Packets = new();

        // The home is told of the end of a process that ever armed a packet, also when the cancel of its last one is still on its way.
        private static volatile bool _packetsUsed;
        private static bool _ended;

        // Waits and packets draw from one counter, so a result names one of them.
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

        // The last collect filled its answer and moved the cursor, so the home may hold more.
        private static volatile bool _resultsLeft;

        private static TaskCompletionSource? _collected;
        private static volatile bool _used;
        private static volatile bool _collectFailed;
        private static long _checkedAt;
        private static ulong _knownEpoch;
        private static readonly Dictionary<IHandleObject, SharedObjectCall> Closing = new Dictionary<IHandleObject, SharedObjectCall>();

        // The proxies of the named records that are no mutex. Each one is in the name table of this process until its last
        // handle closes or its table is lost.
        private static readonly List<IHandleObject> NamedProxies = new List<IHandleObject>();
        private static volatile bool _changesDue;
        private static volatile bool _eventsUsed;
        private static readonly List<(SessionOperation Operation, object Target)> Changes = new();
        private static RemoteGuestProcess? _homeTarget;

        internal static readonly SharedObjectCall.Completion Ignore = static (_, _, Status, _, _) => Status;
        private static readonly Func<BinaryEmulator, SharedResult, bool> ApplyResult =
            static (Instance, Result) => Apply(Instance, Result.WaitSequence, Result.Status);
        private static readonly Action<BinaryEmulator, SharedResult> GrantBehind = static (Instance, Result) => Grant(Instance, Result.WaitSequence);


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
        /// Creates or opens a shared mutex, a named event, a named semaphore, a directory or a symbolic link. The answer
        /// installs the proxy and writes the handle. Parks the caller behind an earlier create or open of the same name. A section goes through
        /// CreateOrOpenSection.
        /// </summary>
        internal static NTSTATUS CreateOrOpen(BinaryEmulator Instance, SharedObjectKind Kind, string FullName, uint Attributes, SharedDisposition Disposition,
            in SharedCreation Creation, AccessMask Access, ulong HandlePtr)
        {
            if (TryWaitForName(Instance, FullName, out NTSTATUS Parked))
                return Parked;

            string? Shadow = Disposition == SharedDisposition.Open ? SharedShadow(Instance, FullName) : null;
            if (!TryEncodeName(Instance, Kind, Disposition, Attributes, Creation, FullName, ref Shadow, out byte[] Input))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            // A thread that may own a shared mutex tells the home when it ends, also when the answer never arrives.
            if (Creation.InitialOwner && Instance.CurrentThread != null)
                WinEmulatedThread.GetState(Instance.CurrentThread).UsesSharedObjects = true;

            ObjectHandleFlags Flags = WinSysHelper.NewHandleFlagsOf(Attributes);
            BeginName(FullName);
            return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectCreateOrOpen, CreationSequenceOf(Instance.CurrentThread), 0, Input,
                SharedObjectHome.OpenCapacity(FullName, Shadow, Kind), (Instance, Call, Status, _, Answer) =>
                {
                    try
                    {
                        return Install(Instance, Call, Status, Kind, Access, Flags, HandlePtr, Answer);
                    }
                    finally
                    {
                        EndName(Instance, FullName);
                    }
                }));
        }

        // The tree of this process has no such directory or link. Another process of the session may have made it.
        internal static NTSTATUS OpenUnknown(BinaryEmulator Instance, SharedObjectKind Kind, string FullName, NTSTATUS Missing, AccessMask Desired, uint Attributes,
            ulong HandlePtr)
        {
            if (Missing is not (NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND or NTSTATUS.STATUS_OBJECT_PATH_NOT_FOUND) || !Covers(Instance, FullName))
                return Missing;

            WinSysHelper.ObjectAccessKind Access = Kind == SharedObjectKind.Directory ? WinSysHelper.ObjectAccessKind.Directory : WinSysHelper.ObjectAccessKind.SymbolicLink;
            AccessMask All = Kind == SharedObjectKind.Directory ? AccessMask.DirectoryAllAccess : AccessMask.SymbolicLinkAllAccess;
            return WinSysHelper.TryGrantObjectAccess(Desired, Access, All, out AccessMask Granted)
                ? CreateOrOpen(Instance, Kind, FullName, Attributes, SharedDisposition.Open, default, Granted, HandlePtr)
                : NTSTATUS.STATUS_ACCESS_DENIED;
        }

        /// <summary>
        /// Creates or opens a named pagefile section. A create brings the memory of a new section along, as session memory
        /// that every member opens by its location, and gives it up when the name answers a section that exists.
        /// </summary>
        internal static NTSTATUS CreateOrOpenSection(BinaryEmulator Instance, string FullName, uint Attributes, SharedDisposition Disposition, ulong Size,
            uint Protection, uint SectionAttributes, byte[]? Descriptor, AccessMask Access, ulong HandlePtr)
        {
            if (TryWaitForName(Instance, FullName, out NTSTATUS Parked))
                return Parked;

            IntPtr Storage = IntPtr.Zero;
            SharedSection Own = default;
            NTSTATUS Allocation = NTSTATUS.STATUS_SUCCESS;
            string? Shadow = Disposition == SharedDisposition.Open ? SharedShadow(Instance, FullName) : null;
            if (Disposition != SharedDisposition.Open)
            {
                if (Size > WinSysHelper.MaxSessionSectionBytes)
                {
                    Allocation = NTSTATUS.STATUS_NO_MEMORY;
                }
                else
                {
                    Storage = Instance.WinHelper.AllocateSessionStorage(Instance.AlignToPageSize(Size), out string Location, Lasting: true);
                    if (Storage == IntPtr.Zero)
                        Allocation = NTSTATUS.STATUS_COMMITMENT_LIMIT;
                    else
                        Own = new SharedSection(Location, Size, Protection, SectionAttributes, Descriptor);
                }

                if (Allocation != NTSTATUS.STATUS_SUCCESS)
                {
                    if (Disposition != SharedDisposition.OpenIf)
                        return Allocation;
                    Disposition = SharedDisposition.Open;
                }
            }

            if ((Storage != IntPtr.Zero && !Own.IsValid)
                || !TryEncodeName(Instance, SharedObjectKind.Section, Disposition, Attributes, new SharedCreation(Section: Own), FullName, ref Shadow, out byte[] Input))
            {
                if (Storage != IntPtr.Zero)
                {
                    Utils.LogError($"[SharedObjectClient] The section {FullName} does not fit one request.");
                    Instance._emulator.ReleaseSharedStorage(Storage);
                }

                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            WinToken? Token = NtQueryInformationToken.EffectiveToken(Instance);
            ObjectHandleFlags Flags = WinSysHelper.NewHandleFlagsOf(Attributes);
            BeginName(FullName);
            return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectCreateOrOpen, CreationSequenceOf(Instance.CurrentThread), 0, Input,
                SharedObjectHome.OpenCapacity(FullName, Shadow, SharedObjectKind.Section), (Instance, Call, Status, _, Answer) =>
                {
                    try
                    {
                        if (Allocation != NTSTATUS.STATUS_SUCCESS)
                        {
                            if (Status == NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND)
                                return Allocation;
                            if (Status == NTSTATUS.STATUS_SUCCESS)
                                Status = NTSTATUS.STATUS_OBJECT_NAME_EXISTS;
                        }

                        return InstallSection(Instance, Call, Status, Own, Storage, Token, Access, Flags, HandlePtr, Answer);
                    }
                    finally
                    {
                        EndName(Instance, FullName);
                    }
                }));
        }

        /// <summary>
        /// Runs the create of a named section that stays in this process (one made from a file, an image, reserved memory)
        /// once the home says no record has the name. <paramref name="Local"/> runs under the KernelLock hold that took the
        /// answer, before the name is free again.
        /// </summary>
        internal static NTSTATUS CheckKind(BinaryEmulator Instance, string FullName, uint Attributes, Func<NTSTATUS> Local)
        {
            if (TryWaitForName(Instance, FullName, out NTSTATUS Parked))
                return Parked;

            string? Shadow = null;
            if (!TryEncodeName(Instance, SharedObjectKind.Section, SharedDisposition.Open, Attributes, default, FullName, ref Shadow, out byte[] Input))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            BeginName(FullName);
            return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectLookupKind, 0, 0, Input, 0,
                (Instance, Call, Status, Result, _) =>
                {
                    try
                    {
                        if (Status != NTSTATUS.STATUS_SUCCESS || Call.CallerGone)
                            return Status;

                        SharedObjectKind Found = (SharedObjectKind)Result;
                        if (Found == SharedObjectKind.None)
                            return Local();

                        if (Found != SharedObjectKind.Section)
                            return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

                        if ((Attributes & WinSysHelper.OBJ_OPENIF) == 0)
                            return NTSTATUS.STATUS_OBJECT_NAME_COLLISION;

                        // NT would answer the record's own section. The create here makes a section this process alone keeps.
                        Utils.LogError($"[Issues] A section made from a file, an image or reserved memory was created with the name {FullName}, which a section of another process has. Brovan does not open that one from such a create. It is refused.");
                        return NTSTATUS.STATUS_NOT_SUPPORTED;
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
            => ChangeEvent(Instance, Key, Signaled ? SessionOperation.ObjectSetEvent : SessionOperation.ObjectResetEvent, PreviousStatePtr);

        internal static NTSTATUS PulseEvent(BinaryEmulator Instance, SharedEventKey Key, ulong PreviousStatePtr)
            => ChangeEvent(Instance, Key, SessionOperation.ObjectPulseEvent, PreviousStatePtr);

        private static NTSTATUS ChangeEvent(BinaryEmulator Instance, SharedEventKey Key, SessionOperation Operation, ulong PreviousStatePtr)
            => RemoteCalls.Start(Instance, new SharedObjectCall(Operation, (uint)Key.RecordId, Key.RecordGeneration, Request(Instance, 0, out _), 0, (Instance, Call, Status, Result, _) =>
                {
                    // NT ignores a fault on this write once the event has changed.
                    if (Status == NTSTATUS.STATUS_SUCCESS && PreviousStatePtr != 0 && !Call.CallerGone)
                        Instance._emulator.WriteMemory(PreviousStatePtr, (uint)Result);
                    return Status;
                }));

        // The count before the release is written once the home answered, as NtReleaseSemaphore reports it.
        internal static NTSTATUS ReleaseSemaphore(BinaryEmulator Instance, SharedEventKey Key, int ReleaseCount, ulong PreviousCountPtr)
        {
            byte[] Input = Request(Instance, 4, out Span<byte> Body);
            BinaryPrimitives.WriteInt32LittleEndian(Body, ReleaseCount);
            return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectReleaseSemaphore, (uint)Key.RecordId, Key.RecordGeneration, Input, 0,
                (Instance, Call, Status, Result, _) =>
                {
                    // NT ignores a fault on this write once the count has changed.
                    if (Status == NTSTATUS.STATUS_SUCCESS && PreviousCountPtr != 0 && !Call.CallerGone)
                        Instance._emulator.WriteMemory(PreviousCountPtr, (int)Result);
                    return Status;
                }));
        }

        internal static Task<NTSTATUS> PostRelease(BinaryEmulator Instance, IHandleObject Target, object Context)
        {
            TaskCompletionSource<NTSTATUS> Done = new TaskCompletionSource<NTSTATUS>(Context, TaskCreationOptions.RunContinuationsAsynchronously);
            SharedObjectCall.Completion End = (Instance, _, Status, _, _) =>
            {
                Done.TrySetResult(Status);
                Instance.WakeSignal.Bump();
                return Status;
            };

            SharedObjectCall Call;
            if (Target is WinSharedMutex Mutex)
            {
                Call = new SharedObjectCall(SessionOperation.ObjectRelease, (uint)Mutex.RecordId, Mutex.RecordGeneration, Request(Instance, 0, out _), 0, End);
            }
            else
            {
                SharedEventKey Key = ((WinSemaphore)Target).Shared!;
                byte[] Input = Request(Instance, 4, out Span<byte> Body);
                BinaryPrimitives.WriteInt32LittleEndian(Body, 1);
                Call = new SharedObjectCall(SessionOperation.ObjectReleaseSemaphore, (uint)Key.RecordId, Key.RecordGeneration, Input, 0, End);
            }

            RemoteCalls.Post(Instance, Call);
            return Done.Task;
        }

        internal static NTSTATUS QuerySemaphore(BinaryEmulator Instance, SharedEventKey Key, Func<int, int, NTSTATUS> Write)
            => RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectQuerySemaphore, (uint)Key.RecordId, Key.RecordGeneration,
                Request(Instance, 0, out _), 0, (_, Call, Status, Result, _) =>
                    Status != NTSTATUS.STATUS_SUCCESS || Call.CallerGone ? Status : Write((int)Result, (int)(Result >> 32))));

        // The last local handle closed. The proxy leaves this process, and the home drops its holder after every earlier request.
        internal static void Closed(BinaryEmulator Instance, WinSharedMutex Proxy) => PostNamedClose(Instance, Proxy, Proxy.RecordId, Proxy.RecordGeneration);

        // An event or a semaphore. The close of one with no name does not wait for the answer. A handle that arrived after the
        // removal keeps the hold for its own last close.
        internal static void Closed(BinaryEmulator Instance, IHandleObject Object)
        {
            if (!TryGetKey(Object, out SharedEventKey Key) || Instance.WinHelper.HandleManager.HasHandleToObject(Object))
                return;

            if (NamedProxies.Remove(Object))
                PostNamedClose(Instance, Object, Key.RecordId, Key.RecordGeneration);
            else
                RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectClose, (uint)Key.RecordId, Key.RecordGeneration, Request(Instance, 0, out _), 0, Ignore));
        }

        // The last handle of the proxy of a named section, a directory or a link closed. NT: the name of a section goes with
        // its last handle, and its views keep the memory. A proxy whose table was lost has no holder to drop.
        internal static void ClosedNamed(BinaryEmulator Instance, IHandleObject Proxy)
        {
            if (NamedProxies.Remove(Proxy) && TryGetKey(Proxy, out SharedEventKey Key))
                PostNamedClose(Instance, Proxy, Key.RecordId, Key.RecordGeneration);
        }

        private static void PostNamedClose(BinaryEmulator Instance, IHandleObject Proxy, int Id, uint Generation)
        {
            SharedObjectCall Call = new SharedObjectCall(SessionOperation.ObjectClose, (uint)Id, Generation, Request(Instance, 0, out _), 0, (_, _, _, _, _) =>
            {
                Closing.Remove(Proxy);
                return NTSTATUS.STATUS_SUCCESS;
            });
            Closing[Proxy] = Call;
            RemoteCalls.Post(Instance, Call);
        }

        // NT: the name is gone when NtClose of the last handle returns, so the syscall parks until the home drops the holder.
        internal static SharedObjectCall? TakeClose(IHandleObject Proxy) => Closing.Remove(Proxy, out SharedObjectCall? Call) ? Call : null;

        // Runs under SchedulerLock, where a thread end is published. The pump tells the home under KernelLock.
        internal static void QueueThreadEnd(EmulatedThread Thread, WindowsThreadState State)
        {
            if (!State.UsesSharedObjects)
                return;

            QueueChange(SessionOperation.ObjectThreadEnd, Thread);
        }

        private static void QueueChange(SessionOperation Operation, object Target)
        {
            lock (Changes)
            {
                Changes.Add((Operation, Target));
                _changesDue = true;
            }
        }

        internal static void QueueEventChange(WinEvent Event, SharedEventKey Key, bool Signaled)
            => QueueEventChange(Event, Key, Signaled ? SessionOperation.ObjectSetEvent : SessionOperation.ObjectResetEvent);

        internal static void QueueEventChange(WinEvent Event, SharedEventKey Key, SessionOperation Operation)
        {
            _eventsUsed = true;
            QueueChange(Operation, Key);
            _used = true;
            Event.WakeSignal?.Bump();
        }

        private static void SendChanges(BinaryEmulator Instance)
        {
            (SessionOperation Operation, object Target)[] Batch;
            lock (Changes)
            {
                _changesDue = false;
                Batch = Changes.ToArray();
                Changes.Clear();
            }

            foreach (var (Operation, Target) in Batch)
            {
                switch (Target)
                {
                    case EmulatedThread Thread:
                        ThreadEnded(Instance, Thread);
                        break;
                    case SharedWait Wait:
                        if (Wait.IsLive && Waits.ContainsKey(Wait.Sequence))
                            SendCancel(Instance, Wait);
                        break;
                    case SharedEventKey Key:
                        RemoteCalls.Post(Instance, new SharedObjectCall(Operation, (uint)Key.RecordId, Key.RecordGeneration,
                            Build(Instance, null, 0, out _), 0, Ignore));
                        break;
                }
            }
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

            Lost = null;
            foreach (KeyValuePair<ulong, (WinWaitCompletionPacket Packet, ulong Epoch)> Registered in Packets)
            {
                if (Registered.Value.Epoch != 0 && Registered.Value.Epoch != Epoch)
                    (Lost ??= new List<ulong>()).Add(Registered.Key);
            }

            if (Lost != null)
            {
                foreach (ulong Sequence in Lost)
                    Grant(Instance, Sequence, Lost: true);
            }

            foreach (WinMutex Mutex in Instance.WinHelper.WinMutexes)
            {
                if (Mutex is WinSharedMutex { Stale: false } Proxy && Proxy.TableEpoch != Epoch)
                {
                    Proxy.Stale = true;
                    Instance.WinHelper.RemoveNamedObject(Proxy);
                }
            }

            for (int Index = NamedProxies.Count - 1; Index >= 0; Index--)
            {
                if (TryGetKey(NamedProxies[Index], out SharedEventKey Key) && Key.TableEpoch != Epoch)
                {
                    Instance.WinHelper.RemoveNamedObject(NamedProxies[Index]);
                    NamedProxies.RemoveAt(Index);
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

                case WinSemaphore { Shared: SharedEventKey Key }:
                    Record = new SharedElement(SharedObjectKind.Semaphore, Key.RecordId, Key.RecordGeneration);
                    return true;
            }

            Record = default;
            return false;
        }

        // The record at the home that a shared event, a shared semaphore, a directory, a link or the proxy of a shared mutex or of
        // a named section stands for.
        internal static bool TryGetKey(IHandleObject? Object, out SharedEventKey Key)
        {
            Key = Object switch
            {
                WinSharedMutex { Stale: false } Proxy => new SharedEventKey(Proxy.RecordId, Proxy.RecordGeneration, Proxy.TableEpoch),
                WinEvent Event => Event.Shared,
                WinSection Section => Section.Shared,
                WinSemaphore Semaphore => Semaphore.Shared,
                WinObjectDirectory Directory => Directory.Shared,
                WinSymbolicLink Link => Link.Shared,
                _ => null,
            };
            return Key != null;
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

        // NT: EVENT_TYPE NotificationEvent and SynchronizationEvent.
        private const uint ManualResetEvent = 0;
        private const uint AutoResetEvent = 1;

        // The home applies the deadline of the wait.
        internal static NTSTATUS Wait(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State, bool WaitAll, bool Alertable, long? Timeout,
            int LocalCount = 0, uint? WakeMask = null)
        {
            // The current tick began before now, so the wait counts from the next one.
            long Left = Timeout is long Value ? Instance.WinHelper.TimeoutToMilliseconds(Value) : long.MaxValue;
            bool Polling = Left == 0;
            long HostDeadline = Left == long.MaxValue ? Left : HostWorkDelay.FineClock + (Polling ? 0 : Left + 1);

            // A poll does not park on a wait that an APC can cancel, so it looks once here.
            if (Polling && Instance.WinHelper.TryEndWaitWithUserApc(Thread, Alertable))
            {
                State.ClearWaitObjects();
                return NTSTATUS.STATUS_USER_APC;
            }

            // Sample before registration so a concurrent exit still triggers a rescan.
            SessionMoved(out ulong SessionEpoch, out long HostExits);

            int Count = State.WaitObjectCount;
            Span<SharedElement> Objects = stackalloc SharedElement[Count - LocalCount];
            int[]? Watched = LocalCount == 0 ? null : new int[LocalCount];
            int Sent = 0;
            bool HoldsProcess = false;
            for (int Index = 0; Index < Count; Index++)
            {
                IHandleObject Object = State.WaitObjects[Index].Object;
                if (Watched == null && Object is WinProcess { Remote: RemoteGuestProcess Remote })
                {
                    Objects[Sent++] = Remote.WaitElement;
                    HoldsProcess = true;
                }
                else if (TryGetRecord(Object, out SharedElement Record))
                {
                    Objects[Sent++] = Record;
                }
                else
                {
                    Watched![Index - Sent] = Index;
                }
            }

            // Even a poll needs a registration to deliver the process exit code.
            if (HoldsProcess)
                Polling = false;

            ulong Sequence = Polling ? 0 : ++_nextWaitSequence;
            WaitEntry[] Kept = Polling ? Array.Empty<WaitEntry>() : State.WaitObjects.AsSpan(0, Count).ToArray();
            State.UsesSharedObjects = true;

            byte[] Input = Request(Instance, Thread, SharedObjectHome.ObjectsSize(Objects.Length), out Span<byte> Body);
            SharedObjectHome.EncodeObjects(Body, WaitAll, Sequence, HostDeadline, Objects);

            // Request can take an answer that moves a local object to the home, unless a wait names the object.
            State.ClearWaitObjects();

            if (Polling)
                return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectTryWait, State.CreationSequence, 0, Input, 0,
                    Watched == null && WakeMask == null ? Ignore : (Instance, _, Status, _, _) => EndStatus(Instance, Thread, Status, Watched, WakeMask)));

            SharedWait Parked = new SharedWait(Sequence, Alertable, Kept, HoldsProcess, Watched, WakeMask);
            if (HoldsProcess && _processWaits == 0)
            {
                Volatile.Write(ref _seenSessionEpoch, SessionEpoch);
                Volatile.Write(ref _seenHostExits, HostExits);
            }

            Waits[Sequence] = Parked;
            CountWaits();
            if (HoldsProcess)
                _processWaits++;
            long NextTimer = WakeMask is uint Mask ? Win32kHelper.GetMsgWaitDeadline(Instance, Thread.ThreadId, Mask, -1) : -1;
            if (!Instance.WinHelper.TryParkForIoRequest(Parked, Alertable, BinaryEmulator.DeadlineFromMilliseconds(NextTimer)))
            {
                RemoveWait(Parked);
                return NTSTATUS.STATUS_USER_APC;
            }

            Parked.HoldObjects();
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

        private static NTSTATUS CallerStatus(NTSTATUS Status, int[]? Watched)
        {
            if (Watched == null)
                return Status;

            NTSTATUS Base = Status >= NTSTATUS.STATUS_ABANDONED_WAIT_0 ? NTSTATUS.STATUS_ABANDONED_WAIT_0 : NTSTATUS.STATUS_SUCCESS;
            uint Index = Status - Base;
            if (Index > (uint)NTSTATUS.STATUS_WAIT_63)
                return Status;

            foreach (int Local in Watched)
            {
                if (Local > Index)
                    break;
                Index++;
            }
            return Base + Index;
        }

        private static NTSTATUS EndStatus(BinaryEmulator Instance, EmulatedThread Thread, NTSTATUS Status, int[]? Watched, uint? WakeMask)
        {
            const uint FirstError = 0xC0000000;
            const uint WaitFailed = 0xFFFFFFFF;
            Status = CallerStatus(Status, Watched);
            if (WakeMask == null || (uint)Status < FirstError)
                return Status;

            Instance.SetLastWinError(Thread, Win32kHelper.StatusToError(Status));
            return (NTSTATUS)WaitFailed;
        }

        internal static void RequestCancel(SharedWait Wait)
        {
            if ((!Wait.HasLocal && !Wait.Alertable) || Wait.Completed || Wait.CancelRequested)
                return;

            Wait.CancelRequested = true;
            QueueChange(SessionOperation.ObjectCancel, Wait);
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

            byte[] Input = Build(Instance, Thread, 0, out _);
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectThreadEnd, CreationSequenceOf(Thread), 0, Input, 0, Ignore));
        }

        internal static bool HasWaits => _waitCount != 0;

        private static void CountWaits() => _waitCount = Waits.Count + Packets.Count;

        internal static int CheckInterval(bool Urgent) => Urgent ? UrgentCheckMilliseconds : CheckMilliseconds;

        private static bool HomeServes()
            => SharedObjectHome.IsHome || (SharedObjectHome.TryReadHome(out _, out _, out uint State, out _) && State == SharedObjectHome.StateServing);

        private static int CheckDelayMs
            => HostWorkDelay.Until(Volatile.Read(ref _checkedAt) + CheckInterval(_kept != 0 || _collectFailed || !HomeServes()), HostWorkDelay.FineClock);

        internal static ulong NextPacketSequence() => ++_nextWaitSequence;

        internal static NTSTATUS AssociatePacket(BinaryEmulator Instance, WinWaitCompletionPacket Packet, SharedEventKey Key, ulong AlreadySignaledPtr)
        {
            // The home was told that this process ends, so it gets no packet that would outlive the end.
            if (_ended)
                return AlreadySignaledPtr != 0 && !Instance.WinHelper.WriteByte(AlreadySignaledPtr, 0) ? NTSTATUS.STATUS_ACCESS_VIOLATION : NTSTATUS.STATUS_SUCCESS;

            _packetsUsed = true;
            ulong Sequence = Packet.SharedSequence;
            Packets[Sequence] = (Packet, 0);
            CountWaits();

            byte[] Input = Request(Instance, SharedObjectHome.PacketBytes, out Span<byte> Body);
            BinaryPrimitives.WriteUInt64LittleEndian(Body, Sequence);
            return RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectAssociatePacket, (uint)Key.RecordId, Key.RecordGeneration, Input, 0,
                (Instance, Call, Status, Result, _) =>
                {
                    bool Granted = Status == NTSTATUS.STATUS_SUCCESS;
                    if (Status == NTSTATUS.STATUS_PENDING && Result != SharedObjectHome.TableEpoch)
                        Status = NTSTATUS.STATUS_INVALID_HANDLE;

                    if (Granted)
                    {
                        Grant(Instance, Sequence);
                    }
                    else if (Status == NTSTATUS.STATUS_PENDING)
                    {
                        if (Packets.ContainsKey(Sequence))
                            Packets[Sequence] = (Packet, Result);
                    }
                    else
                    {
                        Disassociate(Instance, Packet, Sequence);
                        return Status;
                    }

                    if (AlreadySignaledPtr != 0 && !Call.CallerGone && !Instance.WinHelper.WriteByte(AlreadySignaledPtr, Granted ? (byte)1 : (byte)0))
                        return NTSTATUS.STATUS_ACCESS_VIOLATION;
                    return NTSTATUS.STATUS_SUCCESS;
                }));
        }

        internal static bool NeedsEnd => _packetsUsed || _eventsUsed;

        /// <summary>
        /// Tells the home that this process ends, so it drops the packets of the process, and waits for the answer at most
        /// <see cref="EndMilliseconds"/>. Runs under KernelLock before the end can be seen. The request goes behind every
        /// earlier one, so a packet whose register is still on its way is dropped too.
        /// </summary>
        internal static void EndPackets(BinaryEmulator Instance)
        {
            if (_ended)
                return;

            _ended = true;
            if (!NeedsEnd || SharedObjectHome.Disabled || GuestSession.OwnSlot < 0)
                return;

            bool Answered = false;
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectEndPackets, 0, 0, Request(Instance, null, 0, out _), 0,
                (_, _, Status, _, _) =>
                {
                    Answered = true;
                    return Status;
                }));

            // An answer taken inside a pass that is already running ends the call after this returns.
            if (RemoteCalls.IsServicing)
                return;

            long Deadline = Environment.TickCount64 + EndMilliseconds;
            while (true)
            {
                long Seen = SessionPump.Deliveries;
                RemoteCalls.Service(Instance);
                if (Answered || Environment.TickCount64 >= Deadline)
                    return;

                SessionPump.WaitForDelivery(Seen, SessionPump.AnySlot, RemoteCalls.HasUnposted, Deadline, EndMilliseconds, 1, CancellationToken.None);
            }
        }

        // A grant is applied once. The home may send it again, and it finds no packet then.
        private static void Grant(BinaryEmulator Instance, ulong Sequence, bool Lost = false)
        {
            if (!Packets.Remove(Sequence, out (WinWaitCompletionPacket Packet, ulong Epoch) Registered))
                return;

            CountWaits();
            Instance.QueueGrantedWaitPacket(Registered.Packet, Sequence, Lost);
        }

        internal static NTSTATUS CancelPacket(BinaryEmulator Instance, WinWaitCompletionPacket Packet, ulong Sequence, bool RemoveSignaledPacket)
            => RemoteCalls.Start(Instance, new SharedObjectCall(SessionOperation.ObjectCancelPacket, 0, Sequence, Request(Instance, 0, out _), 0,
                (Instance, _, Status, _, _) =>
                {
                    EndRegistration(Instance, Sequence, Status);
                    using RankedLock.Scope StateScope = Packet.EnterStateScope();

                    // A later association of the packet is not this cancel's.
                    return Packet.SharedSequence == Sequence ? NtCancelWaitCompletionPacket.Finish(Packet, RemoveSignaledPacket) : NTSTATUS.STATUS_CANCELLED;
                }));

        internal static void DropPacket(BinaryEmulator Instance, WinWaitCompletionPacket Packet, ulong Sequence)
            => RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectCancelPacket, 0, Sequence, Request(Instance, 0, out _), 0,
                (Instance, _, Status, _, _) =>
                {
                    EndRegistration(Instance, Sequence, Status);
                    Disassociate(Instance, Packet, Sequence);
                    return Status;
                }));

        // The home answered a cancel. A grant that came first is queued here, before the collect brings it.
        private static void EndRegistration(BinaryEmulator Instance, ulong Sequence, NTSTATUS Status)
        {
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Grant(Instance, Sequence);
            else if (Packets.Remove(Sequence))
                CountWaits();
        }

        private static void Disassociate(BinaryEmulator Instance, WinWaitCompletionPacket Packet, ulong Sequence)
        {
            if (Packets.Remove(Sequence))
                CountWaits();

            using RankedLock.Scope StateScope = Packet.EnterStateScope();
            if (Packet.SharedSequence == Sequence && !Packet.QueuedCompletion)
                Packet.Disassociate();
        }

        private static void RemoveWait(SharedWait Wait)
        {
            if (!Waits.Remove(Wait.Sequence))
                return;

            CountWaits();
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

        internal static bool IsDue => DelayMs == HostWorkDelay.Due;

        internal static int DelayMs
        {
            get
            {
                if (!_used)
                    return HostWorkDelay.Quiet;

                if (HasNews())
                    return HostWorkDelay.Due;

                return _waitCount != 0 ? CheckDelayMs : HostWorkDelay.Quiet;
            }
        }

        private static bool HasNews()
        {
            if (_changesDue || SharedLaunch.EndsDue)
                return true;

            ulong Epoch = SharedObjectHome.TableEpoch;
            if (Epoch != 0 && Epoch != _knownEpoch)
                return true;

            if (_processWaits != 0 && SessionMoved(out _, out _))
                return true;

            if (_kept != 0 && RemoteGuestProcess.LatchCount != Volatile.Read(ref _seenLatches))
                return true;

            return !_collecting && HomeHoldsResults(SharedObjectHome.ResultWord(GuestSession.OwnSlot));
        }

        // Runs under KernelLock.
        internal static void Pump(BinaryEmulator Instance)
        {
            bool Ticked = _waitCount != 0 && CheckDelayMs == HostWorkDelay.Due;
            if (Ticked)
                Volatile.Write(ref _checkedAt, HostWorkDelay.FineClock);

            if (_changesDue)
                SendChanges(Instance);

            if (SharedLaunch.EndsDue)
                SharedLaunch.SendEnds(Instance);

            // Sample before delivery so a concurrent latch makes the pump due again.
            Volatile.Write(ref _seenLatches, RemoteGuestProcess.LatchCount);
            if (_kept != 0 && DeliverKept(Instance, Ticked))
                Ticked = true;

            ulong Epoch = SharedObjectHome.TableEpoch;
            if (Epoch != 0 && Epoch != _knownEpoch)
                DropStale(Instance, Epoch);

            // Waits need a home to decide them. A home that ended without a word is found by the mailbox check in the claim.
            if (_waitCount != 0 && !SharedObjectHome.IsHome && (Ticked || !HomeServes()))
                SharedObjectHome.TryClaim(Instance);

            if (_processWaits != 0 && SessionMoved(out ulong SessionEpoch, out long HostExits))
            {
                Volatile.Write(ref _seenSessionEpoch, SessionEpoch);
                Volatile.Write(ref _seenHostExits, HostExits);
                RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectRescan, 0, 0, Request(Instance, 0, out _), 0, Ignore));
            }

            // Each tick asks too. A collect tells the home what the ones before it applied, so the last one waits for the next.
            ulong Word = SharedObjectHome.ResultWord(GuestSession.OwnSlot);
            if (_collecting || (!HomeHoldsResults(Word) && !Ticked))
                return;

            Collect(Instance, Word);
        }

        // The word names the last result of the home, also when an answer was full before it.
        private static bool HomeHoldsResults(ulong Word) => _resultsLeft || Word != _seenWord;

        private static void Collect(BinaryEmulator Instance, ulong Word)
        {
            _collecting = true;
            ulong Sent = _applied;
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectCollect, 0, Sent, Request(Instance, 0, out _),
                CollectResults * SharedObjectHome.ResultSize, (Instance, _, Status, Answered, Answer) =>
                {
                    _collecting = false;
                    _resultsLeft = false;

                    // The home's word for this answer. The word read at the post can be an earlier member's of the slot, and
                    // it stands only for a collect that failed, so the next one waits for a change or a tick.
                    _seenWord = Status == NTSTATUS.STATUS_SUCCESS ? Answered : Word;
                    _collectFailed = Status != NTSTATUS.STATUS_SUCCESS;
                    if (Status == NTSTATUS.STATUS_SUCCESS)
                    {
                        _acknowledged = Math.Max(_acknowledged, Sent);
                        ulong Before = _applied;
                        _applied = ApplyCollected(Instance, Answer, Before, ApplyResult, GrantBehind);
                        _resultsLeft = Answer.Length == CollectResults * SharedObjectHome.ResultSize && _applied != Before;
                    }

                    if (_collected != null)
                    {
                        _collected.TrySetResult();
                        _collected = null;
                        Instance.WakeSignal.Bump();
                    }

                    return Status;
                }));
        }

        /// <summary>
        /// Parks the caller until the results that the home has published for this process are applied, so a read of a port
        /// with a packet on a shared event sees every grant that a set has answered. Call it before any output, because a
        /// parked call starts again from the top.
        /// </summary>
        internal static bool TryCollectFirst(BinaryEmulator Instance, EmulatedThread? Thread, WinIoCompletion? Completion)
        {
            if (Completion == null || Volatile.Read(ref Completion.SharedPackets) == 0 || Thread == null || Thread.WaitActive)
                return false;

            // The word of the last collect that ended still stands, so the home holds nothing new, also while a tick's
            // collect is in flight. A collect that this process serves as the home ends inside the call.
            while (true)
            {
                ulong Word = SharedObjectHome.ResultWord(GuestSession.OwnSlot);
                if (!HomeHoldsResults(Word))
                    return false;

                if (_collecting)
                    break;

                // Another process writes the word. An answer inside the call that brought nothing leaves it to the pump.
                ulong Before = _applied;
                Collect(Instance, Word);
                if (!_collecting && _applied == Before)
                    return false;
            }

            _collected ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            return Instance.WinHelper.TryRetrySyscallWhenDone(_collected.Task);
        }

        /// <summary>
        /// The same check for an object wait, which a port, or a worker factory through its port, ends when a completion is
        /// queued. A process that never armed a packet on a shared event pays one field read.
        /// </summary>
        internal static bool TryCollectFirst(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State)
        {
            if (!_packetsUsed)
                return false;

            for (int Index = 0; Index < State.WaitObjectCount; Index++)
            {
                WinIoCompletion? Completion = State.WaitObjects[Index].Waitable switch
                {
                    WinIoCompletion Port => Port,
                    WinWorkerFactory Factory => Factory.Completion,
                    _ => null,
                };
                if (TryCollectFirst(Instance, Thread, Completion))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Applies collected results in order, and stops at the first one that <paramref name="Apply"/> keeps for later.
        /// The home frees only the results up to the returned sequence, so it sends a kept result again, with the ones
        /// behind it. <paramref name="Behind"/> sees those now and must take each one only once.
        /// </summary>
        /// <returns>The sequence of the last result applied, or <paramref name="Applied"/> when none was.</returns>
        internal static ulong ApplyCollected(BinaryEmulator Instance, ReadOnlySpan<byte> Answer, ulong Applied, Func<BinaryEmulator, SharedResult, bool> Apply,
            Action<BinaryEmulator, SharedResult>? Behind = null)
        {
            bool Kept = false;
            for (int Offset = 0; Offset + SharedObjectHome.ResultSize <= Answer.Length; Offset += SharedObjectHome.ResultSize)
            {
                SharedObjectHome.DecodeResult(Answer.Slice(Offset), out SharedResult Result);
                if (Result.ResultSequence <= Applied)
                    continue;

                if (Kept)
                {
                    Behind?.Invoke(Instance, Result);
                    continue;
                }

                if (Apply(Instance, Result))
                    Applied = Result.ResultSequence;
                else if (Behind == null)
                    break;
                else
                    Kept = true;
            }

            return Applied;
        }

        private static void SendCancel(BinaryEmulator Instance, SharedWait Wait)
        {
            ulong Sequence = Wait.Sequence;
            RemoteCalls.Post(Instance, new SharedObjectCall(SessionOperation.ObjectCancel, CreationSequenceOf(Wait.Thread), Sequence,
                Build(Instance, Wait.Thread, 0, out _), 0,
                (Instance, _, Status, Result, _) =>
                {
                    if (TryEndFromCancel(Status, Result, out NTSTATUS Ending))
                        Apply(Instance, Sequence, Ending, Cancelled: Status == NTSTATUS.STATUS_CANCELLED);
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
        private static bool Apply(BinaryEmulator Instance, ulong Sequence, NTSTATUS Status, bool Cancelled = false)
        {
            if (!Waits.TryGetValue(Sequence, out SharedWait? Wait))
            {
                Grant(Instance, Sequence);
                return true;
            }

            if (Wait.Kept is NTSTATUS Decided)
                Status = Decided;

            if (Wait.HoldsProcess && Wait.IsLive && WaitsForLatch(Wait, Status))
            {
                if (Wait.Kept == null)
                    _kept++;

                Wait.Kept = Status;
                GuestSession.PollMembersNow();
                return false;
            }

            RemoveWait(Wait);
            using RankedLock.Scope SchedulerScope = Instance.SchedulerLock.EnterScope();
            if (Cancelled && Wait.HasLocal && Wait.IsLive)
            {
                Wait.Complete(Instance, Wait.TakeLocal(Instance));
            }
            else
            {
                Wait.UndoLocal();
                if (Wait.IsLive)
                    Wait.Complete(Instance, EndStatus(Instance, Wait.Thread, Status, Wait.Watched, Wait.WakeMask));
            }
            return true;
        }

        private static NTSTATUS Install(BinaryEmulator Instance, SharedObjectCall Call, NTSTATUS Status, SharedObjectKind Kind, AccessMask Access,
            ObjectHandleFlags Flags, ulong HandlePtr, ReadOnlySpan<byte> Answer)
        {
            SharedEventKey? Key = ReadOpenAnswer(Instance, Call, Answer, ref Status, out ulong Reservation, out string Name, out int StateOffset);
            if (Key == null)
                return Status;

            SharedLink Link = default;
            if (Kind == SharedObjectKind.SymbolicLink && !SharedObjectHome.TryDecodeLink(Answer.Slice(StateOffset), out Link))
            {
                Utils.LogError($"[SharedObjectClient] Open of the symbolic link {Name} answered no target.");
                PostReservation(Instance, SessionOperation.ObjectUnreserve, Reservation);
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }

            IHandleObject Proxy = Kind switch
            {
                SharedObjectKind.Event => EventProxy(Instance, Name, Key, Answer[SharedObjectHome.OpenAnswerManualReset] != 0),
                SharedObjectKind.Semaphore => SemaphoreProxy(Instance, Name, Key, BinaryPrimitives.ReadInt32LittleEndian(Answer.Slice(SharedObjectHome.OpenAnswerMaximum))),
                SharedObjectKind.Directory => DirectoryProxy(Instance, Name, Key),
                SharedObjectKind.SymbolicLink => LinkProxy(Instance, Name, Key, Link),
                _ => MutexProxy(Instance, Name, Key.RecordId, Key.RecordGeneration, Key.TableEpoch),
            };
            // NT: an open through a create does not say that the link existed.
            return Publish(Instance, Proxy, Access, Flags, Reservation, HandlePtr, Kind == SharedObjectKind.SymbolicLink ? NTSTATUS.STATUS_SUCCESS : Status);
        }

        // Null when the answer gives no record to install. Status is then what the call returns.
        private static SharedEventKey? ReadOpenAnswer(BinaryEmulator Instance, SharedObjectCall Call, ReadOnlySpan<byte> Answer, ref NTSTATUS Status,
            out ulong Reservation, out string Name, out int StateOffset)
        {
            Reservation = 0;
            Name = string.Empty;
            StateOffset = 0;
            if (Status != NTSTATUS.STATUS_SUCCESS && Status != NTSTATUS.STATUS_OBJECT_NAME_EXISTS)
                return null;

            if (Answer.Length < SharedObjectHome.OpenAnswerBytes)
            {
                Utils.LogError($"[SharedObjectClient] Open answered {Answer.Length} bytes.");
                Status = NTSTATUS.STATUS_UNSUCCESSFUL;
                return null;
            }

            int Id = BinaryPrimitives.ReadInt32LittleEndian(Answer);
            uint Generation = BinaryPrimitives.ReadUInt32LittleEndian(Answer.Slice(4));
            Reservation = BinaryPrimitives.ReadUInt64LittleEndian(Answer.Slice(8));
            ulong Epoch = BinaryPrimitives.ReadUInt64LittleEndian(Answer.Slice(16));

            // An answer the lost home gave before a new home started over names a record nobody keeps.
            if (Epoch != SharedObjectHome.TableEpoch)
            {
                Status = NTSTATUS.STATUS_INVALID_HANDLE;
                return null;
            }

            if (!Call.CallerGone && SharedObjectHome.TryReadOpenName(Answer, out Name, out StateOffset))
                return new SharedEventKey(Id, Generation, Epoch);

            PostReservation(Instance, SessionOperation.ObjectUnreserve, Reservation);
            if (!Call.CallerGone)
                Status = NTSTATUS.STATUS_UNSUCCESSFUL;
            return null;
        }

        // The commit goes behind the handle, so the home holds the record for this process before any later request.
        private static NTSTATUS Publish(BinaryEmulator Instance, IHandleObject Proxy, AccessMask Access, ObjectHandleFlags Flags, ulong Reservation, ulong HandlePtr,
            NTSTATUS Status)
        {
            WinHandle Handle = Instance.WinHelper.OpenObjectHandle(Proxy, Access, Flags);
            PostReservation(Instance, SessionOperation.ObjectCommit, Reservation);
            return Instance.WinHelper.PublishNewHandle(HandlePtr, Handle.Handle, Status);
        }

        // Storage is the memory a create brought, which only a record that this request made keeps.
        private static NTSTATUS InstallSection(BinaryEmulator Instance, SharedObjectCall Call, NTSTATUS Status, in SharedSection Own, IntPtr Storage,
            WinToken? Token, AccessMask Access, ObjectHandleFlags Flags, ulong HandlePtr, ReadOnlySpan<byte> Answer)
        {
            SharedEventKey? Key = ReadOpenAnswer(Instance, Call, Answer, ref Status, out ulong Reservation, out string Name, out int StateOffset);
            if (Key != null && Status == NTSTATUS.STATUS_SUCCESS && Storage != IntPtr.Zero)
                return Publish(Instance, SectionProxy(Instance, Name, Own, Storage, Key), Access, Flags, Reservation, HandlePtr, Status);

            if (Storage != IntPtr.Zero)
                Instance._emulator.ReleaseSharedStorage(Storage);
            if (Key == null)
                return Status;

            WinSection? Proxy = FindNamedProxy<WinSection>(Key);
            SharedSection Kept = default;
            NTSTATUS Refusal = NTSTATUS.STATUS_SUCCESS;
            if (Proxy == null && (!SharedObjectHome.TryDecodeSection(Answer.Slice(StateOffset), out Kept) || !IsMappable(Kept)))
            {
                Utils.LogError($"[SharedObjectClient] Open of the section {Name} answered a record that cannot be mapped.");
                Refusal = NTSTATUS.STATUS_UNSUCCESSFUL;
            }

            // NT checks the access an open asks against the descriptor the section keeps.
            if (Refusal == NTSTATUS.STATUS_SUCCESS)
                Refusal = ObjectSecurity.CheckOpen(Token, HandleType.SectionHandle, Proxy != null ? ObjectSecurity.Find(Instance, Proxy) : Kept.Descriptor, ref Access);

            if (Refusal == NTSTATUS.STATUS_SUCCESS && Proxy == null)
            {
                Proxy = OpenSectionProxy(Instance, Name, Kept, Key);
                if (Proxy == null)
                    Refusal = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            if (Refusal == NTSTATUS.STATUS_SUCCESS)
                return Publish(Instance, Proxy!, Access, Flags, Reservation, HandlePtr, Status);

            PostReservation(Instance, SessionOperation.ObjectUnreserve, Reservation);
            return Refusal;
        }

        // NT: SEC_IMAGE.
        private const uint SecImage = 0x01000000;

        // The checks of a record that arrives from the home, as for a section that crosses in a launch record.
        private static bool IsMappable(in SharedSection Kept)
            => Kept.Size <= uint.MaxValue && (Kept.Attributes & SecImage) == 0 && (Kept.Descriptor == null || ObjectSecurity.IsKeepable(Kept.Descriptor));

        private static WinSection? OpenSectionProxy(BinaryEmulator Instance, string Name, in SharedSection Kept, SharedEventKey Key)
        {
            using (Instance.AddressSpace.Hold())
            {
                foreach (WinSection Section in Instance.WinHelper.WinSections)
                {
                    if (Section.Shared == null || !Section.Shared.Names(Key))
                        continue;

                    Section.Name = Name;
                    Instance.WinHelper.AddNamedObject(Section);
                    NamedProxies.Add(Section);
                    return Section;
                }
            }

            ulong StorageSize = Instance.AlignToPageSize(Kept.Size);
            GuestSharedMemory Memory = GuestSharedMemory.Open(Kept.Location, StorageSize);
            string Location = Memory?.Location;
            IntPtr Storage = Instance.WinHelper.AdoptSessionMemory(Memory, StorageSize);
            if (Storage != IntPtr.Zero)
                return SectionProxy(Instance, Name, Kept with { Location = Location }, Storage, Key);

            Utils.LogError($"[SharedObjectClient] The memory of the section {Name} ({Kept.Location}) could not be mapped.");
            return null;
        }

        private static WinSection SectionProxy(BinaryEmulator Instance, string Name, in SharedSection State, IntPtr Storage, SharedEventKey Key)
        {
            WinSection Proxy = Instance.WinHelper.CreateSharedSection(Name, State.Size, State.Protection, State.Attributes, Storage, State.Location, Key);
            ObjectSecurity.Keep(Instance.WinHelper, Proxy, State.Descriptor);
            NamedProxies.Add(Proxy);
            return Proxy;
        }

        private static WinSharedMutex MutexProxy(BinaryEmulator Instance, string Name, int Id, uint Generation, ulong Epoch)
        {
            WinSharedMutex? Proxy = FindProxy(Instance, Id, Generation);
            if (Proxy == null)
            {
                Proxy = new WinSharedMutex { Name = Name, RecordId = Id, RecordGeneration = Generation, TableEpoch = Epoch };
                Instance.WinHelper.WinMutexes.Add(Proxy);
                Instance.WinHelper.AddNamedObject(Proxy);
            }

            return Proxy;
        }

        // One proxy stands for a record in this process, whatever spelling of the name found it.
        private static T? FindNamedProxy<T>(SharedEventKey Key) where T : class, IHandleObject
        {
            foreach (IHandleObject Each in NamedProxies)
            {
                if (Each is T Found && TryGetKey(Each, out SharedEventKey Known) && Known.Names(Key))
                    return Found;
            }

            return null;
        }

        // The event is the proxy of its record. The home keeps the state, so the event starts unsignalled here.
        private static WinEvent EventProxy(BinaryEmulator Instance, string Name, SharedEventKey Key, bool ManualReset)
        {
            WinEvent? Proxy = FindNamedProxy<WinEvent>(Key);
            if (Proxy == null)
            {
                Proxy = new WinEvent { Name = Name, EventType = ManualReset ? ManualResetEvent : AutoResetEvent };
                Proxy.TryShare(Key, out _);
                Instance.WinHelper.AddNamedObject(Proxy);
                NamedProxies.Add(Proxy);
            }

            return Proxy;
        }

        // The home keeps the count. The proxy keeps the maximum, which never changes.
        private static WinSemaphore SemaphoreProxy(BinaryEmulator Instance, string Name, SharedEventKey Key, int Maximum)
        {
            WinSemaphore? Proxy = FindNamedProxy<WinSemaphore>(Key);
            if (Proxy == null)
            {
                Proxy = new WinSemaphore { Name = Name, MaximumCount = Maximum, Shared = Key };
                Instance.WinHelper.AddNamedObject(Proxy);
                NamedProxies.Add(Proxy);
            }

            return Proxy;
        }

        internal static void TakeName(BinaryEmulator Instance, IHandleObject Proxy)
        {
            Instance.WinHelper.AddNamedObject(Proxy);
            if (Proxy is not WinSharedMutex)
                NamedProxies.Add(Proxy);
        }

        private static WinObjectDirectory DirectoryProxy(BinaryEmulator Instance, string Name, SharedEventKey Key)
        {
            WinObjectDirectory? Proxy = FindNamedProxy<WinObjectDirectory>(Key);
            if (Proxy == null)
            {
                Proxy = new WinObjectDirectory(Name, AccessMask.DirectoryAllAccess, AccessMask.None, AccessMask.SymbolicLinkAllAccess) { Shared = Key };
                Instance.WinHelper.AddNamedObject(Proxy);
                NamedProxies.Add(Proxy);
            }

            return Proxy;
        }

        private static WinSymbolicLink LinkProxy(BinaryEmulator Instance, string Name, SharedEventKey Key, in SharedLink Link)
        {
            WinSymbolicLink? Proxy = FindNamedProxy<WinSymbolicLink>(Key);
            if (Proxy == null)
            {
                Proxy = new WinSymbolicLink { FullName = Name, Target = Link.Target, TargetTail = Link.Tail, Shared = Key };
                Instance.WinHelper.AddNamedObject(Proxy);
                NamedProxies.Add(Proxy);
            }

            return Proxy;
        }

        private static void PostReservation(BinaryEmulator Instance, SessionOperation Operation, ulong Reservation)
            => RemoteCalls.Post(Instance, new SharedObjectCall(Operation, 0, Reservation, Request(Instance, 0, out _), 0, Ignore));

        private static string? SharedShadow(BinaryEmulator Instance, string FullName)
        {
            string? Shadow = Instance.WinHelper.GetShadowObjectName(FullName);
            return Covers(Instance, Shadow) ? Shadow : null;
        }

        private static bool TryEncodeName(BinaryEmulator Instance, SharedObjectKind Kind, SharedDisposition Disposition, uint Attributes, in SharedCreation Creation,
            string FullName, ref string? Shadow, out byte[] Input)
        {
            int Limit = GuestSessionMailbox.MaxPayloadBytes - CallerBytes;
            if (Shadow != null && SharedObjectHome.NameSize(FullName, Shadow, Creation) > Limit)
                Shadow = null;

            if (SharedObjectHome.NameSize(FullName, Shadow, Creation) > Limit)
            {
                Utils.LogError($"[SharedObjectClient] The name {FullName.Length} characters long does not fit one request.");
                Input = Array.Empty<byte>();
                return false;
            }

            // NT: the names of directories and links have no case.
            bool IgnoreCase = (Attributes & WinSysHelper.OBJ_CASE_INSENSITIVE) != 0 || Kind is SharedObjectKind.Directory or SharedObjectKind.SymbolicLink;
            Input = Request(Instance, SharedObjectHome.NameSize(FullName, Shadow, Creation), out Span<byte> Body);
            SharedObjectHome.EncodeName(Body, Kind, Disposition, IgnoreCase, Creation with { ParentUnknown = !Instance.WinHelper.KnowsDirectoryOf(FullName) }, FullName, Shadow);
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

        internal static byte[] Request(BinaryEmulator Instance, int BodyBytes, out Span<byte> Body)
            => Request(Instance, Instance.CurrentThread, BodyBytes, out Body);

        // A request about a wait names the waiting thread, which is not the current thread when the pump sends it.
        private static byte[] Request(BinaryEmulator Instance, EmulatedThread? Thread, int BodyBytes, out Span<byte> Body)
        {
            _used = true;
            if (_changesDue)
                SendChanges(Instance);
            return Build(Instance, Thread, BodyBytes, out Body);
        }

        private static byte[] Build(BinaryEmulator Instance, EmulatedThread? Thread, int BodyBytes, out Span<byte> Body)
        {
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
