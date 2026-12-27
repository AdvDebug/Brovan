using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    /// <summary>
    /// The one member that owns the session's shared named objects, and the word in objects.bin that names it.
    /// Every request runs under the home's KernelLock, so the table needs no lock of its own.
    /// </summary>
    internal static class SharedObjectHome
    {
        private const string FileName = "objects.bin";

        private const int StateOffset = 0x00;
        private const int SlotOffset = 0x04;
        private const int HolderOffset = 0x08;
        private const int EpochOffset = 0x10;
        private const int ProcessIdOffset = 0x18;
        private const int GenerationOffset = 0x20;
        private const int TableEpochOffset = 0x28;
        private const ulong WritingBit = 1UL << 63;
        private const int ResultWordsOffset = 0x40;
        private const int HeaderSize = ResultWordsOffset + GuestSession.SlotCount * 8;

        internal const uint StateNone = 0;
        internal const uint StateServing = 1;
        internal const uint StateHandover = 2;
        internal const uint StateLost = 3;

        private const int CreateHeaderBytes = 16;
        private const byte CreateIgnoreCase = 1;
        private const byte CreateInitialOwner = 2;
        private const byte CreateManualReset = 4;
        private const byte CreateSignaled = 8;
        private const byte CreateParentUnknown = 16;

        internal const int OpenAnswerBytes = 32;
        internal const int OpenAnswerManualReset = 24;
        private const int OpenAnswerNameBytes = 26;
        internal const int OpenAnswerMaximum = 28;
        private const int SemaphoreStateBytes = 8;

        private const int CreateStateOffset = 12;
        private const int SectionHeaderBytes = 24;
        internal const int MaxSectionAnswerBytes = OpenAnswerBytes + SectionHeaderBytes + SharedSection.MaxLocationChars * 2 + ObjectSecurity.MaxDescriptorBytes;
        internal const int MaxLinkAnswerBytes = OpenAnswerBytes + LinkHeaderBytes + SharedLink.MaxChars * 2;
        private const int LinkHeaderBytes = 4;
        private const int ResultBytes = 20;

        private static readonly object Sync = new();
        private static SessionMapping? _mapping;
        private static bool _unavailable;
        private static SharedObjectTable? _table;
        private static long _nextExpiry = long.MaxValue;
        private static long _nextSweep;
        private static readonly HashSet<MemberIncarnation> _members = new();

        private const string HandoverFileName = "objects.handover";
        private const int SweepMilliseconds = 50;

        internal static readonly bool Disabled = Environment.GetEnvironmentVariable("BROVAN_NO_SHARED_OBJECTS") == "1";

        internal static bool IsHome => Volatile.Read(ref _table) != null;

        internal static bool Serves(SessionOperation Operation)
            => (Operation >= SessionOperation.ObjectCreateOrOpen && Operation <= SessionOperation.ObjectEndPackets)
                || (Operation >= SessionOperation.ObjectReleaseSemaphore && Operation <= SessionOperation.ObjectDropEvent)
                || Operation == SessionOperation.ObjectPulseEvent;

        // Without the session lock. The generation read twice rejects a word that changed under the read.
        internal static bool TryReadHome(out MemberIncarnation Home, out uint ProcessId, out uint State, out ulong Generation)
        {
            Home = default;
            ProcessId = 0;
            State = StateNone;
            Generation = 0;
            SessionMapping? Mapping = Open();
            if (Mapping == null)
                return false;

            for (int Attempt = 0; Attempt < 4; Attempt++)
            {
                Generation = Mapping.ReadUInt64(GenerationOffset);
                if ((Generation >> 63) != 0)
                    continue;

                State = Mapping.ReadUInt32(StateOffset);
                Home = new MemberIncarnation((int)Mapping.ReadUInt32(SlotOffset), Mapping.ReadUInt64(HolderOffset), Mapping.ReadUInt64(EpochOffset));
                ProcessId = Mapping.ReadUInt32(ProcessIdOffset);
                Interlocked.MemoryBarrier();
                if (Mapping.ReadUInt64(GenerationOffset) == Generation)
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Makes this member the home when the session has none, or when the home has no mailbox any more.
        /// The caller holds KernelLock. Never waits for the session lock.
        /// </summary>
        internal static bool TryClaim(BinaryEmulator Instance)
        {
            if (IsHome)
                return true;

            MemberIncarnation Own = GuestSession.OwnIncarnation;
            SessionMapping? Mapping = Open();
            if (Own.Slot < 0 || Mapping == null)
                return false;

            using SessionLock Lock = GuestSession.TryAcquire();
            if (!Lock.Held || !GuestSession.HasMailboxLocked(Own))
                return false;

            uint State = Mapping.ReadUInt32(StateOffset);
            MemberIncarnation Home = new MemberIncarnation((int)Mapping.ReadUInt32(SlotOffset), Mapping.ReadUInt64(HolderOffset), Mapping.ReadUInt64(EpochOffset));
            if (State == StateServing && GuestSession.HasMailboxLocked(Home))
                return false;

            ulong Generation = (Mapping.ReadUInt64(GenerationOffset) & ~WritingBit) + 1;
            SharedObjectTable? Table = State == StateHandover ? LoadHandover() : null;
            if (Table == null && State != StateNone)
                Utils.LogError("[SharedObjectHome] The previous home was lost. Its shared objects fail with STATUS_INVALID_HANDLE.");

            Table ??= new SharedObjectTable(Clock, EndReader, MemoryBudget.SharedObjectWaitsPerSlot, Generation);
            SharedObjectTable Served = Table;
            Table.ResultAdded = Member => PublishResult(Served, Member);
            Table.MemberAdded = Member => PublishWord(Served, Member);
            Table.WaitFlagged = LookSoon;

            Mapping.WriteUInt64(GenerationOffset, Generation | WritingBit);
            Mapping.WriteUInt32(SlotOffset, (uint)Own.Slot);
            Mapping.WriteUInt64(HolderOffset, Own.Holder);
            Mapping.WriteUInt64(EpochOffset, Own.Epoch);
            Mapping.WriteUInt32(ProcessIdOffset, Instance.WinHelper.PID);
            Mapping.WriteUInt64(TableEpochOffset, Table.Epoch);
            Mapping.WriteUInt32(StateOffset, StateServing);
            Mapping.WriteUInt64(GenerationOffset, Generation);
            Volatile.Write(ref _nextExpiry, long.MinValue);

            Volatile.Write(ref _nextSweep, 0);
            Volatile.Write(ref _table, Table);

            // A ring the previous home sent may have gone before this member took the role.
            _members.Clear();
            Table.ListMembers(_members);
            foreach (MemberIncarnation Member in _members)
            {
                if (Table.LastResult(Member) != 0)
                    PublishResult(Table, Member);
            }

            SessionPump.RingAll();
            return true;
        }

        private static readonly Func<long> Clock = static () => Environment.TickCount64;

        private static readonly SharedEndReader EndReader = ReadEnds;

        private const int EndReadAttempts = 4;

        private const int PassNone = 0;
        private const int PassHeld = 1;
        private const int PassMissed = 2;

        // Reuse the pass's one lock attempt, including a miss.
        private static int _passLock;

        private static bool ReadEnds(ReadOnlySpan<SharedObjectTable.QueuedWait> Waits)
        {
            bool Held = _passLock == PassHeld;
            using SessionLock Lock = _passLock == PassNone ? TryAcquireInTurn() : default;
            if (!Held && !Lock.Held)
            {
                EndReadStats.Count(EndReadStats.Failed);
                return false;
            }

            foreach (SharedObjectTable.QueuedWait Wait in Waits)
            {
                Wait.FirstEnded = -1;
                for (int Index = 0; Index < Wait.Processes.Length; Index++)
                {
                    ref readonly SharedElement Process = ref Wait.Processes[Index];
                    MemberEnd End = GuestSession.ReadEndLocked(Process.Member, Process.Cell, out _);
                    if (End == MemberEnd.Exited || End == MemberEnd.Ended)
                    {
                        Wait.FirstEnded = Index;
                        break;
                    }
                }
            }

            EndReadStats.Count(EndReadStats.Reads);
            return true;
        }

        // A missed sweep must not schedule itself again under contention.
        private static void LookSoon()
        {
            if (_passLock == PassNone)
                Volatile.Write(ref _nextSweep, 0);
        }

        private static SessionLock TryAcquireInTurn()
        {
            for (int Attempt = 1; ; Attempt++)
            {
                SessionLock Lock = GuestSession.TryAcquire();
                if (Lock.Held || Attempt == EndReadAttempts)
                    return Lock;
            }
        }

        private static class EndReadStats
        {
            internal const int Reads = 0;
            internal const int Failed = 1;

            private static readonly string[] Names = { "reads", "failed" };
            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_SHARED_WAIT_STATS", "Shared wait ends:", Describe);
            private static readonly long[] Counts = new long[Names.Length];

            internal static void Flush()
            {
                if (!Log.Enabled)
                    return;

                lock (Counts)
                    Log.Report();
            }

            internal static void Count(int Index)
            {
                if (!Log.Enabled)
                    return;

                lock (Counts)
                {
                    Counts[Index]++;
                    Log.Tick();
                }
            }

            private static void Describe(StringBuilder Builder)
            {
                for (int Index = 0; Index < Counts.Length; Index++)
                    Builder.Append(' ').Append(Names[Index]).Append('=').Append(Counts[Index]);
            }
        }

        private static string HandoverPath => Path.Combine(GuestSession.Directory, HandoverFileName);

        private static SharedObjectTable? LoadHandover()
        {
            try
            {
                using FileStream Stream = new FileStream(HandoverPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                using BinaryReader Reader = new BinaryReader(Stream, Encoding.UTF8);
                return SharedObjectTable.Load(Reader, Clock, EndReader, MemoryBudget.SharedObjectWaitsPerSlot);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[SharedObjectHome] Reading the handover failed: {Error.Message}");
                return null;
            }
        }

        internal static bool HandoverPending => GeneralHelper.IsWindows && !Disabled && _mapping?.ReadUInt32(StateOffset) == StateHandover;

        internal static void HandOverAndRetireMailbox(BinaryEmulator Instance)
        {
            SharedObjectTable? Table;
            using (Instance.KernelLock.EnterScope())
                Table = Interlocked.Exchange(ref _table, null);

            SessionMapping? Mapping = Open();
            try
            {
                ulong Generation = Table != null && Mapping != null ? HandOver(Table, Mapping) : 0;
                GuestSession.RetireMailbox();
                if (GeneralHelper.IsWindows && Generation != 0)
                    WaitForSectionOpeners(Table!, Mapping!, Generation);
            }
            finally
            {
                Table?.ReleaseSectionMappings();
            }
        }

        private static ulong HandOver(SharedObjectTable Table, SessionMapping Mapping)
        {
            EndReadStats.Flush();
            Table.Sweep(GuestSession.OwnIncarnation);
            using SessionLock Lock = GuestSession.Acquire();
            if (!Lock.Held)
            {
                Utils.LogError("[SharedObjectHome] The session lock was not taken, so the shared objects were not handed over.");
                return 0;
            }

            uint State = StateLost;
            if (!Table.IsEmpty)
            {
                try
                {
                    using (FileStream Stream = new FileStream(HandoverPath, FileMode.Create, FileAccess.Write, FileShare.None))
                    using (BinaryWriter Writer = new BinaryWriter(Stream, Encoding.UTF8))
                        Table.Save(Writer);
                    State = StateHandover;
                }
                catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
                {
                    Utils.LogError($"[SharedObjectHome] Writing the handover failed: {Error.Message}");
                }
            }
            else
            {
                State = StateNone;
            }

            ulong Generation = (Mapping.ReadUInt64(GenerationOffset) & ~WritingBit) + 1;
            Mapping.WriteUInt64(GenerationOffset, Generation | WritingBit);
            Mapping.WriteUInt32(StateOffset, State);
            Mapping.WriteUInt64(GenerationOffset, Generation);
            SessionPump.RingAll();
            return State == StateHandover ? Generation : 0;
        }

        // TryClaim publishes the next generation only after it has reopened the mappings.
        private static void WaitForSectionOpeners(SharedObjectTable Table, SessionMapping Mapping, ulong Generation)
        {
            _members.Clear();
            Table.ListSectionOpeners(_members);
            while (_members.Count != 0)
            {
                long Seen = SessionPump.Deliveries;
                if (Mapping.ReadUInt64(GenerationOffset) != Generation)
                    return;

                using (SessionLock Lock = GuestSession.TryAcquire())
                {
                    if (Lock.Held)
                        _members.RemoveWhere(static Member => !GuestSession.HasMailboxLocked(Member));
                }

                _members.RemoveWhere(static Member => !GuestSession.MayHolderBeAlive(Member.Holder));
                if (_members.Count == 0)
                    return;

                SessionPump.WaitForDelivery(Seen, SessionPump.AnySlot, false, long.MaxValue, SweepMilliseconds, SweepMilliseconds, CancellationToken.None);
            }
        }

        internal static void SweepEnded()
        {
            Volatile.Write(ref _nextSweep, HostWorkDelay.FineClock + SweepMilliseconds);
            SharedObjectTable? Table = Volatile.Read(ref _table);
            if (Table == null)
                return;

            _members.Clear();
            Table.ListMembers(_members);
            _members.Remove(GuestSession.OwnIncarnation);
            bool Rescan = Table.HoldsProcess;
            if (!Rescan && _members.Count == 0)
                return;

            using SessionLock Lock = Rescan ? TryAcquireInTurn() : GuestSession.TryAcquire();
            _passLock = Lock.Held ? PassHeld : PassMissed;
            try
            {
                if (Rescan)
                    Table.Rescan();

                if (Lock.Held)
                    SweepMembers(Table);
            }
            finally
            {
                _passLock = PassNone;
            }
        }

        private static void SweepMembers(SharedObjectTable Table)
        {
            foreach (MemberIncarnation Member in _members)
            {
                if (!GuestSession.HasMailboxLocked(Member))
                    Table.Sweep(Member);
            }
        }

        // NT abandons the mutexes of a process before it signals the process, so a caller that saw the end must find them abandoned.
        private static void SweepEndedOwner(SharedObjectTable Table, in MemberIncarnation Caller, int Id, uint Generation)
        {
            if (!Table.TryGetOtherOwner(Caller, Id, Generation, out MemberIncarnation Owner))
                return;

            // An end rings every member, and they all take the lock for a moment then, so one attempt is not enough.
            using SessionLock Lock = GuestSession.Acquire(OwnerLookMilliseconds);
            if (Lock.Held && GuestSession.HasEndedLocked(Owner))
                Table.Sweep(Owner);
        }

        private const int OwnerLookMilliseconds = 5;

        internal static bool SweepDue => SweepDelayMs == HostWorkDelay.Due;

        private static int SweepDelayMs => IsHome ? HostWorkDelay.Until(Volatile.Read(ref _nextSweep), HostWorkDelay.FineClock) : HostWorkDelay.Quiet;

        internal static int DelayMs => Math.Min(SweepDelayMs, ExpireDelayMs);

        internal static void Close()
        {
            Interlocked.Exchange(ref _table, null)?.ReleaseSectionMappings();
            lock (Sync)
            {
                _mapping?.Dispose();
                _mapping = null;
                _unavailable = true;
            }
        }

        // Changes only when a home starts over without the previous table.
        internal static ulong TableEpoch => Open()?.ReadUInt64(TableEpochOffset) ?? 0;

        internal static ulong ResultWord(int Slot)
        {
            SessionMapping? Mapping = Open();
            return Mapping == null || (uint)Slot >= GuestSession.SlotCount ? 0 : Mapping.ReadUInt64(ResultWordsOffset + Slot * 8);
        }

        /// <summary>
        /// Runs one shared-object request for <paramref name="Sender"/>. STATUS_RETRY means this member is not the home,
        /// so the request did not run and the sender sends it to the home it reads next.
        /// </summary>
        internal static NTSTATUS Serve(BinaryEmulator Instance, in MemberIncarnation Sender, SessionOperation Operation, ulong Address, ulong Argument,
            ReadOnlySpan<byte> Input, Span<byte> Output, out ulong Result, out int OutputLength)
        {
            Result = 0;
            OutputLength = 0;
            SharedObjectTable? Table = Volatile.Read(ref _table);
            if (Table == null || Sender.Slot < 0)
                return NTSTATUS.STATUS_RETRY;

            return Serve(Table, Sender, Operation, Address, Argument, Input, Output, out Result, out OutputLength);
        }

        // Through the mailbox Input and Output are one buffer, so each case reads all of its input before it writes.
        internal static NTSTATUS Serve(SharedObjectTable Table, in MemberIncarnation Sender, SessionOperation Operation, ulong Address, ulong Argument,
            ReadOnlySpan<byte> Input, Span<byte> Output, out ulong Result, out int OutputLength)
        {
            Result = 0;
            OutputLength = 0;
            if (Input.Length < 8)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            SharedOwner Caller = new SharedOwner(Sender, BinaryPrimitives.ReadUInt32LittleEndian(Input), BinaryPrimitives.ReadUInt32LittleEndian(Input.Slice(4)));
            ReadOnlySpan<byte> Body = Input.Slice(8);
            int Id = (int)Address;
            uint Generation = (uint)Argument;

            // A create, a wait, its cancel and a thread end name no record. Their address is the creation sequence of the caller's thread.
            ulong ThreadSequence = Address;

            switch (Operation)
            {
                case SessionOperation.ObjectCreateOrOpen:
                {
                    if (!TryReadName(Body, out SharedObjectKind Kind, out SharedDisposition Disposition, out bool IgnoreCase, out SharedCreation Creation,
                            out string Name, out string? Shadow))
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    if (Output.Length < OpenAnswerBytes)
                        return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                    NTSTATUS Status = Table.CreateOrOpen(Caller, ThreadSequence, Kind, Name, IgnoreCase, Disposition, Creation, out SharedObjectTable.Record? Found,
                        out ulong Reservation);
                    if (Status == NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND && Shadow != null && Disposition == SharedDisposition.Open)
                        Status = Table.CreateOrOpen(Caller, ThreadSequence, Kind, Shadow, IgnoreCase, Disposition, Creation, out Found, out Reservation);

                    int StateBytes = Found switch
                    {
                        { Kind: SharedObjectKind.Section } => SectionSize(Found.Section),
                        { Kind: SharedObjectKind.SymbolicLink } => LinkSize(Found.Link),
                        _ => 0,
                    };
                    int NameBytes = (Found?.Name.Length ?? 0) * 2;
                    if (Output.Length < OpenAnswerBytes + NameBytes + StateBytes)
                    {
                        Table.Unreserve(Sender, Reservation);
                        return NTSTATUS.STATUS_BUFFER_TOO_SMALL;
                    }

                    Output.Slice(0, OpenAnswerBytes).Clear();
                    BinaryPrimitives.WriteUInt64LittleEndian(Output.Slice(16), Table.Epoch);
                    OutputLength = OpenAnswerBytes + NameBytes + StateBytes;
                    if (Found == null)
                        return Status;

                    BinaryPrimitives.WriteInt32LittleEndian(Output, Found.Id);
                    BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(4), Found.Generation);
                    BinaryPrimitives.WriteUInt64LittleEndian(Output.Slice(8), Reservation);
                    Output[OpenAnswerManualReset] = Found.ManualReset ? (byte)1 : (byte)0;
                    BinaryPrimitives.WriteInt32LittleEndian(Output.Slice(OpenAnswerMaximum), Found.Maximum);
                    BinaryPrimitives.WriteUInt16LittleEndian(Output.Slice(OpenAnswerNameBytes), (ushort)NameBytes);
                    Encoding.Unicode.GetBytes(Found.Name, Output.Slice(OpenAnswerBytes));
                    if (Found.Kind == SharedObjectKind.Section)
                        EncodeSection(Output.Slice(OpenAnswerBytes + NameBytes), Found.Section);
                    else if (Found.Kind == SharedObjectKind.SymbolicLink)
                        EncodeLink(Output.Slice(OpenAnswerBytes + NameBytes), Found.Link);
                    return Status;
                }

                case SessionOperation.ObjectLookupKind:
                {
                    if (!TryReadName(Body, out _, out _, out bool IgnoreCase, out _, out string Name, out string? Shadow))
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    SharedObjectKind Found = Table.LookupKind(Name, IgnoreCase);
                    if (Found == SharedObjectKind.None && Shadow != null)
                        Found = Table.LookupKind(Shadow, IgnoreCase);

                    Result = (ulong)Found;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.ObjectCommit:
                    Table.Commit(Sender, Argument);
                    return NTSTATUS.STATUS_SUCCESS;

                case SessionOperation.ObjectUnreserve:
                    Table.Unreserve(Sender, Argument);
                    return NTSTATUS.STATUS_SUCCESS;

                case SessionOperation.ObjectKeepEvent:
                case SessionOperation.ObjectDropEvent:
                    return Table.ChangeProducer(Sender, Id, Generation, Operation == SessionOperation.ObjectKeepEvent);

                case SessionOperation.ObjectClose:
                    return Table.Close(Sender, Id, Generation);

                case SessionOperation.ObjectRelease:
                {
                    SweepEndedOwner(Table, Sender, Id, Generation);
                    NTSTATUS Status = Table.Release(Caller, Id, Generation, out int Previous);
                    Result = (ulong)(long)Previous;
                    return Status;
                }

                // The result is the count before the release, which NtReleaseSemaphore reports.
                case SessionOperation.ObjectReleaseSemaphore:
                {
                    if (Body.Length < 4)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    NTSTATUS Status = Table.ReleaseSemaphore(Sender, Id, Generation, BinaryPrimitives.ReadInt32LittleEndian(Body), out int Previous);
                    Result = (uint)Previous;
                    return Status;
                }

                // The result is the count in its low half and the maximum in its high half.
                case SessionOperation.ObjectQuerySemaphore:
                {
                    NTSTATUS Status = Table.QuerySemaphore(Sender, Id, Generation, out int Count, out int Maximum);
                    Result = ((ulong)(uint)Maximum << 32) | (uint)Count;
                    return Status;
                }

                case SessionOperation.ObjectQuery:
                {
                    SweepEndedOwner(Table, Sender, Id, Generation);
                    NTSTATUS Status = Table.Query(Caller, Id, Generation, out SharedMutexState State);
                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        return Status;
                    if (Output.Length < 16)
                        return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                    BinaryPrimitives.WriteInt32LittleEndian(Output, State.CurrentCount);
                    Output[4] = State.OwnedByCaller ? (byte)1 : (byte)0;
                    Output[5] = State.Abandoned ? (byte)1 : (byte)0;
                    BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(8), State.OwnerProcessId);
                    BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(12), State.OwnerThreadId);
                    OutputLength = 16;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.ObjectTryWait:
                case SessionOperation.ObjectWait:
                {
                    if (!TryReadObjects(Body, out bool All, out ulong Sequence, out long Deadline, out SharedElement[] Objects))
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    foreach (ref readonly SharedElement Object in Objects.AsSpan())
                    {
                        if (Object.Kind == SharedObjectKind.Mutex)
                            SweepEndedOwner(Table, Sender, Object.Id, Object.Generation);
                    }

                    if (Operation == SessionOperation.ObjectTryWait)
                        return Table.TryWait(Caller, ThreadSequence, Objects, All);

                    NTSTATUS Status = Table.Wait(Caller, ThreadSequence, Sequence, Objects, All, Deadline);
                    if (Status == NTSTATUS.STATUS_PENDING && Deadline < Volatile.Read(ref _nextExpiry))
                        Volatile.Write(ref _nextExpiry, Deadline);
                    if (Status == NTSTATUS.STATUS_PENDING)
                        Result = Table.Epoch;
                    return Status;
                }

                case SessionOperation.ObjectCancel:
                {
                    SharedCancel Answer = Table.Cancel(Caller, ThreadSequence, Argument, out SharedResult Won);
                    if (Answer == SharedCancel.Decided)
                        Result = (uint)Won.Status;
                    return CancelStatus(Answer);
                }

                case SessionOperation.ObjectCollect:
                {
                    List<SharedResult> Results = new List<SharedResult>();
                    Table.Collect(Sender, Argument, Output.Length / ResultBytes, Results);
                    for (int Index = 0; Index < Results.Count; Index++)
                        EncodeResult(Output.Slice(Index * ResultBytes, ResultBytes), Results[Index]);

                    // The result is the word of this answer. A later result of the member moves the word past it.
                    OutputLength = Results.Count * ResultBytes;
                    Result = Table.LastResult(Sender);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                case SessionOperation.ObjectThreadEnd:
                    Table.ThreadEnd(Sender, Caller.ThreadId, ThreadSequence);
                    return NTSTATUS.STATUS_SUCCESS;

                // The result is the state before the request, which NtSetEvent and NtResetEvent report.
                case SessionOperation.ObjectSetEvent:
                case SessionOperation.ObjectResetEvent:
                case SessionOperation.ObjectPulseEvent:
                {
                    NTSTATUS Status = Table.SetEvent(Sender, Id, Generation, Operation != SessionOperation.ObjectResetEvent, out bool Previous);
                    if (Operation == SessionOperation.ObjectPulseEvent && Status == NTSTATUS.STATUS_SUCCESS)
                        Table.SetEvent(Sender, Id, Generation, false, out _);
                    Result = Previous ? 1UL : 0UL;
                    return Status;
                }

                // The address is zero for events, and the kind for one mutex or one semaphore. Event records start unsignalled, and
                // the sender sets the state of each one next. A mutex record starts in the state the body gives.
                case SessionOperation.ObjectPublish:
                {
                    if ((uint)Address == (uint)SharedObjectKind.Mutex)
                    {
                        if (!TryReadMutexState(Body, out uint OwnerThread, out ulong OwnerSequence, out int Recursion, out bool Abandoned))
                            return NTSTATUS.STATUS_INVALID_PARAMETER;
                        if (Output.Length < RecordBytes)
                            return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                        Table.CreateMutex(new SharedOwner(Sender, Caller.ProcessId, OwnerThread), OwnerSequence, Recursion, Abandoned, out int Shared, out uint SharedGeneration);
                        EncodeRecord(Output, Shared, SharedGeneration);
                        OutputLength = RecordBytes;
                        Result = Table.Epoch;
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                    if ((uint)Address == (uint)SharedObjectKind.Semaphore)
                    {
                        if (Body.Length < sizeof(int) || BinaryPrimitives.ReadInt32LittleEndian(Body) <= 0)
                            return NTSTATUS.STATUS_INVALID_PARAMETER;
                        if (Output.Length < RecordBytes)
                            return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                        Table.CreateSemaphore(Sender, BinaryPrimitives.ReadInt32LittleEndian(Body), out int Made, out uint MadeGeneration);
                        EncodeRecord(Output, Made, MadeGeneration);
                        OutputLength = RecordBytes;
                        Result = Table.Epoch;
                        return NTSTATUS.STATUS_SUCCESS;
                    }

                    if ((uint)Address != 0 || Body.Length < LaunchHeaderBytes)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    int Count = BinaryPrimitives.ReadInt32LittleEndian(Body);
                    if (Count <= 0 || Count > MaxLaunchObjects || Count > Body.Length - LaunchHeaderBytes)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    if (Output.Length < Count * RecordBytes)
                        return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                    bool[] ManualReset = new bool[Count];
                    for (int Index = 0; Index < Count; Index++)
                        ManualReset[Index] = Body[LaunchHeaderBytes + Index] != 0;

                    for (int Index = 0; Index < Count; Index++)
                    {
                        Table.CreateEvent(Sender, ManualReset[Index], false, out int Created, out uint CreatedGeneration);
                        EncodeRecord(Output.Slice(Index * RecordBytes), Created, CreatedGeneration);
                    }

                    OutputLength = Count * RecordBytes;
                    Result = Table.Epoch;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                // The address is the spawn token of the launch the tickets are for, or zero when the member they are for
                // follows the records. The argument is the deadline of the tickets.
                case SessionOperation.ObjectExport:
                {
                    if (!TryReadCount(Body, RecordBytes, out int Count))
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    if (Output.Length < Count * TicketBytes)
                        return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                    TicketRecipient Recipient = TicketRecipient.OfLaunch((uint)Address);
                    if (!Recipient.IsLaunch)
                    {
                        if (!TryReadMember(Body.Slice(LaunchHeaderBytes + Count * RecordBytes), out MemberIncarnation Member))
                            return NTSTATUS.STATUS_INVALID_PARAMETER;

                        Recipient = TicketRecipient.OfMember(Member);
                    }

                    // The table reads the kind from each record.
                    SharedElement[] Records = new SharedElement[Count];
                    for (int Index = 0; Index < Count; Index++)
                    {
                        ReadOnlySpan<byte> Entry = Body.Slice(LaunchHeaderBytes + Index * RecordBytes);
                        Records[Index] = new SharedElement(SharedObjectKind.None, BinaryPrimitives.ReadInt32LittleEndian(Entry),
                            BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(4)));
                    }

                    long Deadline = (long)Argument;
                    ulong[] Issued = new ulong[Count];
                    NTSTATUS Status = Table.Export(Sender, Recipient, Deadline, Records, Issued);
                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        return Status;

                    for (int Index = 0; Index < Count; Index++)
                        BinaryPrimitives.WriteUInt64LittleEndian(Output.Slice(Index * TicketBytes), Issued[Index]);

                    if (Deadline < Volatile.Read(ref _nextExpiry))
                        Volatile.Write(ref _nextExpiry, Deadline);
                    OutputLength = Count * TicketBytes;
                    Result = Table.Epoch;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                // The address is the spawn token of the launch that started the sender, or zero for tickets that name the
                // sender itself. Each entry answers its own status.
                case SessionOperation.ObjectRedeem:
                {
                    if (!TryReadCount(Body, RedeemBytes, out int Count))
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                    if (Output.Length < Count * 4)
                        return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                    uint Launch = (uint)Address;
                    if (Launch != 0)
                    {
                        // The session lock is never waited for under KernelLock, so the sender asks again.
                        using SessionLock Lock = GuestSession.TryAcquire();
                        if (!Lock.Held)
                            return NTSTATUS.STATUS_RETRY;
                        if (!GuestSession.IsLaunchedLocked(Sender, Launch))
                            return NTSTATUS.STATUS_ACCESS_DENIED;
                    }

                    for (int Index = 0; Index < Count; Index++)
                    {
                        ReadOnlySpan<byte> Entry = Body.Slice(LaunchHeaderBytes + Index * RedeemBytes);
                        NTSTATUS Each = Table.Redeem(Sender, Launch, BinaryPrimitives.ReadUInt64LittleEndian(Entry),
                            BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(8)), BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(12)));
                        BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(Index * 4), (uint)Each);
                    }

                    OutputLength = Count * 4;
                    Result = Table.Epoch;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                // The address is the spawn token of a launch, or zero when the argument is one ticket for a member. A first
                // body byte of one leaves that ticket to its member, whose handle arrived.
                case SessionOperation.ObjectEndTickets:
                    if ((uint)Address != 0)
                        Table.EndLaunch(Sender, (uint)Address);
                    else if (Body.Length != 0 && Body[0] == TicketDelivered)
                        Table.Deliver(Sender, Argument);
                    else
                        Table.EndTicket(Sender, Argument);
                    return NTSTATUS.STATUS_SUCCESS;

                case SessionOperation.ObjectRescan:
                    Table.Rescan(Sender);
                    return NTSTATUS.STATUS_SUCCESS;

                // The body is the sequence of the registration, which the grant names.
                case SessionOperation.ObjectAssociatePacket:
                {
                    if (Body.Length != PacketBytes)
                        return NTSTATUS.STATUS_INVALID_PARAMETER;

                    NTSTATUS Status = Table.Associate(Caller, BinaryPrimitives.ReadUInt64LittleEndian(Body), Id, Generation);
                    if (Status == NTSTATUS.STATUS_PENDING)
                        Result = Table.Epoch;
                    return Status;
                }

                case SessionOperation.ObjectCancelPacket:
                {
                    SharedCancel Answer = Table.CancelPacket(Sender, Argument, out SharedResult Won);
                    if (Answer == SharedCancel.Decided)
                        Result = (uint)Won.Status;
                    return CancelStatus(Answer);
                }

                case SessionOperation.ObjectEndPackets:
                    Result = (uint)Table.EndPackets(Sender);
                    return NTSTATUS.STATUS_SUCCESS;
            }

            return NTSTATUS.STATUS_NOT_SUPPORTED;
        }

        // A decided wait answers STATUS_SUCCESS, with the status of its result in the call's result.
        internal static NTSTATUS CancelStatus(SharedCancel Answer) => Answer switch
        {
            SharedCancel.Cancelled => NTSTATUS.STATUS_CANCELLED,
            SharedCancel.Decided => NTSTATUS.STATUS_SUCCESS,
            _ => NTSTATUS.STATUS_NOT_FOUND,
        };

        // Ends every pending wait whose deadline passed, and keeps the next deadline.
        internal static void Expire() => Volatile.Write(ref _nextExpiry, Volatile.Read(ref _table)?.Expire() ?? long.MaxValue);

        internal static bool ExpireDue => ExpireDelayMs == HostWorkDelay.Due;

        private static int ExpireDelayMs => HostWorkDelay.Until(Volatile.Read(ref _nextExpiry), Environment.TickCount64);

        // A member's mailbox ended, so its holds, waits and results go.
        internal static void Sweep(in MemberIncarnation Member) => Volatile.Read(ref _table)?.Sweep(Member);

        internal static int OpenCapacity(string Name, string? Shadow, SharedObjectKind Kind)
        {
            int Answer = Kind switch
            {
                SharedObjectKind.Section => MaxSectionAnswerBytes,
                SharedObjectKind.SymbolicLink => MaxLinkAnswerBytes,
                _ => OpenAnswerBytes,
            };
            return Math.Min(GuestSessionMailbox.MaxPayloadBytes, Answer + Math.Max(Name.Length, Shadow?.Length ?? 0) * 2);
        }

        internal static bool TryReadOpenName(ReadOnlySpan<byte> Answer, out string Name, out int StateOffset)
        {
            Name = string.Empty;
            StateOffset = OpenAnswerBytes;
            if (Answer.Length < OpenAnswerBytes)
                return false;

            int Bytes = BinaryPrimitives.ReadUInt16LittleEndian(Answer.Slice(OpenAnswerNameBytes));
            if (Bytes == 0 || (Bytes & 1) != 0 || Bytes > Answer.Length - OpenAnswerBytes)
                return false;

            Name = Encoding.Unicode.GetString(Answer.Slice(OpenAnswerBytes, Bytes));
            StateOffset += Bytes;
            return true;
        }

        internal static int NameSize(string Name, string? Shadow, in SharedCreation Creation = default)
            => CreateHeaderBytes + Name.Length * 2 + (Shadow?.Length ?? 0) * 2 + StateSize(Creation);

        // What a create sends behind the names: the state of a section or a link, or the count and the maximum of a semaphore.
        private static int StateSize(in SharedCreation Creation)
            => Creation.Section.Location != null ? SectionSize(Creation.Section) : Creation.Link.Target != null ? LinkSize(Creation.Link)
                : Creation.Maximum != 0 ? SemaphoreStateBytes : 0;

        private static int LinkSize(in SharedLink Link) => LinkHeaderBytes + (Link.Target.Length + Link.Tail.Length) * 2;

        private static void EncodeLink(Span<byte> Destination, in SharedLink Link)
        {
            int TargetBytes = Link.Target.Length * 2;
            BinaryPrimitives.WriteInt32LittleEndian(Destination, TargetBytes);
            Encoding.Unicode.GetBytes(Link.Target, Destination.Slice(LinkHeaderBytes));
            Encoding.Unicode.GetBytes(Link.Tail, Destination.Slice(LinkHeaderBytes + TargetBytes));
        }

        internal static bool TryDecodeLink(ReadOnlySpan<byte> Source, out SharedLink Link)
        {
            Link = default;
            if (Source.Length < LinkHeaderBytes)
                return false;

            int TargetBytes = BinaryPrimitives.ReadInt32LittleEndian(Source);
            ReadOnlySpan<byte> Text = Source.Slice(LinkHeaderBytes);
            if (TargetBytes < 0 || (TargetBytes & 1) != 0 || TargetBytes > Text.Length || (Text.Length & 1) != 0 || Text.Length > SharedLink.MaxChars * 2)
                return false;

            Link = new SharedLink(Encoding.Unicode.GetString(Text.Slice(0, TargetBytes)), Encoding.Unicode.GetString(Text.Slice(TargetBytes)));
            return true;
        }

        private static int SectionSize(in SharedSection Section) => SectionHeaderBytes + Section.Location.Length * 2 + (Section.Descriptor?.Length ?? 0);

        private static void EncodeSection(Span<byte> Destination, in SharedSection Section)
        {
            int LocationBytes = Section.Location.Length * 2;
            BinaryPrimitives.WriteUInt64LittleEndian(Destination, Section.Size);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(8), Section.Protection);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(12), Section.Attributes);
            BinaryPrimitives.WriteInt32LittleEndian(Destination.Slice(16), LocationBytes);
            BinaryPrimitives.WriteInt32LittleEndian(Destination.Slice(20), Section.Descriptor?.Length ?? 0);
            Encoding.Unicode.GetBytes(Section.Location, Destination.Slice(SectionHeaderBytes));
            Section.Descriptor?.CopyTo(Destination.Slice(SectionHeaderBytes + LocationBytes));
        }

        // The state copies what it keeps, so it outlives the buffer.
        internal static bool TryDecodeSection(ReadOnlySpan<byte> Source, out SharedSection Section)
        {
            Section = default;
            if (Source.Length < SectionHeaderBytes)
                return false;

            int LocationBytes = BinaryPrimitives.ReadInt32LittleEndian(Source.Slice(16));
            int DescriptorBytes = BinaryPrimitives.ReadInt32LittleEndian(Source.Slice(20));
            if (LocationBytes <= 0 || (LocationBytes & 1) != 0 || LocationBytes > SharedSection.MaxLocationChars * 2
                || (uint)DescriptorBytes > ObjectSecurity.MaxDescriptorBytes || Source.Length - SectionHeaderBytes - LocationBytes != DescriptorBytes)
                return false;

            Section = new SharedSection(Encoding.Unicode.GetString(Source.Slice(SectionHeaderBytes, LocationBytes)), BinaryPrimitives.ReadUInt64LittleEndian(Source),
                BinaryPrimitives.ReadUInt32LittleEndian(Source.Slice(8)), BinaryPrimitives.ReadUInt32LittleEndian(Source.Slice(12)),
                DescriptorBytes != 0 ? Source.Slice(SectionHeaderBytes + LocationBytes, DescriptorBytes).ToArray() : null);
            return Section.IsValid;
        }

        // The shadow name is the second place an open looks, as ObpLookupObjectName does.
        internal static int EncodeName(Span<byte> Destination, SharedObjectKind Kind, SharedDisposition Disposition, bool IgnoreCase, in SharedCreation Creation,
            string Name, string? Shadow)
        {
            int Needed = NameSize(Name, Shadow, Creation);
            if (Destination.Length < Needed)
                return -1;

            Destination.Slice(0, CreateHeaderBytes).Clear();
            Destination[0] = (byte)Kind;
            Destination[1] = (byte)Disposition;
            Destination[2] = (byte)((IgnoreCase ? CreateIgnoreCase : 0) | (Creation.InitialOwner ? CreateInitialOwner : 0)
                | (Creation.ManualReset ? CreateManualReset : 0) | (Creation.Signaled ? CreateSignaled : 0)
                | (Creation.ParentUnknown ? CreateParentUnknown : 0));
            BinaryPrimitives.WriteInt32LittleEndian(Destination.Slice(4), Name.Length * 2);
            BinaryPrimitives.WriteInt32LittleEndian(Destination.Slice(8), (Shadow?.Length ?? 0) * 2);
            Encoding.Unicode.GetBytes(Name, Destination.Slice(CreateHeaderBytes));
            if (Shadow != null)
                Encoding.Unicode.GetBytes(Shadow, Destination.Slice(CreateHeaderBytes + Name.Length * 2));
            int StateBytes = StateSize(Creation);
            Span<byte> State = Destination.Slice(Needed - StateBytes, StateBytes);
            BinaryPrimitives.WriteInt32LittleEndian(Destination.Slice(CreateStateOffset), StateBytes);
            if (Creation.Section.Location != null)
            {
                EncodeSection(State, Creation.Section);
            }
            else if (Creation.Link.Target != null)
            {
                EncodeLink(State, Creation.Link);
            }
            else if (StateBytes != 0)
            {
                BinaryPrimitives.WriteInt32LittleEndian(State, Creation.Count);
                BinaryPrimitives.WriteInt32LittleEndian(State.Slice(4), Creation.Maximum);
            }

            return Needed;
        }

        internal static bool TryDecodeMutexState(ReadOnlySpan<byte> Source, out SharedMutexState State)
        {
            State = default;
            if (Source.Length < 16)
                return false;

            State = new SharedMutexState(BinaryPrimitives.ReadInt32LittleEndian(Source), Source[4] != 0, Source[5] != 0,
                BinaryPrimitives.ReadUInt32LittleEndian(Source.Slice(8)), BinaryPrimitives.ReadUInt32LittleEndian(Source.Slice(12)));
            return true;
        }

        // The requests of a launch start with the count of their entries. One request holds every shared event of a launch.
        internal const int LaunchHeaderBytes = 8;
        internal const int RecordBytes = 8;
        internal const int TicketBytes = 8;
        internal const int RedeemBytes = 16;
        internal const int MemberBytes = 24;
        internal const int MutexStateBytes = 20;
        internal const byte TicketDelivered = 1;
        internal const int MaxLaunchObjects = 1024;

        internal static void EncodeRecord(Span<byte> Destination, int Id, uint Generation)
        {
            BinaryPrimitives.WriteInt32LittleEndian(Destination, Id);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(4), Generation);
        }

        internal static void EncodeRedeem(Span<byte> Destination, ulong Ticket, SharedEventKey Key)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(Destination, Ticket);
            EncodeRecord(Destination.Slice(8), Key.RecordId, Key.RecordGeneration);
        }

        internal static void EncodeMember(Span<byte> Destination, in MemberIncarnation Member)
        {
            BinaryPrimitives.WriteInt32LittleEndian(Destination, Member.Slot);
            Destination.Slice(4, 4).Clear();
            BinaryPrimitives.WriteUInt64LittleEndian(Destination.Slice(8), Member.Holder);
            BinaryPrimitives.WriteUInt64LittleEndian(Destination.Slice(16), Member.Epoch);
        }

        internal static void EncodeMutexState(Span<byte> Destination, uint OwnerThread, ulong OwnerSequence, int Recursion, bool Abandoned)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(Destination, OwnerThread);
            BinaryPrimitives.WriteInt32LittleEndian(Destination.Slice(4), Recursion);
            Destination.Slice(8, 4).Clear();
            Destination[8] = Abandoned ? (byte)1 : (byte)0;
            BinaryPrimitives.WriteUInt64LittleEndian(Destination.Slice(12), OwnerSequence);
        }

        // An owned mutex names its thread and is not abandoned. An unowned one names no thread.
        private static bool TryReadMutexState(ReadOnlySpan<byte> Source, out uint OwnerThread, out ulong OwnerSequence, out int Recursion, out bool Abandoned)
        {
            OwnerThread = 0;
            OwnerSequence = 0;
            Recursion = 0;
            Abandoned = false;
            if (Source.Length < MutexStateBytes)
                return false;

            OwnerThread = BinaryPrimitives.ReadUInt32LittleEndian(Source);
            Recursion = BinaryPrimitives.ReadInt32LittleEndian(Source.Slice(4));
            Abandoned = Source[8] != 0;
            OwnerSequence = BinaryPrimitives.ReadUInt64LittleEndian(Source.Slice(12));
            return Recursion > 0 ? OwnerThread != 0 && !Abandoned : Recursion == 0 && OwnerThread == 0 && OwnerSequence == 0;
        }

        private static bool TryReadMember(ReadOnlySpan<byte> Source, out MemberIncarnation Member)
        {
            Member = default;
            if (Source.Length < MemberBytes)
                return false;

            Member = new MemberIncarnation(BinaryPrimitives.ReadInt32LittleEndian(Source), BinaryPrimitives.ReadUInt64LittleEndian(Source.Slice(8)),
                BinaryPrimitives.ReadUInt64LittleEndian(Source.Slice(16)));
            return (uint)Member.Slot < GuestSession.SlotCount;
        }

        private static bool TryReadCount(ReadOnlySpan<byte> Body, int EntryBytes, out int Count)
        {
            Count = Body.Length < LaunchHeaderBytes ? 0 : BinaryPrimitives.ReadInt32LittleEndian(Body);
            return Count > 0 && Count <= MaxLaunchObjects && Count <= (Body.Length - LaunchHeaderBytes) / EntryBytes;
        }

        internal const int PacketBytes = 8;

        internal const int ObjectsHeaderBytes = 24;
        internal const int ElementBytes = 32;
        internal const int MaxWaitObjects = 64;

        internal static int ObjectsSize(int Count) => ObjectsHeaderBytes + Count * ElementBytes;

        // An element is its type, then the id and generation of a record, or the cell and incarnation of a process.
        internal static int EncodeObjects(Span<byte> Destination, bool All, ulong Sequence, long Deadline, ReadOnlySpan<SharedElement> Objects)
        {
            int Needed = ObjectsSize(Objects.Length);
            if (Destination.Length < Needed)
                return -1;

            Destination[0] = All ? (byte)1 : (byte)0;
            Destination.Slice(1, 3).Clear();
            BinaryPrimitives.WriteInt32LittleEndian(Destination.Slice(4), Objects.Length);
            BinaryPrimitives.WriteUInt64LittleEndian(Destination.Slice(8), Sequence);
            BinaryPrimitives.WriteInt64LittleEndian(Destination.Slice(16), Deadline);
            for (int Index = 0; Index < Objects.Length; Index++)
            {
                Span<byte> Element = Destination.Slice(ObjectsHeaderBytes + Index * ElementBytes, ElementBytes);
                SharedElement Each = Objects[Index];
                bool IsProcess = Each.Kind == SharedObjectKind.Process;
                Element.Clear();
                Element[0] = (byte)Each.Kind;
                BinaryPrimitives.WriteInt32LittleEndian(Element.Slice(4), IsProcess ? Each.Cell : Each.Id);
                BinaryPrimitives.WriteUInt32LittleEndian(Element.Slice(8), IsProcess ? (uint)Each.Member.Slot : Each.Generation);
                BinaryPrimitives.WriteUInt64LittleEndian(Element.Slice(16), Each.Member.Holder);
                BinaryPrimitives.WriteUInt64LittleEndian(Element.Slice(24), Each.Member.Epoch);
            }

            return Needed;
        }

        internal static void EncodeResult(Span<byte> Destination, in SharedResult Result)
        {
            BinaryPrimitives.WriteUInt64LittleEndian(Destination, Result.ResultSequence);
            BinaryPrimitives.WriteUInt64LittleEndian(Destination.Slice(8), Result.WaitSequence);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(16), (uint)Result.Status);
        }

        internal static void DecodeResult(ReadOnlySpan<byte> Source, out SharedResult Result)
            => Result = new SharedResult(BinaryPrimitives.ReadUInt64LittleEndian(Source), BinaryPrimitives.ReadUInt64LittleEndian(Source.Slice(8)),
                (NTSTATUS)BinaryPrimitives.ReadUInt32LittleEndian(Source.Slice(16)));

        internal const int ResultSize = ResultBytes;

        private static bool TryReadName(ReadOnlySpan<byte> Body, out SharedObjectKind Kind, out SharedDisposition Disposition, out bool IgnoreCase,
            out SharedCreation Creation, out string Name, out string? Shadow)
        {
            Kind = SharedObjectKind.None;
            Disposition = SharedDisposition.Open;
            IgnoreCase = false;
            Creation = default;
            Name = string.Empty;
            Shadow = null;
            if (Body.Length < CreateHeaderBytes)
                return false;

            int Bytes = BinaryPrimitives.ReadInt32LittleEndian(Body.Slice(4));
            int ShadowBytes = BinaryPrimitives.ReadInt32LittleEndian(Body.Slice(8));
            int StateBytes = BinaryPrimitives.ReadInt32LittleEndian(Body.Slice(CreateStateOffset));
            if (Bytes <= 0 || (Bytes & 1) != 0 || Bytes > Body.Length - CreateHeaderBytes)
                return false;
            if (ShadowBytes < 0 || (ShadowBytes & 1) != 0 || ShadowBytes > Body.Length - CreateHeaderBytes - Bytes)
                return false;
            if (StateBytes != Body.Length - CreateHeaderBytes - Bytes - ShadowBytes)
                return false;

            Kind = (SharedObjectKind)Body[0];
            Disposition = (SharedDisposition)Body[1];
            IgnoreCase = (Body[2] & CreateIgnoreCase) != 0;
            SharedSection Section = default;
            int Count = 0;
            int Maximum = 0;
            SharedLink Link = default;
            ReadOnlySpan<byte> State = Body.Slice(Body.Length - StateBytes);
            if (Kind == SharedObjectKind.Semaphore && StateBytes == SemaphoreStateBytes)
            {
                Count = BinaryPrimitives.ReadInt32LittleEndian(State);
                Maximum = BinaryPrimitives.ReadInt32LittleEndian(State.Slice(4));
            }
            else if (Kind == SharedObjectKind.SymbolicLink && StateBytes != 0)
            {
                if (!TryDecodeLink(State, out Link))
                    return false;
            }
            else if (StateBytes != 0 && (Kind != SharedObjectKind.Section || !TryDecodeSection(State, out Section)))
            {
                return false;
            }

            Creation = new SharedCreation((Body[2] & CreateInitialOwner) != 0, (Body[2] & CreateManualReset) != 0, (Body[2] & CreateSignaled) != 0, Section,
                Count, Maximum, Link, (Body[2] & CreateParentUnknown) != 0);
            Name = Encoding.Unicode.GetString(Body.Slice(CreateHeaderBytes, Bytes));
            if (ShadowBytes != 0)
                Shadow = Encoding.Unicode.GetString(Body.Slice(CreateHeaderBytes + Bytes, ShadowBytes));
            return Kind is SharedObjectKind.Mutex or SharedObjectKind.Event or SharedObjectKind.Section or SharedObjectKind.Semaphore
                    or SharedObjectKind.Directory or SharedObjectKind.SymbolicLink
                && Disposition <= SharedDisposition.Open;
        }

        internal static bool TryReadObjects(ReadOnlySpan<byte> Body, out bool All, out ulong Sequence, out long Deadline, out SharedElement[] Objects)
        {
            All = false;
            Sequence = 0;
            Deadline = 0;
            Objects = Array.Empty<SharedElement>();
            if (Body.Length < ObjectsHeaderBytes)
                return false;

            int Count = BinaryPrimitives.ReadInt32LittleEndian(Body.Slice(4));
            if (Count <= 0 || Count > MaxWaitObjects || Body.Length != ObjectsSize(Count))
                return false;

            SharedElement[] Read = new SharedElement[Count];
            for (int Index = 0; Index < Count; Index++)
            {
                ReadOnlySpan<byte> Element = Body.Slice(ObjectsHeaderBytes + Index * ElementBytes, ElementBytes);
                SharedObjectKind Kind = (SharedObjectKind)Element[0];
                int First = BinaryPrimitives.ReadInt32LittleEndian(Element.Slice(4));
                uint Second = BinaryPrimitives.ReadUInt32LittleEndian(Element.Slice(8));
                switch (Kind)
                {
                    case SharedObjectKind.Mutex:
                    case SharedObjectKind.Event:
                    case SharedObjectKind.Semaphore:
                        Read[Index] = new SharedElement(Kind, First, Second);
                        break;

                    case SharedObjectKind.Process:
                        if (Second >= GuestSession.SlotCount)
                            return false;

                        Read[Index] = SharedElement.Process(new MemberIncarnation((int)Second, BinaryPrimitives.ReadUInt64LittleEndian(Element.Slice(16)),
                            BinaryPrimitives.ReadUInt64LittleEndian(Element.Slice(24))), First);
                        break;

                    default:
                        return false;
                }
            }

            All = Body[0] != 0;
            Sequence = BinaryPrimitives.ReadUInt64LittleEndian(Body.Slice(8));
            Deadline = BinaryPrimitives.ReadInt64LittleEndian(Body.Slice(16));
            Objects = Read;
            return true;
        }

        // The home is the only writer of these words. A home that hands over publishes what its own sweep decided.
        private static void PublishResult(SharedObjectTable Table, MemberIncarnation Member)
        {
            if (PublishWord(Table, Member))
                SessionPump.Ring(Member.Slot);
        }

        // A new member's word starts at the number before its first result, whatever an earlier member of the slot left
        // there, so its first result moves the word.
        private static bool PublishWord(SharedObjectTable Table, MemberIncarnation Member)
        {
            SessionMapping? Mapping = Open();
            if (Mapping == null || (uint)Member.Slot >= GuestSession.SlotCount || !Table.TryGetResultWord(Member, out ulong Word))
                return false;

            Mapping.WriteUInt64(ResultWordsOffset + Member.Slot * 8, Word);
            return true;
        }

        private static SessionMapping? Open()
        {
            if (Volatile.Read(ref _mapping) is SessionMapping Opened)
                return Opened;

            lock (Sync)
            {
                if (_mapping != null || _unavailable)
                    return _mapping;

                try
                {
                    System.IO.Directory.CreateDirectory(GuestSession.Directory);
                }
                catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
                {
                    Utils.LogError($"[SharedObjectHome] Unavailable: {Error.Message}");
                    _unavailable = true;
                    return null;
                }

                Volatile.Write(ref _mapping, SessionMapping.OpenFile(Path.Combine(GuestSession.Directory, FileName), FileMode.OpenOrCreate, HeaderSize));
                _unavailable = _mapping == null;
                return _mapping;
            }
        }
    }
}
