namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum SharedObjectKind : byte
    {
        None,
        Mutex,
    }

    internal enum SharedDisposition : byte
    {
        Create,
        OpenIf,
        Open,
    }

    internal enum SharedCancel : byte
    {
        Cancelled,
        Decided,
        Unknown,
    }

    // ProcessId and ThreadId are guest ids, which the owner query reports.
    internal readonly record struct SharedOwner(MemberIncarnation Member, uint ProcessId, uint ThreadId);

    internal readonly record struct SharedResult(ulong ResultSequence, ulong WaitSequence, NTSTATUS Status);

    internal readonly record struct SharedMutexState(int CurrentCount, bool OwnedByCaller, bool Abandoned, uint OwnerProcessId, uint OwnerThreadId);

    /// <summary>
    /// The named objects the home serves for the whole session. The home calls it under its own locks only.
    /// </summary>
    internal sealed class SharedObjectTable
    {
        private sealed class Record
        {
            internal int Id;
            internal uint Generation;
            internal SharedObjectKind Kind;
            internal string Name;
            internal bool Indexed;
            internal readonly HashSet<MemberIncarnation> Holders = new();
            internal int Reservations;
            internal SharedOwner Owner;
            internal int Recursion;
            internal bool Abandoned;
            internal readonly List<QueuedWait> Waits = new();
        }

        private sealed class QueuedWait
        {
            internal SharedOwner Owner;

            // The creation sequence of the waiting thread. Zero for a loaded wait, which matches its thread by ID alone.
            internal ulong ThreadSequence;
            internal ulong Sequence;
            internal Record[] Records;
            internal bool All;
            internal long Deadline;
        }

        private sealed class MemberState
        {
            internal readonly List<SharedResult> Results = new();
            internal readonly Dictionary<ulong, QueuedWait> Pending = new();
            internal ulong LastResult;
        }

        private readonly List<Record?> Records = new();
        private readonly Stack<int> FreeIds = new();
        private readonly Dictionary<string, List<Record>> Names = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<ulong, (MemberIncarnation Member, Record Record)> Reserved = new();
        private readonly Dictionary<MemberIncarnation, MemberState> Members = new();
        private readonly Func<long> Clock;
        private readonly int WaitBound;
        internal readonly ulong Epoch;
        private readonly uint GenerationBase;
        private readonly ulong ResultBase;
        private ulong NextReservation;

        // Called for every member that gets a new result.
        internal Action<MemberIncarnation>? ResultAdded;

        // A table started after its home was lost numbers records and results past those of earlier homes.
        internal SharedObjectTable(Func<long> Clock, int WaitBound, ulong Epoch = 0)
        {
            this.Clock = Clock;
            this.WaitBound = WaitBound;
            this.Epoch = Epoch;
            GenerationBase = (uint)(Epoch << 20);
            ResultBase = Epoch << 40;
            NextReservation = ResultBase;
        }

        private const int SaveVersion = 1;
        private const int MaxSavedNameChars = 0x8000;

        // The whole table, for the member that takes the role next.
        internal void Save(BinaryWriter Writer)
        {
            Writer.Write(SaveVersion);
            Writer.Write(Epoch);
            Writer.Write(NextReservation);

            Writer.Write(Records.Count);
            foreach (Record? Each in Records)
            {
                Writer.Write(Each != null);
                if (Each == null)
                    continue;

                Writer.Write(Each.Generation);
                Writer.Write((byte)Each.Kind);
                Writer.Write(Each.Name);
                Writer.Write(Each.Indexed);
                Writer.Write(Each.Reservations);
                WriteOwner(Writer, Each.Owner);
                Writer.Write(Each.Recursion);
                Writer.Write(Each.Abandoned);
                Writer.Write(Each.Holders.Count);
                foreach (MemberIncarnation Holder in Each.Holders)
                    WriteMember(Writer, Holder);
            }

            int[] Free = FreeIds.ToArray();
            Writer.Write(Free.Length);
            for (int Index = Free.Length - 1; Index >= 0; Index--)
                Writer.Write(Free[Index]);

            Writer.Write(Generations.Count);
            foreach (KeyValuePair<int, uint> Entry in Generations)
            {
                Writer.Write(Entry.Key);
                Writer.Write(Entry.Value);
            }

            Writer.Write(Reserved.Count);
            foreach (KeyValuePair<ulong, (MemberIncarnation Member, Record Record)> Entry in Reserved)
            {
                Writer.Write(Entry.Key);
                WriteMember(Writer, Entry.Value.Member);
                Writer.Write(Entry.Value.Record.Id);
            }

            Writer.Write(Members.Count);
            foreach (KeyValuePair<MemberIncarnation, MemberState> Entry in Members)
            {
                WriteMember(Writer, Entry.Key);
                Writer.Write(Entry.Value.LastResult);
                Writer.Write(Entry.Value.Results.Count);
                foreach (SharedResult Result in Entry.Value.Results)
                {
                    Writer.Write(Result.ResultSequence);
                    Writer.Write(Result.WaitSequence);
                    Writer.Write((uint)Result.Status);
                }

                Writer.Write(Entry.Value.Pending.Count);
                foreach (QueuedWait Queued in Entry.Value.Pending.Values)
                {
                    Writer.Write(Queued.Sequence);
                    WriteOwner(Writer, Queued.Owner);
                    Writer.Write(Queued.All);
                    Writer.Write(Queued.Deadline);
                    Writer.Write(Queued.Records.Length);
                    foreach (Record Each in Queued.Records)
                        Writer.Write(Each.Id);
                }
            }

            // The queue order of each record, which decides who is granted first.
            foreach (Record? Each in Records)
            {
                if (Each == null)
                    continue;

                Writer.Write(Each.Waits.Count);
                foreach (QueuedWait Queued in Each.Waits)
                {
                    WriteMember(Writer, Queued.Owner.Member);
                    Writer.Write(Queued.Sequence);
                }
            }
        }

        /// <summary>
        /// Reads a table that <see cref="Save"/> wrote. Null when the data is damaged, which the caller treats as a lost home.
        /// </summary>
        internal static SharedObjectTable? Load(BinaryReader Reader, Func<long> Clock, int WaitBound)
        {
            try
            {
                return TryLoad(Reader, Clock, WaitBound);
            }
            catch (Exception Error) when (Error is EndOfStreamException || Error is IOException || Error is FormatException || Error is ArgumentException)
            {
                return null;
            }
        }

        private static SharedObjectTable? TryLoad(BinaryReader Reader, Func<long> Clock, int WaitBound)
        {
            if (Reader.ReadInt32() != SaveVersion)
                return null;

            SharedObjectTable Table = new SharedObjectTable(Clock, WaitBound, Reader.ReadUInt64());

            Table.NextReservation = Reader.ReadUInt64();
            long Remaining = Reader.BaseStream.Length - Reader.BaseStream.Position;

            int RecordCount = Reader.ReadInt32();
            if (RecordCount < 0 || RecordCount > Remaining)
                return null;

            for (int Id = 0; Id < RecordCount; Id++)
            {
                if (!Reader.ReadBoolean())
                {
                    Table.Records.Add(null);
                    continue;
                }

                Record Each = new Record { Id = Id, Generation = Reader.ReadUInt32(), Kind = (SharedObjectKind)Reader.ReadByte() };
                Each.Name = Reader.ReadString();
                if (Each.Kind != SharedObjectKind.Mutex || Each.Name.Length > MaxSavedNameChars)
                    return null;

                Each.Indexed = Reader.ReadBoolean();
                Each.Reservations = Reader.ReadInt32();
                Each.Owner = ReadOwner(Reader);
                Each.Recursion = Reader.ReadInt32();
                Each.Abandoned = Reader.ReadBoolean();
                int Holders = Reader.ReadInt32();
                if (Each.Reservations < 0 || Each.Recursion < 0 || Holders < 0 || Holders > Remaining)
                    return null;

                for (int Index = 0; Index < Holders; Index++)
                    Each.Holders.Add(ReadMember(Reader));

                Table.Records.Add(Each);
                if (Each.Indexed)
                {
                    if (!Table.Names.TryGetValue(Each.Name, out List<Record>? Spellings))
                    {
                        Spellings = new List<Record>(1);
                        Table.Names[Each.Name] = Spellings;
                    }

                    Spellings.Add(Each);
                }
            }

            int FreeCount = Reader.ReadInt32();
            if (FreeCount < 0 || FreeCount > RecordCount)
                return null;

            HashSet<int> FreeSeen = new HashSet<int>();
            for (int Index = 0; Index < FreeCount; Index++)
            {
                int Id = Reader.ReadInt32();
                if ((uint)Id >= (uint)RecordCount || Table.Records[Id] != null || !FreeSeen.Add(Id))
                    return null;
                Table.FreeIds.Push(Id);
            }

            int GenerationCount = Reader.ReadInt32();
            if (GenerationCount < 0 || GenerationCount > RecordCount)
                return null;

            for (int Index = 0; Index < GenerationCount; Index++)
                Table.Generations[Reader.ReadInt32()] = Reader.ReadUInt32();

            int ReservedCount = Reader.ReadInt32();
            if (ReservedCount < 0 || ReservedCount > Remaining)
                return null;

            for (int Index = 0; Index < ReservedCount; Index++)
            {
                ulong Key = Reader.ReadUInt64();
                MemberIncarnation Member = ReadMember(Reader);
                Record? Each = Table.LiveRecord(Reader.ReadInt32());
                if (Each == null)
                    return null;
                Table.Reserved[Key] = (Member, Each);
            }

            int MemberCount = Reader.ReadInt32();
            if (MemberCount < 0 || MemberCount > Remaining)
                return null;

            Dictionary<(MemberIncarnation, ulong), QueuedWait> Queued = new();
            for (int Index = 0; Index < MemberCount; Index++)
            {
                MemberIncarnation Member = ReadMember(Reader);
                MemberState State = new MemberState { LastResult = Reader.ReadUInt64() };
                int Results = Reader.ReadInt32();
                if (Results < 0 || Results > Remaining)
                    return null;

                for (int Each = 0; Each < Results; Each++)
                    State.Results.Add(new SharedResult(Reader.ReadUInt64(), Reader.ReadUInt64(), (NTSTATUS)Reader.ReadUInt32()));

                int Pending = Reader.ReadInt32();
                if (Pending < 0 || Pending > Remaining)
                    return null;

                for (int Each = 0; Each < Pending; Each++)
                {
                    QueuedWait Wait = new QueuedWait { Sequence = Reader.ReadUInt64(), Owner = ReadOwner(Reader), All = Reader.ReadBoolean(), Deadline = Reader.ReadInt64() };
                    int Objects = Reader.ReadInt32();
                    if (Objects <= 0 || Objects > 64 || Wait.Owner.Member != Member)
                        return null;

                    Wait.Records = new Record[Objects];
                    for (int Object = 0; Object < Objects; Object++)
                    {
                        Record? Found = Table.LiveRecord(Reader.ReadInt32());
                        if (Found == null)
                            return null;
                        Wait.Records[Object] = Found;
                    }

                    State.Pending[Wait.Sequence] = Wait;
                    Queued[(Member, Wait.Sequence)] = Wait;
                }

                Table.Members[Member] = State;
            }

            foreach (Record? Each in Table.Records)
            {
                if (Each == null)
                    continue;

                int Waits = Reader.ReadInt32();
                if (Waits < 0 || Waits > Queued.Count)
                    return null;

                for (int Index = 0; Index < Waits; Index++)
                {
                    if (!Queued.TryGetValue((ReadMember(Reader), Reader.ReadUInt64()), out QueuedWait? Wait) || Each.Waits.Contains(Wait)
                        || Array.IndexOf(Wait.Records, Each) < 0)
                        return null;
                    Each.Waits.Add(Wait);
                }
            }

            // Every pending wait sits in the queue of each record it names, or no grant would ever reach it.
            foreach (QueuedWait Wait in Queued.Values)
            {
                foreach (Record Each in Wait.Records)
                {
                    if (!Each.Waits.Contains(Wait))
                        return null;
                }
            }

            return Table;
        }

        private Record? LiveRecord(int Id) => (uint)Id < (uint)Records.Count ? Records[Id] : null;

        private static void WriteMember(BinaryWriter Writer, in MemberIncarnation Member)
        {
            Writer.Write(Member.Slot);
            Writer.Write(Member.Holder);
            Writer.Write(Member.Epoch);
        }

        private static MemberIncarnation ReadMember(BinaryReader Reader) => new MemberIncarnation(Reader.ReadInt32(), Reader.ReadUInt64(), Reader.ReadUInt64());

        private static void WriteOwner(BinaryWriter Writer, in SharedOwner Owner)
        {
            WriteMember(Writer, Owner.Member);
            Writer.Write(Owner.ProcessId);
            Writer.Write(Owner.ThreadId);
        }

        private static SharedOwner ReadOwner(BinaryReader Reader) => new SharedOwner(ReadMember(Reader), Reader.ReadUInt32(), Reader.ReadUInt32());

        // Every member the table knows, for the home's check of which ones have ended.
        internal void ListMembers(HashSet<MemberIncarnation> Output)
        {
            foreach (MemberIncarnation Member in Members.Keys)
                Output.Add(Member);

            foreach ((MemberIncarnation Member, Record _) in Reserved.Values)
                Output.Add(Member);

            foreach (Record? Each in Records)
            {
                if (Each == null)
                    continue;

                foreach (MemberIncarnation Holder in Each.Holders)
                    Output.Add(Holder);
                if (Each.Recursion > 0)
                    Output.Add(Each.Owner.Member);
            }
        }

        // NT order: the type first, then the collision.
        internal NTSTATUS CreateOrOpen(in SharedOwner Caller, SharedObjectKind Kind, string Name, bool IgnoreCase, SharedDisposition Disposition,
            bool InitialOwner, out int Id, out uint Generation, out ulong Reservation)
        {
            Id = 0;
            Generation = 0;
            Reservation = 0;

            NTSTATUS Status = NTSTATUS.STATUS_SUCCESS;
            Record? Found = Find(Name, IgnoreCase);
            if (Found != null)
            {
                if (Found.Kind != Kind)
                    return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
                if (Disposition == SharedDisposition.Create)
                    return NTSTATUS.STATUS_OBJECT_NAME_COLLISION;
                if (Disposition == SharedDisposition.OpenIf)
                    Status = NTSTATUS.STATUS_OBJECT_NAME_EXISTS;
            }
            else
            {
                if (Disposition == SharedDisposition.Open)
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                Found = Allocate(Kind, Name);
                if (InitialOwner)
                {
                    Found.Owner = Caller;
                    Found.Recursion = 1;
                }
            }

            Reservation = ++NextReservation;
            Reserved[Reservation] = (Caller.Member, Found);
            Found.Reservations++;
            Id = Found.Id;
            Generation = Found.Generation;
            return Status;
        }

        internal SharedObjectKind LookupKind(string Name, bool IgnoreCase) => Find(Name, IgnoreCase)?.Kind ?? SharedObjectKind.None;

        // The open is installed. A member that already holds the record keeps one hold.
        internal void Commit(in MemberIncarnation Member, ulong Reservation)
        {
            if (!Reserved.TryGetValue(Reservation, out (MemberIncarnation Member, Record Record) Entry) || Entry.Member != Member)
                return;

            Reserved.Remove(Reservation);
            Entry.Record.Reservations--;
            Entry.Record.Holders.Add(Member);
        }

        internal void Unreserve(in MemberIncarnation Member, ulong Reservation)
        {
            if (!Reserved.TryGetValue(Reservation, out (MemberIncarnation Member, Record Record) Entry) || Entry.Member != Member)
                return;

            Reserved.Remove(Reservation);
            Entry.Record.Reservations--;
            Settle(Entry.Record);
        }

        internal NTSTATUS Close(in MemberIncarnation Member, int Id, uint Generation)
        {
            Record? Found = Get(Id, Generation);
            if (Found == null || !Found.Holders.Remove(Member))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            Settle(Found);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS Release(in SharedOwner Caller, int Id, uint Generation, out int PreviousCount)
        {
            PreviousCount = 0;
            Record? Found = Get(Id, Generation);
            if (Found == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Found.Recursion <= 0 || !IsOwner(Found, Caller))
                return NTSTATUS.STATUS_MUTANT_NOT_OWNED;

            PreviousCount = SignalState(Found);
            if (--Found.Recursion == 0)
            {
                Found.Owner = default;
                Found.Abandoned = false;
                Dispatch(Found);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS Query(in SharedOwner Caller, int Id, uint Generation, out SharedMutexState State)
        {
            State = default;
            Record? Found = Get(Id, Generation);
            if (Found == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            bool Owned = Found.Recursion > 0;
            State = new SharedMutexState(SignalState(Found), Owned && IsOwner(Found, Caller), Found.Abandoned,
                Owned ? Found.Owner.ProcessId : 0, Owned ? Found.Owner.ThreadId : 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A zero-timeout wait. STATUS_TIMEOUT when nothing can be taken now.
        internal NTSTATUS TryWait(in SharedOwner Caller, ReadOnlySpan<(int Id, uint Generation)> Objects, bool All)
        {
            if (!TryResolve(Objects, out Record[] Found))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            return TryTake(Caller, Found, All, out NTSTATUS Status) ? Status : NTSTATUS.STATUS_TIMEOUT;
        }

        /// <summary>
        /// Takes now, or queues the wait until a release, the deadline or a cancel decides it.
        /// </summary>
        /// <returns>STATUS_PENDING when queued. Otherwise the wait's own result.</returns>
        internal NTSTATUS Wait(in SharedOwner Caller, ulong ThreadSequence, ulong Sequence, ReadOnlySpan<(int Id, uint Generation)> Objects, bool All, long Deadline)
        {
            if (!TryResolve(Objects, out Record[] Found))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            // The first look stands for the entry check, so a request that arrives late can take a mutex freed after its deadline.
            if (TryTake(Caller, Found, All, out NTSTATUS Status))
                return Status;

            if (Clock() >= Deadline)
                return NTSTATUS.STATUS_TIMEOUT;

            MemberState Member = StateOf(Caller.Member);
            if (Member.Pending.Count + Member.Results.Count >= WaitBound)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            QueuedWait Queued = new QueuedWait
            {
                Owner = Caller, ThreadSequence = ThreadSequence, Sequence = Sequence, Records = Found, All = All, Deadline = Deadline,
            };
            Member.Pending[Sequence] = Queued;
            foreach (Record Each in Found)
            {
                if (!Each.Waits.Contains(Queued))
                    Each.Waits.Add(Queued);
            }

            return NTSTATUS.STATUS_PENDING;
        }

        /// <returns>
        /// Cancelled when the wait was pending. Decided when a result came first, which is <paramref name="Won"/> and stays to be
        /// collected. Unknown when the table has no such wait of that thread and no result for it, so nothing was cancelled.
        /// </returns>
        internal SharedCancel Cancel(in SharedOwner Caller, ulong ThreadSequence, ulong Sequence, out SharedResult Won)
        {
            Won = default;
            if (!Members.TryGetValue(Caller.Member, out MemberState? State))
                return SharedCancel.Unknown;

            if (State.Pending.TryGetValue(Sequence, out QueuedWait? Queued))
            {
                if (!IsThread(Queued, Caller.ThreadId, ThreadSequence))
                    return SharedCancel.Unknown;

                State.Pending.Remove(Sequence);
                Unlink(Queued);
                return SharedCancel.Cancelled;
            }

            foreach (SharedResult Result in State.Results)
            {
                if (Result.WaitSequence == Sequence)
                {
                    Won = Result;
                    return SharedCancel.Decided;
                }
            }

            return SharedCancel.Unknown;
        }

        // Ends every pending wait whose deadline passed, and returns the next deadline.
        internal long Expire()
        {
            long Now = Clock();
            long Next = long.MaxValue;
            foreach (MemberState Member in Members.Values)
            {
                foreach (QueuedWait Queued in Member.Pending.Values.ToArray())
                {
                    if (Queued.Deadline <= Now)
                        Finish(Queued, NTSTATUS.STATUS_TIMEOUT);
                    else if (Queued.Deadline < Next)
                        Next = Queued.Deadline;
                }
            }

            return Next;
        }

        // The thread ended. The waits that this exact thread registered go, and what its thread ID owns is abandoned.
        internal void ThreadEnd(in MemberIncarnation Member, uint ThreadId, ulong ThreadSequence)
        {
            MemberState State = StateOf(Member);
            foreach (QueuedWait Queued in State.Pending.Values.ToArray())
            {
                if (IsThread(Queued, ThreadId, ThreadSequence))
                {
                    State.Pending.Remove(Queued.Sequence);
                    Unlink(Queued);
                }
            }

            foreach (Record? Each in Records.ToArray())
            {
                if (Each != null && Each.Recursion > 0 && Each.Owner.Member == Member && Each.Owner.ThreadId == ThreadId)
                    Abandon(Each);
            }
        }

        /// <summary>
        /// Drops the results up to <paramref name="Applied"/>, and copies the next ones, at most <paramref name="MaxResults"/>.
        /// </summary>
        internal void Collect(in MemberIncarnation Member, ulong Applied, int MaxResults, List<SharedResult> Output)
        {
            MemberState State = StateOf(Member);
            State.Results.RemoveAll(Result => Result.ResultSequence <= Applied);
            for (int Index = 0; Index < State.Results.Count && Output.Count < MaxResults; Index++)
                Output.Add(State.Results[Index]);
        }

        internal ulong LastResult(in MemberIncarnation Member) => Members.TryGetValue(Member, out MemberState? State) ? State.LastResult : 0;

        // The member ended. Its holds, reservations, waits and results go, and what it owns is abandoned.
        internal void Sweep(in MemberIncarnation Member)
        {
            if (Members.Remove(Member, out MemberState? State))
            {
                foreach (QueuedWait Queued in State.Pending.Values)
                    Unlink(Queued);
            }

            foreach (KeyValuePair<ulong, (MemberIncarnation Member, Record Record)> Entry in Reserved.ToArray())
            {
                if (Entry.Value.Member == Member)
                {
                    Reserved.Remove(Entry.Key);
                    Entry.Value.Record.Reservations--;
                }
            }

            foreach (Record? Each in Records.ToArray())
            {
                if (Each == null)
                    continue;

                Each.Holders.Remove(Member);
                if (Each.Recursion > 0 && Each.Owner.Member == Member)
                    Abandon(Each);
                else
                    Settle(Each);
            }
        }

        internal int Count => Records.Count - FreeIds.Count;

        internal bool IsEmpty => Count == 0 && Members.Count == 0 && Reserved.Count == 0;

        private void Abandon(Record Found)
        {
            Found.Owner = default;
            Found.Recursion = 0;
            Found.Abandoned = true;
            Dispatch(Found);
            Settle(Found);
        }

        // Decides the waits of a record whose state changed, oldest first.
        private void Dispatch(Record Found)
        {
            long Now = Clock();
            foreach (QueuedWait Queued in Found.Waits.ToArray())
            {
                if (Queued.Deadline <= Now)
                    Finish(Queued, NTSTATUS.STATUS_TIMEOUT);
                else if (TryTake(Queued.Owner, Queued.Records, Queued.All, out NTSTATUS Status))
                    Finish(Queued, Status);
            }
        }

        private void Finish(QueuedWait Queued, NTSTATUS Status)
        {
            MemberState Member = StateOf(Queued.Owner.Member);
            Member.Pending.Remove(Queued.Sequence);
            Unlink(Queued);
            Member.Results.Add(new SharedResult(++Member.LastResult, Queued.Sequence, Status));
            ResultAdded?.Invoke(Queued.Owner.Member);
        }

        private void Unlink(QueuedWait Queued)
        {
            foreach (Record Each in Queued.Records)
            {
                Each.Waits.Remove(Queued);
                Settle(Each);
            }
        }

        private static bool TryTake(in SharedOwner Caller, Record[] Found, bool All, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            for (int Index = 0; Index < Found.Length; Index++)
            {
                if (Found[Index].Recursion == int.MaxValue && IsOwner(Found[Index], Caller))
                {
                    Status = NTSTATUS.STATUS_MUTANT_LIMIT_EXCEEDED;
                    return true;
                }
            }

            if (!All)
            {
                for (int Index = 0; Index < Found.Length; Index++)
                {
                    if (!CanTake(Found[Index], Caller))
                        continue;

                    Status = Take(Found[Index], Caller) ? NTSTATUS.STATUS_ABANDONED_WAIT_0 + (uint)Index : (NTSTATUS)(uint)Index;
                    return true;
                }

                return false;
            }

            foreach (Record Each in Found)
            {
                if (!CanTake(Each, Caller))
                    return false;
            }

            int AbandonedIndex = -1;
            for (int Index = 0; Index < Found.Length; Index++)
            {
                if (Take(Found[Index], Caller) && AbandonedIndex < 0)
                    AbandonedIndex = Index;
            }

            Status = AbandonedIndex >= 0 ? NTSTATUS.STATUS_ABANDONED_WAIT_0 + (uint)AbandonedIndex : NTSTATUS.STATUS_SUCCESS;
            return true;
        }

        private static bool IsThread(QueuedWait Queued, uint ThreadId, ulong ThreadSequence)
            => Queued.Owner.ThreadId == ThreadId && (Queued.ThreadSequence == 0 || Queued.ThreadSequence == ThreadSequence);

        private static bool CanTake(Record Found, in SharedOwner Caller) => Found.Recursion == 0 || IsOwner(Found, Caller);

        // Abandonment is reported once, to the first owner after it.
        private static bool Take(Record Found, in SharedOwner Caller)
        {
            bool WasAbandoned = Found.Abandoned;
            if (Found.Recursion == 0)
            {
                Found.Owner = Caller;
                Found.Abandoned = false;
            }

            Found.Recursion++;
            return WasAbandoned;
        }

        private static bool IsOwner(Record Found, in SharedOwner Caller)
            => Found.Owner.Member == Caller.Member && Found.Owner.ThreadId == Caller.ThreadId;

        private static int SignalState(Record Found) => Found.Recursion == 0 ? 1 : 1 - Found.Recursion;

        private bool TryResolve(ReadOnlySpan<(int Id, uint Generation)> Objects, out Record[] Found)
        {
            Found = new Record[Objects.Length];
            for (int Index = 0; Index < Objects.Length; Index++)
            {
                Record? Each = Get(Objects[Index].Id, Objects[Index].Generation);
                if (Each == null)
                    return false;

                Found[Index] = Each;
            }

            return true;
        }

        private Record? Find(string Name, bool IgnoreCase)
        {
            if (!Names.TryGetValue(Name, out List<Record>? Spellings))
                return null;

            foreach (Record Each in Spellings)
            {
                if (IgnoreCase || string.Equals(Each.Name, Name, StringComparison.Ordinal))
                    return Each;
            }

            return null;
        }

        private Record? Get(int Id, uint Generation)
            => (uint)Id < (uint)Records.Count && Records[Id] is Record Found && Found.Generation == Generation ? Found : null;

        private MemberState StateOf(in MemberIncarnation Member)
        {
            if (!Members.TryGetValue(Member, out MemberState? State))
            {
                State = new MemberState { LastResult = ResultBase };
                Members[Member] = State;
            }

            return State;
        }

        private Record Allocate(SharedObjectKind Kind, string Name)
        {
            Record Created = new Record { Kind = Kind, Name = Name, Indexed = true };
            if (FreeIds.Count > 0)
            {
                Created.Id = FreeIds.Pop();
                Records[Created.Id] = Created;
            }
            else
            {
                Created.Id = Records.Count;
                Records.Add(Created);
            }

            Created.Generation = Generations.TryGetValue(Created.Id, out uint Last) ? Last + 1 : GenerationBase + 1;

            if (!Names.TryGetValue(Name, out List<Record>? Spellings))
            {
                Spellings = new List<Record>(1);
                Names[Name] = Spellings;
            }

            Spellings.Add(Created);
            return Created;
        }

        // The last generation of each freed id, so a stale reference never matches the next record there.
        private readonly Dictionary<int, uint> Generations = new();

        // NT: the name goes with the last handle, and the object with its last reference.
        private void Settle(Record Found)
        {
            if (Found.Holders.Count > 0 || Found.Reservations > 0)
                return;

            if (Found.Indexed && Names.TryGetValue(Found.Name, out List<Record>? Spellings))
            {
                Spellings.Remove(Found);
                if (Spellings.Count == 0)
                    Names.Remove(Found.Name);
            }

            Found.Indexed = false;
            if (Found.Waits.Count > 0 || Records[Found.Id] != Found)
                return;

            Generations[Found.Id] = Found.Generation;
            Records[Found.Id] = null;
            FreeIds.Push(Found.Id);
        }
    }
}
