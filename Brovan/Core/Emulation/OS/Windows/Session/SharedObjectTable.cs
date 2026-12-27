using System.Buffers;
using System.IO.MemoryMappedFiles;
using System.Runtime.Versioning;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum SharedObjectKind : byte
    {
        None,
        Mutex,
        Event,

        // A remote process in a wait registration. No record has this kind.
        Process,
        Section,
        Semaphore,
        Directory,
        SymbolicLink,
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

    // A record is named by its kind, id and generation. A process is named by its incarnation and its exit cell.
    internal readonly record struct SharedElement(SharedObjectKind Kind, int Id, uint Generation, MemberIncarnation Member = default, int Cell = 0)
    {
        internal static SharedElement Process(in MemberIncarnation Member, int Cell) => new SharedElement(SharedObjectKind.Process, 0, 0, Member, Cell);
    }

    internal readonly record struct SharedResult(ulong ResultSequence, ulong WaitSequence, NTSTATUS Status);

    // Who may redeem a ticket: the member that a launch starts, named by the spawn token of the launch, or a member that runs.
    internal readonly record struct TicketRecipient(uint Launch, MemberIncarnation Member)
    {
        internal static TicketRecipient OfLaunch(uint SpawnToken) => new TicketRecipient(SpawnToken, default);

        internal static TicketRecipient OfMember(in MemberIncarnation Member) => new TicketRecipient(0, Member);

        internal bool IsLaunch => Launch != 0;

        // A claim epoch is never zero.
        internal bool IsValid => IsLaunch || (Member.Slot >= 0 && Member.Epoch != 0);

        // A redeemer names the launch that started it, or no launch when the ticket is its own.
        internal bool Admits(in MemberIncarnation Redeemer, uint RedeemerLaunch) => IsLaunch ? RedeemerLaunch == Launch : RedeemerLaunch == 0 && Redeemer == Member;
    }

    internal delegate bool SharedEndReader(ReadOnlySpan<SharedObjectTable.QueuedWait> Waits);

    // What the record of a named section keeps: where every member finds the memory, and what the section object of an
    // opener needs. Descriptor is the self-relative security descriptor the creator's section keeps, or null.
    internal readonly record struct SharedSection(string Location, ulong Size, uint Protection, uint Attributes, byte[]? Descriptor)
    {
        internal const int MaxLocationChars = 1024;

        internal bool IsValid => Location != null && Location.Length is > 0 and <= MaxLocationChars && Size != 0
            && (Descriptor?.Length ?? 0) <= ObjectSecurity.MaxDescriptorBytes;
    }

    // Tail is what the buffer of the target held behind its length (WinSymbolicLink.TargetTail).
    internal readonly record struct SharedLink(string Target, string Tail)
    {
        internal const int MaxChars = 2048;

        internal bool IsValid => Target != null && Tail != null && Target.Length + Tail.Length <= MaxChars;
    }

    // The state a create gives a new record. An open, and a create that finds the name, leave the record as it is.
    // ParentUnknown asks for a directory record of the parent, because the creator knows no directory with its name.
    internal readonly record struct SharedCreation(bool InitialOwner = false, bool ManualReset = false, bool Signaled = false, SharedSection Section = default,
        int Count = 0, int Maximum = 0, SharedLink Link = default, bool ParentUnknown = false);

    internal readonly record struct SharedMutexState(int CurrentCount, bool OwnedByCaller, bool Abandoned, uint OwnerProcessId, uint OwnerThreadId);

    /// <summary>
    /// The shared objects the home serves for the whole session. The home calls it under its own locks only.
    /// </summary>
    internal sealed class SharedObjectTable
    {
        internal sealed class Record
        {
            internal int Id;
            internal uint Generation;
            internal SharedObjectKind Kind;
            internal string Name;
            internal bool Indexed;
            internal readonly HashSet<MemberIncarnation> Holders = new();
            internal Dictionary<MemberIncarnation, int>? Producers;
            internal int Reservations;
            internal SharedOwner Owner;

            // The creation sequence of the owning thread. Zero matches the thread by ID alone.
            internal ulong OwnerSequence;
            internal int Recursion;
            internal bool Abandoned;
            internal bool ManualReset;
            internal bool Signaled;
            internal SharedSection Section;
            internal MemoryMappedFile? SectionMapping;

            // NT: a semaphore is signalled while its count is above zero, and a wait takes one.
            internal int Count;
            internal int Maximum;
            internal SharedLink Link;
            internal readonly List<QueuedWait> Waits = new();

            internal void EndReservation()
            {
                if (--Reservations == 0)
                    ReleaseMapping();
            }

            internal void ReleaseMapping()
            {
                SectionMapping?.Dispose();
                SectionMapping = null;
            }
        }

        internal sealed class QueuedWait
        {
            internal SharedOwner Owner;

            // The creation sequence of the waiting thread. Zero matches the thread by ID alone.
            internal ulong ThreadSequence;
            internal ulong Sequence;
            internal Record[] Records;
            internal bool All;
            internal long Deadline;

            internal SharedElement[] Processes = Array.Empty<SharedElement>();
            internal int FirstProcess;
            internal int FirstEnded;

            // A failed read defers the deadline and any event above an unread process.
            internal bool EndUnread;

            // NT satisfies the wait at the set. A later reset cannot take it back.
            internal int KeptEvent = -1;

            internal bool LookAsked;

            // A wait completion packet of the member. No thread owns it, and it has no deadline.
            internal bool Packet;
        }

        // Keeps its record until its recipient takes the hold, the writer drops it or the deadline passes.
        private sealed class Ticket
        {
            internal MemberIncarnation Writer;
            internal TicketRecipient Recipient;
            internal long Deadline;
            internal Record Record;

            // The handle that carries the ticket reached its recipient, so the ticket no longer ends with its writer.
            internal bool Delivered;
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
        private readonly Dictionary<ulong, Ticket> Tickets = new();
        private readonly Dictionary<MemberIncarnation, MemberState> Members = new();

        private readonly List<QueuedWait> ProcessWaits = new();
        private readonly Func<long> Clock;
        private readonly SharedEndReader EndReader;
        private readonly int WaitBound;
        internal readonly ulong Epoch;
        private readonly uint GenerationBase;
        private readonly ulong ResultBase;
        private ulong NextReservation;

        // Called for every member that gets a new result.
        internal Action<MemberIncarnation>? ResultAdded;

        // Called when the table first keeps state for a member, which is when its results start to count.
        internal Action<MemberIncarnation>? MemberAdded;

        internal Action? WaitFlagged;

        // A table started after its home was lost numbers records and results past those of earlier homes.
        internal SharedObjectTable(Func<long> Clock, SharedEndReader EndReader, int WaitBound, ulong Epoch = 0)
        {
            this.Clock = Clock;
            this.EndReader = EndReader;
            this.WaitBound = WaitBound;
            this.Epoch = Epoch;
            GenerationBase = (uint)(Epoch << 20);
            ResultBase = Epoch << 40;
            NextReservation = ResultBase;
        }

        private const int SaveVersion = 7;
        private const int MaxSavedNameChars = 0x8000;
        private const byte SavedNamePresent = 1;
        private const byte SavedIndexed = 2;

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

                bool Named = Each.Name.Length != 0;
                Writer.Write(Each.Generation);
                Writer.Write((byte)Each.Kind);
                Writer.Write((byte)((Named ? SavedNamePresent : 0) | (Each.Indexed ? SavedIndexed : 0)));
                if (Named)
                    Writer.Write(Each.Name);

                Writer.Write(Each.Reservations);
                switch (Each.Kind)
                {
                    case SharedObjectKind.Mutex:
                        WriteOwner(Writer, Each.Owner);
                        Writer.Write(Each.OwnerSequence);
                        Writer.Write(Each.Recursion);
                        Writer.Write(Each.Abandoned);
                        break;

                    case SharedObjectKind.Section:
                        Writer.Write(Each.Section.Location);
                        Writer.Write(Each.Section.Size);
                        Writer.Write(Each.Section.Protection);
                        Writer.Write(Each.Section.Attributes);
                        Writer.Write(Each.Section.Descriptor?.Length ?? 0);
                        if (Each.Section.Descriptor != null)
                            Writer.Write(Each.Section.Descriptor);
                        break;

                    case SharedObjectKind.Semaphore:
                        Writer.Write(Each.Count);
                        Writer.Write(Each.Maximum);
                        break;

                    case SharedObjectKind.SymbolicLink:
                        Writer.Write(Each.Link.Target);
                        Writer.Write(Each.Link.Tail);
                        break;

                    case SharedObjectKind.Directory:
                        break;

                    default:
                        Writer.Write(Each.ManualReset);
                        Writer.Write(Each.Signaled);
                        Writer.Write(Each.Producers?.Count ?? 0);
                        if (Each.Producers != null)
                        {
                            foreach (var (Producer, Count) in Each.Producers)
                            {
                                WriteMember(Writer, Producer);
                                Writer.Write(Count);
                            }
                        }
                        break;
                }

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

            Writer.Write(Tickets.Count);
            foreach (KeyValuePair<ulong, Ticket> Entry in Tickets)
            {
                Writer.Write(Entry.Key);
                WriteMember(Writer, Entry.Value.Writer);
                Writer.Write(Entry.Value.Recipient.Launch);
                WriteMember(Writer, Entry.Value.Recipient.Member);
                Writer.Write(Entry.Value.Deadline);
                Writer.Write(Entry.Value.Delivered);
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
                    Writer.Write(Queued.ThreadSequence);
                    Writer.Write(Queued.All);
                    Writer.Write(Queued.Packet);
                    Writer.Write(Queued.Deadline);
                    Writer.Write(Queued.Records.Length);
                    int Process = 0;
                    foreach (Record? Each in Queued.Records)
                    {
                        if (Each == null)
                        {
                            SharedElement Element = Queued.Processes[Process++];
                            Writer.Write((byte)SharedObjectKind.Process);
                            Writer.Write(Element.Cell);
                            WriteMember(Writer, Element.Member);
                        }
                        else
                        {
                            Writer.Write((byte)Each.Kind);
                            Writer.Write(Each.Id);
                        }
                    }

                    if (Process != 0)
                        Writer.Write(Queued.KeptEvent);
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
        internal static SharedObjectTable? Load(BinaryReader Reader, Func<long> Clock, SharedEndReader EndReader, int WaitBound)
        {
            try
            {
                return TryLoad(Reader, Clock, EndReader, WaitBound);
            }
            catch (Exception Error) when (Error is EndOfStreamException || Error is IOException || Error is FormatException || Error is ArgumentException)
            {
                return null;
            }
        }

        private static SharedObjectTable? TryLoad(BinaryReader Reader, Func<long> Clock, SharedEndReader EndReader, int WaitBound)
        {
            if (Reader.ReadInt32() != SaveVersion)
                return null;

            SharedObjectTable Table = new SharedObjectTable(Clock, EndReader, WaitBound, Reader.ReadUInt64());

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
                byte Flags = Reader.ReadByte();
                bool Named = (Flags & SavedNamePresent) != 0;
                Each.Indexed = (Flags & SavedIndexed) != 0;
                Each.Name = Named ? Reader.ReadString() : string.Empty;

                // A record keeps its name after the name left the index. A record with no name has no index entry.
                // A section, a directory and a link always have a name.
                if (Each.Kind is not (SharedObjectKind.Mutex or SharedObjectKind.Event or SharedObjectKind.Section or SharedObjectKind.Semaphore
                        or SharedObjectKind.Directory or SharedObjectKind.SymbolicLink)
                    || (Flags & ~(SavedNamePresent | SavedIndexed)) != 0 || Named != (Each.Name.Length != 0) || (Each.Indexed && !Named)
                    || (Each.Kind is SharedObjectKind.Section or SharedObjectKind.Directory or SharedObjectKind.SymbolicLink && !Named) || Each.Name.Length > MaxSavedNameChars)
                    return null;

                Each.Reservations = Reader.ReadInt32();
                switch (Each.Kind)
                {
                    case SharedObjectKind.Mutex:
                        Each.Owner = ReadOwner(Reader);
                        Each.OwnerSequence = Reader.ReadUInt64();
                        Each.Recursion = Reader.ReadInt32();
                        Each.Abandoned = Reader.ReadBoolean();
                        break;

                    case SharedObjectKind.Section:
                    {
                        string Location = Reader.ReadString();
                        ulong Size = Reader.ReadUInt64();
                        uint Protection = Reader.ReadUInt32();
                        uint Attributes = Reader.ReadUInt32();
                        int DescriptorBytes = Reader.ReadInt32();
                        if ((uint)DescriptorBytes > ObjectSecurity.MaxDescriptorBytes)
                            return null;

                        byte[]? Descriptor = DescriptorBytes != 0 ? Reader.ReadBytes(DescriptorBytes) : null;
                        Each.Section = new SharedSection(Location, Size, Protection, Attributes, Descriptor);
                        if (!Each.Section.IsValid || (Descriptor?.Length ?? 0) != DescriptorBytes)
                            return null;
                        break;
                    }

                    case SharedObjectKind.Semaphore:
                        Each.Count = Reader.ReadInt32();
                        Each.Maximum = Reader.ReadInt32();
                        if (Each.Count < 0 || Each.Count > Each.Maximum)
                            return null;
                        break;

                    case SharedObjectKind.SymbolicLink:
                        Each.Link = new SharedLink(Reader.ReadString(), Reader.ReadString());
                        if (!Each.Link.IsValid)
                            return null;
                        break;

                    case SharedObjectKind.Directory:
                        break;

                    default:
                        Each.ManualReset = Reader.ReadBoolean();
                        Each.Signaled = Reader.ReadBoolean();
                        int Producers = Reader.ReadInt32();
                        if (Producers < 0 || Producers > Remaining)
                            return null;
                        for (int Index = 0; Index < Producers; Index++)
                        {
                            MemberIncarnation Producer = ReadMember(Reader);
                            int Count = Reader.ReadInt32();
                            if (Count <= 0 || !(Each.Producers ??= new()).TryAdd(Producer, Count))
                                return null;
                        }
                        break;
                }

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

            int TicketCount = Reader.ReadInt32();
            if (TicketCount < 0 || TicketCount > Remaining)
                return null;

            for (int Index = 0; Index < TicketCount; Index++)
            {
                ulong Key = Reader.ReadUInt64();
                Ticket Issued = new Ticket { Writer = ReadMember(Reader), Recipient = new TicketRecipient(Reader.ReadUInt32(), ReadMember(Reader)), Deadline = Reader.ReadInt64(),
                    Delivered = Reader.ReadBoolean() };
                Record? Each = Table.LiveRecord(Reader.ReadInt32());
                if (Each == null || !Issued.Recipient.IsValid || (Issued.Delivered && Issued.Recipient.IsLaunch))
                    return null;

                Issued.Record = Each;
                Table.Tickets[Key] = Issued;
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
                    QueuedWait Wait = new QueuedWait
                    {
                        Sequence = Reader.ReadUInt64(), Owner = ReadOwner(Reader), ThreadSequence = Reader.ReadUInt64(), All = Reader.ReadBoolean(),
                        Packet = Reader.ReadBoolean(), Deadline = Reader.ReadInt64(),
                    };
                    int Objects = Reader.ReadInt32();
                    if (Objects <= 0 || Objects > SharedObjectHome.MaxWaitObjects || Wait.Owner.Member != Member)
                        return null;

                    Wait.Records = new Record[Objects];
                    SharedElement[]? Elements = null;
                    int Processes = 0;
                    for (int Object = 0; Object < Objects; Object++)
                    {
                        SharedObjectKind Kind = (SharedObjectKind)Reader.ReadByte();
                        if (Kind == SharedObjectKind.Process)
                        {
                            int Cell = Reader.ReadInt32();
                            Elements ??= new SharedElement[Objects];
                            Elements[Processes++] = SharedElement.Process(ReadMember(Reader), Cell);
                            continue;
                        }

                        if (Kind is not (SharedObjectKind.Mutex or SharedObjectKind.Event or SharedObjectKind.Semaphore))
                            return null;

                        Record? Found = Table.LiveRecord(Reader.ReadInt32());
                        if (Found == null || Found.Kind != Kind)
                            return null;
                        Wait.Records[Object] = Found;
                    }

                    if (State.Pending.ContainsKey(Wait.Sequence))
                        return null;

                    // A packet waits on one event or one semaphore, for the member and without a deadline.
                    if (Wait.Packet && (Objects != 1 || Processes != 0 || Wait.Records[0].Kind is not (SharedObjectKind.Event or SharedObjectKind.Semaphore) || Wait.All
                        || Wait.Owner.ThreadId != 0 || Wait.Deadline != long.MaxValue))
                        return null;

                    if (Processes != 0)
                    {
                        if (!MayHoldProcess(Wait.Records, Processes, Wait.All))
                            return null;

                        Wait.Processes = Elements.AsSpan(0, Processes).ToArray();
                        Wait.FirstProcess = Array.IndexOf(Wait.Records, null);
                        Wait.EndUnread = true;
                        Wait.KeptEvent = Reader.ReadInt32();
                        if (Wait.KeptEvent < -1 || Wait.KeptEvent >= Objects || (Wait.KeptEvent >= 0 && Wait.Records[Wait.KeptEvent] == null))
                            return null;

                        Table.ProcessWaits.Add(Wait);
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
                    if (Each != null && !Each.Waits.Contains(Wait))
                        return null;
                }
            }

            if (GeneralHelper.IsWindows)
                Table.ReopenSectionMappings();
            return Table;
        }

        [SupportedOSPlatform("windows")]
        private void ReopenSectionMappings()
        {
            bool Missing = false;
            for (int Id = 0; Id < Records.Count; Id++)
            {
                if (Records[Id] is not { Kind: SharedObjectKind.Section, Reservations: > 0 } Each)
                    continue;

                Each.SectionMapping = GuestSharedMemory.OpenNamedMappingHandle(Each.Section.Location);
                if (Each.SectionMapping != null)
                    continue;

                Missing = true;
                Each.Holders.Clear();
                Each.Reservations = 0;
                Settle(Each);
            }

            if (!Missing)
                return;

            foreach (var (Key, Entry) in Reserved)
            {
                if (LiveRecord(Entry.Record.Id) == null)
                    Reserved.Remove(Key);
            }

            foreach (var (Key, Entry) in Tickets)
            {
                if (LiveRecord(Entry.Record.Id) == null)
                    Tickets.Remove(Key);
            }
        }

        internal void ReleaseSectionMappings()
        {
            if (!GeneralHelper.IsWindows)
                return;

            foreach (Record? Each in Records)
                Each?.ReleaseMapping();
        }

        internal void ListSectionOpeners(HashSet<MemberIncarnation> Output)
        {
            foreach (var (Member, Record) in Reserved.Values)
            {
                if (Record.SectionMapping != null)
                    Output.Add(Member);
            }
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

            // A ticket for a member ends with that member, and a ticket that is not delivered with its writer.
            foreach (Ticket Issued in Tickets.Values)
            {
                if (!Issued.Delivered)
                    Output.Add(Issued.Writer);
                if (!Issued.Recipient.IsLaunch)
                    Output.Add(Issued.Recipient.Member);
            }

            foreach (Record? Each in Records)
            {
                if (Each == null)
                    continue;

                foreach (MemberIncarnation Holder in Each.Holders)
                    Output.Add(Holder);
                if (Each.Producers != null)
                    Output.UnionWith(Each.Producers.Keys);
                if (Each.Recursion > 0)
                    Output.Add(Each.Owner.Member);
            }
        }

        private bool HasDirectoryOf(string Name)
        {
            int Separator = Name.LastIndexOf('\\');
            return Separator > 0 && Find(Name.Substring(0, Separator), true) is { Kind: SharedObjectKind.Directory };
        }

        // NT order: the type first, then the collision.
        internal NTSTATUS CreateOrOpen(in SharedOwner Caller, ulong ThreadSequence, SharedObjectKind Kind, string Name, bool IgnoreCase,
            SharedDisposition Disposition, in SharedCreation Creation, out Record? Found, out ulong Reservation)
        {
            Reservation = 0;

            NTSTATUS Status = NTSTATUS.STATUS_SUCCESS;
            Found = Find(Name, IgnoreCase);
            if (Found != null)
            {
                NTSTATUS Refusal = Found.Kind != Kind ? NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH
                    : Disposition == SharedDisposition.Create ? NTSTATUS.STATUS_OBJECT_NAME_COLLISION
                    : NTSTATUS.STATUS_SUCCESS;
                if (Refusal != NTSTATUS.STATUS_SUCCESS)
                {
                    Found = null;
                    return Refusal;
                }

                if (Disposition == SharedDisposition.OpenIf)
                    Status = NTSTATUS.STATUS_OBJECT_NAME_EXISTS;
            }
            else
            {
                if (Creation.ParentUnknown && !HasDirectoryOf(Name))
                    return NTSTATUS.STATUS_OBJECT_PATH_NOT_FOUND;

                if (Disposition == SharedDisposition.Open)
                    return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

                if ((Kind == SharedObjectKind.Section && !Creation.Section.IsValid)
                    || (Kind == SharedObjectKind.SymbolicLink && !Creation.Link.IsValid)
                    || (Kind == SharedObjectKind.Semaphore && (Creation.Maximum <= 0 || Creation.Count < 0 || Creation.Count > Creation.Maximum)))
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (Kind == SharedObjectKind.Section && !GeneralHelper.IsWindows && GuestSharedMemory.IsSessionFile(Creation.Section.Location)
                    && !GuestSharedMemory.SetRecordHold(Creation.Section.Location, true))
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                Found = Allocate(Kind, Name, Indexed: true);
                if (Kind == SharedObjectKind.Event)
                {
                    Found.ManualReset = Creation.ManualReset;
                    Found.Signaled = Creation.Signaled;
                }
                else if (Kind == SharedObjectKind.Section)
                {
                    Found.Section = Creation.Section;
                }
                else if (Kind == SharedObjectKind.Semaphore)
                {
                    Found.Count = Creation.Count;
                    Found.Maximum = Creation.Maximum;
                }
                else if (Kind == SharedObjectKind.SymbolicLink)
                {
                    Found.Link = Creation.Link;
                }
                else if (Creation.InitialOwner)
                {
                    Found.Owner = Caller;
                    Found.OwnerSequence = ThreadSequence;
                    Found.Recursion = 1;
                }
            }

            if (Kind == SharedObjectKind.Section && GeneralHelper.IsWindows && Found.SectionMapping == null)
            {
                Found.SectionMapping = GuestSharedMemory.OpenNamedMappingHandle(Found.Section.Location);
                if (Found.SectionMapping == null)
                {
                    Settle(Found);
                    Found = null;
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                }
            }

            Reservation = ++NextReservation;
            Reserved[Reservation] = (Caller.Member, Found);
            Found.Reservations++;
            return Status;
        }

        internal SharedObjectKind LookupKind(string Name, bool IgnoreCase) => Find(Name, IgnoreCase)?.Kind ?? SharedObjectKind.None;

        // An event with no name, which only a member that holds it reaches.
        internal void CreateEvent(in MemberIncarnation Creator, bool ManualReset, bool Signaled, out int Id, out uint Generation)
        {
            Record Created = Allocate(SharedObjectKind.Event, string.Empty, Indexed: false);
            Created.ManualReset = ManualReset;
            Created.Signaled = Signaled;
            Created.Holders.Add(Creator);
            Id = Created.Id;
            Generation = Created.Generation;
        }

        // A mutex with no name that its creator shares, in the state it had there. Owner names the thread that owns it,
        // and no thread when Recursion is zero.
        internal void CreateMutex(in SharedOwner Owner, ulong OwnerSequence, int Recursion, bool Abandoned, out int Id, out uint Generation)
        {
            Record Created = Allocate(SharedObjectKind.Mutex, string.Empty, Indexed: false);
            Created.Holders.Add(Owner.Member);
            if (Recursion > 0)
            {
                Created.Owner = Owner;
                Created.OwnerSequence = OwnerSequence;
                Created.Recursion = Recursion;
            }
            else
            {
                Created.Abandoned = Abandoned;
            }

            Id = Created.Id;
            Generation = Created.Generation;
        }

        // A semaphore with no name that its creator shares. Its count follows as a release.
        internal void CreateSemaphore(in MemberIncarnation Creator, int Maximum, out int Id, out uint Generation)
        {
            Record Created = Allocate(SharedObjectKind.Semaphore, string.Empty, Indexed: false);
            Created.Maximum = Maximum;
            Created.Holders.Add(Creator);
            Id = Created.Id;
            Generation = Created.Generation;
        }

        internal NTSTATUS ChangeProducer(in MemberIncarnation Caller, int Id, uint Generation, bool Keep)
        {
            Record? Found = Get(Id, Generation);
            if (Found == null || Found.Kind != SharedObjectKind.Event)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            int Count = Found.Producers?.GetValueOrDefault(Caller) ?? 0;
            if (Keep)
            {
                if (!Found.Holders.Contains(Caller))
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                (Found.Producers ??= new())[Caller] = Count + 1;
            }
            else if (Count > 1)
            {
                Found.Producers![Caller] = Count - 1;
            }
            else if (Count == 1)
            {
                Found.Producers!.Remove(Caller);
                Settle(Found);
            }
            else
            {
                return NTSTATUS.STATUS_INVALID_HANDLE;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: a set ends every queued wait on a manual-reset event, and one wait on an auto-reset event, which takes it.
        internal NTSTATUS SetEvent(in MemberIncarnation Caller, int Id, uint Generation, bool Signaled, out bool Previous)
        {
            Previous = false;
            Record? Found = Get(Id, Generation);
            if (Found == null || (!Found.Holders.Contains(Caller) && Found.Producers?.ContainsKey(Caller) != true))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Found.Kind != SharedObjectKind.Event)
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

            Previous = Found.Signaled;
            Found.Signaled = Signaled;
            if (Signaled)
                Dispatch(Found);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // All or none. The writer must hold every record.
        internal NTSTATUS Export(in MemberIncarnation Writer, in TicketRecipient Recipient, long Deadline, ReadOnlySpan<SharedElement> Objects, Span<ulong> Issued)
        {
            if (!Recipient.IsValid || Issued.Length < Objects.Length)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Record[] Found = new Record[Objects.Length];
            for (int Index = 0; Index < Objects.Length; Index++)
            {
                Record? Each = Get(Objects[Index].Id, Objects[Index].Generation);
                if (Each == null || !Each.Holders.Contains(Writer))
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                Found[Index] = Each;
            }

            for (int Index = 0; Index < Found.Length; Index++)
            {
                Issued[Index] = ++NextReservation;
                Tickets[Issued[Index]] = new Ticket { Writer = Writer, Recipient = Recipient, Deadline = Deadline, Record = Found[Index] };
                Found[Index].Reservations++;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // The caller has checked that Launch, when it is not zero, started Member. A ticket of another recipient or another record stays as it is.
        internal NTSTATUS Redeem(in MemberIncarnation Member, uint Launch, ulong TicketId, int Id, uint Generation)
        {
            if (!Tickets.TryGetValue(TicketId, out Ticket? Issued) || !Issued.Recipient.Admits(Member, Launch) || Issued.Record.Id != Id
                || Issued.Record.Generation != Generation)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            Tickets.Remove(TicketId);
            Issued.Record.EndReservation();
            if (Issued.Deadline <= Clock())
            {
                Settle(Issued.Record);
                return NTSTATUS.STATUS_INVALID_HANDLE;
            }

            Issued.Record.Holders.Add(Member);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal void EndLaunch(in MemberIncarnation Writer, uint Launch)
        {
            foreach (KeyValuePair<ulong, Ticket> Entry in Tickets.ToArray())
            {
                if (Entry.Value.Recipient.IsLaunch && Entry.Value.Recipient.Launch == Launch && Entry.Value.Writer == Writer)
                    Drop(Entry.Key, Entry.Value);
            }
        }

        internal void EndTicket(in MemberIncarnation Writer, ulong TicketId)
        {
            if (Tickets.TryGetValue(TicketId, out Ticket? Issued) && Issued.Writer == Writer)
                Drop(TicketId, Issued);
        }

        // NT: the handle a duplicate made stands on its own once the call returned, whatever its caller does next. So a
        // ticket for a member whose handle arrived stays for that member until its deadline, also past the end of its writer.
        internal void Deliver(in MemberIncarnation Writer, ulong TicketId)
        {
            if (Tickets.TryGetValue(TicketId, out Ticket? Issued) && Issued.Writer == Writer && !Issued.Recipient.IsLaunch)
                Issued.Delivered = true;
        }

        private void Drop(ulong TicketId, Ticket Issued)
        {
            Tickets.Remove(TicketId);
            Issued.Record.EndReservation();
            Settle(Issued.Record);
        }

        // The open is installed. A member that already holds the record keeps one hold.
        internal void Commit(in MemberIncarnation Member, ulong Reservation)
        {
            if (!Reserved.TryGetValue(Reservation, out (MemberIncarnation Member, Record Record) Entry) || Entry.Member != Member)
                return;

            Reserved.Remove(Reservation);
            Entry.Record.EndReservation();
            Entry.Record.Holders.Add(Member);
        }

        internal void Unreserve(in MemberIncarnation Member, ulong Reservation)
        {
            if (!Reserved.TryGetValue(Reservation, out (MemberIncarnation Member, Record Record) Entry) || Entry.Member != Member)
                return;

            Reserved.Remove(Reservation);
            Entry.Record.EndReservation();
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

            if (Found.Kind != SharedObjectKind.Mutex)
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

            if (!Reaches(Found, Caller.Member))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Found.Recursion <= 0 || !IsOwner(Found, Caller))
                return Found.Abandoned ? NTSTATUS.STATUS_ABANDONED : NTSTATUS.STATUS_MUTANT_NOT_OWNED;

            PreviousCount = SignalState(Found);
            if (--Found.Recursion == 0)
            {
                Found.Owner = default;
                Found.OwnerSequence = 0;
                Found.Abandoned = false;
                Dispatch(Found);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: a release that would pass the maximum changes nothing and fails, and the previous count is not reported.
        internal NTSTATUS ReleaseSemaphore(in MemberIncarnation Caller, int Id, uint Generation, int ReleaseCount, out int PreviousCount)
        {
            PreviousCount = 0;
            NTSTATUS Status = FindSemaphore(Caller, Id, Generation, out Record? Found);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (ReleaseCount <= 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Found!.Count > Found.Maximum - ReleaseCount)
                return NTSTATUS.STATUS_SEMAPHORE_LIMIT_EXCEEDED;

            PreviousCount = Found.Count;
            Found.Count += ReleaseCount;
            Dispatch(Found);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS QuerySemaphore(in MemberIncarnation Caller, int Id, uint Generation, out int Count, out int Maximum)
        {
            NTSTATUS Status = FindSemaphore(Caller, Id, Generation, out Record? Found);
            Count = Found?.Count ?? 0;
            Maximum = Found?.Maximum ?? 0;
            return Status;
        }

        private NTSTATUS FindSemaphore(in MemberIncarnation Caller, int Id, uint Generation, out Record? Found)
        {
            Found = Get(Id, Generation);
            NTSTATUS Status = Found == null || !Reaches(Found, Caller) ? NTSTATUS.STATUS_INVALID_HANDLE
                : Found.Kind != SharedObjectKind.Semaphore ? NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH
                : NTSTATUS.STATUS_SUCCESS;
            if (Status != NTSTATUS.STATUS_SUCCESS)
                Found = null;
            return Status;
        }

        internal bool TryGetOtherOwner(in MemberIncarnation Caller, int Id, uint Generation, out MemberIncarnation Owner)
        {
            Record? Found = Get(Id, Generation);
            Owner = Found?.Owner.Member ?? default;
            return Found is { Kind: SharedObjectKind.Mutex, Recursion: > 0 } && Owner != Caller;
        }

        internal NTSTATUS Query(in SharedOwner Caller, int Id, uint Generation, out SharedMutexState State)
        {
            State = default;
            Record? Found = Get(Id, Generation);
            if (Found == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Found.Kind != SharedObjectKind.Mutex)
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

            if (!Reaches(Found, Caller.Member))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            bool Owned = Found.Recursion > 0;
            State = new SharedMutexState(SignalState(Found), Owned && IsOwner(Found, Caller), Found.Abandoned,
                Owned ? Found.Owner.ProcessId : 0, Owned ? Found.Owner.ThreadId : 0);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A zero-timeout wait. STATUS_TIMEOUT when nothing can be taken now.
        internal NTSTATUS TryWait(in SharedOwner Caller, ulong ThreadSequence, ReadOnlySpan<SharedElement> Objects, bool All)
        {
            NTSTATUS Resolved = TryResolve(Caller.Member, Objects, out Record[] Found, out int Processes);
            if (Resolved != NTSTATUS.STATUS_SUCCESS)
                return Resolved;

            // A process result must reach the member through collect, even for a poll.
            if (Processes != 0)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            return TryTake(Caller, ThreadSequence, Found, All, out NTSTATUS Status) ? Status : NTSTATUS.STATUS_TIMEOUT;
        }

        /// <summary>
        /// Takes now, or queues the wait until a release, the deadline or a cancel decides it.
        /// </summary>
        /// <returns>STATUS_PENDING when queued. Otherwise the wait's own result.</returns>
        internal NTSTATUS Wait(in SharedOwner Caller, ulong ThreadSequence, ulong Sequence, ReadOnlySpan<SharedElement> Objects, bool All, long Deadline)
        {
            NTSTATUS Resolved = TryResolve(Caller.Member, Objects, out Record[] Found, out int Processes);
            if (Resolved != NTSTATUS.STATUS_SUCCESS)
                return Resolved;

            if (Processes == 0)
            {
                // The first check may take an object even when the request arrived late.
                if (TryTake(Caller, ThreadSequence, Found, All, out NTSTATUS Status))
                    return Status;

                if (Clock() >= Deadline)
                    return NTSTATUS.STATUS_TIMEOUT;
            }
            else if (!MayHoldProcess(Found, Processes, All))
            {
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            QueuedWait Queued = new QueuedWait
            {
                Owner = Caller, ThreadSequence = ThreadSequence, Sequence = Sequence, Records = Found, All = All, Deadline = Deadline,
            };
            NTSTATUS Decision = NTSTATUS.STATUS_PENDING;
            if (Processes != 0)
            {
                Queued.Processes = new SharedElement[Processes];
                Queued.FirstProcess = Array.IndexOf(Found, null);
                Queued.EndUnread = true;
                int Process = 0;
                foreach (SharedElement Element in Objects)
                {
                    if (Element.Kind == SharedObjectKind.Process)
                        Queued.Processes[Process++] = Element;
                }

                // Process results go through collect so the caller can latch the exit code first.
                if (TryDecide(Queued, EndReader([Queued]), Clock(), out Decision)
                    && (Decision == NTSTATUS.STATUS_TIMEOUT || Found[(int)(uint)Decision] != null))
                    return Decision;
            }

            MemberState Member = StateOf(Caller.Member);
            if (Member.Pending.Count + Member.Results.Count >= WaitBound)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            if (!Member.Pending.TryAdd(Sequence, Queued))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Processes != 0)
                ProcessWaits.Add(Queued);
            foreach (Record? Each in Found)
            {
                if (Each != null && !Each.Waits.Contains(Queued))
                    Each.Waits.Add(Queued);
            }

            if (Decision != NTSTATUS.STATUS_PENDING)
                Finish(Queued, Decision);
            return NTSTATUS.STATUS_PENDING;
        }

        // NT: the grant takes an auto-reset event, and one count of a semaphore.
        internal NTSTATUS Associate(in SharedOwner Caller, ulong Sequence, int Id, uint Generation)
        {
            Record? Found = Get(Id, Generation);
            if (Found == null || !Found.Holders.Contains(Caller.Member))
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Found.Kind is not (SharedObjectKind.Event or SharedObjectKind.Semaphore))
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

            // A registration holds the place of its result, so the bound is checked before the take.
            MemberState Member = StateOf(Caller.Member);
            if (Member.Pending.ContainsKey(Sequence))
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            if (Member.Pending.Count + Member.Results.Count >= WaitBound)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            Record[] Records = { Found };
            if (TryTake(Caller, 0, Records, false, out _))
                return NTSTATUS.STATUS_SUCCESS;

            QueuedWait Queued = new QueuedWait
            {
                Owner = Caller with { ThreadId = 0 }, Sequence = Sequence, Records = Records, Deadline = long.MaxValue, Packet = true,
            };
            Member.Pending.Add(Sequence, Queued);
            Found.Waits.Add(Queued);
            return NTSTATUS.STATUS_PENDING;
        }

        private static bool MayHoldProcess(Record?[] Found, int Processes, bool All)
        {
            if (All || Processes == Found.Length)
                return false;

            foreach (Record? Each in Found)
            {
                if (Each != null && (Each.Kind != SharedObjectKind.Event || !Each.ManualReset))
                    return false;
            }

            return true;
        }

        private bool TryDecide(QueuedWait Queued, bool Read, long Now, out NTSTATUS Decision)
        {
            if (!Queued.EndUnread && Queued.Deadline <= Now)
            {
                Decision = NTSTATUS.STATUS_TIMEOUT;
                return true;
            }

            Queued.EndUnread = !Read;

            int Index = LowestSignalled(Queued);
            if (!Read && (Index < 0 || Index > Queued.FirstProcess))
            {
                Queued.KeptEvent = Index;
                Decision = NTSTATUS.STATUS_PENDING;
                if (!Queued.LookAsked)
                {
                    Queued.LookAsked = true;
                    WaitFlagged?.Invoke();
                }

                return false;
            }

            Queued.LookAsked = false;

            if (Index < 0 && Queued.Deadline <= Now)
            {
                Decision = NTSTATUS.STATUS_TIMEOUT;
                return true;
            }

            Decision = Index < 0 ? NTSTATUS.STATUS_PENDING : (NTSTATUS)(uint)Index;
            return Index >= 0;
        }

        internal bool HoldsProcess => ProcessWaits.Count != 0;

        internal int UnreadEnds
        {
            get
            {
                int Count = 0;
                foreach (QueuedWait Each in ProcessWaits)
                {
                    if (Each.EndUnread)
                        Count++;
                }

                return Count;
            }
        }

        internal void Rescan(MemberIncarnation? Member = null)
        {
            if (ProcessWaits.Count == 0)
                return;

            QueuedWait[] Snapshot = ArrayPool<QueuedWait>.Shared.Rent(ProcessWaits.Count);
            try
            {
                int Count = 0;
                foreach (QueuedWait Queued in ProcessWaits)
                {
                    if (Member == null || Queued.Owner.Member == Member)
                        Snapshot[Count++] = Queued;
                }

                ReadOnlySpan<QueuedWait> Waits = Snapshot.AsSpan(0, Count);
                if (Waits.IsEmpty)
                    return;

                bool Read = EndReader(Waits);
                long Now = Clock();
                foreach (QueuedWait Queued in Waits)
                {
                    if (TryDecide(Queued, Read, Now, out NTSTATUS Decision))
                        Finish(Queued, Decision);
                }
            }
            finally
            {
                ArrayPool<QueuedWait>.Shared.Return(Snapshot, clearArray: true);
            }
        }

        private static int LowestSignalled(QueuedWait Queued)
        {
            int Process = 0;
            for (int Index = 0; Index < Queued.Records.Length; Index++)
            {
                if (Queued.Records[Index] is Record Event)
                {
                    if (Event.Signaled || Index == Queued.KeptEvent)
                        return Index;
                }
                else if (!Queued.EndUnread && Process++ == Queued.FirstEnded)
                {
                    return Index;
                }
            }

            return -1;
        }

        /// <returns>
        /// Cancelled when the wait was pending. Decided when a result came first, which is <paramref name="Won"/> and stays to be
        /// collected. Unknown when the table has no such wait of that thread and no result for it, so nothing was cancelled.
        /// </returns>
        internal SharedCancel Cancel(in SharedOwner Caller, ulong ThreadSequence, ulong Sequence, out SharedResult Won)
            => Cancel(Caller.Member, Sequence, false, Caller.ThreadId, ThreadSequence, out Won);

        // The answers are those of a wait's cancel. A grant that came first has taken the event, and no cancel gives it back.
        internal SharedCancel CancelPacket(in MemberIncarnation Member, ulong Sequence, out SharedResult Won)
            => Cancel(Member, Sequence, true, 0, 0, out Won);

        private SharedCancel Cancel(in MemberIncarnation Member, ulong Sequence, bool Packet, uint ThreadId, ulong ThreadSequence, out SharedResult Won)
        {
            Won = default;
            if (!Members.TryGetValue(Member, out MemberState? State))
                return SharedCancel.Unknown;

            if (State.Pending.TryGetValue(Sequence, out QueuedWait? Queued))
            {
                if (Queued.Packet != Packet || (!Packet && !IsThread(Queued, ThreadId, ThreadSequence)))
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

        // NT: a packet of a process whose end was seen takes no later set.
        internal int EndPackets(in MemberIncarnation Member)
        {
            if (!Members.TryGetValue(Member, out MemberState? State))
                return 0;

            int Ended = 0;
            foreach (QueuedWait Queued in State.Pending.Values.ToArray())
            {
                if (!Queued.Packet)
                    continue;

                State.Pending.Remove(Queued.Sequence);
                Unlink(Queued);
                Ended++;
            }

            return Ended;
        }

        // Ends every pending wait and every ticket whose deadline passed, and returns the next deadline.
        internal long Expire()
        {
            long Now = Clock();
            long Next = long.MaxValue;
            foreach (KeyValuePair<ulong, Ticket> Entry in Tickets.ToArray())
            {
                if (Entry.Value.Deadline <= Now)
                    Drop(Entry.Key, Entry.Value);
                else if (Entry.Value.Deadline < Next)
                    Next = Entry.Value.Deadline;
            }

            foreach (MemberState Member in Members.Values)
            {
                foreach (QueuedWait Queued in Member.Pending.Values.ToArray())
                {
                    if (Queued.Deadline > Now)
                        Next = Math.Min(Next, Queued.Deadline);
                    else if (!Queued.EndUnread)
                        Finish(Queued, NTSTATUS.STATUS_TIMEOUT);
                }
            }

            return Next;
        }

        // The thread ended. The waits that this exact thread registered go, and what this exact thread owns is abandoned.
        internal void ThreadEnd(in MemberIncarnation Member, uint ThreadId, ulong ThreadSequence)
        {
            MemberState State = StateOf(Member);
            foreach (QueuedWait Queued in State.Pending.Values.ToArray())
            {
                if (!Queued.Packet && IsThread(Queued, ThreadId, ThreadSequence))
                {
                    State.Pending.Remove(Queued.Sequence);
                    Unlink(Queued);
                }
            }

            foreach (Record? Each in Records.ToArray())
            {
                if (Each != null && Each.Recursion > 0 && Each.Owner.Member == Member && Each.Owner.ThreadId == ThreadId
                    && (Each.OwnerSequence == 0 || Each.OwnerSequence == ThreadSequence))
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

        /// <summary>
        /// The word that tells a member how far its results have come. A slot's word is its newest member's, so a result
        /// of an earlier member of the slot, which the sweep has not dropped yet, is never written over it.
        /// </summary>
        internal bool TryGetResultWord(in MemberIncarnation Member, out ulong Word)
        {
            Word = 0;
            if (!Members.TryGetValue(Member, out MemberState? State))
                return false;

            foreach (MemberIncarnation Other in Members.Keys)
            {
                if (Other.Slot == Member.Slot && Other.Epoch > Member.Epoch)
                    return false;
            }

            Word = State.LastResult;
            return true;
        }

        // The member ended. Its holds, reservations, tickets, waits and results go, and what it owns is abandoned.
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
                    Entry.Value.Record.EndReservation();
                }
            }

            foreach (KeyValuePair<ulong, Ticket> Entry in Tickets.ToArray())
            {
                // The member that a ticket names can no longer redeem it.
                bool Written = Entry.Value.Writer == Member && !Entry.Value.Delivered;
                bool Named = !Entry.Value.Recipient.IsLaunch && Entry.Value.Recipient.Member == Member;
                if (Written || Named)
                {
                    Tickets.Remove(Entry.Key);
                    Entry.Value.Record.EndReservation();
                }
            }

            foreach (Record? Each in Records.ToArray())
            {
                if (Each == null)
                    continue;

                Each.Holders.Remove(Member);
                Each.Producers?.Remove(Member);
                if (Each.Recursion > 0 && Each.Owner.Member == Member)
                    Abandon(Each);
                else
                    Settle(Each);
            }
        }

        internal int Count => Records.Count - FreeIds.Count;

        internal bool IsEmpty => Count == 0 && Members.Count == 0 && Reserved.Count == 0 && Tickets.Count == 0;

        private void Abandon(Record Found)
        {
            Found.Owner = default;
            Found.OwnerSequence = 0;
            Found.Recursion = 0;
            Found.Abandoned = true;
            Dispatch(Found);
            Settle(Found);
        }

        // Decides the waits of a record whose state changed, oldest first.
        private void Dispatch(Record Found)
        {
            long Now = Clock();
            QueuedWait[] Waits = Found.Waits.ToArray();
            bool Read = false;
            bool Looked = false;
            foreach (QueuedWait Queued in Waits)
            {
                if (Queued.Processes.Length != 0)
                {
                    if (!Looked)
                    {
                        Read = EndReader(Waits);
                        Looked = true;
                    }

                    if (TryDecide(Queued, Read, Now, out NTSTATUS Decision))
                        Finish(Queued, Decision);
                }
                else if (Queued.Deadline <= Now)
                {
                    Finish(Queued, NTSTATUS.STATUS_TIMEOUT);
                }
                else if (TryTake(Queued.Owner, Queued.ThreadSequence, Queued.Records, Queued.All, out NTSTATUS Status))
                {
                    Finish(Queued, Status);
                }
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
            if (Queued.Processes.Length != 0)
                ProcessWaits.Remove(Queued);

            foreach (Record? Each in Queued.Records)
            {
                if (Each == null)
                    continue;

                Each.Waits.Remove(Queued);
                Settle(Each);
            }
        }

        private static bool TryTake(in SharedOwner Caller, ulong ThreadSequence, Record[] Found, bool All, out NTSTATUS Status)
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

                    Status = Take(Found[Index], Caller, ThreadSequence) ? NTSTATUS.STATUS_ABANDONED_WAIT_0 + (uint)Index : (NTSTATUS)(uint)Index;
                    return true;
                }

                return false;
            }

            foreach (Record Each in Found)
            {
                if (!CanTake(Each, Caller))
                    return false;
            }

            bool Abandoned = false;
            foreach (Record Each in Found)
                Abandoned |= Take(Each, Caller, ThreadSequence);

            Status = Abandoned ? NTSTATUS.STATUS_ABANDONED_WAIT_0 : NTSTATUS.STATUS_SUCCESS;
            return true;
        }

        private static bool IsThread(QueuedWait Queued, uint ThreadId, ulong ThreadSequence)
            => Queued.Owner.ThreadId == ThreadId && (Queued.ThreadSequence == 0 || Queued.ThreadSequence == ThreadSequence);

        private static bool CanTake(Record Found, in SharedOwner Caller) => Found.Kind switch
        {
            SharedObjectKind.Event => Found.Signaled,
            SharedObjectKind.Semaphore => Found.Count > 0,
            _ => Found.Recursion == 0 || IsOwner(Found, Caller),
        };

        // Abandonment is reported once, to the first owner after it. NT: a wait takes an auto-reset event, and a manual-reset
        // event stays set. A wait takes one count of a semaphore.
        private static bool Take(Record Found, in SharedOwner Caller, ulong ThreadSequence)
        {
            if (Found.Kind == SharedObjectKind.Event)
            {
                if (!Found.ManualReset)
                    Found.Signaled = false;
                return false;
            }

            if (Found.Kind == SharedObjectKind.Semaphore)
            {
                Found.Count--;
                return false;
            }

            bool WasAbandoned = Found.Abandoned;
            if (Found.Recursion == 0)
            {
                Found.Owner = Caller;
                Found.OwnerSequence = ThreadSequence;
                Found.Abandoned = false;
            }

            Found.Recursion++;
            return WasAbandoned;
        }

        // A record with no name, which its creator shared, is reached only through a hold. A record with
        // a name is reached through the name, also before the open that found it is committed.
        private static bool Reaches(Record Found, in MemberIncarnation Member) => Found.Name.Length != 0 || Found.Holders.Contains(Member);

        private static bool IsOwner(Record Found, in SharedOwner Caller)
            => Found.Owner.Member == Caller.Member && Found.Owner.ThreadId == Caller.ThreadId;

        private static int SignalState(Record Found) => Found.Recursion == 0 ? 1 : 1 - Found.Recursion;

        // A process has no record, so its place in Found stays empty.
        private NTSTATUS TryResolve(in MemberIncarnation Caller, ReadOnlySpan<SharedElement> Objects, out Record[] Found, out int Processes)
        {
            Found = new Record[Objects.Length];
            Processes = 0;
            for (int Index = 0; Index < Objects.Length; Index++)
            {
                if (Objects[Index].Kind == SharedObjectKind.Process)
                {
                    Processes++;
                    continue;
                }

                Record? Each = Get(Objects[Index].Id, Objects[Index].Generation);
                if (Each == null || Each.Kind != Objects[Index].Kind || !Reaches(Each, Caller))
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                Found[Index] = Each;
            }

            return NTSTATUS.STATUS_SUCCESS;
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
                MemberAdded?.Invoke(Member);
            }

            return State;
        }

        private Record Allocate(SharedObjectKind Kind, string Name, bool Indexed)
        {
            Record Created = new Record { Kind = Kind, Name = Name, Indexed = Indexed };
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
            if (!Indexed)
                return Created;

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

            if (Found.Indexed && Found.Kind == SharedObjectKind.Section && !GeneralHelper.IsWindows && GuestSharedMemory.IsSessionFile(Found.Section.Location))
                GuestSharedMemory.SetRecordHold(Found.Section.Location, false);

            Found.Indexed = false;
            if (Found.Waits.Count > 0 || Found.Producers?.Count > 0 || Records[Found.Id] != Found)
                return;

            Generations[Found.Id] = Found.Generation;
            Records[Found.Id] = null;
            FreeIds.Push(Found.Id);
        }
    }
}
