using System.Buffers.Binary;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum ServiceRunPhase : uint
    {
        None = 0,
        Launching = 1,
        Spawned = 2,
        Bound = 3,
        Starting = 4,
        Running = 5,
    }

    internal struct ServiceDeparture
    {
        internal ulong Attempt;
        internal ulong Holder;
        internal long Deadline;
    }

    [InlineArray(ServiceRun.DepartureCount)]
    internal struct ServiceDepartures
    {
        private ServiceDeparture Element;
    }

    internal enum ServiceResultKind : uint
    {
        Free = 0,
        Start = 1,
        Control = 2,
    }

    // NT: SERVICE_STATUS_PROCESS field order.
    internal struct ServiceStatusCopy
    {
        internal uint ServiceType;
        internal uint State;
        internal uint ControlsAccepted;
        internal uint Win32ExitCode;
        internal uint ServiceSpecificExitCode;
        internal uint CheckPoint;
        internal uint WaitHint;
        internal uint ProcessId;
        internal uint ServiceFlags;
    }

    internal struct ServiceResult
    {
        internal ServiceResultKind Kind;
        internal uint Landed;
        internal uint Detached;
        internal uint Value;
        internal uint HandlerResult;
        internal ulong Owner;
        internal ulong Key;

        internal ulong Removed;

        // NT: ScControlService replies with the status at the time of the answer.
        internal ServiceStatusCopy Status;
    }

    internal struct ServiceExchange
    {
        internal ulong Sequence;
        internal ulong Ticket;
        internal ulong Holder;
        internal long Deadline;
        internal uint Code;
        internal uint Reason;
    }

    [InlineArray(ServiceRun.ResultCount)]
    internal struct ServiceResults
    {
        private ServiceResult Element;
    }

    internal struct ServiceRun
    {
        internal const int DepartureCount = 2;
        internal const int ResultCount = 4;

        internal uint ServiceType;
        internal uint State;
        internal uint ControlsAccepted;
        internal uint Win32ExitCode;
        internal uint ServiceSpecificExitCode;
        internal uint CheckPoint;
        internal uint WaitHint;
        internal uint ServiceFlags;
        internal ServiceRunPhase Phase;
        internal ulong Attempt;
        internal ulong Launcher;
        internal ulong Holder;
        internal uint ProcessId;
        internal long Deadline;
        internal ulong StartSequence;

        // The service process publishes poll tickets. A control claim takes one. LastTicket bars stale commits.
        internal ulong PollTicket;
        internal ulong LastTicket;
        internal ServiceExchange Exchange;
        internal uint ChannelOpen;

        internal uint StopQueued;
        internal ServiceDepartures Departing;
        internal ServiceResults Results;
    }

    internal unsafe struct ServiceEntry
    {
        internal const int MaxNameChars = 256;

        internal ulong Lifetime;
        internal uint Flags;
        internal ushort NameLength;
        internal ushort Reserved;
        internal fixed char Name[MaxNameChars];
        internal ServiceRun Run;
    }

    // Shared by every process that writes this SYSTEM hive. Writers hold the hive lock and never take KernelLock.
    internal sealed unsafe class ScmDatabase : IDisposable
    {
        private const uint Magic = 0x43565342;
        private const uint Version = 2;
        private const ulong ReadyValue = 0x59444145524D4353;

        private const int MagicField = 0x00;
        private const int VersionField = 0x04;
        private const int RecordCapacityField = 0x08;
        private const int ReferenceCapacityField = 0x0C;
        private const int RecordStrideField = 0x10;
        private const int ReferenceStrideField = 0x14;
        private const int LifetimeCounterField = 0x18;
        private const int JournalKindField = 0x20;
        private const int JournalRecordField = 0x24;
        private const int JournalLifetimeField = 0x28;
        private const int ChangeCounterField = 0x30;
        private const int SequenceCounterField = 0x38;
        private const int ReadyField = 0x40;
        private const int HeaderBytes = 0x80;

        private const int PublicationField = 0x00;
        private const int FirstCopyField = 0x08;
        private static readonly int CopyBytes = (sizeof(ServiceEntry) + 7) & ~7;
        private static readonly int RecordStride = (FirstCopyField + 2 * CopyBytes + 63) & ~63;

        private const int ReferenceHolderField = 0x00;
        private const int ReferenceLifetimeField = 0x08;
        private const int ReferenceRecordField = 0x10;
        private const int ReferenceCountField = 0x14;
        private const int ReferenceStride = 0x20;

        private const int ReadAttempts = 64;

        internal const uint FlagDeletePending = 1;

        // Use a new file name for a layout change. Each member keeps its mapping for the life of the guest.
        internal const string FileSuffix = ".scm";

        internal const string RetiredFileSuffix = ".services";

        internal enum Operation : uint
        {
            None = 0,
            Create = 1,
            Delete = 2,
            Finalize = 3,
        }

        private const string ServicesPath = "\\ControlSet001\\Services\\";

        private static int BusyReadsLogged;

        private readonly SessionMapping Table;
        private readonly int RecordCapacity;
        private readonly int ReferenceCapacity;
        private readonly long RecordsOffset;
        private readonly long ReferencesOffset;

        private readonly Dictionary<int, ServiceEntry> Working = new Dictionary<int, ServiceEntry>();

        // A private view of the hive, so this database reads and writes off the mounted view that syscalls use.
        internal Hive View { get; }

        private ScmDatabase(Hive View, SessionMapping Table, int RecordCapacity, int ReferenceCapacity)
        {
            this.View = View;
            this.Table = Table;
            this.RecordCapacity = RecordCapacity;
            this.ReferenceCapacity = ReferenceCapacity;
            RecordsOffset = HeaderBytes;
            ReferencesOffset = RecordsOffset + (long)RecordCapacity * RecordStride;
        }

        internal static string KeyPath(string Name) => ServicesPath + Name;

        internal string MountPoint => View.NtMountPoint;

        internal int Capacity => RecordCapacity;

        internal ulong ChangeCount => Volatile.Read(ref *(ulong*)(Table.Base + ChangeCounterField));

        // Off KernelLock. The file is created and sized only by a holder of the lock that finds it empty or unfinished.
        internal static ScmDatabase Open(Hive Mounted, out bool LockTimedOut)
        {
            LockTimedOut = false;
            Hive View = RegistryManager.OpenSharedView(Mounted);
            if (View?.WriteLock == null)
            {
                View?.Dispose();
                Utils.LogError("[-] SCM: the SYSTEM hive has no shared view, so the service database is unavailable.");
                return null;
            }

            string Location = View.HostPath + FileSuffix;
            if (!View.WriteLock.Enter(Hive.LockTimeoutMilliseconds).IsAcquired())
            {
                View.Dispose();
                Utils.LogError("[-] SCM: the SYSTEM hive lock is not available.");
                LockTimedOut = true;
                return null;
            }

            try
            {
                SessionMapping Table = MapTable(Location, out int Records, out int References);
                if (Table != null)
                    return new ScmDatabase(View, Table, Records, References);
            }
            finally
            {
                View.WriteLock.Exit();
            }

            View.Dispose();
            return null;
        }

        private static long FileBytes(int Records, int References) => HeaderBytes + (long)Records * RecordStride + (long)References * ReferenceStride;

        // The caller holds the hive lock.
        private static SessionMapping MapTable(string Location, out int Records, out int References)
        {
            Records = 0;
            References = 0;
            FileStream Stream;
            try
            {
                Stream = new FileStream(Location, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.ReadWrite | FileShare.Delete);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[-] SCM: cannot open {Location}: {Error.Message}");
                return null;
            }

            long Length;
            Span<byte> Header = stackalloc byte[HeaderBytes];
            try
            {
                Length = Stream.Length;
                if (Length >= HeaderBytes)
                {
                    Stream.Position = 0;
                    Stream.ReadExactly(Header);
                }
            }
            catch (IOException Error)
            {
                Utils.LogError($"[-] SCM: cannot read {Location}: {Error.Message}");
                Stream.Dispose();
                return null;
            }

            bool Ready = Length >= HeaderBytes && BinaryPrimitives.ReadUInt64LittleEndian(Header.Slice(ReadyField)) == ReadyValue;
            if (Ready)
            {
                Records = (int)BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(RecordCapacityField));
                References = (int)BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(ReferenceCapacityField));
                if (BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(MagicField)) != Magic || BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(VersionField)) != Version
                    || BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(RecordStrideField)) != (uint)RecordStride
                    || BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(ReferenceStrideField)) != ReferenceStride
                    || Records <= 0 || Records > MemoryBudget.MaxScmServiceRecords || References <= 0 || References > MemoryBudget.MaxScmServiceReferences
                    || Length != FileBytes(Records, References))
                {
                    Utils.LogError($"[-] SCM: {Location} is not a service database this build reads.");
                    Stream.Dispose();
                    return null;
                }

                return SessionMapping.MapFile(Stream, Length, Location);
            }

            // Empty, or its creator died before it was ready.
            Records = MemoryBudget.ScmServiceRecords;
            References = MemoryBudget.ScmServiceReferences;
            long Bytes = FileBytes(Records, References);
            try
            {
                Stream.SetLength(0);
                Stream.SetLength(Bytes);
            }
            catch (IOException Error)
            {
                Utils.LogError($"[-] SCM: cannot size {Location}: {Error.Message}");
                Stream.Dispose();
                return null;
            }

            SessionMapping Created = SessionMapping.MapFile(Stream, Bytes, Location);
            if (Created == null)
                return null;

            Created.WriteUInt32(MagicField, Magic);
            Created.WriteUInt32(VersionField, Version);
            Created.WriteUInt32(RecordCapacityField, (uint)Records);
            Created.WriteUInt32(ReferenceCapacityField, (uint)References);
            Created.WriteUInt32(RecordStrideField, (uint)RecordStride);
            Created.WriteUInt32(ReferenceStrideField, ReferenceStride);
            Created.WriteUInt64(ReadyField, ReadyValue);
            Created.Flush();
            return Created;
        }

        // A journal found here belongs to a dead or failed operation and is recovered first.
        internal bool Enter(List<HiveChange> Changes, bool ReadsHive = true)
        {
            if (!View.WriteLock.Enter(Hive.LockTimeoutMilliseconds).IsAcquired())
                return false;

            try
            {
                Working.Clear();
                bool Pending = Table.ReadUInt32(JournalKindField) != (uint)Operation.None;
                if (ReadsHive || Pending)
                    View.SyncFromDisk(WriteLockHeld: true);
                RecoverJournal(Changes);
                return true;
            }
            catch (Exception Error)
            {
                Utils.LogError($"[-] SCM: the service database could not be read: {Error.Message}");
                Working.Clear();
                View.WriteLock.Exit();
                return false;
            }
        }

        internal void Exit()
        {
            try
            {
                PublishWorking();
                Table.FlushToDisk();
            }
            finally
            {
                View.WriteLock.Exit();
            }
        }

        private byte* RecordAt(int Record) => Table.Base + RecordsOffset + (long)Record * RecordStride;

        private byte* ReferenceAt(int Index) => Table.Base + ReferencesOffset + (long)Index * ReferenceStride;

        private ServiceEntry* CopyAt(int Record, ulong Word) => (ServiceEntry*)(RecordAt(Record) + FirstCopyField + (long)(Word & 1) * CopyBytes);

        internal List<int> ChangedDeletePending()
        {
            List<int> Marked = null;
            foreach (KeyValuePair<int, ServiceEntry> Changed in Working)
            {
                if (Changed.Value.Lifetime != 0 && (Changed.Value.Flags & FlagDeletePending) != 0)
                    (Marked ??= new List<int>()).Add(Changed.Key);
            }
            return Marked;
        }

        private void PublishWorking()
        {
            if (Working.Count == 0)
                return;

            foreach (KeyValuePair<int, ServiceEntry> Changed in Working)
                Publish(Changed.Key, Changed.Value);
            Working.Clear();
            Interlocked.Increment(ref *(ulong*)(Table.Base + ChangeCounterField));
            SessionPump.RingAll();
        }

        private void Publish(int Record, in ServiceEntry Value)
        {
            ref ulong Word = ref *(ulong*)(RecordAt(Record) + PublicationField);
            ulong Current = Volatile.Read(ref Word);
            ulong Next = (Current + 2) ^ 1;
            *CopyAt(Record, Next) = Value;
            Volatile.Write(ref Word, Next);
        }

        // Caller holds the hive lock.
        internal ref readonly ServiceEntry Current(int Record)
        {
            ref ServiceEntry Changed = ref CollectionsMarshal.GetValueRefOrNullRef(Working, Record);
            if (!Unsafe.IsNullRef(ref Changed))
                return ref Changed;

            return ref *CopyAt(Record, Volatile.Read(ref *(ulong*)(RecordAt(Record) + PublicationField)));
        }

        // Caller holds the hive lock. An Edit of another record can invalidate this reference.
        internal ref ServiceEntry Edit(int Record)
        {
            ref ServiceEntry Changed = ref CollectionsMarshal.GetValueRefOrAddDefault(Working, Record, out bool Existed);
            if (!Existed)
                Changed = *CopyAt(Record, Volatile.Read(ref *(ulong*)(RecordAt(Record) + PublicationField)));
            return ref Changed;
        }

        // Any thread can read without the hive lock.
        internal bool TryRead(int Record, out ServiceEntry Copy)
        {
            Copy = default;
            if ((uint)Record >= (uint)RecordCapacity)
                return false;

            ref ulong Word = ref *(ulong*)(RecordAt(Record) + PublicationField);
            for (int Attempt = 0; Attempt < ReadAttempts; Attempt++)
            {
                ulong Before = Volatile.Read(ref Word);
                Copy = *CopyAt(Record, Before);
                Interlocked.MemoryBarrier();
                if (Volatile.Read(ref Word) == Before)
                    return true;
            }

            if (Interlocked.Exchange(ref BusyReadsLogged, 1) == 0)
                Utils.LogError("[-] SCM: a service record kept changing during a read, so a call answered as a busy database.");
            return false;
        }

        // Caller holds the hive lock. Starts and controls share this sequence.
        internal ulong NextSequence()
        {
            ref ulong Counter = ref *(ulong*)(Table.Base + SequenceCounterField);
            Counter++;
            if (Counter == 0)
                Counter = 1;
            return Counter;
        }

        private void RecoverJournal(List<HiveChange> Changes)
        {
            Operation Kind = (Operation)Table.ReadUInt32(JournalKindField);
            if (Kind == Operation.None)
                return;

            int Record = (int)Table.ReadUInt32(JournalRecordField);
            ulong Lifetime = Table.ReadUInt64(JournalLifetimeField);
            if ((uint)Record < (uint)RecordCapacity && LifetimeOf(Record) == Lifetime && Lifetime != 0)
            {
                string Name = NameOf(Record);
                switch (Kind)
                {
                    case Operation.Create:
                        if (!HasCompleteConfig(Name))
                        {
                            RemoveKey(Name, Changes);
                            FreeRecord(Record);
                        }
                        break;

                    case Operation.Delete:
                        if (WriteDeleteMarks(Name, Changes))
                            SetFlags(Record, FlagsOf(Record) | FlagDeletePending);
                        break;

                    case Operation.Finalize:
                        if (RemoveKey(Name, Changes))
                            FreeRecord(Record);
                        break;
                }
            }

            EndOperation();
        }

        // The journal may refer only to published records.
        internal void BeginOperation(Operation Kind, int Record, ulong Lifetime)
        {
            PublishWorking();
            Table.WriteUInt32(JournalRecordField, (uint)Record);
            Table.WriteUInt64(JournalLifetimeField, Lifetime);
            Table.WriteUInt32(JournalKindField, (uint)Kind);
            Table.FlushToDisk();
        }

        internal void EndOperation()
        {
            PublishWorking();
            Table.WriteUInt32(JournalKindField, (uint)Operation.None);
        }

        internal ulong LifetimeOf(int Record) => Current(Record).Lifetime;

        internal uint FlagsOf(int Record) => Current(Record).Flags;

        internal void SetFlags(int Record, uint Flags) => Edit(Record).Flags = Flags;

        internal string NameOf(int Record) => NameOf(in Current(Record));

        internal static string NameOf(in ServiceEntry Entry)
        {
            int Length = Math.Min((int)Entry.NameLength, ServiceEntry.MaxNameChars);
            fixed (char* Name = Unsafe.AsRef(in Entry).Name)
                return new string(Name, 0, Length);
        }

        internal int FindRecord(string Name)
        {
            for (int Record = 0; Record < RecordCapacity; Record++)
            {
                ref readonly ServiceEntry Entry = ref Current(Record);
                if (Entry.Lifetime != 0 && NameEquals(in Entry, Name))
                    return Record;
            }

            return -1;
        }

        private static bool NameEquals(in ServiceEntry Entry, string Name)
        {
            int Length = Math.Min((int)Entry.NameLength, ServiceEntry.MaxNameChars);
            fixed (char* Stored = Unsafe.AsRef(in Entry).Name)
                return new ReadOnlySpan<char>(Stored, Length).Equals(Name, StringComparison.OrdinalIgnoreCase);
        }

        // -1 when the table is full of records that are still in use.
        internal int ClaimRecord(string Name, out ulong Lifetime)
        {
            Lifetime = 0;
            if (Name.Length > ServiceEntry.MaxNameChars)
                return -1;

            int Free = FindFreeRecord();
            if (Free < 0)
            {
                ReclaimRecords();
                Free = FindFreeRecord();
                if (Free < 0)
                    return -1;
            }

            Lifetime = Table.ReadUInt64(LifetimeCounterField) + 1;
            Table.WriteUInt64(LifetimeCounterField, Lifetime);

            ref ServiceEntry Entry = ref Edit(Free);
            Entry = default;
            Entry.Lifetime = Lifetime;
            Entry.NameLength = (ushort)Name.Length;
            fixed (char* Stored = Entry.Name)
                Name.AsSpan().CopyTo(new Span<char>(Stored, ServiceEntry.MaxNameChars));
            Entry.Run.State = ServiceState.Stopped;
            Entry.Run.Win32ExitCode = ServiceState.NeverStarted;
            return Free;
        }

        private int FindFreeRecord()
        {
            for (int Record = 0; Record < RecordCapacity; Record++)
            {
                if (LifetimeOf(Record) == 0)
                    return Record;
            }

            return -1;
        }

        internal void FreeRecord(int Record)
        {
            ulong Lifetime = LifetimeOf(Record);
            for (int Index = 0; Index < ReferenceCapacity; Index++)
            {
                byte* Entry = ReferenceAt(Index);
                if (*(ulong*)(Entry + ReferenceHolderField) != 0 && *(uint*)(Entry + ReferenceRecordField) == (uint)Record
                    && *(ulong*)(Entry + ReferenceLifetimeField) == Lifetime)
                    *(ulong*)(Entry + ReferenceHolderField) = 0;
            }

            Edit(Record) = default;
        }

        private void ReclaimRecords()
        {
            for (int Record = 0; Record < RecordCapacity; Record++)
            {
                if (LifetimeOf(Record) != 0 && (FlagsOf(Record) & FlagDeletePending) == 0 && !IsInUse(Record))
                    FreeRecord(Record);
            }
        }

        internal bool IsInUse(int Record)
        {
            if (HasLiveReference(Record))
                return true;

            ref readonly ServiceRun Run = ref Current(Record).Run;
            if (Run.Phase != ServiceRunPhase.None)
            {
                ulong Owner = Run.Holder != 0 ? Run.Holder : Run.Launcher;
                if (Owner == 0 || GuestSession.MayHolderBeAlive(Owner))
                    return true;
            }

            for (int Index = 0; Index < ServiceRun.DepartureCount; Index++)
            {
                if (GuestSession.MayHolderBeAlive(Run.Departing[Index].Holder))
                    return true;
            }

            for (int Index = 0; Index < ServiceRun.ResultCount; Index++)
            {
                ref readonly ServiceResult Result = ref Run.Results[Index];
                if (Result.Kind != ServiceResultKind.Free && Result.Detached == 0 && GuestSession.MayHolderBeAlive(Result.Owner))
                    return true;
            }

            return false;
        }

        internal bool AddReference(int Record)
        {
            ulong Lifetime = LifetimeOf(Record);
            int Free = -1;
            for (int Index = 0; Index < ReferenceCapacity; Index++)
            {
                byte* Entry = ReferenceAt(Index);
                ulong Holder = *(ulong*)(Entry + ReferenceHolderField);
                if (Holder == GuestSession.OwnHolder && *(uint*)(Entry + ReferenceRecordField) == (uint)Record && *(ulong*)(Entry + ReferenceLifetimeField) == Lifetime)
                {
                    if (*(uint*)(Entry + ReferenceCountField) == uint.MaxValue)
                        return false;

                    (*(uint*)(Entry + ReferenceCountField))++;
                    return true;
                }

                if (Holder == 0 && Free < 0)
                    Free = Index;
            }

            if (Free < 0)
            {
                DropDeadReferences();
                for (int Index = 0; Index < ReferenceCapacity && Free < 0; Index++)
                {
                    if (*(ulong*)(ReferenceAt(Index) + ReferenceHolderField) == 0)
                        Free = Index;
                }

                if (Free < 0)
                    return false;
            }

            byte* Claimed = ReferenceAt(Free);
            *(uint*)(Claimed + ReferenceRecordField) = (uint)Record;
            *(ulong*)(Claimed + ReferenceLifetimeField) = Lifetime;
            *(uint*)(Claimed + ReferenceCountField) = 1;
            *(ulong*)(Claimed + ReferenceHolderField) = GuestSession.OwnHolder;
            return true;
        }

        internal void ReleaseReference(int Record, ulong Lifetime)
        {
            for (int Index = 0; Index < ReferenceCapacity; Index++)
            {
                byte* Entry = ReferenceAt(Index);
                if (*(ulong*)(Entry + ReferenceHolderField) != GuestSession.OwnHolder || *(uint*)(Entry + ReferenceRecordField) != (uint)Record
                    || *(ulong*)(Entry + ReferenceLifetimeField) != Lifetime)
                    continue;

                uint Count = *(uint*)(Entry + ReferenceCountField);
                if (Count <= 1)
                    *(ulong*)(Entry + ReferenceHolderField) = 0;
                else
                    *(uint*)(Entry + ReferenceCountField) = Count - 1;
                return;
            }
        }

        // Every reference of this process, at shutdown. The records that lose their last reference are returned.
        internal void ReleaseOwnReferences(HashSet<int> Records)
        {
            for (int Index = 0; Index < ReferenceCapacity; Index++)
            {
                byte* Entry = ReferenceAt(Index);
                if (*(ulong*)(Entry + ReferenceHolderField) != GuestSession.OwnHolder)
                    continue;

                *(ulong*)(Entry + ReferenceHolderField) = 0;
                int Record = (int)*(uint*)(Entry + ReferenceRecordField);
                if ((uint)Record < (uint)RecordCapacity)
                    Records.Add(Record);
            }
        }

        // Drops the references of processes that are gone.
        internal bool HasLiveReference(int Record)
        {
            ulong Lifetime = LifetimeOf(Record);
            bool Live = false;
            for (int Index = 0; Index < ReferenceCapacity; Index++)
            {
                byte* Entry = ReferenceAt(Index);
                ulong Holder = *(ulong*)(Entry + ReferenceHolderField);
                if (Holder == 0 || *(uint*)(Entry + ReferenceRecordField) != (uint)Record || *(ulong*)(Entry + ReferenceLifetimeField) != Lifetime)
                    continue;

                if (GuestSession.MayHolderBeAlive(Holder))
                    Live = true;
                else
                    *(ulong*)(Entry + ReferenceHolderField) = 0;
            }

            return Live;
        }

        private void DropDeadReferences()
        {
            for (int Index = 0; Index < ReferenceCapacity; Index++)
            {
                byte* Entry = ReferenceAt(Index);
                ulong Holder = *(ulong*)(Entry + ReferenceHolderField);
                if (Holder != 0 && !GuestSession.MayHolderBeAlive(Holder))
                    *(ulong*)(Entry + ReferenceHolderField) = 0;
            }
        }

        internal bool KeyExists(string Name) => View.Reader.TryOpenPath(KeyPath(Name), out _);

        internal bool TryGetValue(string Name, string Value, out ValueNode Found) => View.TryGetValue(KeyPath(Name), Value, out Found);

        // The values CreateServiceW writes before anything else can read the service.
        private bool HasCompleteConfig(string Name)
            => TryGetValue(Name, "Type", out _) && TryGetValue(Name, "Start", out _) && TryGetValue(Name, "ErrorControl", out _) && TryGetValue(Name, "ImagePath", out _);

        internal bool Update(Func<HiveUpdate, bool> Write, List<HiveChange> Changes) => View.TryUpdate(Write, Changes);

        // NT: DeleteService writes DeleteFlag and rewrites the start type as disabled.
        internal bool WriteDeleteMarks(string Name, List<HiveChange> Changes)
        {
            string Key = KeyPath(Name);
            return Update(Writer => Writer.TrySetValue(Key, "DeleteFlag", WinSysHelper.RegDword, DwordBytes(1))
                && Writer.TrySetValue(Key, "Start", WinSysHelper.RegDword, DwordBytes(4)), Changes);
        }

        // The key and every subkey, deepest first. A key that is already gone counts as removed.
        internal bool RemoveKey(string Name, List<HiveChange> Changes)
        {
            if (!KeyExists(Name))
                return true;

            return Update(Writer => RemoveTree(Writer, KeyPath(Name), 0), Changes);
        }

        private const int MaxTreeDepth = 32;

        private static bool RemoveTree(HiveUpdate Writer, string Key, int Depth)
        {
            if (Depth > MaxTreeDepth)
                return false;

            if (Writer.TryGetSubKeyNames(Key, out ICollection<string> Names))
            {
                foreach (string Sub in new List<string>(Names))
                {
                    if (!RemoveTree(Writer, Key + "\\" + Sub, Depth + 1))
                        return false;
                }
            }

            return Writer.TryDeleteKey(Key);
        }

        internal static byte[] DwordBytes(uint Value)
        {
            byte[] Data = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(Data, Value);
            return Data;
        }

        internal static byte[] StringBytes(string Value) => Encoding.Unicode.GetBytes(Value + "\0");

        public void Dispose()
        {
            Table.Dispose();
            View.Dispose();
        }
    }

    internal static class ServiceState
    {
        internal const uint Stopped = 1;
        internal const uint StartPending = 2;
        internal const uint StopPending = 3;
        internal const uint Running = 4;
        internal const uint ContinuePending = 5;
        internal const uint NeverStarted = 1077;
    }
}
