using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The service database of one SYSTEM hive, shared by every emulator process that writes that hive. The services
    // are the hive's keys. The table beside the hive keeps what services.exe keeps in memory: which services are
    // open, by whom, and which wait for deletion. Every use holds the hive's own lock, which every writer of the hive
    // takes, so a service operation and its hive writes are one step for all processes. A holder of that lock never
    // takes KernelLock.
    internal sealed unsafe class ScmDatabase : IDisposable
    {
        private const uint Magic = 0x43565342;
        private const uint Version = 1;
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
        private const int ReadyField = 0x38;
        private const int HeaderBytes = 0x40;

        private const int RecordLifetimeField = 0x00;
        private const int RecordFlagsField = 0x08;
        private const int RecordNameLengthField = 0x0C;
        private const int RecordNameField = 0x10;
        private const int MaxNameChars = 256;
        private const int RecordStride = 0x240;

        private const int ReferenceHolderField = 0x00;
        private const int ReferenceLifetimeField = 0x08;
        private const int ReferenceRecordField = 0x10;
        private const int ReferenceCountField = 0x14;
        private const int ReferenceStride = 0x20;

        internal const uint FlagDeletePending = 1;

        // The file sits beside its hive and belongs to it. An import that replaces the hive drops it.
        internal const string FileSuffix = ".services";

        internal enum Operation : uint
        {
            None = 0,
            Create = 1,
            Delete = 2,
            Finalize = 3,
        }

        private const string ServicesPath = "\\ControlSet001\\Services\\";

        private readonly SessionMapping Table;
        private readonly int RecordCapacity;
        private readonly int ReferenceCapacity;
        private readonly long RecordsOffset;
        private readonly long ReferencesOffset;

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
                    || BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(RecordStrideField)) != RecordStride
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
            Created.WriteUInt32(RecordStrideField, RecordStride);
            Created.WriteUInt32(ReferenceStrideField, ReferenceStride);
            Created.WriteUInt64(ReadyField, ReadyValue);
            Created.Flush();
            return Created;
        }

        // Takes the hive lock for one operation. An operation runs only while its process holds the lock, so a journal
        // found here was left by one that died or failed, and is completed first. Changes gets its hive changes.
        internal bool Enter(List<HiveChange> Changes)
        {
            if (!View.WriteLock.Enter(Hive.LockTimeoutMilliseconds).IsAcquired())
                return false;

            try
            {
                View.SyncFromDisk(WriteLockHeld: true);
                RecoverJournal(Changes);
                return true;
            }
            catch (Exception Error)
            {
                Utils.LogError($"[-] SCM: the service database could not be read: {Error.Message}");
                View.WriteLock.Exit();
                return false;
            }
        }

        internal void Exit()
        {
            try
            {
                Table.Flush();
            }
            finally
            {
                View.WriteLock.Exit();
            }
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

        internal void BeginOperation(Operation Kind, int Record, ulong Lifetime)
        {
            Table.WriteUInt32(JournalRecordField, (uint)Record);
            Table.WriteUInt64(JournalLifetimeField, Lifetime);
            Table.WriteUInt32(JournalKindField, (uint)Kind);
            Table.Flush();
        }

        internal void EndOperation() => Table.WriteUInt32(JournalKindField, (uint)Operation.None);

        private byte* RecordAt(int Record) => Table.Base + RecordsOffset + (long)Record * RecordStride;

        private byte* ReferenceAt(int Index) => Table.Base + ReferencesOffset + (long)Index * ReferenceStride;

        internal ulong LifetimeOf(int Record) => *(ulong*)(RecordAt(Record) + RecordLifetimeField);

        internal uint FlagsOf(int Record) => *(uint*)(RecordAt(Record) + RecordFlagsField);

        internal void SetFlags(int Record, uint Flags) => *(uint*)(RecordAt(Record) + RecordFlagsField) = Flags;

        internal string NameOf(int Record) => new string(NameSpanOf(Record));

        private ReadOnlySpan<char> NameSpanOf(int Record)
        {
            byte* Entry = RecordAt(Record);
            int Length = Math.Min((int)*(ushort*)(Entry + RecordNameLengthField), MaxNameChars);
            return new ReadOnlySpan<char>(Entry + RecordNameField, Length);
        }

        internal int FindRecord(string Name)
        {
            for (int Record = 0; Record < RecordCapacity; Record++)
            {
                if (LifetimeOf(Record) != 0 && NameSpanOf(Record).Equals(Name, StringComparison.OrdinalIgnoreCase))
                    return Record;
            }

            return -1;
        }

        // -1 when the table is full of records that are still in use.
        internal int ClaimRecord(string Name, out ulong Lifetime)
        {
            Lifetime = 0;
            if (Name.Length > MaxNameChars)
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

            byte* Entry = RecordAt(Free);
            *(uint*)(Entry + RecordFlagsField) = 0;
            *(ushort*)(Entry + RecordNameLengthField) = (ushort)Name.Length;
            Name.AsSpan().CopyTo(new Span<char>(Entry + RecordNameField, MaxNameChars));
            *(ulong*)(Entry + RecordLifetimeField) = Lifetime;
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

            *(ulong*)(RecordAt(Record) + RecordLifetimeField) = 0;
        }

        // A record with no live reference and no pending delete has nothing services.exe would keep.
        private void ReclaimRecords()
        {
            for (int Record = 0; Record < RecordCapacity; Record++)
            {
                if (LifetimeOf(Record) != 0 && (FlagsOf(Record) & FlagDeletePending) == 0 && !HasLiveReference(Record))
                    FreeRecord(Record);
            }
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
}
