using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;

namespace Brovan.Core.Helpers
{
    // One answer per program kept between runs, shared by the Brovan processes of one directory.
    internal sealed class ProgramRecordStore<T> where T : struct
    {
        private const int MaxFileBytes = 256 << 10;
        private const int LockWaitMilliseconds = 5000;
        private const long RefreshMilliseconds = 24 * 60 * 60 * 1000;

        internal delegate bool RecordReader(JsonElement Item, out T Record);

        private struct Entry
        {
            public T Record;
            public long Used;
        }

        private enum StoreState
        {
            Read,
            Replaceable,
            Unreadable,
        }

        private readonly string FileName;
        private readonly string StorePath;
        private readonly string LockName;
        private readonly int Capacity;
        private readonly string LogTag;
        private readonly RecordReader Read;
        private readonly Action<Utf8JsonWriter, T> Write;
        private readonly Func<T, T, bool> SameKey;
        private readonly Func<T, string> HostPathOf;
        private readonly Func<T, string> Describe;

        // Capacity must not vary by memory profile: Save writes back only what Load read.
        internal ProgramRecordStore(string FileName, string LockName, int Capacity, string LogTag, RecordReader Read,
            Action<Utf8JsonWriter, T> Write, Func<T, T, bool> SameKey, Func<T, string> HostPathOf, Func<T, string> Describe)
        {
            this.FileName = FileName;
            StorePath = Path.Combine(AppContext.BaseDirectory, FileName);
            this.LockName = LockName;
            this.Capacity = Capacity;
            this.LogTag = LogTag;
            this.Read = Read;
            this.Write = Write;
            this.SameKey = SameKey;
            this.HostPathOf = HostPathOf;
            this.Describe = Describe;
        }

        internal bool TryGet(T Key, out T Record)
        {
            Record = default;
            List<Entry> Entries;

            // Windows does not replace a file a reader holds open, so readers lock too.
            using (CrossProcessLock Lock = TryEnterLock(out bool Held))
            {
                try
                {
                    Load(out Entries);
                }
                finally
                {
                    if (Held)
                        Lock.Exit();
                }
            }

            int Index = Find(Entries, Key);
            if (Index < 0)
                return false;

            Record = Entries[Index].Record;
            if (Now() - Entries[Index].Used > RefreshMilliseconds)
                Change(Key, Stored => null);

            return true;
        }

        internal void Store(T Record) => Change(Record, Stored => Record);

        // Apply runs under the lock; a null result only renews the stored record's stamp.
        internal void Change(T Key, Func<T?, T?> Apply)
        {
            using CrossProcessLock Lock = TryEnterLock(out bool Held);
            if (!Held)
            {
                Utils.LogError($"[{LogTag}] {FileName} cannot be locked, so {Describe(Key)} is not stored.");
                return;
            }

            try
            {
                if (Load(out List<Entry> Entries) == StoreState.Unreadable)
                {
                    Utils.LogError($"[{LogTag}] {FileName} cannot be read, so {Describe(Key)} is not stored.");
                    return;
                }

                int Index = Find(Entries, Key);
                if (Apply(Index >= 0 ? Entries[Index].Record : null) is T Value)
                {
                    if (Index >= 0)
                        Entries.RemoveAt(Index);
                    Entries.Add(new Entry { Record = Value, Used = Now() });
                }
                else if (Index >= 0)
                {
                    Entry Renewed = Entries[Index];
                    Renewed.Used = Now();
                    Entries[Index] = Renewed;
                }
                else
                {
                    return;
                }

                while (Entries.Count > Capacity)
                    Entries.RemoveAt(Oldest(Entries));

                Save(Entries);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[{LogTag}] Cannot store {Describe(Key)}: {Error.Message}");
            }
            finally
            {
                if (Held)
                    Lock.Exit();
            }
        }

        // Null on a host that refuses the lock.
        private CrossProcessLock TryEnterLock(out bool Held)
        {
            CrossProcessLock Lock = CrossProcessLock.Open(LockName, Path.GetDirectoryName(StorePath));
            Held = Lock != null && Lock.Enter(LockWaitMilliseconds).IsAcquired();
            return Lock;
        }

        private static long Now() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        private int Find(List<Entry> Entries, T Key)
        {
            for (int i = 0; i < Entries.Count; i++)
            {
                if (SameKey(Entries[i].Record, Key))
                    return i;
            }

            return -1;
        }

        // A guest can create any number of guest-writable programs, so their records go first.
        private int Oldest(List<Entry> Entries)
        {
            int Index = -1;
            bool IndexWritable = false;
            for (int i = 0; i < Entries.Count; i++)
            {
                bool Writable = GeneralHelper.IO.IsGuestWritable(HostPathOf(Entries[i].Record));
                if (Index < 0 || (Writable && !IndexWritable) || (Writable == IndexWritable && Entries[i].Used < Entries[Index].Used))
                {
                    Index = i;
                    IndexWritable = Writable;
                }
            }

            return Index;
        }

        // A file that cannot be read now may hold records, so it is kept.
        private StoreState Load(out List<Entry> Entries)
        {
            Entries = new List<Entry>();
            byte[] Data;
            try
            {
                using FileStream Stream = new FileStream(StorePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (Stream.Length > MaxFileBytes)
                {
                    Utils.LogError($"[{LogTag}] {FileName} is larger than {MaxFileBytes} bytes, so its answers are not used.");
                    return StoreState.Replaceable;
                }

                Data = new byte[Stream.Length];
                Stream.ReadExactly(Data);
            }
            catch (Exception Error) when (Error is FileNotFoundException or DirectoryNotFoundException)
            {
                return StoreState.Replaceable;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError($"[{LogTag}] Cannot read {FileName}: {Error.Message}");
                return StoreState.Unreadable;
            }

            try
            {
                using JsonDocument Document = JsonDocument.Parse(Data);
                if (!Document.RootElement.TryGetProperty("entries", out JsonElement List) || List.ValueKind != JsonValueKind.Array)
                    return StoreState.Replaceable;

                foreach (JsonElement Item in List.EnumerateArray())
                {
                    if (Entries.Count >= Capacity)
                        break;

                    if (Item.ValueKind == JsonValueKind.Object && Read(Item, out T Record))
                    {
                        long Used = Item.TryGetProperty("used", out JsonElement Stamp) && Stamp.ValueKind == JsonValueKind.Number && Stamp.TryGetInt64(out long Value) ? Value : 0;
                        Entries.Add(new Entry { Record = Record, Used = Used });
                    }
                }

                return StoreState.Read;
            }
            catch (JsonException Error)
            {
                Utils.LogError($"[{LogTag}] {FileName} is damaged, so its answers are not used: {Error.Message}");
                Entries.Clear();
                return StoreState.Replaceable;
            }
        }

        // Records are dropped until the file fits what Load reads.
        private void Save(List<Entry> Entries)
        {
            byte[] Data = Serialize(Entries);
            while (Data.Length > MaxFileBytes && Entries.Count != 0)
            {
                Entries.RemoveAt(Oldest(Entries));
                Data = Serialize(Entries);
            }

            string Temporary = $"{StorePath}.{Environment.ProcessId}.tmp";
            try
            {
                File.WriteAllBytes(Temporary, Data);
                File.Move(Temporary, StorePath, true);
            }
            catch
            {
                File.Delete(Temporary);
                throw;
            }
        }

        private byte[] Serialize(List<Entry> Entries)
        {
            ArrayBufferWriter<byte> Buffer = new ArrayBufferWriter<byte>();
            using (Utf8JsonWriter Writer = new Utf8JsonWriter(Buffer, new JsonWriterOptions { Indented = true }))
            {
                Writer.WriteStartObject();
                Writer.WriteStartArray("entries");
                foreach (Entry Item in Entries)
                {
                    Writer.WriteStartObject();
                    Write(Writer, Item.Record);
                    Writer.WriteNumber("used", Item.Used);
                    Writer.WriteEndObject();
                }

                Writer.WriteEndArray();
                Writer.WriteEndObject();
            }

            return Buffer.WrittenSpan.ToArray();
        }
    }
}
