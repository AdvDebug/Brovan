using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal static class SteamAppApprovals
    {
        private const string FileName = "steam-approvals.json";
        private const string LockName = "BrovanSteamApprovals";
        private const int MaxFileBytes = 256 << 10;
        private const int LockWaitMilliseconds = 5000;
        private const long RefreshMilliseconds = 24 * 60 * 60 * 1000;

        private struct Entry
        {
            public string Folder;
            public uint AppId;
            public bool Allowed;
            public long Used;
        }

        private enum StoreState
        {
            Read,
            Replaceable,
            Unreadable,
        }

        private static readonly string StorePath = Path.Combine(AppContext.BaseDirectory, FileName);

        private static StringComparison FolderComparison => GeneralHelper.IsWindows ? StringComparison.OrdinalIgnoreCase : StringComparison.Ordinal;

        internal static bool TryGet(string Folder, uint AppId, out bool Allowed)
        {
            Allowed = false;
            List<Entry> Entries;

            // Windows does not replace a file that a reader holds open, so readers take the lock as well. A reader
            // that cannot get it reads all the same, because it changes nothing.
            using (Mutex Lock = TryEnterLock(out bool Held))
            {
                try
                {
                    Load(out Entries);
                }
                finally
                {
                    if (Held)
                        Lock.ReleaseMutex();
                }
            }

            int Index = Find(Entries, Folder, AppId);
            if (Index < 0)
                return false;

            Allowed = Entries[Index].Allowed;
            if (Now() - Entries[Index].Used > RefreshMilliseconds)
                Update(Folder, AppId, null);

            return true;
        }

        internal static void Store(string Folder, uint AppId, bool Allowed) => Update(Folder, AppId, Allowed);

        // A null answer renews the stamp of the answer that is stored now, and adds none.
        private static void Update(string Folder, uint AppId, bool? Allowed)
        {
            using Mutex Lock = TryEnterLock(out bool Held);
            if (Lock != null && !Held)
            {
                Utils.LogError($"[BrovSteam] Another process holds {FileName}, so the answer for app {AppId} is not stored.");
                return;
            }

            try
            {
                if (Load(out List<Entry> Entries) == StoreState.Unreadable)
                {
                    Utils.LogError($"[BrovSteam] {FileName} cannot be read, so the answer for app {AppId} is not stored.");
                    return;
                }

                int Index = Find(Entries, Folder, AppId);
                if (Allowed is bool Answer)
                {
                    if (Index >= 0)
                        Entries.RemoveAt(Index);
                    Entries.Add(new Entry { Folder = Folder, AppId = AppId, Allowed = Answer, Used = Now() });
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

                while (Entries.Count > MemoryBudget.SteamApprovals)
                    Entries.RemoveAt(Oldest(Entries));

                Save(Entries);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[BrovSteam] Cannot store the answer for app {AppId}: {Error.Message}");
            }
            finally
            {
                if (Held)
                    Lock.ReleaseMutex();
            }
        }

        // Null on a host without named mutexes, which still stores answers but cannot keep a second process out.
        private static Mutex TryEnterLock(out bool Held)
        {
            Held = false;
            Mutex Lock;
            try
            {
                Lock = new Mutex(false, LockName);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException or PlatformNotSupportedException or WaitHandleCannotBeOpenedException)
            {
                return null;
            }

            try
            {
                Held = Lock.WaitOne(LockWaitMilliseconds);
            }
            catch (AbandonedMutexException)
            {
                Held = true;
            }

            return Lock;
        }

        private static long Now() => DateTimeOffset.UtcNow.ToUnixTimeMilliseconds();

        private static int Find(List<Entry> Entries, string Folder, uint AppId)
        {
            for (int i = 0; i < Entries.Count; i++)
            {
                if (Entries[i].AppId == AppId && string.Equals(Entries[i].Folder, Folder, FolderComparison))
                    return i;
            }

            return -1;
        }

        // A guest can make any number of folders to be asked about, so their answers go before the ones it cannot make.
        private static int Oldest(List<Entry> Entries)
        {
            int Index = -1;
            bool IndexWritable = false;
            for (int i = 0; i < Entries.Count; i++)
            {
                bool Writable = GeneralHelper.IO.IsGuestWritable(Entries[i].Folder);
                if (Index < 0 || (Writable && !IndexWritable) || (Writable == IndexWritable && Entries[i].Used < Entries[Index].Used))
                {
                    Index = i;
                    IndexWritable = Writable;
                }
            }

            return Index;
        }

        // A missing or damaged file may be replaced. One that cannot be read now may hold answers, so it is kept.
        private static StoreState Load(out List<Entry> Entries)
        {
            Entries = new List<Entry>();
            byte[] Data;
            try
            {
                using FileStream Stream = new FileStream(StorePath, FileMode.Open, FileAccess.Read, FileShare.Read);
                if (Stream.Length > MaxFileBytes)
                {
                    Utils.LogError($"[BrovSteam] {FileName} is larger than {MaxFileBytes} bytes, so its answers are not used.");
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
                Utils.LogError($"[BrovSteam] Cannot read {FileName}: {Error.Message}");
                return StoreState.Unreadable;
            }

            try
            {
                using JsonDocument Document = JsonDocument.Parse(Data);
                if (!Document.RootElement.TryGetProperty("entries", out JsonElement List) || List.ValueKind != JsonValueKind.Array)
                    return StoreState.Replaceable;

                foreach (JsonElement Item in List.EnumerateArray())
                {
                    if (Entries.Count >= MemoryBudget.SteamApprovals)
                        break;

                    if (Item.TryGetProperty("dir", out JsonElement Folder) && Folder.ValueKind == JsonValueKind.String &&
                        Item.TryGetProperty("app", out JsonElement App) && App.ValueKind == JsonValueKind.Number && App.TryGetUInt32(out uint AppId) &&
                        Item.TryGetProperty("allow", out JsonElement Allow) && (Allow.ValueKind == JsonValueKind.True || Allow.ValueKind == JsonValueKind.False))
                    {
                        long Used = Item.TryGetProperty("used", out JsonElement Stamp) && Stamp.ValueKind == JsonValueKind.Number && Stamp.TryGetInt64(out long Value) ? Value : 0;
                        Entries.Add(new Entry { Folder = Folder.GetString(), AppId = AppId, Allowed = Allow.GetBoolean(), Used = Used });
                    }
                }

                return StoreState.Read;
            }
            catch (JsonException Error)
            {
                Utils.LogError($"[BrovSteam] {FileName} is damaged, so its answers are not used: {Error.Message}");
                Entries.Clear();
                return StoreState.Replaceable;
            }
        }

        // Answers are dropped until the file fits what Load reads.
        private static void Save(List<Entry> Entries)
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

        private static byte[] Serialize(List<Entry> Entries)
        {
            ArrayBufferWriter<byte> Buffer = new ArrayBufferWriter<byte>();
            using (Utf8JsonWriter Writer = new Utf8JsonWriter(Buffer, new JsonWriterOptions { Indented = true }))
            {
                Writer.WriteStartObject();
                Writer.WriteStartArray("entries");
                foreach (Entry Item in Entries)
                {
                    Writer.WriteStartObject();
                    Writer.WriteString("dir", Item.Folder);
                    Writer.WriteNumber("app", Item.AppId);
                    Writer.WriteBoolean("allow", Item.Allowed);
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
