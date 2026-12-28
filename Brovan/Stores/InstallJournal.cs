using System;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

namespace Brovan.Stores
{
    internal sealed record InstallGeneration(string Source, string Operation, bool Staged, string Version, string LaunchExe,
        string LaunchCommand, string Namespace, string Item)
    {
        public const string AllContent = "all";
        private const int MaxText = 8192;
        private readonly string _buildKey;

        public string Selection { get; init; } = AllContent;

        public InstallGeneration Base { get; init; }

        public bool Legacy { get; init; }

        public string LaunchDirectory { get; init; } = "";

        // Null for a generation recorded before the mark existed.
        public bool? MayNeedSteam { get; init; }

        public string BuildKey
        {
            get => _buildKey ?? Source;
            init => _buildKey = value == Source ? null : value;
        }

        public string Identity => Source + ":" + Selection;

        public static InstallGeneration FromLegacy(byte[] digest) =>
            new(Convert.ToHexString(digest), "", false, "", "", "", "", "") { Legacy = true };

        public byte[] Serialize()
        {
            using MemoryStream buffer = new();
            using (Utf8JsonWriter writer = new(buffer))
                Write(writer, this);
            return buffer.ToArray();
        }

        private static void Write(Utf8JsonWriter writer, InstallGeneration generation)
        {
            writer.WriteStartObject();
            writer.WriteString("source", generation.Source);
            writer.WriteString("selection", generation.Selection);
            writer.WriteString("operation", generation.Operation);
            writer.WriteBoolean("staged", generation.Staged);
            writer.WriteString("version", generation.Version);
            writer.WriteString("launchExe", generation.LaunchExe);
            writer.WriteString("launchCommand", generation.LaunchCommand);
            writer.WriteString("namespace", generation.Namespace);
            writer.WriteString("item", generation.Item);
            writer.WriteBoolean("legacy", generation.Legacy);
            if (generation._buildKey != null)
                writer.WriteString("buildKey", generation._buildKey);
            if (generation.LaunchDirectory.Length != 0)
                writer.WriteString("launchDirectory", generation.LaunchDirectory);
            if (generation.MayNeedSteam is { } mayNeedSteam)
                writer.WriteBoolean("mayNeedSteam", mayNeedSteam);
            if (generation.Base != null)
            {
                writer.WritePropertyName("base");
                Write(writer, generation.Base);
            }
            writer.WriteEndObject();
        }

        public static InstallGeneration Parse(ReadOnlySpan<byte> json)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(json.ToArray(), new JsonDocumentOptions { MaxDepth = 4 });
                return Read(document.RootElement, true);
            }
            catch (Exception failure) when (failure is JsonException or InvalidOperationException or KeyNotFoundException)
            {
                return null;
            }
        }

        private static InstallGeneration Read(JsonElement element, bool outer)
        {
            InstallGeneration generation = new(Text(element, "source"), Text(element, "operation"),
                element.GetProperty("staged").GetBoolean(), Text(element, "version"), Text(element, "launchExe"),
                Text(element, "launchCommand"), Text(element, "namespace"), Text(element, "item"))
            {
                Selection = Text(element, "selection"),
                Legacy = element.GetProperty("legacy").GetBoolean(),
                BuildKey = element.TryGetProperty("buildKey", out _) ? Text(element, "buildKey") : null,
                LaunchDirectory = element.TryGetProperty("launchDirectory", out _) ? Text(element, "launchDirectory") : "",
                MayNeedSteam = element.TryGetProperty("mayNeedSteam", out JsonElement mark) ? mark.GetBoolean() : null,
            };
            if (generation.LaunchDirectory is not ("" or ".") && !InstallPlan.IsSafeRelativePath(generation.LaunchDirectory))
                return null;
            if (!ManifestCache.IsKey(generation.Source) || !ManifestCache.IsKey(generation.BuildKey) || generation.Selection.Length == 0)
                return null;
            if (outer && element.TryGetProperty("base", out JsonElement baseElement))
            {
                InstallGeneration baseGeneration = Read(baseElement, false);
                if (baseGeneration == null)
                    return null;
                generation = generation with { Base = baseGeneration };
            }
            return generation;
        }

        private static string Text(JsonElement element, string name)
        {
            string text = element.GetProperty(name).GetString() ?? "";
            if (text.Length > MaxText)
                throw new InvalidOperationException("text too long");
            return text;
        }
    }

    internal sealed record FolderState(InstallGeneration Generation, bool Published, bool Staged, bool Switching, bool Removed);

    // A torn record ends replay.
    internal sealed class InstallJournal : IDisposable
    {
        private const byte RecordBegin = 1;
        private const byte RecordChunksApplied = 2;
        private const byte RecordFilesVerified = 3;
        private const byte RecordChunksReset = 4;
        private const byte RecordPublished = 5;
        private const byte RecordFilesUnverified = 6;
        private const byte RecordUnpublished = 7;
        private const byte RecordGeneration = 8;
        private const byte RecordStaged = 9;
        private const byte RecordSwitching = 10;
        private const byte RecordFilesKept = 11;
        private const byte RecordFilesUnkept = 12;
        private const byte RecordChecked = 13;
        private const byte RecordRemoved = 14;
        private const byte RecordOperation = 15;
        private const int MaxRecord = 16 << 20;
        private const int MaxGenerationRecord = 64 << 10;
        private const int MaxIndicesPerRecord = (MaxRecord - 1) / 4;

        private static readonly uint[] CrcTable = BuildCrcTable();

        private readonly FileStream _file;

        private InstallJournal(FileStream file, InstallGeneration generation, int chunks, int files)
        {
            _file = file;
            Generation = generation;
            Applied = new BitArray(chunks);
            Verified = new BitArray(files);
            Kept = new BitArray(files);
        }

        public InstallGeneration Generation { get; private set; }

        public BitArray Applied { get; }

        public BitArray Verified { get; }

        public BitArray Kept { get; }

        public bool Published { get; private set; }

        public bool Staged { get; private set; }

        public bool Switching { get; private set; }

        public bool Checked { get; private set; }

        public bool Removed { get; private set; }

        public static FolderState Scan(string path)
        {
            FileStream file;
            try
            {
                file = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read, 1, FileOptions.None);
            }
            catch (Exception missing) when (missing is FileNotFoundException or DirectoryNotFoundException)
            {
                return null;
            }
            using (file)
            {
                InstallGeneration generation = null;
                bool published = false, staged = false, switching = false, removed = false;
                foreach (byte[] payload in Records(file))
                {
                    if (generation == null)
                    {
                        generation = First(payload);
                        if (generation == null)
                            return null;
                        continue;
                    }
                    if (!WellFormed(payload))
                        break;
                    switch (payload[0])
                    {
                        case RecordOperation: generation = WithOperation(generation, payload); break;
                        case RecordPublished: published = true; staged = false; switching = false; break;
                        case RecordUnpublished: published = false; break;
                        case RecordStaged: staged = true; break;
                        case RecordSwitching: switching = true; break;
                        case RecordFilesUnverified: staged = false; break;
                        case RecordRemoved: removed = true; break;
                    }
                }
                return generation == null ? null : new FolderState(generation, published, staged, switching, removed);
            }
        }

        private static InstallGeneration First(byte[] payload)
        {
            if (payload[0] == RecordBegin)
                return payload.Length == 21 ? InstallGeneration.FromLegacy(payload.AsSpan(1).ToArray()) : null;
            if (payload[0] == RecordGeneration && payload.Length <= MaxGenerationRecord)
                return InstallGeneration.Parse(payload.AsSpan(1));
            return null;
        }

        private static IEnumerable<byte[]> Records(FileStream file)
        {
            byte[] header = new byte[8];
            while (file.Position + 8 <= file.Length)
            {
                file.ReadExactly(header);
                int length = BinaryPrimitives.ReadInt32LittleEndian(header);
                uint crc = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(4));
                if (length <= 0 || length > MaxRecord || file.Position + length > file.Length)
                    yield break;
                byte[] payload = new byte[length];
                file.ReadExactly(payload);
                if (Crc32(payload) != crc)
                    yield break;
                yield return payload;
            }
        }

        public static InstallJournal Create(string path, InstallGeneration generation, int chunks, int files,
            IReadOnlyList<int> kept, bool published)
        {
            byte[] serialized = generation.Serialize();
            if (serialized.Length + 1 > MaxGenerationRecord)
                throw new StoreException(StoreFailure.Failed, "The game's install record is too large.");
            byte[] first = new byte[1 + serialized.Length];
            first[0] = RecordGeneration;
            serialized.CopyTo(first, 1);
            List<byte[]> records = new() { first };
            AddIndexRecords(records, RecordFilesKept, kept);
            AddIndexRecords(records, RecordFilesVerified, kept);
            if (published)
                records.Add(new[] { RecordPublished });

            string fresh = path + ".new";
            using (FileStream file = new(fresh, FileMode.Create, FileAccess.Write, FileShare.None, 1, FileOptions.None))
            {
                file.Write(Frame(records));
                file.Flush(true);
            }
            File.Move(fresh, path, true);
            return Open(path, chunks, files);
        }

        private static InstallGeneration WithOperation(InstallGeneration generation, byte[] payload) =>
            generation with { Operation = Encoding.UTF8.GetString(payload.AsSpan(1)) };

        public static InstallJournal Open(string path, int chunks, int files, string operation = null)
        {
            FileStream file = new(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None);
            try
            {
                InstallJournal journal = null;
                long good = 0;
                foreach (byte[] payload in Records(file))
                {
                    if (journal == null)
                    {
                        InstallGeneration generation = First(payload);
                        if (generation == null)
                            break;
                        journal = new InstallJournal(file, generation, chunks, files);
                    }
                    else if (!journal.Apply(payload))
                    {
                        break;
                    }
                    good = file.Position;
                }
                if (journal == null)
                    throw new StoreException(StoreFailure.Failed, "The game's install record is damaged.");
                if (journal.Published)
                {
                    journal.Verified.SetAll(true);
                    journal.Applied.SetAll(true);
                }
                file.SetLength(good);
                file.Position = good;
                if (!journal.Published && operation != null && journal.Generation.Operation != operation)
                {
                    byte[] record = new byte[1 + Encoding.UTF8.GetByteCount(operation)];
                    record[0] = RecordOperation;
                    Encoding.UTF8.GetBytes(operation, record.AsSpan(1));
                    journal.Append(new List<byte[]> { record });
                    journal.Generation = journal.Generation with { Operation = operation };
                }
                return journal;
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }

        private static bool WellFormed(byte[] payload)
        {
            switch (payload[0])
            {
                case RecordOperation:
                    return true;
                case RecordPublished or RecordUnpublished or RecordStaged or RecordSwitching or RecordChecked or RecordRemoved:
                    return payload.Length == 1;
                case RecordChunksApplied or RecordChunksReset or RecordFilesVerified or RecordFilesUnverified or RecordFilesKept
                    or RecordFilesUnkept:
                    if (payload.Length == 1 || (payload.Length - 1) % 4 != 0)
                        return false;
                    for (int offset = 1; offset < payload.Length; offset += 4)
                    {
                        if (BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(offset)) < 0)
                            return false;
                    }
                    return true;
                default:
                    return false;
            }
        }

        private bool Apply(byte[] payload)
        {
            if (!WellFormed(payload))
                return false;
            byte type = payload[0];
            if (type == RecordOperation)
            {
                Generation = WithOperation(Generation, payload);
                return true;
            }
            if (type is RecordPublished or RecordUnpublished or RecordStaged or RecordSwitching or RecordChecked or RecordRemoved)
            {
                switch (type)
                {
                    case RecordPublished: Published = true; Staged = false; Switching = false; break;
                    case RecordUnpublished: Published = false; break;
                    case RecordStaged: Staged = true; break;
                    case RecordSwitching: Switching = true; break;
                    case RecordChecked: Checked = true; break;
                    case RecordRemoved: Removed = true; break;
                }
                return true;
            }

            BitArray target;
            bool value;
            switch (type)
            {
                case RecordChunksApplied: target = Applied; value = true; break;
                case RecordChunksReset: target = Applied; value = false; break;
                case RecordFilesVerified: target = Verified; value = true; break;
                case RecordFilesUnverified: target = Verified; value = false; break;
                case RecordFilesKept: target = Kept; value = true; break;
                case RecordFilesUnkept: target = Kept; value = false; break;
                default: return false;
            }
            for (int offset = 1; offset < payload.Length; offset += 4)
            {
                if (BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(offset)) >= target.Length)
                    return false;
            }
            for (int offset = 1; offset < payload.Length; offset += 4)
            {
                int index = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(offset));
                target[index] = value;
                if (type == RecordFilesUnverified)
                    Kept[index] = false;
            }
            if (type == RecordFilesUnverified && payload.Length > 1)
                Staged = false;
            return true;
        }

        public void Commit(IReadOnlyList<int> appliedChunks, IReadOnlyList<int> verifiedFiles, bool publish)
        {
            List<byte[]> records = new();
            AddIndexRecords(records, RecordChunksApplied, appliedChunks);
            AddIndexRecords(records, RecordFilesVerified, verifiedFiles);
            if (publish)
                records.Add(new[] { RecordPublished });
            if (records.Count == 0)
                return;
            Append(records);
            foreach (int chunk in appliedChunks)
                Applied[chunk] = true;
            foreach (int file in verifiedFiles)
                Verified[file] = true;
            if (publish)
            {
                Published = true;
                Staged = false;
                Switching = false;
            }
        }

        public void Reset(IReadOnlyList<int> chunks, IReadOnlyList<int> files)
        {
            List<int> unkept = new();
            foreach (int file in files)
            {
                if (Kept[file])
                    unkept.Add(file);
            }
            // Clear Kept first so interrupted staging cannot write to live files.
            List<byte[]> records = new();
            AddIndexRecords(records, RecordFilesUnkept, unkept);
            AddIndexRecords(records, RecordChunksReset, chunks);
            AddIndexRecords(records, RecordFilesUnverified, files);
            if (records.Count == 0)
                return;
            if (Published)
                records.Add(new[] { RecordUnpublished });
            Append(records);
            foreach (int chunk in chunks)
                Applied[chunk] = false;
            foreach (int file in files)
            {
                Verified[file] = false;
                Kept[file] = false;
            }
            if (files.Count > 0)
                Staged = false;
            Published = false;
        }

        public void MarkKept(IReadOnlyList<int> files)
        {
            List<byte[]> records = new();
            AddIndexRecords(records, RecordFilesKept, files);
            AddIndexRecords(records, RecordFilesVerified, files);
            if (records.Count > 0)
                Append(records);
            foreach (int file in files)
            {
                Kept[file] = true;
                Verified[file] = true;
            }
        }

        public void MarkChecked() => AppendState(RecordChecked);

        public void MarkRemoved() => AppendState(RecordRemoved);

        public void MarkStaged() => AppendState(RecordStaged);

        public void MarkSwitching() => AppendState(RecordSwitching);

        private void AppendState(byte type)
        {
            Append(new List<byte[]> { new[] { type } });
            Apply(new[] { type });
        }

        private static void AddIndexRecords(List<byte[]> records, byte type, IReadOnlyList<int> indices)
        {
            for (int start = 0; start < indices.Count; start += MaxIndicesPerRecord)
            {
                int count = Math.Min(MaxIndicesPerRecord, indices.Count - start);
                byte[] payload = new byte[1 + count * 4];
                payload[0] = type;
                for (int i = 0; i < count; i++)
                    BinaryPrimitives.WriteInt32LittleEndian(payload.AsSpan(1 + i * 4), indices[start + i]);
                records.Add(payload);
            }
        }

        private void Append(List<byte[]> payloads)
        {
            _file.Write(Frame(payloads));
            _file.Flush(true);
        }

        private static byte[] Frame(List<byte[]> payloads)
        {
            int total = 0;
            foreach (byte[] payload in payloads)
                total += 8 + payload.Length;
            byte[] frame = new byte[total];
            int offset = 0;
            foreach (byte[] payload in payloads)
            {
                BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(offset), payload.Length);
                BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(offset + 4), Crc32(payload));
                payload.CopyTo(frame, offset + 8);
                offset += 8 + payload.Length;
            }
            return frame;
        }

        private static uint Crc32(ReadOnlySpan<byte> data)
        {
            uint crc = 0xFFFFFFFF;
            foreach (byte value in data)
                crc = CrcTable[(crc ^ value) & 0xFF] ^ (crc >> 8);
            return ~crc;
        }

        private static uint[] BuildCrcTable()
        {
            uint[] table = new uint[256];
            for (uint i = 0; i < 256; i++)
            {
                uint value = i;
                for (int bit = 0; bit < 8; bit++)
                    value = (value & 1) != 0 ? 0xEDB88320 ^ (value >> 1) : value >> 1;
                table[i] = value;
            }
            return table;
        }

        public void Dispose() => _file.Dispose();
    }
}
