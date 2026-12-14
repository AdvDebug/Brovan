using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Brovan.Stores
{
    // Layouts: Unreal Engine BuildPatchServices FManifestHeader, FChunkDataList, FFileManifestList, FChunkHeader.
    internal static class EpicManifest
    {
        private const uint ManifestMagic = 0x44BEC00C;
        private const uint ChunkMagic = 0xB1FE3AA2;
        private const int MinManifestHeaderSize = 37;
        private const int MinChunkHeaderSize = 41;
        private const int ChunkV3HeaderSize = 66;
        private const int ChunksV2FeatureLevel = 3;
        private const int ChunksV3FeatureLevel = 6;
        private const int ChunksV4FeatureLevel = 15;
        private const int MaxManifestBody = 512 << 20;
        private const int MaxString = 1 << 16;
        // zlib cannot expand data by more than about 1032 to 1.
        private const long MaxZlibRatio = 1032;
        // JSON manifests carry no window size; their chunks are the fixed 1 MiB of that era.
        private const int JsonWindowSize = 1 << 20;

        public static InstallPlan Parse(byte[] raw, string build)
        {
            if (raw.Length > 0 && raw[0] == (byte)'{')
                return ParseJson(raw, build);
            return ParseBinary(raw, build);
        }

        private static string ChunkDirectory(int featureLevel) =>
            featureLevel >= ChunksV4FeatureLevel ? "ChunksV4" :
            featureLevel >= ChunksV3FeatureLevel ? "ChunksV3" :
            featureLevel >= ChunksV2FeatureLevel ? "ChunksV2" : "Chunks";

        private static string Location(int featureLevel, int group, ulong rollingHash, string guid) =>
            $"{ChunkDirectory(featureLevel)}/{group:D2}/{rollingHash:X16}_{guid}.chunk";

        private static StoreException Bad(string what) => new(StoreFailure.Failed, "The game's file list is damaged: " + what);

        public static PlanInventory ReadInventory(byte[] raw)
        {
            if (raw.Length > 0 && raw[0] == (byte)'{')
                return ParseJson(raw, "").Inventory();
            try
            {
                return ReadBinaryInventory(BinaryBody(raw));
            }
            catch (Exception failure) when (failure is EndOfStreamException or InvalidDataException or ArgumentException)
            {
                throw Bad(failure.GetType().Name);
            }
        }

        private static InstallPlan ParseBinary(byte[] raw, string build)
        {
            try
            {
                return ParseBinaryBody(BinaryBody(raw), build);
            }
            catch (Exception failure) when (failure is EndOfStreamException or InvalidDataException or ArgumentException)
            {
                throw Bad(failure.GetType().Name);
            }
        }

        private static ArraySegment<byte> BinaryBody(byte[] raw)
        {
            ReadOnlySpan<byte> span = raw;
            if (span.Length < MinManifestHeaderSize || BinaryPrimitives.ReadUInt32LittleEndian(span) != ManifestMagic)
                throw Bad("unknown format");
            uint headerSize = BinaryPrimitives.ReadUInt32LittleEndian(span[4..]);
            uint bodySize = BinaryPrimitives.ReadUInt32LittleEndian(span[8..]);
            uint storedSize = BinaryPrimitives.ReadUInt32LittleEndian(span[12..]);
            byte[] bodyHash = span.Slice(16, 20).ToArray();
            byte storedAs = span[36];
            if (headerSize < MinManifestHeaderSize || headerSize > raw.Length || bodySize > MaxManifestBody || (storedAs & 2) != 0)
                throw Bad("header");

            bool compressed = (storedAs & 1) != 0;
            if (compressed ? storedSize > raw.Length - headerSize || bodySize > storedSize * MaxZlibRatio
                           : bodySize > raw.Length - headerSize)
                throw Bad("sizes");

            ArraySegment<byte> body;
            if (compressed)
            {
                byte[] inflated = new byte[bodySize];
                using ZLibStream zlib = new(new MemoryStream(raw, (int)headerSize, (int)storedSize), CompressionMode.Decompress);
                zlib.ReadExactly(inflated);
                body = inflated;
            }
            else
            {
                body = new ArraySegment<byte>(raw, (int)headerSize, (int)bodySize);
            }
            if (!SHA1.HashData(body).AsSpan().SequenceEqual(bodyHash))
                throw Bad("body hash");
            return body;
        }

        private static (int Feature, string Exe, string Command) ReadMetadata(BinaryReader reader)
        {
            long start = reader.BaseStream.Position;
            uint metaSize = reader.ReadUInt32();
            reader.ReadByte();
            int featureLevel = reader.ReadInt32();
            reader.ReadByte();
            reader.ReadUInt32();
            ReadString(reader);
            ReadString(reader);
            string launchExe = ReadString(reader);
            string launchCommand = ReadString(reader);
            Skip(reader, start, metaSize);

            return (featureLevel, launchExe, launchCommand);
        }

        private static int ReadChunkCount(BinaryReader reader, out long end)
        {
            long start = reader.BaseStream.Position;
            end = SectionEnd(reader, start, reader.ReadUInt32());
            reader.ReadByte();
            return ReadCount(reader, InstallPlan.MaxChunks, 16 + 8 + 20 + 1 + 4 + 8, end);
        }

        private static (string[] Names, byte[][] Hashes, long End) ReadFileHeaders(BinaryReader reader)
        {
            long start = reader.BaseStream.Position;
            long fileListEnd = SectionEnd(reader, start, reader.ReadUInt32());
            reader.ReadByte();
            int fileCount = ReadCount(reader, InstallPlan.MaxFiles, 4 + 4 + 20 + 1 + 4 + 4, fileListEnd);
            string[] names = new string[fileCount];
            for (int i = 0; i < fileCount; i++)
                names[i] = ReadString(reader);
            for (int i = 0; i < fileCount; i++)
            {
                if (ReadString(reader).Length != 0)
                    throw new StoreException(StoreFailure.Failed, $"The game uses a link ({names[i]}), which Brovan cannot install yet.");
            }
            byte[][] fileShas = new byte[fileCount][];
            for (int i = 0; i < fileCount; i++)
                fileShas[i] = ReadExact(reader, 20);
            ReadExact(reader, fileCount);
            for (int i = 0; i < fileCount; i++)
            {
                int tags = ReadCount(reader, MaxString, 4, fileListEnd);
                for (int t = 0; t < tags; t++)
                    ReadString(reader);
            }

            return (names, fileShas, fileListEnd);
        }

        private static int ReadPartCount(BinaryReader reader, long fileListEnd, ref long totalParts)
        {
            int count = ReadCount(reader, InstallPlan.MaxChunks, 28, fileListEnd);
            totalParts += count;
            if (totalParts > InstallPlan.MaxParts)
                throw Bad("too many parts");
            return count;
        }

        private static PlanInventory ReadBinaryInventory(ArraySegment<byte> body)
        {
            using BinaryReader reader = new(new MemoryStream(body.Array, body.Offset, body.Count, false));

            (_, string launchExe, string launchCommand) = ReadMetadata(reader);
            int chunkCount = ReadChunkCount(reader, out long end);
            reader.BaseStream.Position = end;
            (string[] names, byte[][] fileShas, long fileListEnd) = ReadFileHeaders(reader);
            int fileCount = names.Length;
            List<InventoryFile> files = new(fileCount);
            HashSet<string> seen = new(fileCount, StringComparer.OrdinalIgnoreCase);
            long totalParts = 0;
            for (int i = 0; i < fileCount; i++)
            {
                int partCount = ReadPartCount(reader, fileListEnd, ref totalParts);
                long size = 0;
                for (int p = 0; p < partCount; p++)
                {
                    long partStart = reader.BaseStream.Position;
                    uint partSize = reader.ReadUInt32();
                    reader.BaseStream.Position += 16 + 4;
                    size += reader.ReadUInt32();
                    Skip(reader, partStart, partSize);
                }
                string path = InstallPlan.NormalizePath(names[i]);
                if (!InstallPlan.IsSafeRelativePath(path) || !seen.Add(path))
                    throw new StoreException(StoreFailure.Failed, $"The game's file list has an unsafe path: {path}");
                files.Add(new InventoryFile(path, size, fileShas[i]));
            }
            return new PlanInventory(files, chunkCount, totalParts, InstallPlan.NormalizePath(launchExe), launchCommand);
        }

        private static InstallPlan ParseBinaryBody(ArraySegment<byte> body, string build)
        {
            using BinaryReader reader = new(new MemoryStream(body.Array, body.Offset, body.Count, false));

            (int featureLevel, string launchExe, string launchCommand) = ReadMetadata(reader);
            int chunkCount = ReadChunkCount(reader, out long end);
            string[] guids = new string[chunkCount];
            for (int i = 0; i < chunkCount; i++)
                guids[i] = GuidText(ReadExact(reader, 16));
            ulong[] rolling = new ulong[chunkCount];
            for (int i = 0; i < chunkCount; i++)
                rolling[i] = reader.ReadUInt64();
            byte[][] shas = new byte[chunkCount][];
            for (int i = 0; i < chunkCount; i++)
                shas[i] = ReadExact(reader, 20);
            byte[] groups = ReadExact(reader, chunkCount);
            uint[] windows = new uint[chunkCount];
            for (int i = 0; i < chunkCount; i++)
                windows[i] = reader.ReadUInt32();
            long[] stored = new long[chunkCount];
            for (int i = 0; i < chunkCount; i++)
                stored[i] = reader.ReadInt64();
            reader.BaseStream.Position = end;

            List<PlannedChunk> chunks = new(chunkCount);
            Dictionary<string, int> index = new(chunkCount, StringComparer.Ordinal);
            for (int i = 0; i < chunkCount; i++)
            {
                if (windows[i] == 0 || windows[i] > InstallPlan.MaxChunkSize || !index.TryAdd(guids[i], i))
                    throw Bad("chunk list");
                chunks.Add(new PlannedChunk(guids[i], shas[i], (int)windows[i], Location(featureLevel, groups[i], rolling[i], guids[i]),
                    StoredSize(stored[i])));
            }

            (string[] names, byte[][] fileShas, long fileListEnd) = ReadFileHeaders(reader);
            int fileCount = names.Length;
            List<PlannedFile> files = new(fileCount);
            long totalParts = 0;
            for (int i = 0; i < fileCount; i++)
            {
                int partCount = ReadPartCount(reader, fileListEnd, ref totalParts);
                PlannedPart[] parts = new PlannedPart[partCount];
                long offset = 0;
                for (int p = 0; p < partCount; p++)
                {
                    long partStart = reader.BaseStream.Position;
                    uint partSize = reader.ReadUInt32();
                    string guid = GuidText(ReadExact(reader, 16));
                    uint chunkOffset = reader.ReadUInt32();
                    uint size = reader.ReadUInt32();
                    Skip(reader, partStart, partSize);
                    if (!index.TryGetValue(guid, out int chunk) || chunkOffset > int.MaxValue || size > int.MaxValue)
                        throw Bad("file part");
                    parts[p] = new PlannedPart(chunk, (int)chunkOffset, (int)size, offset);
                    offset += size;
                }
                files.Add(new PlannedFile(InstallPlan.NormalizePath(names[i]), offset, fileShas[i], parts));
            }

            InstallPlan plan = new(build, InstallPlan.NormalizePath(launchExe), chunks, files, launchCommand);
            plan.Validate();
            return plan;
        }

        private static InstallPlan ParseJson(byte[] raw, string build)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(raw, new JsonDocumentOptions { MaxDepth = 16 });
                JsonElement root = document.RootElement;
                int featureLevel = (int)Blob(root.GetProperty("ManifestFileVersion").GetString(), 4);
                string launchExe = root.TryGetProperty("LaunchExeString", out JsonElement launch) ? launch.GetString() ?? "" : "";
                string launchCommand = root.TryGetProperty("LaunchCommand", out JsonElement command)
                    && command.ValueKind == JsonValueKind.String ? command.GetString() ?? "" : "";

                if (!root.TryGetProperty("ChunkShaList", out JsonElement shaList) || shaList.ValueKind != JsonValueKind.Object)
                    throw new StoreException(StoreFailure.Failed, "The game's file list has no SHA-1 for its pieces, which Brovan needs.");
                Dictionary<string, string> shas = Strings(shaList);
                Dictionary<string, string> groups = Strings(root.GetProperty("DataGroupList"));
                Dictionary<string, string> storedSizes = root.TryGetProperty("ChunkFilesizeList", out JsonElement sizeList)
                                                         && sizeList.ValueKind == JsonValueKind.Object
                    ? Strings(sizeList)
                    : new Dictionary<string, string>();

                List<PlannedChunk> chunks = new();
                Dictionary<string, int> index = new(StringComparer.OrdinalIgnoreCase);
                foreach (JsonProperty entry in root.GetProperty("ChunkHashList").EnumerateObject())
                {
                    string guid = entry.Name.ToUpperInvariant();
                    if (guid.Length != 32 || chunks.Count >= InstallPlan.MaxChunks || !index.TryAdd(guid, chunks.Count)
                        || !shas.TryGetValue(guid, out string sha) || !groups.TryGetValue(guid, out string group))
                        throw Bad("chunk list");
                    ulong rolling = Blob(entry.Value.GetString(), 8);
                    long storedSize = storedSizes.TryGetValue(guid, out string sizeText) ? StoredSize((long)Math.Min(Blob(sizeText, 8), long.MaxValue)) : 0;
                    chunks.Add(new PlannedChunk(guid, Convert.FromHexString(sha), JsonWindowSize,
                        Location(featureLevel, (int)Blob(group, 1), rolling, guid), storedSize));
                }

                List<PlannedFile> files = new();
                long totalParts = 0;
                foreach (JsonElement file in root.GetProperty("FileManifestList").EnumerateArray())
                {
                    if (files.Count >= InstallPlan.MaxFiles)
                        throw Bad("too many files");
                    string name = file.GetProperty("Filename").GetString() ?? "";
                    byte[] fileSha = BlobBytes(file.GetProperty("FileHash").GetString(), 20);
                    List<PlannedPart> parts = new();
                    long offset = 0;
                    foreach (JsonElement part in file.GetProperty("FileChunkParts").EnumerateArray())
                    {
                        if (++totalParts > InstallPlan.MaxParts)
                            throw Bad("too many parts");
                        if (!index.TryGetValue(part.GetProperty("Guid").GetString() ?? "", out int chunk))
                            throw Bad("file part");
                        uint chunkOffset = (uint)Blob(part.GetProperty("Offset").GetString(), 4);
                        uint size = (uint)Blob(part.GetProperty("Size").GetString(), 4);
                        if (chunkOffset > int.MaxValue || size > int.MaxValue)
                            throw Bad("file part");
                        parts.Add(new PlannedPart(chunk, (int)chunkOffset, (int)size, offset));
                        offset += size;
                    }
                    files.Add(new PlannedFile(InstallPlan.NormalizePath(name), offset, fileSha, parts.ToArray()));
                }

                InstallPlan plan = new(build, InstallPlan.NormalizePath(launchExe), chunks, files, launchCommand);
                plan.Validate();
                return plan;
            }
            catch (Exception failure) when (failure is JsonException or KeyNotFoundException or InvalidOperationException
                                               or FormatException)
            {
                throw Bad(failure.GetType().Name);
            }
        }

        public static int DecodeChunk(ReadOnlySpan<byte> file, PlannedChunk expected, Span<byte> destination)
        {
            if (file.Length < MinChunkHeaderSize || BinaryPrimitives.ReadUInt32LittleEndian(file) != ChunkMagic)
                throw Bad("piece header");
            uint version = BinaryPrimitives.ReadUInt32LittleEndian(file[4..]);
            uint headerSize = BinaryPrimitives.ReadUInt32LittleEndian(file[8..]);
            uint storedSize = BinaryPrimitives.ReadUInt32LittleEndian(file[12..]);
            byte storedAs = file[40];
            int size = expected.Size;
            if (version >= 3)
            {
                if (file.Length < ChunkV3HeaderSize)
                    throw Bad("piece header");
                size = (int)Math.Min(BinaryPrimitives.ReadUInt32LittleEndian(file[62..]), int.MaxValue);
            }
            if (headerSize < MinChunkHeaderSize || headerSize > file.Length || storedSize > file.Length - headerSize || (storedAs & 2) != 0
                || size <= 0 || size > destination.Length || size != expected.Size
                || !GuidText(file.Slice(16, 16)).Equals(expected.Key, StringComparison.Ordinal))
            {
                throw Bad("piece header");
            }

            ReadOnlySpan<byte> stored = file.Slice((int)headerSize, (int)storedSize);
            if ((storedAs & 1) == 0)
            {
                if (stored.Length < size)
                    throw Bad("piece size");
                stored[..size].CopyTo(destination);
                return size;
            }

            unsafe
            {
                fixed (byte* source = stored)
                {
                    using UnmanagedMemoryStream input = new(source, stored.Length);
                    using ZLibStream zlib = new(input, CompressionMode.Decompress);
                    try
                    {
                        zlib.ReadExactly(destination[..size]);
                    }
                    catch (Exception failure) when (failure is EndOfStreamException or InvalidDataException)
                    {
                        throw Bad("piece data");
                    }
                }
            }
            return size;
        }

        private static Dictionary<string, string> Strings(JsonElement map)
        {
            Dictionary<string, string> values = new(StringComparer.OrdinalIgnoreCase);
            foreach (JsonProperty entry in map.EnumerateObject())
            {
                if (values.Count >= InstallPlan.MaxChunks)
                    throw Bad("chunk list");
                values[entry.Name.ToUpperInvariant()] = entry.Value.GetString() ?? "";
            }
            return values;
        }

        internal static string GuidText(ReadOnlySpan<byte> bytes)
        {
            Span<char> text = stackalloc char[32];
            for (int i = 0; i < 4; i++)
                BinaryPrimitives.ReadUInt32LittleEndian(bytes[(i * 4)..]).TryFormat(text[(i * 8)..], out _, "X8");
            return new string(text);
        }

        // A JSON manifest number: each byte as three decimal digits, least significant byte first.
        internal static ulong Blob(string text, int bytes)
        {
            byte[] value = BlobBytes(text, bytes);
            ulong result = 0;
            for (int i = value.Length - 1; i >= 0; i--)
                result = (result << 8) | value[i];
            return result;
        }

        internal static byte[] BlobBytes(string text, int bytes)
        {
            if (text == null || text.Length != bytes * 3)
                throw new FormatException("blob length");
            byte[] value = new byte[bytes];
            for (int i = 0; i < bytes; i++)
            {
                int digit = 0;
                for (int d = 0; d < 3; d++)
                {
                    char character = text[i * 3 + d];
                    if (character < '0' || character > '9')
                        throw new FormatException("blob digit");
                    digit = digit * 10 + (character - '0');
                }
                if (digit > 255)
                    throw new FormatException("blob byte");
                value[i] = (byte)digit;
            }
            return value;
        }

        private static string ReadString(BinaryReader reader)
        {
            int length = reader.ReadInt32();
            if (length == 0)
                return "";
            if (length > 0)
            {
                if (length > MaxString)
                    throw Bad("string");
                return Encoding.ASCII.GetString(ReadExact(reader, length)).TrimEnd('\0');
            }
            if (length < -MaxString)
                throw Bad("string");
            return Encoding.Unicode.GetString(ReadExact(reader, -length * 2)).TrimEnd('\0');
        }

        private static byte[] ReadExact(BinaryReader reader, int count)
        {
            byte[] data = reader.ReadBytes(count);
            if (data.Length != count)
                throw new EndOfStreamException();
            return data;
        }

        private static long StoredSize(long size) => size is > 0 and <= InstallPlan.MaxChunkSize + 4096L ? size : 0;

        private static int ReadCount(BinaryReader reader, int limit, int minimumElementBytes, long sectionEnd)
        {
            int count = reader.ReadInt32();
            if (count < 0 || count > limit || (long)count * minimumElementBytes > sectionEnd - reader.BaseStream.Position)
                throw Bad("count");
            return count;
        }

        private static long SectionEnd(BinaryReader reader, long start, uint size)
        {
            long end = start + size;
            if (size < 4 || end > reader.BaseStream.Length)
                throw Bad("section size");
            return end;
        }

        private static void Skip(BinaryReader reader, long start, uint size)
        {
            long end = SectionEnd(reader, start, size);
            if (end < reader.BaseStream.Position)
                throw Bad("section size");
            reader.BaseStream.Position = end;
        }
    }
}
