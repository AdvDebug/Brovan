using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace Brovan.Stores
{
    // Dlc is the app that a depot belongs to when it is not the game itself, else 0.
    internal sealed record SteamDepot(uint Depot, ulong Manifest, ReadOnlyMemory<byte> Payload, uint Dlc = 0);

    internal sealed record SteamContainer(string Version, string LaunchExe, string LaunchArguments, string LaunchDirectory,
        List<SteamDepot> Depots, string InstallFolder = "");

    internal static class SteamManifests
    {
        private const uint PayloadMagic = 0x71F617D0;
        private const uint MetadataMagic = 0x1F4812BE;
        private const uint EndMagic = 0x32C415AB;
        private const uint DirectoryFlag = 0x40;
        private const int DepotHeaderSize = 16;
        private static readonly byte[] ContainerMagic = "BSM2"u8.ToArray();
        private static readonly byte[] EmptySha1 = SHA1.HashData(ReadOnlySpan<byte>.Empty);

        public static readonly IManifestReader Reader = new ContainerReader();

        private sealed class ContainerReader : IManifestReader
        {
            public InstallPlan Plan(byte[] manifest) =>
                SteamClientFiles.IsList(manifest) ? SteamClientFiles.Plan(manifest) : SteamManifests.Plan(Read(manifest));

            public PlanInventory Inventory(byte[] manifest) =>
                SteamClientFiles.IsList(manifest) ? SteamClientFiles.Plan(manifest).Inventory() : SteamManifests.Inventory(Read(manifest));
        }

        private static StoreException Bad(string what) => new(StoreFailure.Failed, "The game's file list is damaged: " + what);

        private static StoreException TooLarge() => new(StoreFailure.Failed, "The game's file list is too large.");

        // A depot manifest from a content server: a zip holding sections of a magic, a length and a message.
        public static byte[] ReadDepot(byte[] zipped, byte[] key, uint depot, ulong manifest, long limit)
        {
            try
            {
                byte[] raw = Unzip(zipped, limit);
                ReadOnlyMemory<byte>? payload = null;
                ProtoMessage metadata = null;
                bool ended = false;
                for (int p = 0; p + 4 <= raw.Length;)
                {
                    uint magic = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(p));
                    if (magic == EndMagic)
                    {
                        ended = true;
                        break;
                    }
                    if (raw.Length - p < 8)
                        throw Bad("section header");
                    uint length = BinaryPrimitives.ReadUInt32LittleEndian(raw.AsSpan(p + 4));
                    if (length > (uint)(raw.Length - p - 8))
                        throw Bad("section length");
                    ReadOnlyMemory<byte> body = raw.AsMemory(p + 8, (int)length);
                    if (magic == PayloadMagic)
                        payload = body;
                    else if (magic == MetadataMagic)
                        metadata = ProtoMessage.Parse(body);
                    p += 8 + (int)length;
                }
                if (!ended || payload == null || metadata == null)
                    throw Bad("missing section");
                if (metadata.UInt(1) != depot || metadata.UInt(2) != manifest)
                    throw new StoreException(StoreFailure.Failed, "Steam sent the file list of another depot or version.");

                using Aes aes = metadata.Bool(4) ? SteamCrypto.Create(key) : null;
                long total = 0;
                int files = 0;
                long parts = 0;
                foreach (ReadOnlyMemory<byte> data in ProtoMessage.Blobs(payload.Value, 1))
                {
                    if (ClearEntry(data, aes, out ProtoMessage file) is not { } name)
                        continue;
                    if (++files > InstallPlan.MaxFiles)
                        throw TooLarge();
                    total += FieldSize(1, EntrySize(data, file, name, ref parts));
                    if (total > limit)
                        throw TooLarge();
                }

                byte[] clear = new byte[total];
                ClearWriter writer = new(clear);
                long rewritten = 0;
                foreach (ReadOnlyMemory<byte> data in ProtoMessage.Blobs(payload.Value, 1))
                {
                    if (ClearEntry(data, aes, out ProtoMessage file) is not { } name)
                        continue;
                    writer.Header(1, EntrySize(data, file, name, ref rewritten));
                    writer.Bytes(1, name);
                    writer.UInt(2, file.UInt(2));
                    if (file.Bytes(5) is { } sha)
                        writer.Bytes(5, sha.Span);
                    foreach (ReadOnlyMemory<byte> blob in ProtoMessage.Blobs(data, 6))
                    {
                        Piece piece = Piece.Read(blob);
                        writer.Header(6, PieceSize(piece));
                        if (piece.Id is { } id)
                            writer.Bytes(1, id.Span);
                        writer.UInt(3, piece.Offset);
                        writer.UInt(4, piece.Original);
                        writer.UInt(5, piece.Stored);
                    }
                }
                if (writer.Position != clear.Length)
                    throw Bad("size");
                return clear;
            }
            catch (Exception failure) when (failure is InvalidDataException or CryptographicException or FormatException)
            {
                throw Bad(failure.GetType().Name);
            }
        }

        private static byte[] ClearEntry(ReadOnlyMemory<byte> data, Aes aes, out ProtoMessage file)
        {
            file = ProtoMessage.Parse(data, 6);
            if (!string.IsNullOrEmpty(file.String(7)))
                throw new StoreException(StoreFailure.Failed, "This game has a file link Brovan cannot install yet.");
            if ((file.UInt(3) & DirectoryFlag) != 0)
                return null;
            return Encoding.UTF8.GetBytes((aes == null ? file.String(1) : ClearName(aes, file.String(1))) ?? "");
        }

        private static long EntrySize(ReadOnlyMemory<byte> data, ProtoMessage file, byte[] name, ref long parts)
        {
            long length = FieldSize(1, name.Length) + UIntSize(2, file.UInt(2)) + (file.Bytes(5) is { } sha ? FieldSize(5, sha.Length) : 0);
            foreach (ReadOnlyMemory<byte> blob in ProtoMessage.Blobs(data, 6))
            {
                if (++parts > InstallPlan.MaxParts)
                    throw TooLarge();
                length += FieldSize(6, PieceSize(Piece.Read(blob)));
            }
            return length;
        }

        // Steam's working directory is relative to the install folder. The host compares names by case, so the folder takes
        // the spelling its files have.
        private static string LaunchFolder(string directory, IEnumerable<string> files)
        {
            string folder = InstallPlan.NormalizePath(directory ?? "").Trim('/');
            if (folder == ".")
                return folder;
            if (folder.Length == 0 || !InstallPlan.IsSafeRelativePath(folder))
                return "";
            foreach (string file in files)
            {
                if (file.Length > folder.Length && file[folder.Length] == '/' && file.StartsWith(folder, StringComparison.OrdinalIgnoreCase))
                    return file[..folder.Length];
            }
            return "";
        }

        private static (ulong, ulong, uint) ChunkId(ReadOnlySpan<byte> sha) =>
            (BinaryPrimitives.ReadUInt64LittleEndian(sha), BinaryPrimitives.ReadUInt64LittleEndian(sha[8..]),
                BinaryPrimitives.ReadUInt32LittleEndian(sha[16..]));

        private static long PieceSize(Piece piece) =>
            (piece.Id is { } id ? FieldSize(1, id.Length) : 0) + UIntSize(3, piece.Offset) + UIntSize(4, piece.Original)
            + UIntSize(5, piece.Stored);

        private readonly record struct Piece(ReadOnlyMemory<byte>? Id, ulong Offset, ulong Original, ulong Stored)
        {
            public static Piece Read(ReadOnlyMemory<byte> data)
            {
                ReadOnlyMemory<byte>? id = null;
                ulong offset = 0, original = 0, stored = 0;
                int position = 0;
                while (ProtoMessage.TryRead(data, ref position, out ProtoField field))
                {
                    if (field.Wire == 2)
                    {
                        if (field.Number == 1)
                            id = field.Data;
                        continue;
                    }
                    switch (field.Number)
                    {
                        case 3: offset = field.Value; break;
                        case 4: original = field.Value; break;
                        case 5: stored = field.Value; break;
                    }
                }
                return new Piece(id, offset, original, stored);
            }
        }

        private static long FieldSize(int field, long length) =>
            ProtoWriter.VarintSize((ulong)(field << 3 | 2)) + ProtoWriter.VarintSize((ulong)length) + length;

        private static int UIntSize(int field, ulong value) => ProtoWriter.VarintSize((ulong)(field << 3)) + ProtoWriter.VarintSize(value);

        private ref struct ClearWriter
        {
            private readonly Span<byte> _output;

            public ClearWriter(Span<byte> output)
            {
                _output = output;
                Position = 0;
            }

            public int Position { get; private set; }

            public void Header(int field, long length)
            {
                Varint((ulong)(field << 3 | 2));
                Varint((ulong)length);
            }

            public void Bytes(int field, ReadOnlySpan<byte> data)
            {
                Header(field, data.Length);
                data.CopyTo(_output[Position..]);
                Position += data.Length;
            }

            public void UInt(int field, ulong value)
            {
                Varint((ulong)(field << 3));
                Varint(value);
            }

            private void Varint(ulong value) => Position += ProtoWriter.WriteVarint(_output[Position..], value);
        }

        private static byte[] Unzip(byte[] zipped, long limit)
        {
            using ZipArchive zip = new(new MemoryStream(zipped, false), ZipArchiveMode.Read);
            if (zip.Entries.Count != 1 || zip.Entries[0].Length > limit || zip.Entries[0].Length > InstallPlan.MaxManifestBytes)
                throw new StoreException(StoreFailure.Failed, "The game's file list is too large or damaged.");
            byte[] raw = new byte[zip.Entries[0].Length];
            using Stream entry = zip.Entries[0].Open();
            entry.ReadExactly(raw);
            if (entry.ReadByte() != -1)
                throw Bad("file list size");
            return raw;
        }

        private static string ClearName(Aes aes, string encrypted)
        {
            byte[] data = Convert.FromBase64String(encrypted ?? "");
            int length = SteamCrypto.Decrypt(aes, data);
            return Encoding.UTF8.GetString(data, 16, length).TrimEnd('\0');
        }

        public static byte[] Write(SteamContainer container)
        {
            ProtoWriter header = new ProtoWriter().String(1, container.Version).String(2, container.LaunchExe)
                .String(3, container.LaunchArguments).String(4, container.LaunchDirectory).String(5, container.InstallFolder);
            foreach (SteamDepot depot in container.Depots)
            {
                if (depot.Dlc != 0)
                    header.Message(6, new ProtoWriter().UInt(1, depot.Depot).UInt(2, depot.Dlc));
            }
            long size = ContainerMagic.Length + 4L + header.Written.Length + 4;
            foreach (SteamDepot depot in container.Depots)
                size += DepotHeaderSize + depot.Payload.Length;
            if (size > InstallPlan.MaxManifestBytes)
                throw TooLarge();

            byte[] bytes = new byte[size];
            Span<byte> output = bytes;
            ContainerMagic.CopyTo(output);
            output = output[ContainerMagic.Length..];
            BinaryPrimitives.WriteInt32LittleEndian(output, header.Written.Length);
            header.Written.CopyTo(output[4..]);
            output = output[(4 + header.Written.Length)..];
            BinaryPrimitives.WriteInt32LittleEndian(output, container.Depots.Count);
            output = output[4..];
            foreach (SteamDepot depot in container.Depots)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(output, depot.Depot);
                BinaryPrimitives.WriteUInt64LittleEndian(output[4..], depot.Manifest);
                BinaryPrimitives.WriteInt32LittleEndian(output[12..], depot.Payload.Length);
                depot.Payload.Span.CopyTo(output[DepotHeaderSize..]);
                output = output[(DepotHeaderSize + depot.Payload.Length)..];
            }
            return bytes;
        }

        public static SteamContainer Read(byte[] bytes)
        {
            if (bytes == null || !bytes.AsSpan().StartsWith(ContainerMagic))
                throw Bad("not a Steam file list");
            try
            {
                int p = ContainerMagic.Length;
                int headerLength = Int32At(bytes, ref p);
                if (headerLength > bytes.Length - p)
                    throw Bad("header");
                ProtoMessage header = ProtoMessage.Parse(bytes.AsMemory(p, headerLength));
                p += headerLength;
                int count = Int32At(bytes, ref p);
                if (count > (bytes.Length - p) / DepotHeaderSize)
                    throw Bad("depot count");
                Dictionary<uint, uint> dlc = new();
                foreach (ProtoMessage owner in header.Messages(6))
                    dlc[(uint)owner.UInt(1)] = (uint)owner.UInt(2);
                List<SteamDepot> depots = new(count);
                for (int d = 0; d < count; d++)
                {
                    if (bytes.Length - p < DepotHeaderSize)
                        throw Bad("depot");
                    uint id = BinaryPrimitives.ReadUInt32LittleEndian(bytes.AsSpan(p));
                    ulong manifest = BinaryPrimitives.ReadUInt64LittleEndian(bytes.AsSpan(p + 4));
                    p += 12;
                    int length = Int32At(bytes, ref p);
                    if (length > bytes.Length - p)
                        throw Bad("depot length");
                    depots.Add(new SteamDepot(id, manifest, bytes.AsMemory(p, length), dlc.GetValueOrDefault(id)));
                    p += length;
                }
                if (p != bytes.Length)
                    throw Bad("trailing data");
                return new SteamContainer(header.String(1) ?? "", header.String(2) ?? "", header.String(3) ?? "",
                    header.String(4) ?? "", depots, header.String(5) ?? "");
            }
            catch (InvalidDataException failure)
            {
                throw Bad(failure.Message);
            }
        }

        private static int Int32At(byte[] bytes, ref int p)
        {
            if (bytes.Length - p < 4)
                throw Bad("size");
            int value = BinaryPrimitives.ReadInt32LittleEndian(bytes.AsSpan(p));
            if (value < 0)
                throw Bad("size");
            p += 4;
            return value;
        }

        public static ulong Bytes(SteamDepot depot)
        {
            ulong bytes = 0;
            foreach (ReadOnlyMemory<byte> file in ProtoMessage.Blobs(depot.Payload, 1))
                bytes += ProtoMessage.Parse(file, 6).UInt(2);
            return bytes;
        }

        public static string BuildKey(SteamContainer container)
        {
            ProtoWriter key = new();
            foreach (SteamDepot depot in container.Depots)
                key.UInt(1, depot.Depot).UInt(2, depot.Manifest);
            key.String(3, container.LaunchExe).String(4, container.LaunchArguments).String(5, container.LaunchDirectory);
            return Convert.ToHexString(SHA1.HashData(key.Written));
        }

        private static (List<(uint Depot, ReadOnlyMemory<byte> File, string Path)> Files, string LaunchExe) Merge(
            SteamContainer container)
        {
            Dictionary<string, int> byPath = new(StringComparer.OrdinalIgnoreCase);
            List<(uint Depot, ReadOnlyMemory<byte> File, string Path)> merged = new();
            foreach (SteamDepot depot in container.Depots)
            {
                foreach (ReadOnlyMemory<byte> file in ProtoMessage.Blobs(depot.Payload, 1))
                {
                    string path = InstallPlan.NormalizePath(ProtoMessage.Parse(file, 6).String(1) ?? "");
                    if (byPath.TryGetValue(path, out int earlier))
                    {
                        merged[earlier] = (depot.Depot, file, path);
                        continue;
                    }
                    if (merged.Count == InstallPlan.MaxFiles)
                        throw TooLarge();
                    byPath[path] = merged.Count;
                    merged.Add((depot.Depot, file, path));
                }
            }
            string launch = InstallPlan.NormalizePath(container.LaunchExe);
            if (byPath.TryGetValue(launch, out int at))
                launch = merged[at].Path;
            return (merged, launch);
        }

        public static InstallPlan Plan(SteamContainer container)
        {
            try
            {
                (List<(uint Depot, ReadOnlyMemory<byte> File, string Path)> merged, string launch) = Merge(container);
                List<PlannedChunk> chunks = new();
                Dictionary<(ulong, ulong, uint), int> byKey = new();
                List<PlannedFile> files = new(merged.Count);
                List<(ulong Offset, int Original, int Stored, ReadOnlyMemory<byte> Id)> pieces = new();
                long totalParts = 0;
                foreach ((uint depot, ReadOnlyMemory<byte> data, string path) in merged)
                {
                    ProtoMessage file = ProtoMessage.Parse(data, 6);
                    ulong size = file.UInt(2);
                    if (size > long.MaxValue)
                        throw Bad("file size");
                    pieces.Clear();
                    foreach (ReadOnlyMemory<byte> blob in ProtoMessage.Blobs(data, 6))
                    {
                        if (++totalParts > InstallPlan.MaxParts)
                            throw TooLarge();
                        (ReadOnlyMemory<byte>? idBytes, ulong offset, ulong original, ulong stored) = Piece.Read(blob);
                        if (idBytes is not { Length: 20 } id || original is 0 or > InstallPlan.MaxChunkSize
                            || stored is 0 or > InstallPlan.MaxChunkSize || offset > long.MaxValue)
                            throw Bad("piece");
                        pieces.Add((offset, (int)original, (int)stored, id));
                    }
                    pieces.Sort(static (a, b) => a.Offset.CompareTo(b.Offset));

                    PlannedPart[] parts = new PlannedPart[pieces.Count];
                    for (int i = 0; i < parts.Length; i++)
                    {
                        (ulong offset, int original, int stored, ReadOnlyMemory<byte> id) = pieces[i];
                        if (!byKey.TryGetValue(ChunkId(id.Span), out int index))
                        {
                            index = chunks.Count;
                            byKey[ChunkId(id.Span)] = index;
                            string key = Convert.ToHexStringLower(id.Span);
                            chunks.Add(new PlannedChunk(key, id.ToArray(), original, $"{depot}/chunk/{key}", stored));
                        }
                        else if (chunks[index].Size != original)
                        {
                            throw Bad("piece size");
                        }
                        parts[i] = new PlannedPart(index, 0, original, (long)offset);
                    }
                    byte[] sha = size == 0 ? EmptySha1 : file.Bytes(5)?.ToArray();
                    files.Add(new PlannedFile(path, (long)size, sha, parts));
                }

                InstallPlan plan = new(container.Version, launch, chunks, files, container.LaunchArguments)
                {
                    LaunchDirectory = LaunchFolder(container.LaunchDirectory, files.Select(file => file.Path)),
                };
                plan.Validate();
                return plan;
            }
            catch (InvalidDataException failure)
            {
                throw Bad(failure.Message);
            }
        }

        public static PlanInventory Inventory(SteamContainer container)
        {
            try
            {
                (List<(uint Depot, ReadOnlyMemory<byte> File, string Path)> merged, string launch) = Merge(container);
                HashSet<(ulong, ulong, uint)> chunks = new();
                List<InventoryFile> files = new(merged.Count);
                long parts = 0;
                foreach ((uint _, ReadOnlyMemory<byte> data, string path) in merged)
                {
                    ProtoMessage file = ProtoMessage.Parse(data, 6);
                    ulong size = file.UInt(2);
                    if (size > long.MaxValue)
                        throw Bad("file size");
                    foreach (ReadOnlyMemory<byte> blob in ProtoMessage.Blobs(data, 6))
                    {
                        if (Piece.Read(blob).Id is not { Length: 20 } id)
                            throw Bad("piece");
                        chunks.Add(ChunkId(id.Span));
                        if (++parts > InstallPlan.MaxParts)
                            throw TooLarge();
                    }
                    files.Add(new InventoryFile(path, (long)size, size == 0 ? EmptySha1 : file.Bytes(5)?.ToArray()));
                }
                return new PlanInventory(files, chunks.Count, parts, launch, container.LaunchArguments)
                {
                    LaunchDirectory = LaunchFolder(container.LaunchDirectory, files.Select(file => file.Path)),
                };
            }
            catch (InvalidDataException failure)
            {
                throw Bad(failure.Message);
            }
        }
    }

    internal static class SteamCrypto
    {
        public static Aes Create(byte[] key)
        {
            if (key is not { Length: 32 })
                throw new StoreException(StoreFailure.Failed, "Steam sent a bad depot key.");
            Aes aes = Aes.Create();
            aes.Key = key;
            return aes;
        }

        // Steam: the first block is the IV under ECB, the rest CBC with PKCS7. Clear bytes start at offset 16.
        public static int Decrypt(Aes aes, Span<byte> data)
        {
            if (data.Length < 32 || data.Length % 16 != 0)
                throw new InvalidDataException("Encrypted data has a bad length.");
            Span<byte> iv = stackalloc byte[16];
            aes.DecryptEcb(data[..16], iv, PaddingMode.None);
            return aes.DecryptCbc(data[16..], iv, data[16..], PaddingMode.PKCS7);
        }
    }

    // Steam's chunk files: encrypted with the depot key, then LZMA (VZa), zstd (VSZa) or a zip (PK) inside.
    internal sealed class SteamChunks : IChunkFormat, IDisposable
    {
        private const int AesOverhead = 32;
        private readonly Dictionary<uint, Aes> _keys;

        public SteamChunks(Dictionary<uint, Aes> keys)
        {
            _keys = keys;
        }

        public int StoredLimit(PlannedChunk chunk) => (int)Math.Min(chunk.StoredSize, InstallPlan.MaxChunkSize) + AesOverhead;

        public int Decode(Memory<byte> stored, PlannedChunk chunk, Span<byte> destination)
        {
            int slash = chunk.Location.IndexOf('/');
            if (slash <= 0 || !uint.TryParse(chunk.Location.AsSpan(0, slash), out uint depot)
                || !_keys.TryGetValue(depot, out Aes aes))
                throw new StoreException(StoreFailure.Failed, "A piece of the game belongs to no selected depot.");
            try
            {
                int length;
                lock (aes)
                    length = SteamCrypto.Decrypt(aes, stored.Span);
                Unpack(stored.Slice(16, length), destination[..chunk.Size]);
                return chunk.Size;
            }
            catch (Exception failure) when (failure is InvalidDataException or CryptographicException or EndOfStreamException)
            {
                throw new StoreException(StoreFailure.Failed, "A piece of the game is damaged.");
            }
        }

        public static byte[] UnpackLzma(ReadOnlySpan<byte> data, int limit)
        {
            int size = data.Length < 22 ? -1 : BinaryPrimitives.ReadInt32LittleEndian(data[^6..]);
            if (size < 0 || size > limit)
                throw new InvalidDataException("An LZMA file has a bad size.");
            byte[] output = new byte[size];
            UnpackLzma(data, output);
            return output;
        }

        private static void UnpackLzma(ReadOnlySpan<byte> data, Span<byte> output)
        {
            if (data.Length < 22 || !data.EndsWith("zv"u8) || BinaryPrimitives.ReadInt32LittleEndian(data[^6..]) != output.Length)
                throw new InvalidDataException("An LZMA piece has a bad frame.");
            LzmaDecoder.Decode(data.Slice(7, 5), data[12..^10], output);
        }

        private static void Unpack(Memory<byte> stored, Span<byte> output)
        {
            ReadOnlySpan<byte> data = stored.Span;
            if (data.StartsWith("VZa"u8))
            {
                UnpackLzma(data, output);
            }
            else if (data.StartsWith("VSZa"u8))
            {
                if (data.Length < 23 || !data.EndsWith("zsv"u8) || BinaryPrimitives.ReadInt32LittleEndian(data[^11..]) != output.Length)
                    throw new InvalidDataException("A zstd piece has a bad frame.");
                ZstdDecoder.Decode(data[8..^15], output);
            }
            else if (data.StartsWith("PK"u8))
            {
                if (!MemoryMarshal.TryGetArray(stored, out ArraySegment<byte> segment))
                    throw new InvalidDataException("A zipped piece is not in an array.");
                using ZipArchive zip = new(new MemoryStream(segment.Array, segment.Offset, segment.Count, false), ZipArchiveMode.Read);
                if (zip.Entries.Count != 1 || zip.Entries[0].Length != output.Length)
                    throw new InvalidDataException("A zipped piece has a bad size.");
                using Stream entry = zip.Entries[0].Open();
                entry.ReadExactly(output);
                if (entry.ReadByte() != -1)
                    throw new InvalidDataException("A zipped piece is too long.");
            }
            else
            {
                throw new InvalidDataException("A piece has an unknown format.");
            }
        }

        public void Dispose()
        {
            foreach (Aes aes in _keys.Values)
            {
                lock (aes)
                    aes.Dispose();
            }
        }
    }
}
