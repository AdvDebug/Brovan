using System;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Generic;
using System.IO;

namespace Brovan.Stores
{
    // Length and CRC framed records. A record counts once the file is flushed; a torn tail is dropped on open.
    internal sealed class InstallJournal : IDisposable
    {
        private const byte RecordBegin = 1;
        private const byte RecordChunksApplied = 2;
        private const byte RecordFilesVerified = 3;
        private const byte RecordChunksReset = 4;
        private const byte RecordPublished = 5;
        private const byte RecordFilesUnverified = 6;
        private const byte RecordUnpublished = 7;
        private const int MaxRecord = 16 << 20;
        private const int MaxIndicesPerRecord = (MaxRecord - 1) / 4;

        private static readonly uint[] CrcTable = BuildCrcTable();

        private readonly FileStream _file;

        private InstallJournal(FileStream file, BitArray applied, BitArray verified, bool published)
        {
            _file = file;
            Applied = applied;
            Verified = verified;
            Published = published;
        }

        public BitArray Applied { get; }

        public BitArray Verified { get; }

        public bool Published { get; private set; }

        public static InstallJournal Open(string path, byte[] planDigest, int chunks, int files)
        {
            FileStream file = new(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None, 1, FileOptions.None);
            try
            {
                BitArray applied = new(chunks);
                BitArray verified = new(files);
                bool published = false;
                byte[] digest = null;
                long good = 0;

                byte[] header = new byte[8];
                while (file.Position + 8 <= file.Length)
                {
                    file.ReadExactly(header);
                    int length = BinaryPrimitives.ReadInt32LittleEndian(header);
                    uint crc = BinaryPrimitives.ReadUInt32LittleEndian(header.AsSpan(4));
                    if (length <= 0 || length > MaxRecord || file.Position + length > file.Length)
                        break;
                    byte[] payload = new byte[length];
                    file.ReadExactly(payload);
                    if (Crc32(payload) != crc || !Apply(payload, ref digest, applied, verified, ref published))
                        break;
                    good = file.Position;
                }

                if (digest == null || !digest.AsSpan().SequenceEqual(planDigest))
                {
                    file.SetLength(0);
                    file.Position = 0;
                    InstallJournal fresh = new(file, new BitArray(chunks), new BitArray(files), false);
                    byte[] begin = new byte[1 + planDigest.Length];
                    begin[0] = RecordBegin;
                    planDigest.CopyTo(begin, 1);
                    fresh.Append(new List<byte[]> { begin });
                    return fresh;
                }

                file.SetLength(good);
                file.Position = good;
                return new InstallJournal(file, applied, verified, published);
            }
            catch
            {
                file.Dispose();
                throw;
            }
        }

        private static bool Apply(byte[] payload, ref byte[] digest, BitArray applied, BitArray verified, ref bool published)
        {
            byte type = payload[0];
            if (type == RecordBegin)
            {
                if (digest != null)
                    return false;
                digest = payload.AsSpan(1).ToArray();
                return true;
            }
            if (digest == null)
                return false;
            if (type == RecordPublished || type == RecordUnpublished)
            {
                if (payload.Length != 1)
                    return false;
                published = type == RecordPublished;
                return true;
            }

            BitArray target;
            bool value;
            switch (type)
            {
                case RecordChunksApplied: target = applied; value = true; break;
                case RecordChunksReset: target = applied; value = false; break;
                case RecordFilesVerified: target = verified; value = true; break;
                case RecordFilesUnverified: target = verified; value = false; break;
                default: return false;
            }
            if ((payload.Length - 1) % 4 != 0)
                return false;
            for (int offset = 1; offset < payload.Length; offset += 4)
            {
                int index = BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(offset));
                if (index < 0 || index >= target.Length)
                    return false;
            }
            for (int offset = 1; offset < payload.Length; offset += 4)
                target[BinaryPrimitives.ReadInt32LittleEndian(payload.AsSpan(offset))] = value;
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
            Published |= publish;
        }

        public void Reset(IReadOnlyList<int> chunks, IReadOnlyList<int> files)
        {
            List<byte[]> records = new();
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
                Verified[file] = false;
            Published = false;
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
            _file.Write(frame);
            _file.Flush(true);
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
