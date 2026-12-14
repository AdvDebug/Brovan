using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Stores;
using Xunit;

namespace Brovan.Tests
{
    public sealed class StoreInstallerTests : IDisposable
    {
        private const int ChunkSize = 4096;
        private readonly string _root = Path.Combine(Path.GetTempPath(), "brovan-install-" + Guid.NewGuid().ToString("N"));

        public void Dispose()
        {
            if (Directory.Exists(_root))
                Directory.Delete(_root, true);
        }

        private sealed class FakeSource : IChunkSource
        {
            public readonly byte[][] Data;
            public readonly ConcurrentQueue<int> Requested = new();
            public int CancelAfter = int.MaxValue;
            public CancellationTokenSource Cancel;
            public int CorruptChunk = -1;
            private int _served;

            public FakeSource(byte[][] data)
            {
                Data = data;
            }

            public Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel)
            {
                int index = int.Parse(chunk.Key);
                if (Interlocked.Increment(ref _served) > CancelAfter)
                {
                    Cancel.Cancel();
                    throw new OperationCanceledException(Cancel.Token);
                }
                Requested.Enqueue(index);
                Data[index].CopyTo(destination);
                if (index == CorruptChunk)
                    destination.Span[0] ^= 0xFF;
                if (!InstallPlan.Matches(chunk, destination.Span))
                    throw new StoreException(StoreFailure.Failed, "bad piece");
                return Task.FromResult(Data[index].Length);
            }
        }

        // Chunk 1 is shared by two files, one file is empty and one sits in a nested directory.
        private static (InstallPlan Plan, byte[][] Data, Dictionary<string, byte[]> Expected) MakePlan(int chunkCount = 12)
        {
            Random random = new(7);
            byte[][] data = new byte[chunkCount][];
            List<PlannedChunk> chunks = new();
            for (int i = 0; i < chunkCount; i++)
            {
                data[i] = new byte[ChunkSize];
                random.NextBytes(data[i]);
                chunks.Add(new PlannedChunk(i.ToString(), SHA1.HashData(data[i]), ChunkSize, ""));
            }

            List<PlannedFile> files = new();
            Dictionary<string, byte[]> expected = new();
            void Add(string path, params (int Chunk, int Offset, int Size)[] parts)
            {
                List<PlannedPart> planned = new();
                MemoryStream content = new();
                long offset = 0;
                foreach ((int chunk, int chunkOffset, int size) in parts)
                {
                    planned.Add(new PlannedPart(chunk, chunkOffset, size, offset));
                    content.Write(data[chunk], chunkOffset, size);
                    offset += size;
                }
                byte[] bytes = content.ToArray();
                expected[path] = bytes;
                files.Add(new PlannedFile(path, bytes.Length, SHA1.HashData(bytes), planned.ToArray()));
            }

            Add("Game.exe", (0, 0, ChunkSize), (1, 0, 1000));
            Add("Data/Level1.pak", (1, 1000, 3096), (2, 0, ChunkSize), (3, 0, ChunkSize));
            Add("Data/Deep/Notes.txt", (4, 10, 100));
            Add("Empty.cfg");
            List<(int, int, int)> big = new();
            for (int c = 5; c < chunkCount; c++)
                big.Add((c, 0, ChunkSize));
            Add("Data/Big.pak", big.ToArray());
            return (new InstallPlan("1.0", "Game.exe", chunks, files), data, expected);
        }

        private static InstallOptions Options() => new()
        {
            Downloads = 4,
            Verifiers = 2,
            BatchChunks = 2,
            BatchInterval = TimeSpan.Zero,
            Attempts = 2,
            RepairPasses = 1,
        };

        private void AssertInstalled(Dictionary<string, byte[]> expected)
        {
            foreach ((string path, byte[] bytes) in expected)
                Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(_root, path)));
        }

        private static readonly byte[] Digest = SHA1.HashData(Encoding.ASCII.GetBytes("plan"));

        [Fact]
        public async Task BackgroundInstallReportsItsProgressAndEnd()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            PreparedInstall install = new("1", plan, Digest, new FakeSource(data));
            Assert.True(StoreDownloads.Start("test:game", install, _root, 2));
            DownloadStatus status = StoreDownloads.Status();
            for (int wait = 0; status.State == DownloadState.Running && wait < 1000; wait++)
            {
                await Task.Delay(10);
                status = StoreDownloads.Status();
            }
            Assert.Equal(DownloadState.Done, status.State);
            Assert.Equal("test:game", status.Key);
            Assert.Equal(status.Total, status.Applied);
            AssertInstalled(expected);
        }

        private sealed class BrokenSource : IChunkSource
        {
            public Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel) =>
                throw new InvalidOperationException("broken source");
        }

        [Fact]
        public async Task BackgroundInstallThatThrowsEndsAsFailed()
        {
            (InstallPlan plan, _, _) = MakePlan();
            Assert.True(StoreDownloads.Start("test:broken", new PreparedInstall("1", plan, Digest, new BrokenSource()), _root, 2));
            DownloadStatus status = StoreDownloads.Status();
            for (int wait = 0; status.State == DownloadState.Running && wait < 1000; wait++)
            {
                await Task.Delay(10);
                status = StoreDownloads.Status();
            }
            Assert.Equal(DownloadState.Failed, status.State);
            Assert.Contains("broken source", status.Message);
        }

        [Fact]
        public async Task InstallsEveryFileAndPublishes()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            plan.Validate();
            FakeSource source = new(data);
            await StoreInstaller.RunAsync(plan, Digest, source, _root, Options(), CancellationToken.None);

            AssertInstalled(expected);
            Assert.Equal(data.Length, source.Requested.Count);
            using InstallJournal journal = InstallJournal.Open(Path.Combine(_root, StoreInstaller.StateDirectory, "journal"),
                Digest, plan.Chunks.Count, plan.Files.Count);
            Assert.True(journal.Published);
        }

        [Theory]
        [InlineData(1)]
        [InlineData(3)]
        [InlineData(6)]
        [InlineData(10)]
        public async Task ResumeAfterCrashSkipsEveryCommittedChunk(int crashAfter)
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            using CancellationTokenSource cancel = new();
            FakeSource first = new(data) { CancelAfter = crashAfter, Cancel = cancel };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                StoreInstaller.RunAsync(plan, Digest, first, _root, Options(), cancel.Token));

            HashSet<int> committed = new();
            using (InstallJournal journal = InstallJournal.Open(Path.Combine(_root, StoreInstaller.StateDirectory, "journal"),
                       Digest, plan.Chunks.Count, plan.Files.Count))
            {
                for (int i = 0; i < plan.Chunks.Count; i++)
                {
                    if (journal.Applied[i])
                        committed.Add(i);
                }
            }

            FakeSource second = new(data);
            await StoreInstaller.RunAsync(plan, Digest, second, _root, Options(), CancellationToken.None);
            AssertInstalled(expected);
            foreach (int chunk in second.Requested)
                Assert.DoesNotContain(chunk, committed);
        }

        [Fact]
        public async Task TornJournalTailIsDropped()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(plan, Digest,
                new FakeSource(data) { CancelAfter = 5, Cancel = cancel }, _root, Options(), cancel.Token));

            string path = Path.Combine(_root, StoreInstaller.StateDirectory, "journal");
            using (FileStream file = new(path, FileMode.Append))
                file.Write(new byte[] { 40, 0, 0, 0, 1, 2, 3 });

            await StoreInstaller.RunAsync(plan, Digest, new FakeSource(data), _root, Options(), CancellationToken.None);
            AssertInstalled(expected);
        }

        private string JournalPath => Path.Combine(_root, StoreInstaller.StateDirectory, "journal");

        private async Task CrashEarly((InstallPlan Plan, byte[][] Data, Dictionary<string, byte[]> Expected) setup)
        {
            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(setup.Plan, Digest,
                new FakeSource(setup.Data) { CancelAfter = 0, Cancel = cancel }, _root, Options(), cancel.Token));
        }

        [Fact]
        public async Task DamagedUnverifiedFileIsRepaired()
        {
            var setup = MakePlan();
            await CrashEarly(setup);
            byte[] wrong = (byte[])setup.Expected["Game.exe"].Clone();
            wrong[0] ^= 0xFF;
            File.WriteAllBytes(Path.Combine(_root, "Game.exe"), wrong);
            using (InstallJournal journal = InstallJournal.Open(JournalPath, Digest, setup.Plan.Chunks.Count, setup.Plan.Files.Count))
                journal.Commit(new[] { 0, 1 }, Array.Empty<int>(), false);

            FakeSource source = new(setup.Data);
            await StoreInstaller.RunAsync(setup.Plan, Digest, source, _root, Options(), CancellationToken.None);
            AssertInstalled(setup.Expected);
            Assert.Contains(0, source.Requested);
            string order = string.Join(",", source.Requested);
            Assert.True(source.Requested.Count(chunk => chunk == 2) == 1, order);
            Assert.True(source.Requested.Count(chunk => chunk == 3) == 1, order);
        }

        [Fact]
        public async Task PublishedInstallThatLostAFileIsCompletedAgain()
        {
            var setup = MakePlan();
            await StoreInstaller.RunAsync(setup.Plan, Digest, new FakeSource(setup.Data), _root, Options(), CancellationToken.None);
            File.Delete(Path.Combine(_root, "Data/Deep/Notes.txt"));

            FakeSource source = new(setup.Data);
            await StoreInstaller.RunAsync(setup.Plan, Digest, source, _root, Options(), CancellationToken.None);
            AssertInstalled(setup.Expected);
            Assert.Equal(new[] { 4 }, source.Requested);
        }

        [Fact]
        public async Task VerifiedFileThatVanishedIsInstalledAgain()
        {
            var setup = MakePlan();
            await CrashEarly(setup);
            File.WriteAllBytes(Path.Combine(_root, "Game.exe"), setup.Expected["Game.exe"]);
            using (InstallJournal journal = InstallJournal.Open(JournalPath, Digest, setup.Plan.Chunks.Count, setup.Plan.Files.Count))
                journal.Commit(new[] { 0, 1 }, new[] { 0 }, false);
            File.Delete(Path.Combine(_root, "Game.exe"));

            FakeSource source = new(setup.Data);
            await StoreInstaller.RunAsync(setup.Plan, Digest, source, _root, Options(), CancellationToken.None);
            AssertInstalled(setup.Expected);
            Assert.Contains(0, source.Requested);
        }

        [Fact]
        public void RecordWithABadIndexAppliesNothing()
        {
            Directory.CreateDirectory(Path.GetDirectoryName(JournalPath));
            using (FileStream file = new(JournalPath, FileMode.Create))
            {
                WriteRecord(file, new byte[] { 1 }.Concat(Digest).ToArray());
                byte[] applied = new byte[9];
                applied[0] = 2;
                BinaryPrimitives.WriteInt32LittleEndian(applied.AsSpan(1), 1);
                BinaryPrimitives.WriteInt32LittleEndian(applied.AsSpan(5), 99999);
                WriteRecord(file, applied);
            }
            using InstallJournal journal = InstallJournal.Open(JournalPath, Digest, 12, 5);
            Assert.False(journal.Applied[1]);
        }

        private static void WriteRecord(Stream file, byte[] payload)
        {
            byte[] header = new byte[8];
            BinaryPrimitives.WriteInt32LittleEndian(header, payload.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(header.AsSpan(4), Crc32(payload));
            file.Write(header);
            file.Write(payload);
        }

        private static uint Crc32(byte[] data)
        {
            uint crc = 0xFFFFFFFF;
            foreach (byte value in data)
            {
                crc ^= value;
                for (int bit = 0; bit < 8; bit++)
                    crc = (crc & 1) != 0 ? 0xEDB88320 ^ (crc >> 1) : crc >> 1;
            }
            return ~crc;
        }

        [Fact]
        public void AbsolutePathInAJsonManifestIsRefused()
        {
            string guid = "0123456789ABCDEF0123456789ABCDEF";
            byte[] chunk = new byte[1 << 20];
            string json = "{\"ManifestFileVersion\":\"" + BlobText(BitConverter.GetBytes(15)) + "\"," +
                          "\"FileManifestList\":[{\"Filename\":\"/abs.exe\",\"FileHash\":\"" +
                          BlobText(SHA1.HashData(chunk.AsSpan(0, 16))) + "\"," +
                          "\"FileChunkParts\":[{\"Guid\":\"" + guid + "\",\"Offset\":\"" + BlobText(BitConverter.GetBytes(0)) +
                          "\",\"Size\":\"" + BlobText(BitConverter.GetBytes(16)) + "\"}]}]," +
                          "\"ChunkHashList\":{\"" + guid + "\":\"" + BlobText(BitConverter.GetBytes(1UL)) + "\"}," +
                          "\"ChunkShaList\":{\"" + guid + "\":\"" + Convert.ToHexString(SHA1.HashData(chunk)) + "\"}," +
                          "\"DataGroupList\":{\"" + guid + "\":\"001\"}}";
            Assert.Throws<StoreException>(() => EpicManifest.Parse(Encoding.UTF8.GetBytes(json), "b"));
        }

        [Fact]
        public void AbsolutePathInAManifestIsRefused()
        {
            byte[] chunkData = new byte[1 << 12];
            byte[] guid = new byte[16];
            guid[0] = 1;
            byte[] manifest = BinaryManifest(guid, chunkData, "/abs.exe", chunkData.AsSpan(0, 10).ToArray(), 0);
            Assert.Throws<StoreException>(() => EpicManifest.Parse(manifest, "b"));
        }

        [Fact]
        public async Task PieceThatKeepsFailingItsHashStopsTheInstall()
        {
            (InstallPlan plan, byte[][] data, _) = MakePlan();
            StoreException failure = await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(plan, Digest,
                new FakeSource(data) { CorruptChunk = 2 }, _root, Options(), CancellationToken.None));
            Assert.Equal(StoreFailure.Failed, failure.Kind);
        }

        [Fact]
        public async Task ADifferentBuildStartsOver()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            await StoreInstaller.RunAsync(plan, Digest, new FakeSource(data), _root, Options(), CancellationToken.None);
            FakeSource next = new(data);
            await StoreInstaller.RunAsync(plan, SHA1.HashData(Encoding.ASCII.GetBytes("other")), next, _root, Options(),
                CancellationToken.None);
            AssertInstalled(expected);
            Assert.Equal(data.Length, next.Requested.Count);
        }

        [Theory]
        [InlineData("../evil.dll")]
        [InlineData("Data/../../evil.dll")]
        [InlineData("/abs.dll")]
        [InlineData("C:/x.dll")]
        [InlineData("Data/CON.txt")]
        [InlineData("Data/name.")]
        [InlineData("a\\b")]
        [InlineData(".brovan-install/journal")]
        public void UnsafePathsAreRefused(string path)
        {
            Assert.False(InstallPlan.IsSafeRelativePath(path));
        }

        [Fact]
        public void PlanWithBadRangeIsRefused()
        {
            List<PlannedChunk> chunks = new() { new PlannedChunk("0", new byte[20], 100, "") };
            List<PlannedFile> files = new() { new PlannedFile("a.bin", 50, new byte[20], new[] { new PlannedPart(0, 80, 50, 0) }) };
            Assert.Throws<StoreException>(() => new InstallPlan("1", "", chunks, files).Validate());
        }

        [Fact]
        public void JsonManifestReadsBlobsAndChunkPaths()
        {
            string guid = "0123456789ABCDEF0123456789ABCDEF";
            byte[] chunk = new byte[1 << 20];
            byte[] fileBytes = chunk.AsSpan(0, 16).ToArray();
            string json = "{\"ManifestFileVersion\":\"" + BlobText(BitConverter.GetBytes(15)) + "\"," +
                          "\"LaunchExeString\":\"Bin\\\\Game.exe\"," +
                          "\"FileManifestList\":[{\"Filename\":\"Bin/Game.exe\",\"FileHash\":\"" + BlobText(SHA1.HashData(fileBytes)) + "\"," +
                          "\"FileChunkParts\":[{\"Guid\":\"" + guid + "\",\"Offset\":\"" + BlobText(BitConverter.GetBytes(0)) +
                          "\",\"Size\":\"" + BlobText(BitConverter.GetBytes(16)) + "\"}]}]," +
                          "\"ChunkHashList\":{\"" + guid + "\":\"" + BlobText(BitConverter.GetBytes(0xABCDUL)) + "\"}," +
                          "\"ChunkShaList\":{\"" + guid + "\":\"" + Convert.ToHexString(SHA1.HashData(chunk)) + "\"}," +
                          "\"DataGroupList\":{\"" + guid + "\":\"007\"}}";

            InstallPlan plan = EpicManifest.Parse(Encoding.UTF8.GetBytes(json), "b");
            Assert.Equal("Bin/Game.exe", plan.LaunchExe);
            Assert.Equal("ChunksV4/07/000000000000ABCD_" + guid + ".chunk", Assert.Single(plan.Chunks).Location);
            Assert.Equal(16, Assert.Single(plan.Files).Size);
        }

        [Fact]
        public void BinaryManifestAndChunkRoundTrip()
        {
            byte[] chunkData = new byte[1 << 16];
            new Random(3).NextBytes(chunkData);
            byte[] guid = new byte[16];
            new Random(4).NextBytes(guid);
            string guidText = EpicManifest.GuidText(guid);
            byte[] fileBytes = chunkData.AsSpan(100, 5000).ToArray();

            byte[] manifest = BinaryManifest(guid, chunkData, "Game.exe", fileBytes, 100);
            InstallPlan plan = EpicManifest.Parse(manifest, "b");
            Assert.Equal("-nosplash", plan.LaunchCommand);
            PlannedChunk planned = Assert.Single(plan.Chunks);
            Assert.Equal(guidText, planned.Key);
            Assert.Equal(chunkData.Length, planned.Size);
            PlannedFile file = Assert.Single(plan.Files);
            Assert.Equal(5000, file.Size);

            byte[] stored = ChunkFile(guid, chunkData);
            byte[] decoded = new byte[chunkData.Length];
            Assert.Equal(chunkData.Length, EpicManifest.DecodeChunk(stored, planned, decoded));
            Assert.Equal(chunkData, decoded);

            manifest[^1] ^= 1;
            Assert.Throws<StoreException>(() => EpicManifest.Parse(manifest, "b"));
        }

        private static string BlobText(byte[] bytes)
        {
            StringBuilder text = new();
            foreach (byte value in bytes)
                text.Append(value.ToString("D3"));
            return text.ToString();
        }

        private static void WriteString(BinaryWriter writer, string text)
        {
            if (text.Length == 0)
            {
                writer.Write(0);
                return;
            }
            writer.Write(text.Length + 1);
            writer.Write(Encoding.ASCII.GetBytes(text));
            writer.Write((byte)0);
        }

        private static byte[] Section(Action<BinaryWriter> body)
        {
            MemoryStream content = new();
            using (BinaryWriter writer = new(content, Encoding.ASCII, true))
                body(writer);
            MemoryStream section = new();
            using BinaryWriter outer = new(section);
            outer.Write((uint)(content.Length + 4));
            outer.Write(content.ToArray());
            return section.ToArray();
        }

        private static byte[] BinaryManifest(byte[] guid, byte[] chunkData, string name, byte[] fileBytes, int offset)
        {
            MemoryStream body = new();
            body.Write(Section(w =>
            {
                w.Write((byte)0);
                w.Write(21);
                w.Write((byte)0);
                w.Write(0u);
                WriteString(w, "App");
                WriteString(w, "1.0");
                WriteString(w, name);
                WriteString(w, "-nosplash");
            }));
            body.Write(Section(w =>
            {
                w.Write((byte)0);
                w.Write(1);
                w.Write(guid);
                w.Write(0x1234UL);
                w.Write(SHA1.HashData(chunkData));
                w.Write((byte)3);
                w.Write((uint)chunkData.Length);
                w.Write((long)chunkData.Length);
            }));
            body.Write(Section(w =>
            {
                w.Write((byte)0);
                w.Write(1);
                WriteString(w, name);
                WriteString(w, "");
                w.Write(SHA1.HashData(fileBytes));
                w.Write((byte)0);
                w.Write(0);
                w.Write(1);
                w.Write(28u);
                w.Write(guid);
                w.Write((uint)offset);
                w.Write((uint)fileBytes.Length);
            }));

            byte[] bodyBytes = body.ToArray();
            MemoryStream raw = new();
            using BinaryWriter header = new(raw);
            header.Write(0x44BEC00Cu);
            header.Write(41u);
            header.Write((uint)bodyBytes.Length);
            header.Write((uint)bodyBytes.Length);
            header.Write(SHA1.HashData(bodyBytes));
            header.Write((byte)0);
            header.Write(21);
            header.Write(bodyBytes);
            return raw.ToArray();
        }

        private static byte[] ChunkFile(byte[] guid, byte[] data)
        {
            MemoryStream compressed = new();
            using (ZLibStream zlib = new(compressed, CompressionLevel.Fastest, true))
                zlib.Write(data);
            byte[] stored = compressed.ToArray();

            MemoryStream file = new();
            using BinaryWriter writer = new(file);
            writer.Write(0xB1FE3AA2u);
            writer.Write(3u);
            writer.Write(66u);
            writer.Write((uint)stored.Length);
            writer.Write(guid);
            writer.Write(0x1234UL);
            writer.Write((byte)1);
            writer.Write(SHA1.HashData(data));
            writer.Write((byte)2);
            writer.Write((uint)data.Length);
            writer.Write(stored);
            return file.ToArray();
        }
    }
}
