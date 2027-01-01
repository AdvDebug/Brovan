using System;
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

            public long Cost(PlannedChunk chunk) => (long)chunk.Size * 2 + 4096;
        }

        private static void AddFile(byte[][] data, List<PlannedFile> files, Dictionary<string, byte[]> expected,
            string path, params (int Chunk, int Offset, int Size)[] parts)
        {
            List<PlannedPart> planned = new();
            using MemoryStream content = new();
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

        private static (InstallPlan Plan, byte[][] Data, Dictionary<string, byte[]> Expected) MakePlan()
        {
            const int chunkCount = 12;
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
            AddFile(data, files, expected, "Game.exe", (0, 0, ChunkSize), (1, 0, 1000));
            AddFile(data, files, expected, "Data/Level1.pak", (1, 1000, 3096), (2, 0, ChunkSize), (3, 0, ChunkSize));
            AddFile(data, files, expected, "Data/Deep/Notes.txt", (4, 10, 100));
            AddFile(data, files, expected, "Empty.cfg");
            List<(int, int, int)> big = new();
            for (int c = 5; c < chunkCount; c++)
                big.Add((c, 0, ChunkSize));
            AddFile(data, files, expected, "Data/Big.pak", big.ToArray());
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

        private static InstallJob Job(InstallPlan plan, byte[] digest = null) => new()
        {
            Plan = plan,
            Generation = new InstallGeneration(Convert.ToHexString(digest ?? Digest), "", false, plan.Build, plan.LaunchExe,
                plan.LaunchCommand, "", ""),
            AllowInPlace = true,
        };

        private sealed class FakeReader : IManifestReader
        {
            private readonly Dictionary<string, InstallPlan> _plans = new();

            public byte[] Add(InstallPlan plan, string name)
            {
                byte[] manifest = Encoding.ASCII.GetBytes(name);
                _plans[Convert.ToHexString(SHA1.HashData(manifest))] = plan;
                return manifest;
            }

            public InstallPlan Plan(byte[] manifest) => _plans[Convert.ToHexString(SHA1.HashData(manifest))];

            public PlanInventory Inventory(byte[] manifest) => Plan(manifest).Inventory();
        }

        private static InstallJob Job(FakeReader reader, InstallPlan plan, byte[] manifest, string operation,
            bool allowInPlace = true) => new()
        {
            Plan = plan,
            Manifest = manifest,
            Generation = new InstallGeneration(Convert.ToHexString(SHA1.HashData(manifest)), operation, false, plan.Build,
                plan.LaunchExe, plan.LaunchCommand, "ns", "item"),
            Reader = reader,
            Kind = operation.Split(':')[1] switch
            {
                "install" => InstallKind.Install,
                "update" => InstallKind.Update,
                "repair" => InstallKind.Repair,
                _ => throw new ArgumentException(nameof(operation)),
            },
            AllowInPlace = allowInPlace,
        };

        private static (InstallPlan A, InstallPlan B, byte[][] Data, Dictionary<string, byte[]> ExpectedA,
            Dictionary<string, byte[]> ExpectedB) TwoBuilds()
        {
            (InstallPlan a, byte[][] data, Dictionary<string, byte[]> expectedA) = MakePlan();
            byte[][] all = new byte[data.Length + 2][];
            data.CopyTo(all, 0);
            Random random = new(11);
            for (int i = data.Length; i < all.Length; i++)
            {
                all[i] = new byte[ChunkSize];
                random.NextBytes(all[i]);
            }
            List<PlannedChunk> chunks = new();
            for (int i = 0; i < all.Length; i++)
                chunks.Add(new PlannedChunk(i.ToString(), SHA1.HashData(all[i]), ChunkSize, ""));

            List<PlannedFile> files = new();
            Dictionary<string, byte[]> expected = new();
            AddFile(all, files, expected, "Game.exe", (12, 0, ChunkSize), (1, 0, 1000));
            AddFile(all, files, expected, "Data/Level1.pak", (1, 1000, 3096), (2, 0, ChunkSize), (3, 0, ChunkSize));
            AddFile(all, files, expected, "Empty.cfg");
            AddFile(all, files, expected, "Data/New.bin", (5, 0, ChunkSize), (13, 0, ChunkSize));
            List<(int, int, int)> big = new();
            for (int c = 5; c < data.Length; c++)
                big.Add((c, 0, ChunkSize));
            AddFile(all, files, expected, "Data/Big.pak", big.ToArray());
            return (a, new InstallPlan("2.0", "Game.exe", chunks, files), all, expectedA, expected);
        }

        private void AssertFolder(Dictionary<string, byte[]> expected, params string[] gone)
        {
            AssertInstalled(expected);
            foreach (string path in gone)
                Assert.False(File.Exists(Path.Combine(_root, path)) || Directory.Exists(Path.Combine(_root, path)), path);
        }

        private async Task<(FakeReader Reader, InstallPlan B, byte[][] Data, Dictionary<string, byte[]> ExpectedA,
            Dictionary<string, byte[]> ExpectedB, byte[] ManifestB)> StageUpdate()
        {
            var (a, b, data, expectedA, expectedB) = TwoBuilds();
            FakeReader reader = new();
            byte[] manifestA = reader.Add(a, "A");
            byte[] manifestB = reader.Add(b, "B");
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(Job(reader, a, manifestA, "1:install"),
                new FakeSource(data), _root, Options(), CancellationToken.None));
            Directory.CreateDirectory(Path.Combine(_root, "Saves"));
            File.WriteAllText(Path.Combine(_root, "Saves", "slot.dat"), "player");

            FakeSource source = new(data);
            long total = -1;
            InstallOptions options = Options();
            options.Progress = (applied, all, downloaded) => total = all;
            Assert.Equal(InstallOutcome.Staged, await StoreInstaller.RunAsync(Job(reader, b, manifestB, "2:update"), source,
                _root, options, CancellationToken.None));
            Assert.Equal(new[] { 12, 13 }, source.Requested.OrderBy(c => c).ToArray());
            Assert.Equal(2L * ChunkSize, total);
            AssertInstalled(expectedA);
            return (reader, b, data, expectedA, expectedB, manifestB);
        }

        [Fact]
        public void RemoveTakesOnlyAnInstalledFolder()
        {
            Directory.CreateDirectory(_root);
            File.WriteAllText(Path.Combine(_root, "own.txt"), "own");
            Assert.Throws<StoreException>(() => StoreInstaller.Remove(_root));
            Assert.True(File.Exists(Path.Combine(_root, "own.txt")));

            string state = Path.Combine(_root, StoreInstaller.StateDirectory);
            Directory.CreateDirectory(state);
            InstallJournal.Create(Path.Combine(state, "journal"), new InstallGeneration(new string('A', 40), "one:install", false, "1", "game.exe", "", "", ""),
                0, 0, Array.Empty<int>(), true).Dispose();
            string locked = Path.Combine(_root, "read-only.dat");
            File.WriteAllText(locked, "");
            File.SetAttributes(locked, FileAttributes.ReadOnly);
            StoreInstaller.Remove(_root);
            Assert.False(Directory.Exists(_root));
            Assert.Empty(Directory.GetDirectories(Path.GetTempPath(), Path.GetFileName(_root) + "*"));
            Assert.Throws<StoreException>(() => StoreInstaller.Remove(_root));
        }

        [Fact]
        public void AStoppedRemovalGoesOnWithTheNextOne()
        {
            string state = Path.Combine(_root, StoreInstaller.StateDirectory);
            Directory.CreateDirectory(state);
            InstallJournal.Create(Path.Combine(state, "journal"), new InstallGeneration(new string('A', 40), "one:install", false, "1", "game.exe", "", "", ""),
                0, 0, Array.Empty<int>(), true).Dispose();
            string open = Path.Combine(_root, "open.dat");
            File.WriteAllText(open, "");
            if (OperatingSystem.IsWindows())
            {
                using (new FileStream(open, FileMode.Open, FileAccess.Read, FileShare.Read))
                    Assert.Equal(StoreFailure.Busy, Assert.Throws<StoreException>(() => StoreInstaller.Remove(_root)).Kind);
                Assert.True(File.Exists(open));
            }

            File.Delete(open);
            Assert.NotNull(StoreInstaller.Inspect(_root, out _));
            StoreInstaller.Remove(_root);
            Assert.False(Directory.Exists(_root));
        }

        [Fact]
        public async Task StagedUpdateKeepsTheOldBuildPlayableUntilTheSwitch()
        {
            var update = await StageUpdate();
            Assert.Equal("staged", Describe(StoreInstaller.Inspect(_root, out bool busy)));
            Assert.False(busy);

            Assert.Equal(SwitchOutcome.Published, StoreInstaller.Switch(_root, update.Reader, null));
            AssertFolder(update.ExpectedB, "Data/Deep/Notes.txt", "Data/Deep", ".brovan-install/stage");
            Assert.Equal("player", File.ReadAllText(Path.Combine(_root, "Saves", "slot.dat")));
            FolderState state = StoreInstaller.Inspect(_root, out _);
            Assert.True(state.Published);
            Assert.Equal(Convert.ToHexString(SHA1.HashData(update.ManifestB)), state.Generation.Source);
            Assert.Null(StoreInstaller.SavedManifest(_root, Convert.ToHexString(SHA1.HashData(Encoding.ASCII.GetBytes("A"))), null));
            string purge = File.ReadAllText(Path.Combine(_root, StoreInstaller.StateDirectory, StoreInstaller.PurgeFile));
            Assert.Contains("Game.exe", purge);
            Assert.Contains("Data/Deep/Notes.txt", purge);
            Assert.DoesNotContain("Level1.pak", purge);
        }

        private static string Describe(FolderState state) =>
            state == null ? "none" : state.Published ? "published" : state.Switching ? "switching" : state.Staged ? "staged" : "other";

        [Fact]
        public async Task CancelBeforeTheSwitchRestoresTheOldBuild()
        {
            var update = await StageUpdate();
            Assert.Equal(CancelOutcome.Restored, StoreInstaller.Cancel(_root, update.Reader, null));
            AssertFolder(update.ExpectedA, ".brovan-install/stage");
            FolderState state = StoreInstaller.Inspect(_root, out _);
            Assert.True(state.Published);
            Assert.Equal(Convert.ToHexString(SHA1.HashData(Encoding.ASCII.GetBytes("A"))), state.Generation.Source);
            Assert.Equal(CancelOutcome.Nothing, StoreInstaller.Cancel(_root, update.Reader, null));
        }

        [Fact]
        public async Task SwitchThatStoppedHalfwayFinishesAndCannotBeCanceled()
        {
            var update = await StageUpdate();
            string journalPath = Path.Combine(_root, StoreInstaller.StateDirectory, "journal");
            using (InstallJournal journal = InstallJournal.Open(journalPath, update.B.Chunks.Count, update.B.Files.Count))
                journal.MarkSwitching();
            File.Move(Path.Combine(_root, StoreInstaller.StateDirectory, "stage", "0"), Path.Combine(_root, "Game.exe"), true);

            Assert.Equal(CancelOutcome.Switching, StoreInstaller.Cancel(_root, update.Reader, null));
            Assert.Equal(SwitchOutcome.Published, StoreInstaller.Switch(_root, update.Reader, null));
            AssertFolder(update.ExpectedB, "Data/Deep/Notes.txt");
        }

        [Fact]
        public async Task SwitchThatLostAStagedFileDownloadsItIntoPlace()
        {
            var update = await StageUpdate();
            string journalPath = Path.Combine(_root, StoreInstaller.StateDirectory, "journal");
            using (InstallJournal journal = InstallJournal.Open(journalPath, update.B.Chunks.Count, update.B.Files.Count))
                journal.MarkSwitching();
            File.Delete(Path.Combine(_root, StoreInstaller.StateDirectory, "stage", "3"));

            Assert.Equal(SwitchOutcome.NeedsDownload, StoreInstaller.Switch(_root, update.Reader, null));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(
                Job(update.Reader, update.B, update.ManifestB, "2:update"), new FakeSource(update.Data), _root, Options(),
                CancellationToken.None));
            AssertFolder(update.ExpectedB, "Data/Deep/Notes.txt");
        }

        [Fact]
        public async Task InstallRunOnAHalfFinishedSwitchFinishesIt()
        {
            var update = await StageUpdate();
            string journalPath = Path.Combine(_root, StoreInstaller.StateDirectory, "journal");
            using (InstallJournal journal = InstallJournal.Open(journalPath, update.B.Chunks.Count, update.B.Files.Count))
                journal.MarkSwitching();
            File.Move(Path.Combine(_root, StoreInstaller.StateDirectory, "stage", "0"), Path.Combine(_root, "Game.exe"), true);

            FakeSource source = new(update.Data);
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(
                Job(update.Reader, update.B, update.ManifestB, "2:update"), source, _root, Options(), CancellationToken.None));
            Assert.Empty(source.Requested);
            AssertFolder(update.ExpectedB, "Data/Deep/Notes.txt", ".brovan-install/stage");
        }

        [Fact]
        public async Task PublishedUpdateRunAgainChangesNothing()
        {
            var update = await StageUpdate();
            StoreInstaller.Switch(_root, update.Reader, null);
            FakeSource source = new(update.Data);
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(
                Job(update.Reader, update.B, update.ManifestB, "2:update"), source, _root, Options(), CancellationToken.None));
            Assert.Empty(source.Requested);
            AssertFolder(update.ExpectedB, "Data/Deep/Notes.txt");
        }

        [Fact]
        public async Task SwitchingResumeUsesThePinnedManifestWithoutPreparingLive()
        {
            var update = await StageUpdate();
            using (InstallJournal journal = InstallJournal.Open(JournalPath, update.B.Chunks.Count, update.B.Files.Count))
                journal.MarkSwitching();
            File.Delete(Path.Combine(_root, StoreInstaller.StateDirectory, "stage", "3"));
            FakeSource source = new(update.Data);
            PreparedInstall pinned = StoreCommands.ResolveInstall(InstallKind.Update, "2:update", _root, null, Convert.ToHexString(Digest),
                update.Reader, () => throw new InvalidOperationException("Unexpected Live request"));
            Assert.Equal(update.ManifestB, pinned.Manifest);
            Assert.Null(pinned.Mirrors);
            await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(
                Job(update.Reader, pinned.Plan, pinned.Manifest, "2:update", false), source, _root, Options(),
                CancellationToken.None));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(
                Job(update.Reader, pinned.Plan, pinned.Manifest, "2:update"), source, _root, Options(), CancellationToken.None));
            Assert.Contains(13, source.Requested);
            AssertFolder(update.ExpectedB, "Data/Deep/Notes.txt");
        }

        [Fact]
        public async Task RepairWithoutASavedManifestReusesTheMatchingPreparedInstall()
        {
            var setup = MakePlan();
            FakeReader reader = new();
            byte[] manifest = reader.Add(setup.Plan, "live");
            byte[] digest = SHA1.HashData(manifest);
            await StoreInstaller.RunAsync(Job(setup.Plan, digest), new FakeSource(setup.Data), _root, Options(),
                CancellationToken.None);

            PreparedInstall current = new("latest", setup.Plan, digest, new[] { "https://mirror/" }, manifest);
            PreparedInstall repair = StoreCommands.ResolveInstall(InstallKind.Repair, "2:repair", _root, null, Convert.ToHexString(digest),
                reader, () => current);
            Assert.Equal(current with { Version = setup.Plan.Build }, repair);
        }

        [Fact]
        public async Task RepairResumeUsesThePinnedManifest()
        {
            var setup = MakePlan();
            FakeReader reader = new();
            byte[] manifest = reader.Add(setup.Plan, "A");
            await StoreInstaller.RunAsync(Job(reader, setup.Plan, manifest, "1:install"), new FakeSource(setup.Data),
                _root, Options(), CancellationToken.None);
            File.Delete(Path.Combine(_root, "Game.exe"));
            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                Job(reader, setup.Plan, manifest, "2:repair"), new FakeSource(setup.Data) { CancelAfter = 0, Cancel = cancel },
                _root, Options(), cancel.Token));
            PreparedInstall pinned = StoreCommands.ResolveInstall(InstallKind.Repair, "2:repair", _root, null, Convert.ToHexString(Digest),
                reader, () => throw new InvalidOperationException("Unexpected Live request"));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(
                Job(reader, pinned.Plan, pinned.Manifest, "2:repair"), new FakeSource(setup.Data), _root, Options(),
                CancellationToken.None));
            AssertInstalled(setup.Expected);
        }

        [Fact]
        public async Task StagedResumeAdoptsTheOperationAcrossReopens()
        {
            var update = await StageUpdate();
            InstallJob job = Job(update.Reader, update.B, update.ManifestB, "3:update", false);
            InstallEstimate estimate = StoreInstaller.Estimate(_root, update.B, job.Generation.Source, update.Reader, null);
            Assert.True(estimate.Update);
            Assert.False(estimate.Older);
            Assert.True(estimate.ExtraBytes < update.B.InstallSize);
            Assert.Equal(InstallOutcome.Staged, await StoreInstaller.RunAsync(job, new FakeSource(update.Data), _root,
                Options(), CancellationToken.None));
            Assert.Equal("3:update", InstallJournal.Scan(JournalPath).Generation.Operation);
            using (InstallJournal journal = InstallJournal.Open(JournalPath, update.B.Chunks.Count, update.B.Files.Count))
                Assert.Equal("3:update", journal.Generation.Operation);
            Assert.Equal(CancelOutcome.Nothing, StoreInstaller.Cancel(_root, update.Reader, "2:update"));
            Assert.Equal(SwitchOutcome.Published, StoreInstaller.Switch(_root, update.Reader, "3:update"));
        }

        [Fact]
        public async Task DamageAfterSwitchRequiresAnExplicitInPlaceRepair()
        {
            var update = await StageUpdate();
            StoreInstaller.Switch(_root, update.Reader, "2:update");
            File.Delete(Path.Combine(_root, "Game.exe"));
            FakeSource source = new(update.Data);
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(
                Job(update.Reader, update.B, update.ManifestB, "2:update", false), source, _root, Options(), CancellationToken.None));
            Assert.Empty(source.Requested);
            Assert.False(File.Exists(Path.Combine(_root, "Game.exe")));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(
                Job(update.Reader, update.B, update.ManifestB, "3:repair"), source, _root, Options(), CancellationToken.None));
            Assert.False(InstallJournal.Scan(JournalPath).Generation.Staged);
            AssertFolder(update.ExpectedB, "Data/Deep/Notes.txt");
        }

        [Fact]
        public async Task MissingAndUnpublishedJournalsRequireUpdateAdmission()
        {
            var builds = TwoBuilds();
            FakeReader reader = new();
            InstallJob a = Job(reader, builds.A, reader.Add(builds.A, "A"), "2:update", false);
            InstallJob b = Job(reader, builds.B, reader.Add(builds.B, "B"), "3:update", false);
            Directory.CreateDirectory(_root);
            async Task Refused(InstallJob job)
            {
                InstallEstimate estimate = StoreInstaller.Estimate(_root, job.Plan, job.Generation.Source, reader, null);
                Assert.True(estimate.Update && estimate.Older);
                await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(job, new FakeSource(builds.Data),
                    _root, Options(), CancellationToken.None));
            }
            await Refused(a);
            Assert.False(File.Exists(JournalPath));
            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                Job(reader, builds.A, a.Manifest, "2:update"), new FakeSource(builds.Data) { CancelAfter = 0, Cancel = cancel },
                _root, Options(), cancel.Token));
            await Refused(a);
            await Refused(b);
            Assert.Equal("2:update", InstallJournal.Scan(JournalPath).Generation.Operation);
        }

        [Fact]
        public async Task InPlacePreflightProtectsUnmanagedAndObsoleteFiles()
        {
            var builds = TwoBuilds();
            FakeReader reader = new();
            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                Job(reader, builds.A, reader.Add(builds.A, "A"), "1:install"),
                new FakeSource(builds.Data) { CancelAfter = 0, Cancel = cancel }, _root, Options(), cancel.Token));
            Directory.CreateDirectory(Path.Combine(_root, "Data", "Deep"));
            string old = Path.Combine(_root, "Data", "Deep", "Notes.txt");
            string extra = Path.Combine(_root, "Data", "New.bin");
            File.WriteAllText(old, "old");
            File.WriteAllText(extra, "player");
            InstallJob job = Job(reader, builds.B, reader.Add(builds.B, "B"), "2:update");
            StoreException blocked = await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(
                job, new FakeSource(builds.Data), _root, Options(), CancellationToken.None));
            Assert.Contains("New.bin", blocked.Message);
            Assert.Equal("old", File.ReadAllText(old));
            Assert.Equal("player", File.ReadAllText(extra));
            Assert.Equal("1:install", InstallJournal.Scan(JournalPath).Generation.Operation);

            InstallPlan c = new("3.0", "Game.exe", builds.B.Chunks,
                builds.B.Files.Where(file => file.Path != "Data/New.bin").ToList());
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(Job(reader, c, reader.Add(c, "C"), "3:update"),
                new FakeSource(builds.Data), _root, Options(), CancellationToken.None));
            Assert.Equal("player", File.ReadAllText(extra));
            Assert.False(File.Exists(old));
        }

        [Fact]
        public async Task UpdateWithoutJournalPurgesWrittenPaths()
        {
            var builds = TwoBuilds();
            FakeReader reader = new();
            string purge = Path.Combine(_root, StoreInstaller.StateDirectory, StoreInstaller.PurgeFile);
            await StoreInstaller.RunAsync(Job(reader, builds.A, reader.Add(builds.A, "A"), "1:install"),
                new FakeSource(builds.Data), _root, Options(), CancellationToken.None);
            Assert.False(File.Exists(purge));
            File.Delete(JournalPath);

            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(
                Job(reader, builds.B, reader.Add(builds.B, "B"), "2:update"),
                new FakeSource(builds.Data), _root, Options(), CancellationToken.None));
            string[] paths = File.ReadAllLines(purge);
            Assert.Contains("Game.exe", paths);
            Assert.Contains("Data/New.bin", paths);
            Assert.DoesNotContain("Data/Level1.pak", paths);
        }

        [Fact]
        public void PurgeClearsListedChildrenBeforeTheirParent()
        {
            string game = Path.Combine(_root, "game");
            string state = Path.Combine(game, StoreInstaller.StateDirectory);
            string overlay = Path.Combine(_root, "overlay");
            Directory.CreateDirectory(state);
            Directory.CreateDirectory(Path.Combine(overlay, "Data"));
            File.WriteAllText(Path.Combine(overlay, "Data", "old"), "old");
            File.WriteAllLines(Path.Combine(state, StoreInstaller.PurgeFile), new[] { "Data", "Data/old" });
            StoreInstaller.PurgeShadows(game, path => Path.Combine(overlay, path));
            Assert.False(Directory.Exists(Path.Combine(overlay, "Data")));
            Assert.False(File.Exists(Path.Combine(state, StoreInstaller.PurgeFile)));
        }

        [Fact]
        public async Task SwitchRefusesAnotherOperation()
        {
            var update = await StageUpdate();
            Assert.Throws<StoreException>(() => StoreInstaller.Switch(_root, update.Reader, "9:update"));
            Assert.Equal(CancelOutcome.Nothing, StoreInstaller.Cancel(_root, update.Reader, "9:update"));
            Assert.Equal("staged", Describe(StoreInstaller.Inspect(_root, out _)));
            Assert.Equal(SwitchOutcome.Published, StoreInstaller.Switch(_root, update.Reader, "2:update"));
        }

        [Fact]
        public async Task UpdateWithoutTheOldFileListNeedsInPlaceAdmission()
        {
            var (a, b, data, _, expectedB) = TwoBuilds();
            FakeReader reader = new();
            byte[] manifestA = reader.Add(a, "A");
            byte[] manifestB = reader.Add(b, "B");
            await StoreInstaller.RunAsync(Job(reader, a, manifestA, "1:install"), new FakeSource(data), _root, Options(),
                CancellationToken.None);
            File.Delete(Directory.GetFiles(Path.Combine(_root, StoreInstaller.StateDirectory), "*.manifest").Single());

            await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(
                Job(reader, b, manifestB, "2:update", allowInPlace: false), new FakeSource(data), _root, Options(),
                CancellationToken.None));
            Assert.True(StoreInstaller.Inspect(_root, out _).Published);
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(Job(reader, b, manifestB, "3:update"),
                new FakeSource(data), _root, Options(), CancellationToken.None));
            foreach ((string path, byte[] bytes) in expectedB)
                Assert.Equal(bytes, File.ReadAllBytes(Path.Combine(_root, path)));
        }

        [Fact]
        public async Task UnmanagedFileAtANewPathBlocksTheSwitch()
        {
            var update = await StageUpdate();
            File.WriteAllText(Path.Combine(_root, "Data", "New.bin"), "player");
            StoreException blocked = Assert.Throws<StoreException>(() => StoreInstaller.Switch(_root, update.Reader, null));
            Assert.Contains("New.bin", blocked.Message);
            Assert.Equal("player", File.ReadAllText(Path.Combine(_root, "Data", "New.bin")));
            Assert.Equal("staged", Describe(StoreInstaller.Inspect(_root, out _)));
        }

        [Fact]
        public void ResetThatStopsAfterItsFirstRecordNeverLeavesAFileUnverifiedButKept()
        {
            string journalPath = Path.Combine(_root, "journal");
            Directory.CreateDirectory(_root);
            InstallGeneration generation = new(new string('A', 40), "1:update", true, "1", "Game.exe", "", "", "");
            using (InstallJournal journal = InstallJournal.Create(journalPath, generation, 4, 2, new[] { 0 }, false))
                journal.Commit(new[] { 0, 1 }, new[] { 0, 1 }, false);
            long before = new FileInfo(journalPath).Length;
            using (InstallJournal journal = InstallJournal.Open(journalPath, 4, 2))
                journal.Reset(new[] { 0 }, new[] { 0 });
            byte[] full = File.ReadAllBytes(journalPath);
            for (long cut = before; cut <= full.Length; cut++)
            {
                File.WriteAllBytes(journalPath, full.AsSpan(0, (int)cut).ToArray());
                using InstallJournal torn = InstallJournal.Open(journalPath, 4, 2);
                Assert.False(!torn.Verified[0] && torn.Kept[0]);
            }
        }

        [Fact]
        public async Task FileInTheWayBlocksTheSwitchAndKeepsTheOldBuild()
        {
            var (a, b, data, _, _) = TwoBuilds();
            List<PlannedFile> files = new(b.Files) { new PlannedFile("Data/Deep", 0, SHA1.HashData(Array.Empty<byte>()), Array.Empty<PlannedPart>()) };
            InstallPlan c = new("3.0", "Game.exe", b.Chunks, files);
            FakeReader reader = new();
            byte[] manifestA = reader.Add(a, "A");
            byte[] manifestC = reader.Add(c, "C");
            await StoreInstaller.RunAsync(Job(reader, a, manifestA, "1:install"), new FakeSource(data), _root, Options(),
                CancellationToken.None);
            File.WriteAllText(Path.Combine(_root, "Data", "Deep", "mine.txt"), "player");
            Assert.Equal(InstallOutcome.Staged, await StoreInstaller.RunAsync(Job(reader, c, manifestC, "2:update"),
                new FakeSource(data), _root, Options(), CancellationToken.None));

            StoreException blocked = Assert.Throws<StoreException>(() => StoreInstaller.Switch(_root, reader, null));
            Assert.Contains("mine.txt", blocked.Message);
            Assert.Equal("staged", Describe(StoreInstaller.Inspect(_root, out _)));
            Assert.True(File.Exists(Path.Combine(_root, "Data", "Deep", "Notes.txt")));

            File.Delete(Path.Combine(_root, "Data", "Deep", "mine.txt"));
            Assert.Equal(SwitchOutcome.Published, StoreInstaller.Switch(_root, reader, null));
            Assert.True(File.Exists(Path.Combine(_root, "Data", "Deep")));
        }

        [Fact]
        public async Task RepairFindsADamagedFileOfTheRightSizeAndFetchesOnlyItsPieces()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            FakeReader reader = new();
            byte[] manifest = reader.Add(plan, "A");
            await StoreInstaller.RunAsync(Job(reader, plan, manifest, "1:install"), new FakeSource(data), _root, Options(),
                CancellationToken.None);
            string big = Path.Combine(_root, "Data", "Big.pak");
            byte[] damaged = File.ReadAllBytes(big);
            damaged[ChunkSize * 2 + 5] ^= 0xFF;
            File.WriteAllBytes(big, damaged);

            FakeSource source = new(data);
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(Job(reader, plan, manifest, "2:repair"),
                source, _root, Options(), CancellationToken.None));
            AssertInstalled(expected);
            Assert.Equal(new[] { 5, 6, 7, 8, 9, 10, 11 }, source.Requested.OrderBy(c => c).ToArray());
            string purge = File.ReadAllText(Path.Combine(_root, StoreInstaller.StateDirectory, StoreInstaller.PurgeFile));
            Assert.Contains("Empty.cfg", purge);
        }

        [Fact]
        public async Task PausedInstallMovesToANewBuildAndKeepsItsVerifiedFiles()
        {
            var (a, b, data, expectedA, expectedB) = TwoBuilds();
            FakeReader reader = new();
            byte[] manifestA = reader.Add(a, "A");
            byte[] manifestB = reader.Add(b, "B");
            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                Job(reader, a, manifestA, "1:install"), new FakeSource(data) { CancelAfter = 0, Cancel = cancel }, _root,
                Options(), cancel.Token));
            Directory.CreateDirectory(Path.Combine(_root, "Data"));
            File.WriteAllBytes(Path.Combine(_root, "Data", "Level1.pak"), expectedA["Data/Level1.pak"]);
            using (InstallJournal journal = InstallJournal.Open(Path.Combine(_root, StoreInstaller.StateDirectory, "journal"),
                       a.Chunks.Count, a.Files.Count))
                journal.Commit(new[] { 1, 2, 3 }, new[] { 1 }, false);

            FakeSource source = new(data);
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(Job(reader, b, manifestB, "1:install"), source,
                _root, Options(), CancellationToken.None));
            AssertFolder(expectedB, "Data/Deep/Notes.txt");
            Assert.DoesNotContain(2, source.Requested);
            Assert.DoesNotContain(3, source.Requested);
        }

        [Fact]
        public void PlanThatUsesAPathAsFileAndFolderIsRefused()
        {
            (InstallPlan plan, _, _) = MakePlan();
            List<PlannedFile> files = new(plan.Files) { new PlannedFile("Data/Deep/Notes.txt/x", 0, SHA1.HashData(Array.Empty<byte>()), Array.Empty<PlannedPart>()) };
            Assert.Throws<StoreException>(() => new InstallPlan("1", "Game.exe", plan.Chunks, files).Validate());
        }

        [Fact]
        public void LegacyJournalReadsAsAGenerationWithoutItsManifest()
        {
            Directory.CreateDirectory(Path.GetDirectoryName(JournalPath));
            using (FileStream file = new(JournalPath, FileMode.Create))
            {
                WriteRecord(file, new byte[] { 1 }.Concat(Digest).ToArray());
                WriteRecord(file, new byte[] { 5 });
            }
            FolderState state = InstallJournal.Scan(JournalPath);
            Assert.True(state.Published);
            Assert.True(state.Generation.Legacy);
            Assert.Equal(Convert.ToHexString(Digest), state.Generation.Source);
        }

        private static async Task<DownloadStatus> WaitForDownloadAsync()
        {
            DownloadStatus status = StoreDownloads.Status();
            for (int wait = 0; status.State == DownloadState.Running && wait < 1000; wait++)
            {
                await Task.Delay(10);
                status = StoreDownloads.Status();
            }
            Assert.NotEqual(DownloadState.Running, status.State);
            return status;
        }

        [Fact]
        public async Task BackgroundInstallReportsItsProgressAndEnd()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            Assert.True(StoreDownloads.Start("test:game", Job(plan), new FakeSource(data), _root, 2, out bool taken));
            Assert.True(taken);
            DownloadStatus status = await WaitForDownloadAsync();
            Assert.Equal(DownloadState.Done, status.State);
            Assert.Equal("test:game", status.Key);
            Assert.Equal(status.Total, status.Applied);
            AssertInstalled(expected);
        }

        private sealed class BrokenSource : IChunkSource, IDisposable
        {
            public volatile bool Disposed;

            public Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel) =>
                throw new InvalidOperationException("broken source");

            public long Cost(PlannedChunk chunk) => chunk.Size;

            public void Dispose() => Disposed = true;
        }

        [Fact]
        public async Task BackgroundInstallThatThrowsEndsAsFailed()
        {
            (InstallPlan plan, _, _) = MakePlan();
            BrokenSource source = new();
            Assert.True(StoreDownloads.Start("test:broken", Job(plan), source, _root, 2, out bool taken));
            Assert.True(taken);
            DownloadStatus status = await WaitForDownloadAsync();
            Assert.Equal(DownloadState.Failed, status.State);
            Assert.Contains("broken source", status.Message);
            Assert.True(source.Disposed);
        }

        [Fact]
        public async Task InstallsEveryFileAndPublishes()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            plan.Validate();
            FakeSource source = new(data);
            await StoreInstaller.RunAsync(Job(plan), source, _root, Options(), CancellationToken.None);

            AssertInstalled(expected);
            Assert.Equal(data.Length, source.Requested.Count);
            using InstallJournal journal = InstallJournal.Open(Path.Combine(_root, StoreInstaller.StateDirectory, "journal"),
                plan.Chunks.Count, plan.Files.Count);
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
                StoreInstaller.RunAsync(Job(plan), first, _root, Options(), cancel.Token));

            HashSet<int> committed = new();
            using (InstallJournal journal = InstallJournal.Open(Path.Combine(_root, StoreInstaller.StateDirectory, "journal"),
                       plan.Chunks.Count, plan.Files.Count))
            {
                for (int i = 0; i < plan.Chunks.Count; i++)
                {
                    if (journal.Applied[i])
                        committed.Add(i);
                }
            }

            FakeSource second = new(data);
            await StoreInstaller.RunAsync(Job(plan), second, _root, Options(), CancellationToken.None);
            AssertInstalled(expected);
            foreach (int chunk in second.Requested)
                Assert.DoesNotContain(chunk, committed);
        }

        [Fact]
        public async Task TornJournalTailIsDropped()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(Job(plan),
                new FakeSource(data) { CancelAfter = 5, Cancel = cancel }, _root, Options(), cancel.Token));

            string path = Path.Combine(_root, StoreInstaller.StateDirectory, "journal");
            using (FileStream file = new(path, FileMode.Append))
                file.Write(new byte[] { 40, 0, 0, 0, 1, 2, 3 });

            await StoreInstaller.RunAsync(Job(plan), new FakeSource(data), _root, Options(), CancellationToken.None);
            AssertInstalled(expected);
        }

        private string JournalPath => Path.Combine(_root, StoreInstaller.StateDirectory, "journal");

        private async Task CrashEarly((InstallPlan Plan, byte[][] Data, Dictionary<string, byte[]> Expected) setup)
        {
            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(Job(setup.Plan),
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
            using (InstallJournal journal = InstallJournal.Open(JournalPath, setup.Plan.Chunks.Count, setup.Plan.Files.Count))
                journal.Commit(new[] { 0, 1 }, Array.Empty<int>(), false);

            FakeSource source = new(setup.Data);
            await StoreInstaller.RunAsync(Job(setup.Plan), source, _root, Options(), CancellationToken.None);
            AssertInstalled(setup.Expected);
            Assert.Contains(0, source.Requested);
            string order = string.Join(",", source.Requested);
            Assert.True(source.Requested.Count(chunk => chunk == 2) == 1, order);
            Assert.True(source.Requested.Count(chunk => chunk == 3) == 1, order);
        }

        [Fact]
        public async Task PublishedInstallDoesNotRepairMissingFiles()
        {
            var setup = MakePlan();
            await StoreInstaller.RunAsync(Job(setup.Plan), new FakeSource(setup.Data), _root, Options(), CancellationToken.None);
            File.Delete(Path.Combine(_root, "Data/Deep/Notes.txt"));

            FakeSource source = new(setup.Data);
            Assert.Equal(InstallOutcome.Published,
                await StoreInstaller.RunAsync(Job(setup.Plan), source, _root, Options(), CancellationToken.None));
            Assert.Empty(source.Requested);
            Assert.False(File.Exists(Path.Combine(_root, "Data/Deep/Notes.txt")));
        }

        [Fact]
        public async Task VerifiedFileThatVanishedIsInstalledAgain()
        {
            var setup = MakePlan();
            await CrashEarly(setup);
            File.WriteAllBytes(Path.Combine(_root, "Game.exe"), setup.Expected["Game.exe"]);
            using (InstallJournal journal = InstallJournal.Open(JournalPath, setup.Plan.Chunks.Count, setup.Plan.Files.Count))
                journal.Commit(new[] { 0, 1 }, new[] { 0 }, false);
            File.Delete(Path.Combine(_root, "Game.exe"));

            FakeSource source = new(setup.Data);
            await StoreInstaller.RunAsync(Job(setup.Plan), source, _root, Options(), CancellationToken.None);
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
            using InstallJournal journal = InstallJournal.Open(JournalPath, 12, 5);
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
            StoreException failure = await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(Job(plan),
                new FakeSource(data) { CorruptChunk = 2 }, _root, Options(), CancellationToken.None));
            Assert.Equal(StoreFailure.Failed, failure.Kind);
        }

        [Fact]
        public async Task ADifferentBuildWithoutTheOldFileListChecksTheFilesInPlace()
        {
            (InstallPlan plan, byte[][] data, Dictionary<string, byte[]> expected) = MakePlan();
            await StoreInstaller.RunAsync(Job(plan), new FakeSource(data), _root, Options(), CancellationToken.None);
            File.WriteAllBytes(Path.Combine(_root, "Game.exe"), new byte[expected["Game.exe"].Length]);
            FakeSource next = new(data);
            byte[] other = SHA1.HashData(Encoding.ASCII.GetBytes("other"));
            await StoreInstaller.RunAsync(Job(plan, other), next, _root, Options(), CancellationToken.None);
            AssertInstalled(expected);
            Assert.Equal(new[] { 0, 1 }, next.Requested.OrderBy(c => c).ToArray());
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

        private sealed class UnreadableReader : IManifestReader
        {
            private readonly byte[] _unreadable;

            public UnreadableReader(byte[] unreadable)
            {
                _unreadable = unreadable;
            }

            public InstallPlan Plan(byte[] manifest) => manifest.AsSpan().SequenceEqual(_unreadable)
                ? throw new StoreException(StoreFailure.Failed, "unreadable")
                : SteamManifests.Reader.Plan(manifest);

            public PlanInventory Inventory(byte[] manifest) => Plan(manifest).Inventory();
        }

        private sealed class KeyedSource : IChunkSource
        {
            private readonly Dictionary<string, byte[]> _data;
            private int _served;
            public int CancelAfter = int.MaxValue;
            public CancellationTokenSource Cancel;

            public KeyedSource(Dictionary<string, byte[]> data)
            {
                _data = data;
            }

            public Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel)
            {
                if (Interlocked.Increment(ref _served) > CancelAfter)
                {
                    Cancel.Cancel();
                    throw new OperationCanceledException(Cancel.Token);
                }
                _data[chunk.Key].CopyTo(destination);
                return Task.FromResult(chunk.Size);
            }

            public long Cost(PlannedChunk chunk) => chunk.Size;
        }

        private static byte[] SteamPayload(Dictionary<string, byte[]> data, params (string Name, int Seed)[] files)
        {
            ProtoWriter payload = new();
            foreach ((string name, int seed) in files)
            {
                byte[] content = new byte[3000 + seed];
                new Random(seed).NextBytes(content);
                ProtoWriter file = new ProtoWriter().String(1, name).UInt(2, (ulong)content.Length).Bytes(5, SHA1.HashData(content));
                for (int offset = 0; offset < content.Length; offset += 1024)
                {
                    byte[] piece = content.AsSpan(offset, Math.Min(1024, content.Length - offset)).ToArray();
                    data[Convert.ToHexStringLower(SHA1.HashData(piece))] = piece;
                    file.Message(6, new ProtoWriter().Bytes(1, SHA1.HashData(piece)).UInt(3, (ulong)offset)
                        .UInt(4, (ulong)piece.Length).UInt(5, (ulong)piece.Length + 40));
                }
                payload.Message(1, file);
            }
            return payload.Written.ToArray();
        }

        private static InstallJob SteamJob(byte[] container, string operation, InstallKind kind)
        {
            InstallPlan plan = SteamManifests.Reader.Plan(container);
            return new InstallJob
            {
                Plan = plan,
                Manifest = container,
                Generation = new InstallGeneration(Convert.ToHexString(SHA1.HashData(container)), operation, false, plan.Build,
                    plan.LaunchExe, plan.LaunchCommand, "", "") { BuildKey = SteamManifests.BuildKey(SteamManifests.Read(container)) },
                Reader = SteamManifests.Reader,
                Kind = kind,
                AllowInPlace = true,
            };
        }

        [Fact]
        public async Task SteamUpdateResumeKeepsItsPinnedDepotsWhateverSteamSelectsNow()
        {
            Dictionary<string, byte[]> data = new();
            byte[] game = SteamPayload(data, ("Game.exe", 1), ("Data\\a.bin", 2));
            byte[] english = SteamPayload(data, ("Data\\b.bin", 3));
            byte[] englishB = SteamPayload(data, ("Data\\b.bin", 4), ("Data\\c.bin", 5));
            byte[] installed = SteamManifests.Write(new SteamContainer("100", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, game), new SteamDepot(2, 20, english) }));
            byte[] update = SteamManifests.Write(new SteamContainer("101", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, game), new SteamDepot(2, 21, englishB) }));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(installed, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));

            using CancellationTokenSource cancel = new();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                SteamJob(update, "2:update", InstallKind.Update), new KeyedSource(data) { CancelAfter = 1, Cancel = cancel },
                _root, Options(), cancel.Token));

            string updateKey = SteamManifests.BuildKey(SteamManifests.Read(update));
            PreparedInstall pinned = StoreCommands.ResolveInstall(InstallKind.Update, "2:update", _root, null, updateKey,
                SteamManifests.Reader, () => throw new InvalidOperationException("Unexpected Live request"));
            Assert.Equal(update, pinned.Manifest);
            Assert.Equal(updateKey, pinned.BuildKey);
            Assert.Equal(InstallOutcome.Staged, await StoreInstaller.RunAsync(SteamJob(pinned.Manifest, "2:update", InstallKind.Update),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            Assert.Equal(SwitchOutcome.Published, StoreInstaller.Switch(_root, SteamManifests.Reader, "2:update"));

            FolderState state = StoreInstaller.Inspect(_root, out _);
            Assert.True(state.Published);
            Assert.Equal(updateKey, state.Generation.BuildKey);
            Assert.NotEqual(state.Generation.Source, state.Generation.BuildKey);
            Assert.True(File.Exists(Path.Combine(_root, "Data", "c.bin")));
        }

        [Fact]
        public async Task SteamRepairWithoutASavedListTakesALiveBuildWithTheSameKey()
        {
            Dictionary<string, byte[]> data = new();
            byte[] game = SteamPayload(data, ("Game.exe", 1), ("Data\\a.bin", 2));
            byte[] installed = SteamManifests.Write(new SteamContainer("100", "Game.exe", "", "", new() { new SteamDepot(1, 10, game) }));
            byte[] renumbered = SteamManifests.Write(new SteamContainer("101", "Game.exe", "", "", new() { new SteamDepot(1, 10, game) }));
            byte[] changed = SteamManifests.Write(new SteamContainer("102", "Game.exe", "", "", new() { new SteamDepot(1, 11, game) }));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(installed, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            PreparedInstall Live(byte[] container) => new(SteamManifests.Read(container).Version, SteamManifests.Reader.Plan(container),
                SHA1.HashData(container), null, container) { BuildKey = SteamManifests.BuildKey(SteamManifests.Read(container)) };
            Assert.Equal(installed, StoreCommands.ResolveInstall(InstallKind.Repair, "2:repair", _root, null, null,
                SteamManifests.Reader, () => throw new InvalidOperationException("Unexpected Live request")).Manifest);
            Assert.Equal(renumbered, StoreCommands.ResolveInstall(InstallKind.Repair, "2:repair", _root, null, null,
                new UnreadableReader(installed), () => Live(renumbered)).Manifest);
            File.Delete(Path.Combine(_root, StoreInstaller.StateDirectory, Convert.ToHexString(SHA1.HashData(installed)) + ".manifest"));
            PreparedInstall repair = StoreCommands.ResolveInstall(InstallKind.Repair, "2:repair", _root, null, null,
                SteamManifests.Reader, () => Live(renumbered));
            Assert.Equal(renumbered, repair.Manifest);
            Assert.Equal("101", repair.Version);
            Assert.Throws<StoreException>(() => StoreCommands.ResolveInstall(InstallKind.Repair, "2:repair", _root, null, null,
                SteamManifests.Reader, () => Live(changed)));

            File.Delete(Path.Combine(_root, "Data", "a.bin"));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(repair.Manifest, "2:repair", InstallKind.Repair),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            Assert.True(File.Exists(Path.Combine(_root, "Data", "a.bin")));
        }

        [Fact]
        public async Task RetargetingAnUnfinishedChangeStillRemovesItsBaseLeftovers()
        {
            Dictionary<string, byte[]> data = new();
            byte[] a = SteamManifests.Write(new SteamContainer("1", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, SteamPayload(data, ("Old.dll", 2), ("Game.exe", 1))) }));
            byte[] b = SteamManifests.Write(new SteamContainer("2", "Game.exe", "", "",
                new() { new SteamDepot(1, 11, SteamPayload(data, ("Game.exe", 1), ("New.dll", 3))) }));
            byte[] c = SteamManifests.Write(new SteamContainer("3", "Game.exe", "", "",
                new() { new SteamDepot(1, 12, SteamPayload(data, ("Game.exe", 1), ("New.dll", 4))) }));

            InstallOptions single = Options();
            single.Downloads = 1;
            using (CancellationTokenSource first = new())
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(a, "1:install", InstallKind.Install), new KeyedSource(data) { CancelAfter = 1, Cancel = first },
                    _root, single, first.Token));
            }
            Assert.True(File.Exists(Path.Combine(_root, "Old.dll")));

            using (CancellationTokenSource second = new())
            {
                second.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(b, "1:install", InstallKind.Install), new KeyedSource(data), _root, Options(), second.Token));
            }
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(c, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            Assert.False(File.Exists(Path.Combine(_root, "Old.dll")));
            Assert.True(File.Exists(Path.Combine(_root, "New.dll")));
        }

        [Fact]
        public async Task SteamPausedInstallKeepsItsPlanWhenOnlyTheVersionChanged()
        {
            Dictionary<string, byte[]> data = new();
            byte[] game = SteamPayload(data, ("Game.exe", 1), ("Data\\a.bin", 2), ("Data\\b.bin", 3));
            byte[] paused = SteamManifests.Write(new SteamContainer("100", "Game.exe", "", "", new() { new SteamDepot(1, 10, game) }));
            byte[] renumbered = SteamManifests.Write(new SteamContainer("101", "Game.exe", "", "", new() { new SteamDepot(1, 10, game) }));
            using (CancellationTokenSource cancel = new())
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(paused, "1:install", InstallKind.Install), new KeyedSource(data) { CancelAfter = 2, Cancel = cancel },
                    _root, Options(), cancel.Token));
            }

            PreparedInstall live = new("101", SteamManifests.Reader.Plan(renumbered), SHA1.HashData(renumbered), null, renumbered)
            {
                BuildKey = SteamManifests.BuildKey(SteamManifests.Read(renumbered)),
            };
            PreparedInstall resumed = StoreCommands.ResolveInstall(InstallKind.Install, "1:install", _root, null, live.BuildKey,
                SteamManifests.Reader, () => live);
            Assert.Equal(paused, resumed.Manifest);
            Assert.Equal("100", resumed.Version);
            Assert.Equal(live.BuildKey, resumed.BuildKey);
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(resumed.Manifest, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
        }

        [Fact]
        public async Task RetargetingAfterTheRemovalStepKeepsTheNewerBase()
        {
            Dictionary<string, byte[]> data = new();
            byte[] a = SteamManifests.Write(new SteamContainer("1", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, SteamPayload(data, ("Old.dll", 2), ("Game.exe", 1))) }));
            byte[] b = SteamManifests.Write(new SteamContainer("2", "Game.exe", "", "",
                new() { new SteamDepot(1, 11, SteamPayload(data, ("New.dll", 3), ("Game.exe", 1))) }));
            byte[] c = SteamManifests.Write(new SteamContainer("3", "Game.exe", "", "",
                new() { new SteamDepot(1, 12, SteamPayload(data, ("Game.exe", 1), ("New.dll", 4))) }));
            InstallOptions single = Options();
            single.Downloads = 1;
            using (CancellationTokenSource first = new())
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(a, "1:install", InstallKind.Install), new KeyedSource(data) { CancelAfter = 1, Cancel = first },
                    _root, single, first.Token));
            }
            Assert.True(File.Exists(Path.Combine(_root, "Old.dll")));
            using (CancellationTokenSource second = new())
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(b, "1:install", InstallKind.Install), new KeyedSource(data) { CancelAfter = 1, Cancel = second },
                    _root, single, second.Token));
            }
            Assert.False(File.Exists(Path.Combine(_root, "Old.dll")));
            Assert.True(File.Exists(Path.Combine(_root, "New.dll")));

            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(c, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            InstallPlan planC = SteamManifests.Reader.Plan(c);
            Assert.Equal(planC.Files.Find(file => file.Path == "New.dll").Sha1,
                SHA1.HashData(File.ReadAllBytes(Path.Combine(_root, "New.dll"))));
        }

        [Fact]
        public async Task RepairOfAnUnfinishedInPlaceUpdateStillRemovesItsBaseLeftovers()
        {
            Dictionary<string, byte[]> data = new();
            byte[] a = SteamManifests.Write(new SteamContainer("1", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, SteamPayload(data, ("Game.exe", 1), ("Old.dll", 2))) }));
            byte[] b = SteamManifests.Write(new SteamContainer("2", "Game.exe", "", "",
                new() { new SteamDepot(1, 11, SteamPayload(data, ("Game.exe", 1), ("New.dll", 3))) }));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(a, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            string baseList = Path.Combine(_root, StoreInstaller.StateDirectory, Convert.ToHexString(SHA1.HashData(a)) + ".manifest");
            File.Delete(baseList);
            using (CancellationTokenSource second = new())
            {
                second.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(b, "2:update", InstallKind.Update), new KeyedSource(data), _root, Options(), second.Token));
            }
            Assert.True(File.Exists(Path.Combine(_root, "Old.dll")));
            Assert.False(StoreInstaller.Inspect(_root, out _).Removed);
            File.WriteAllBytes(baseList, a);

            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(b, "3:repair", InstallKind.Repair),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            Assert.False(File.Exists(Path.Combine(_root, "Old.dll")));
            Assert.True(File.Exists(Path.Combine(_root, "New.dll")));
        }

        [Fact]
        public async Task RetargetingWithoutTheBaseListRemovesNothing()
        {
            Dictionary<string, byte[]> data = new();
            byte[] a = SteamManifests.Write(new SteamContainer("1", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, SteamPayload(data, ("Game.exe", 1))) }));
            byte[] b = SteamManifests.Write(new SteamContainer("2", "Game.exe", "", "",
                new() { new SteamDepot(1, 11, SteamPayload(data, ("Game.exe", 1), ("config.ini", 2))) }));
            byte[] c = SteamManifests.Write(new SteamContainer("3", "Game.exe", "", "",
                new() { new SteamDepot(1, 12, SteamPayload(data, ("Game.exe", 1), ("New.dll", 3))) }));
            using (CancellationTokenSource first = new())
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(a, "1:install", InstallKind.Install), new KeyedSource(data) { CancelAfter = 1, Cancel = first },
                    _root, Options(), first.Token));
            }
            string state = Path.Combine(_root, StoreInstaller.StateDirectory);
            File.Delete(Path.Combine(state, Convert.ToHexString(SHA1.HashData(a)) + ".manifest"));
            byte[] mine = Encoding.UTF8.GetBytes("user settings");
            File.WriteAllBytes(Path.Combine(_root, "config.ini"), mine);
            using (CancellationTokenSource second = new())
            {
                second.Cancel();
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(b, "1:install", InstallKind.Install), new KeyedSource(data), _root, Options(), second.Token));
            }
            Assert.False(StoreInstaller.Inspect(_root, out _).Removed);

            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(c, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            Assert.Equal(mine, File.ReadAllBytes(Path.Combine(_root, "config.ini")));
        }

        [Fact]
        public async Task StagedResumeRestoresABaseListFoundOnlyInTheCache()
        {
            Dictionary<string, byte[]> data = new();
            byte[] installed = SteamManifests.Write(new SteamContainer("100", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, SteamPayload(data, ("Game.exe", 1), ("Data\\a.bin", 2))) }));
            byte[] update = SteamManifests.Write(new SteamContainer("101", "Game.exe", "", "",
                new() { new SteamDepot(1, 11, SteamPayload(data, ("Game.exe", 1), ("Data\\b.bin", 3))) }));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(installed, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            using (CancellationTokenSource cancel = new())
            {
                await Assert.ThrowsAnyAsync<OperationCanceledException>(() => StoreInstaller.RunAsync(
                    SteamJob(update, "2:update", InstallKind.Update), new KeyedSource(data) { CancelAfter = 1, Cancel = cancel },
                    _root, Options(), cancel.Token));
            }

            string installedHash = Convert.ToHexString(SHA1.HashData(installed));
            string stores = _root + "-stores";
            ManifestCache cache = new(stores, "steam", 1 << 20);
            cache.Write(installedHash, installed);
            File.Delete(Path.Combine(_root, StoreInstaller.StateDirectory, installedHash + ".manifest"));
            InstallJob staged = SteamJob(update, "2:update", InstallKind.Update);
            InstallJob resumed = new()
            {
                Plan = staged.Plan,
                Manifest = staged.Manifest,
                Generation = staged.Generation,
                Reader = staged.Reader,
                Kind = staged.Kind,
                AllowInPlace = true,
                SavedManifests = cache,
            };
            try
            {
                Assert.Equal(InstallOutcome.Staged, await StoreInstaller.RunAsync(resumed, new KeyedSource(data), _root, Options(),
                    CancellationToken.None));
            }
            finally
            {
                Directory.Delete(stores, true);
            }
            Assert.Equal(SwitchOutcome.Published, StoreInstaller.Switch(_root, SteamManifests.Reader, "2:update"));
            Assert.True(File.Exists(Path.Combine(_root, "Data", "b.bin")));
            Assert.False(File.Exists(Path.Combine(_root, "Data", "a.bin")));
        }

        [Fact]
        public async Task UpdateWithoutTheBaseListRefusesAFileWhereItNeedsAFolder()
        {
            Dictionary<string, byte[]> data = new();
            byte[] a = SteamManifests.Write(new SteamContainer("1", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, SteamPayload(data, ("Game.exe", 1), ("Data", 2))) }));
            byte[] b = SteamManifests.Write(new SteamContainer("2", "Game.exe", "", "",
                new() { new SteamDepot(1, 11, SteamPayload(data, ("Game.exe", 1), ("Data\\game.bin", 3))) }));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(a, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            File.Delete(Path.Combine(_root, StoreInstaller.StateDirectory, Convert.ToHexString(SHA1.HashData(a)) + ".manifest"));

            StoreException blocked = await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(
                SteamJob(b, "2:update", InstallKind.Update), new KeyedSource(data), _root, Options(), CancellationToken.None));
            Assert.Contains("Data", blocked.Message);
            FolderState state = StoreInstaller.Inspect(_root, out _);
            Assert.True(state.Published);
            Assert.Equal("1:install", state.Generation.Operation);
        }

        [Fact]
        public async Task UpdateWithoutAJournalRefusesAFileWhereItNeedsAFolder()
        {
            Dictionary<string, byte[]> data = new();
            byte[] a = SteamManifests.Write(new SteamContainer("1", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, SteamPayload(data, ("Game.exe", 1), ("Data", 2))) }));
            byte[] b = SteamManifests.Write(new SteamContainer("2", "Game.exe", "", "",
                new() { new SteamDepot(1, 11, SteamPayload(data, ("Game.exe", 1), ("Data\\game.bin", 3))) }));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(a, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            File.Delete(JournalPath);

            StoreException blocked = await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(
                SteamJob(b, "2:update", InstallKind.Update), new KeyedSource(data), _root, Options(), CancellationToken.None));
            Assert.Contains("Data", blocked.Message);
            Assert.False(File.Exists(JournalPath));
        }

        [Fact]
        public async Task RepairRefusesAFolderWhereAGameFileBelongs()
        {
            Dictionary<string, byte[]> data = new();
            byte[] a = SteamManifests.Write(new SteamContainer("1", "Game.exe", "", "",
                new() { new SteamDepot(1, 10, SteamPayload(data, ("Game.exe", 1), ("Data.bin", 2))) }));
            Assert.Equal(InstallOutcome.Published, await StoreInstaller.RunAsync(SteamJob(a, "1:install", InstallKind.Install),
                new KeyedSource(data), _root, Options(), CancellationToken.None));
            File.Delete(Path.Combine(_root, "Data.bin"));
            Directory.CreateDirectory(Path.Combine(_root, "Data.bin", "inside"));

            StoreException blocked = await Assert.ThrowsAsync<StoreException>(() => StoreInstaller.RunAsync(
                SteamJob(a, "2:repair", InstallKind.Repair), new KeyedSource(data), _root, Options(), CancellationToken.None));
            Assert.Contains("Data.bin", blocked.Message);
            FolderState state = StoreInstaller.Inspect(_root, out _);
            Assert.True(state.Published);
            Assert.Equal("1:install", state.Generation.Operation);
        }
    }
}
