using System;
using System.Buffers;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net.Http;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Brovan.Core.Settings;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Stores
{
    internal interface IChunkSource
    {
        // Verify the chunk before returning its network byte count.
        Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel);

        // Bytes the source holds for one chunk while it fetches and decodes it into the destination.
        long Cost(PlannedChunk chunk);
    }

    internal interface IManifestReader
    {
        InstallPlan Plan(byte[] manifest);

        PlanInventory Inventory(byte[] manifest);
    }

    internal sealed class InstallOptions
    {
        public int Downloads = 8;
        public int Verifiers = 2;
        public int MaxOpenFiles = 256;
        public int BatchChunks = 64;
        public TimeSpan BatchInterval = TimeSpan.FromMilliseconds(250);
        public int Attempts = 4;
        public int RepairPasses = 2;
        public long MaxBufferedBytes = 64 << 20;
        public Action<long, long, long> Progress;
    }

    internal enum InstallOutcome
    {
        Published,
        Staged,
    }

    internal enum SwitchOutcome
    {
        Published,
        NeedsDownload,
    }

    internal enum CancelOutcome
    {
        Nothing,
        Restored,
        NeedsRepair,
        Switching,
    }

    internal enum InstallKind
    {
        Install,
        Update,
        Repair,
    }

    internal sealed class InstallJob
    {
        public InstallPlan Plan { get; init; }

        public byte[] Manifest { get; init; }

        public InstallGeneration Generation { get; init; }

        public IManifestReader Reader { get; init; }

        public ManifestCache SavedManifests { get; init; }

        public InstallKind Kind { get; init; }

        public bool AllowInPlace { get; init; }

        public InstallGeneration Installed { get; set; }
    }

    internal sealed record InstallEstimate(bool Update, bool Older, long DownloadBytes, long ExtraBytes);

    internal sealed class StoreInstaller
    {
        public const string StateDirectory = ".brovan-install";
        public const string PurgeFile = "purge";
        private const string JournalFile = "journal";
        private const string StageDirectory = "stage";
        private const string LockFile = "lock";
        private const int VerifyBlock = 1 << 20;
        private const int BudgetUnit = 1 << 20;

        private readonly InstallPlan _plan;
        private IChunkSource _source;
        private readonly StoreBuffers _buffers = new();
        private readonly string _root;
        private readonly string _stage;
        private readonly bool _stagedMode;
        private readonly InstallOptions _options;
        private readonly int[] _refStart;
        private readonly int[] _refFile;
        private readonly int[] _refPart;
        private readonly int[] _remaining;
        private readonly FileHandles _handles;
        private readonly object _commitGate = new();
        private readonly object _batchGate = new();
        private readonly List<int> _batch = new();
        private readonly List<int> _verifiedBatch = new();
        private readonly HashSet<int> _failedFiles = new();
        private readonly Stopwatch _pendingAge = new();
        private readonly SemaphoreSlim _commitSignal = new(0);
        private readonly SemaphoreSlim _budget;
        private readonly SemaphoreSlim _budgetEntry = new(1);
        private readonly int _budgetUnits;
        private InstallJournal _journal;
        private PlanInventory _baseInventory;
        private InstallKind _kind;
        private LocalChunks _kept;
        private Channel<int> _verify;
        private CancellationTokenSource _stop;
        private Exception _fault;
        private Exception _workerFailure;
        private volatile bool _commitNow;
        private long _appliedBytes;
        private long _totalBytes;
        private long _downloadedBytes;
        private long[] _progressBytes;

        private StoreInstaller(InstallPlan plan, PartIndex index, IChunkSource source, string root, bool stagedMode,
            InstallJournal journal, InstallOptions options)
        {
            _plan = plan;
            _source = source;
            _root = root;
            _stage = Path.Combine(root, StateDirectory, StageDirectory);
            _stagedMode = stagedMode;
            _journal = journal;
            _options = options;
            _remaining = new int[plan.Files.Count];
            _handles = new FileHandles(plan, Location, options.MaxOpenFiles, () =>
            {
                _commitNow = true;
                _commitSignal.Release();
            });
            _budgetUnits = (int)Math.Clamp(options.MaxBufferedBytes / BudgetUnit, 2, int.MaxValue);
            _budget = new SemaphoreSlim(_budgetUnits);
            _refStart = index.Start;
            _refFile = index.File;
            _refPart = index.Part;
        }

        private string Location(int file) =>
            _stagedMode && !_journal.Switching && !_journal.Published && !_journal.Kept[file]
                ? Path.Combine(_stage, file.ToString(CultureInfo.InvariantCulture))
                : InstallPlan.HostPath(_root, _plan.Files[file].Path);

        public static async Task<InstallOutcome> RunAsync(InstallJob job, IChunkSource source, string root,
            InstallOptions options, CancellationToken cancel)
        {
            string state = Path.Combine(root, StateDirectory);
            Directory.CreateDirectory(state);
            using FolderLock folder = FolderLock.Take(state);
            InstallJournal journal = Setup(job, root, state, out PlanInventory baseInventory, out byte[] baseManifest);
            StoreInstaller installer = null;
            LocalChunks local = null;
            try
            {
                job.Installed = journal.Generation.Legacy ? job.Generation : journal.Generation;
                if (journal.Published)
                    return InstallOutcome.Published;
                if (journal.Switching)
                {
                    if (baseInventory == null)
                        throw new StoreException(StoreFailure.Failed, "The update's file list is missing. Repair the game.");
                    if (SwitchSteps(root, state, journal, job.Plan.Inventory(), baseInventory) == SwitchOutcome.Published)
                        return InstallOutcome.Published;
                }
                PartIndex index = PartIndex.Build(job.Plan);
                local = StagedSource(job, journal, root, baseInventory, baseManifest, source);
                installer = new StoreInstaller(job.Plan, index, (IChunkSource)local ?? source, root, journal.Generation.Staged,
                    journal, options)
                {
                    _baseInventory = baseInventory,
                    _kind = job.Kind,
                };
                return await installer.InstallAsync(cancel).ConfigureAwait(false);
            }
            finally
            {
                installer?._handles.Dispose();
                installer?._kept?.Dispose();
                local?.Dispose();
                journal.Dispose();
            }
        }

        private static LocalChunks StagedSource(InstallJob job, InstallJournal journal, string root, PlanInventory baseInventory,
            byte[] baseManifest, IChunkSource network)
        {
            if (!journal.Generation.Staged || journal.Switching || journal.Published || baseManifest == null || job.Reader == null
                || baseInventory == null || LocalChunks.Bytes(baseInventory, true) > MemoryBudget.StoreLocalChunkBytes)
                return null;
            return TryLocal(job.Reader, baseManifest, root, network);
        }

        private void UseKeptFiles()
        {
            bool anyKept = false;
            for (int f = 0; f < _plan.Files.Count && !anyKept; f++)
                anyKept = _journal.Kept[f];
            if (!anyKept || _kept != null
                || LocalChunks.Bytes(_plan.Inventory(), false) > MemoryBudget.StoreLocalChunkBytes)
                return;
            _kept = new LocalChunks(_source, _plan, new PartIndex(_refStart, _refFile, _refPart), _root,
                file => _journal.Kept[file]);
            _source = _kept;
        }

        private static InstallJournal Setup(InstallJob job, string root, string state, out PlanInventory baseInventory,
            out byte[] baseManifest)
        {
            string journalPath = Path.Combine(state, JournalFile);
            TryDelete(journalPath + ".new");
            FolderState current = InstallJournal.Scan(journalPath);
            InstallPlan target = job.Plan;
            InstallGeneration wanted = job.Generation;
            baseInventory = null;
            baseManifest = null;

            bool repair = job.Kind == InstallKind.Repair;
            bool needsAdmission = job.Kind == InstallKind.Update && !job.AllowInPlace;
            if (needsAdmission && (current == null || !current.Published && (!current.Generation.Staged || current.Switching)))
                throw new StoreException(StoreFailure.Failed, InPlaceNeeded);
            bool resume = current != null && current.Generation.Identity == wanted.Identity
                          && (current.Published || !current.Generation.Legacy)
                          && (!repair || (!current.Published && !current.Generation.Staged
                                          && current.Generation.Operation == wanted.Operation));
            if (resume)
            {
                if (current.Generation.Base != null && !current.Published)
                {
                    string baseSource = current.Generation.Base.Source;
                    baseManifest = ReadFolderManifest(state, baseSource);
                    if (baseManifest == null && job.SavedManifests?.Read(baseSource) is { } cached)
                    {
                        WriteManifest(state, baseSource, cached);
                        baseManifest = cached;
                    }
                    baseInventory = ReadInventory(job.Reader, baseManifest);
                    if (baseInventory == null && current.Generation.Staged)
                        throw new StoreException(StoreFailure.Failed, "The installed version's file list is missing. Repair the game.");
                }
                if (job.Manifest != null)
                    WriteManifest(state, wanted.Source, job.Manifest);
                return InstallJournal.Open(journalPath, target.Chunks.Count, target.Files.Count, wanted.Operation);
            }
            if (current is { Switching: true } || (repair && current is { Published: false, Generation.Staged: true }))
                throw new StoreException(StoreFailure.Failed, "An update of this game is still being finished.");

            InstallGeneration baseGeneration = null;
            Func<int, bool> trusted = _ => false;
            bool staged = false;
            bool skipped = false;
            bool pendingRemoval = current is { Published: false, Removed: false, Generation: { Staged: false, Base: not null } };
            if (current != null && !repair)
            {
                if (current.Published)
                {
                    baseGeneration = current.Generation;
                    staged = true;
                    trusted = _ => true;
                }
                else if (current.Generation.Staged && current.Generation.Base != null)
                {
                    baseGeneration = current.Generation.Base;
                    staged = true;
                    trusted = _ => true;
                }
                else if (pendingRemoval)
                {
                    baseGeneration = current.Generation.Base;
                    skipped = true;
                }
                else
                {
                    baseGeneration = current.Generation;
                }
            }
            else if (repair && pendingRemoval)
            {
                baseGeneration = current.Generation.Base;
                skipped = true;
            }
            if (baseGeneration != null)
            {
                baseManifest = ReadManifest(state, baseGeneration.Source, job.SavedManifests);
                baseInventory = ReadInventory(job.Reader, baseManifest);
                if (baseInventory == null)
                {
                    if (staged && !current.Published)
                        throw new StoreException(StoreFailure.Failed, "The installed version's file list is missing.");
                    staged = false;
                }
                else if (!staged && !skipped)
                {
                    System.Collections.BitArray verified;
                    using (InstallJournal old = InstallJournal.Open(journalPath, baseInventory.ChunkCount, baseInventory.Files.Count))
                        verified = (System.Collections.BitArray)old.Verified.Clone();
                    trusted = b => verified[b];
                }
            }

            if (!staged && needsAdmission)
                throw new StoreException(StoreFailure.Failed, InPlaceNeeded);
            if (!staged && baseInventory != null)
                CheckBlockers(root, target.Inventory().Files, baseInventory.Files, FolderNames(state));
            else if (!staged && (baseGeneration != null || job.Kind != InstallKind.Install))
                CheckShapes(root, target.Files);
            if (job.Manifest != null)
                WriteManifest(state, wanted.Source, job.Manifest);
            if (baseManifest != null)
                WriteManifest(state, baseGeneration.Source, baseManifest);

            List<int> kept = new();
            if (baseInventory != null)
            {
                bool[] keep = target.Kept(baseInventory.Files, trusted);
                for (int f = 0; f < keep.Length; f++)
                {
                    if (keep[f])
                        kept.Add(f);
                }
            }

            InstallGeneration generation = wanted with
            {
                Staged = staged,
                Base = baseGeneration == null ? null : baseGeneration with { Base = null },
            };
            TryDeleteDirectory(Path.Combine(state, StageDirectory));
            InstallJournal created = InstallJournal.Create(journalPath, generation, target.Chunks.Count, target.Files.Count,
                kept, false);
            CollectManifests(state, generation.Source, generation.Base?.Source);
            return created;
        }

        private async Task<InstallOutcome> InstallAsync(CancellationToken cancel)
        {
            ReconcileFiles();
            if (!_journal.Checked)
            {
                if (!_stagedMode)
                    await CheckAsync(cancel).ConfigureAwait(false);
                _journal.MarkChecked();
            }
            if (!_stagedMode)
                UseKeptFiles();
            if (!_journal.Removed)
            {
                if (!_stagedMode && _baseInventory != null)
                {
                    string state = Path.Combine(_root, StateDirectory);
                    List<InventoryFile> target = _plan.Inventory().Files;
                    StringComparer names = FolderNames(state);
                    CheckBlockers(_root, target, _baseInventory.Files, names);
                    // The base manifest defines which paths the installer manages.
                    List<string> remove = InstallPlan.RemovedPaths(target, _baseInventory.Files, names);
                    RemoveFiles(_root, remove, _baseInventory.Files);
                    AddPurge(state, remove);
                }
                _journal.MarkRemoved();
            }
            if (_journal.Staged)
            {
                CountProgress();
                ReportProgress();
                return InstallOutcome.Staged;
            }

            for (int pass = 0; ; pass++)
            {
                await RunPassAsync(PreparePass(), cancel).ConfigureAwait(false);

                List<int> reset = new();
                HashSet<int> resetChunks = new();
                foreach (int file in _failedFiles)
                {
                    foreach (PlannedPart part in _plan.Files[file].Parts)
                    {
                        if (resetChunks.Add(part.Chunk))
                            reset.Add(part.Chunk);
                    }
                }
                _failedFiles.Clear();

                if (reset.Count == 0)
                {
                    string missing = FirstUnverified();
                    if (missing != null)
                        throw new StoreException(StoreFailure.Failed, $"{missing} was not completed.");
                    if (_stagedMode && !_journal.Switching)
                    {
                        Commit(false);
                        _journal.MarkStaged();
                        return InstallOutcome.Staged;
                    }
                    if (_kind != InstallKind.Install)
                        AddPurge(Path.Combine(_root, StateDirectory), WrittenPaths());
                    Commit(true);
                    Published(Path.Combine(_root, StateDirectory), _journal.Generation);
                    return InstallOutcome.Published;
                }
                Commit(false);
                if (pass >= _options.RepairPasses)
                    throw new StoreException(StoreFailure.Failed, "Some game files kept failing their check after download.");
                _journal.Reset(reset, Array.Empty<int>());
            }
        }

        private List<string> WrittenPaths()
        {
            List<string> paths = new();
            for (int f = 0; f < _plan.Files.Count; f++)
            {
                if (_kind == InstallKind.Repair || !_journal.Kept[f])
                    paths.Add(_plan.Files[f].Path);
            }
            return paths;
        }

        private static void Published(string state, InstallGeneration generation)
        {
            TryDeleteDirectory(Path.Combine(state, StageDirectory));
            CollectManifests(state, generation.Source, null);
        }

        private async Task CheckAsync(CancellationToken cancel)
        {
            List<int> candidates = new();
            for (int f = 0; f < _plan.Files.Count; f++)
            {
                if (_journal.Verified[f])
                    continue;
                FileInfo info = new(Location(f));
                if (info.Exists && info.Length == _plan.Files[f].Size)
                    candidates.Add(f);
            }
            ConcurrentBag<int> good = new();
            await Parallel.ForEachAsync(candidates, new ParallelOptions
            {
                MaxDegreeOfParallelism = Math.Max(1, _options.Verifiers),
                CancellationToken = cancel,
            }, (file, token) =>
            {
                if (HashMatches(Location(file), _plan.Files[file].Size, _plan.Files[file].Sha1, token))
                    good.Add(file);
                return ValueTask.CompletedTask;
            }).ConfigureAwait(false);
            List<int> kept = new(good);
            kept.Sort();
            _journal.MarkKept(kept);
        }

        internal static bool HashMatches(string path, long size, byte[] sha1, CancellationToken cancel)
        {
            byte[] block = ArrayPool<byte>.Shared.Rent(VerifyBlock);
            try
            {
                using SafeFileHandle handle = File.OpenHandle(path, FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                return HashMatches(handle, block, size, sha1, cancel);
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                return false;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(block);
            }
        }

        private static bool HashMatches(SafeFileHandle handle, byte[] block, long size, byte[] sha1, CancellationToken cancel)
        {
            if (RandomAccess.GetLength(handle) != size)
                return false;
            using IncrementalHash sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
            for (long offset = 0; offset < size;)
            {
                cancel.ThrowIfCancellationRequested();
                int read = RandomAccess.Read(handle, block.AsSpan(0, (int)Math.Min(VerifyBlock, size - offset)), offset);
                if (read <= 0)
                    return false;
                sha.AppendData(block, 0, read);
                offset += read;
            }
            return sha.GetHashAndReset().AsSpan().SequenceEqual(sha1);
        }

        private async Task RunPassAsync(List<int> pending, CancellationToken cancel)
        {
            using CancellationTokenSource stop = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            _stop = stop;
            _verify = Channel.CreateUnbounded<int>();
            Task[] verifiers = new Task[Math.Max(1, _options.Verifiers)];
            for (int i = 0; i < verifiers.Length; i++)
                verifiers[i] = Task.Run(() => VerifyLoopAsync(stop.Token));
            Task commits = Task.Run(() => CommitLoopAsync(stop.Token));

            Exception failure = null;
            try
            {
                QueueCompleteFiles();
                await Parallel.ForEachAsync(pending, new ParallelOptions
                {
                    MaxDegreeOfParallelism = Math.Max(1, _options.Downloads),
                    CancellationToken = stop.Token,
                }, ApplyChunkAsync).ConfigureAwait(false);
                Commit(false);
                _verify.Writer.TryComplete();
                await Task.WhenAll(verifiers).ConfigureAwait(false);
            }
            catch (Exception caught)
            {
                failure = caught;
            }
            finally
            {
                stop.Cancel();
                _verify.Writer.TryComplete();
                await Join(commits).ConfigureAwait(false);
                foreach (Task verifier in verifiers)
                    await Join(verifier).ConfigureAwait(false);
            }

            if (_fault != null)
                throw new StoreException(StoreFailure.Failed, "Saving install progress failed: " + _fault.Message);
            if (_workerFailure != null)
                failure = _workerFailure;
            if (failure != null)
            {
                Commit(false);
                ExceptionDispatchInfo.Capture(failure).Throw();
            }
        }

        private async Task Join(Task task)
        {
            try
            {
                await task.ConfigureAwait(false);
            }
            catch (OperationCanceledException canceled) when (_stop.IsCancellationRequested && canceled.CancellationToken == _stop.Token)
            {
                return;
            }
            catch (Exception failure)
            {
                Fail(failure);
            }
        }

        private void Fail(Exception failure)
        {
            Interlocked.CompareExchange(ref _workerFailure, failure, null);
            _stop.Cancel();
        }

        private string FirstUnverified()
        {
            lock (_batchGate)
            {
                HashSet<int> pending = new(_verifiedBatch);
                for (int f = 0; f < _plan.Files.Count; f++)
                {
                    if (!_journal.Verified[f] && !pending.Contains(f))
                        return _plan.Files[f].Path;
                }
            }
            return null;
        }

        // Resume trusts verified files of the recorded size. Repair hashes them again.
        private void ReconcileFiles()
        {
            List<int> files = new();
            List<int> chunks = new();
            HashSet<int> seen = new();
            for (int f = 0; f < _plan.Files.Count; f++)
            {
                PlannedFile planned = _plan.Files[f];
                bool counted = _journal.Verified[f];
                foreach (PlannedPart part in planned.Parts)
                    counted |= _journal.Applied[part.Chunk];
                if (!counted)
                    continue;
                FileInfo info = new(Location(f));
                if (info.Exists && info.Length == planned.Size)
                    continue;
                if (_journal.Verified[f])
                    files.Add(f);
                foreach (PlannedPart part in planned.Parts)
                {
                    if (_journal.Applied[part.Chunk] && seen.Add(part.Chunk))
                        chunks.Add(part.Chunk);
                }
            }
            _journal.Reset(chunks, files);
        }

        private List<int> PreparePass()
        {
            bool[] needed = new bool[_plan.Chunks.Count];
            for (int f = 0; f < _plan.Files.Count; f++)
            {
                _remaining[f] = 0;
                if (_journal.Verified[f])
                    continue;
                foreach (PlannedPart part in _plan.Files[f].Parts)
                {
                    if (!_journal.Applied[part.Chunk])
                        _remaining[f]++;
                    needed[part.Chunk] = true;
                }
            }

            CountProgress();

            List<int> pending = new();
            for (int c = 0; c < needed.Length; c++)
            {
                if (needed[c] && !_journal.Applied[c])
                    pending.Add(c);
            }
            ReportProgress();
            return pending;
        }

        private void QueueCompleteFiles()
        {
            for (int f = 0; f < _plan.Files.Count; f++)
            {
                if (!_journal.Verified[f] && _remaining[f] == 0)
                    _verify.Writer.TryWrite(f);
            }
        }

        private async ValueTask ApplyChunkAsync(int index, CancellationToken cancel)
        {
            PlannedChunk chunk = _plan.Chunks[index];
            long charge = _buffers.Capacity(chunk.Size) + _source.Cost(chunk);
            int units = (int)Math.Min(_budgetUnits, (charge + BudgetUnit - 1) / BudgetUnit);
            await TakeBudgetAsync(units, cancel).ConfigureAwait(false);

            byte[] data = _buffers.Rent(chunk.Size);
            try
            {
                int downloaded = await FetchAsync(chunk, data.AsMemory(0, chunk.Size), cancel).ConfigureAwait(false);
                Interlocked.Add(ref _downloadedBytes, downloaded);
                WriteParts(index, data);
            }
            finally
            {
                _buffers.Return(data);
                _budget.Release(units);
            }

            lock (_batchGate)
            {
                bool first = _batch.Count == 0 && _verifiedBatch.Count == 0;
                if (first)
                    _pendingAge.Restart();
                _batch.Add(index);
                if (first || _batch.Count == _options.BatchChunks)
                    _commitSignal.Release();
            }
        }

        // One taker at a time, so two large chunks cannot each hold half of the budget and wait forever.
        private async Task TakeBudgetAsync(int units, CancellationToken cancel)
        {
            await _budgetEntry.WaitAsync(cancel).ConfigureAwait(false);
            int taken = 0;
            try
            {
                for (; taken < units; taken++)
                    await _budget.WaitAsync(cancel).ConfigureAwait(false);
            }
            catch
            {
                if (taken > 0)
                    _budget.Release(taken);
                throw;
            }
            finally
            {
                _budgetEntry.Release();
            }
        }

        private void WriteParts(int index, byte[] data)
        {
            for (int r = _refStart[index]; r < _refStart[index + 1]; r++)
            {
                int file = _refFile[r];
                if (_journal.Verified[file])
                    continue;
                PlannedPart part = _plan.Files[file].Parts[_refPart[r]];
                SafeFileHandle handle = _handles.Acquire(file);
                try
                {
                    RandomAccess.Write(handle, data.AsSpan(part.ChunkOffset, part.Size), part.FileOffset);
                }
                catch (IOException failure)
                {
                    throw new StoreException(StoreFailure.Failed, "Writing the game failed: " + failure.Message);
                }
                finally
                {
                    _handles.Release(file, true);
                }
            }
        }

        private async Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel)
        {
            for (int attempt = 1; ; attempt++)
            {
                try
                {
                    return await _source.FetchAsync(chunk, destination, cancel).ConfigureAwait(false);
                }
                catch (Exception failure) when (attempt < _options.Attempts && !cancel.IsCancellationRequested
                                                && failure is HttpRequestException or IOException or TimeoutException
                                                    or StoreException { Kind: StoreFailure.Network or StoreFailure.Failed })
                {
                }
                await Task.Delay((250 << Math.Min(attempt, 5)) + Random.Shared.Next(250), cancel).ConfigureAwait(false);
            }
        }

        private async Task CommitLoopAsync(CancellationToken cancel)
        {
            while (true)
            {
                TimeSpan wait;
                lock (_batchGate)
                {
                    bool pending = _batch.Count > 0 || _verifiedBatch.Count > 0;
                    wait = !pending ? Timeout.InfiniteTimeSpan
                        : _commitNow || _batch.Count >= _options.BatchChunks ? TimeSpan.Zero
                        : _options.BatchInterval - _pendingAge.Elapsed;
                }
                if (wait == Timeout.InfiniteTimeSpan || wait > TimeSpan.Zero)
                {
                    try
                    {
                        await _commitSignal.WaitAsync(wait, cancel).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        return;
                    }
                    continue;
                }
                Commit(false);
            }
        }

        // A failed flush must prevent all later journal commits.
        private void Commit(bool publish)
        {
            lock (_commitGate)
            {
                if (_fault != null)
                    throw new StoreException(StoreFailure.Failed, "Saving install progress failed: " + _fault.Message);

                List<int> chunks;
                List<int> verified;
                lock (_batchGate)
                {
                    if (_batch.Count == 0 && _verifiedBatch.Count == 0 && !publish)
                        return;
                    chunks = new List<int>(_batch);
                    verified = new List<int>(_verifiedBatch);
                    _batch.Clear();
                    _verifiedBatch.Clear();
                }

                _commitNow = false;
                try
                {
                    _handles.FlushDirty();
                    _journal.Commit(chunks, verified, publish);
                }
                catch (Exception failure)
                {
                    _fault = failure;
                    throw;
                }

                foreach (int chunk in chunks)
                {
                    _appliedBytes += _progressBytes[chunk];
                    for (int r = _refStart[chunk]; r < _refStart[chunk + 1]; r++)
                    {
                        int file = _refFile[r];
                        if (!_journal.Verified[file] && --_remaining[file] == 0)
                            _verify.Writer.TryWrite(file);
                    }
                }
                foreach (int file in verified)
                    _handles.Forget(file);
                _handles.Trim();
                ReportProgress();
            }
        }

        private async Task VerifyLoopAsync(CancellationToken cancel)
        {
            byte[] block = ArrayPool<byte>.Shared.Rent(VerifyBlock);
            try
            {
                await foreach (int file in _verify.Reader.ReadAllAsync(cancel).ConfigureAwait(false))
                {
                    bool good = Verify(file, block, cancel);
                    lock (_batchGate)
                    {
                        if (!good)
                        {
                            _failedFiles.Add(file);
                            continue;
                        }
                        bool first = _batch.Count == 0 && _verifiedBatch.Count == 0;
                        if (first)
                            _pendingAge.Restart();
                        _verifiedBatch.Add(file);
                        if (first)
                            _commitSignal.Release();
                    }
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(block);
            }
        }

        private bool Verify(int file, byte[] block, CancellationToken cancel)
        {
            PlannedFile planned = _plan.Files[file];
            SafeFileHandle handle = _handles.Acquire(file);
            try
            {
                return HashMatches(handle, block, planned.Size, planned.Sha1, cancel);
            }
            catch (IOException failure)
            {
                throw new StoreException(StoreFailure.Failed, "Reading the game back failed: " + failure.Message);
            }
            finally
            {
                _handles.Release(file, false);
            }
        }

        // Use unpacked chunk sizes when every chunk is local.
        private void CountProgress()
        {
            _progressBytes ??= new long[_plan.Chunks.Count];
            if (!CountProgress(true))
                CountProgress(false);
        }

        private bool CountProgress(bool network)
        {
            long[] weights = _progressBytes;
            Array.Clear(weights);
            LocalChunks local = _source as LocalChunks;
            bool[] used = new bool[_plan.Chunks.Count];
            long total = 0;
            long applied = 0;
            for (int f = 0; f < _plan.Files.Count; f++)
            {
                if (_journal.Kept[f])
                    continue;
                foreach (PlannedPart part in _plan.Files[f].Parts)
                {
                    if (used[part.Chunk])
                        continue;
                    used[part.Chunk] = true;
                    PlannedChunk chunk = _plan.Chunks[part.Chunk];
                    long bytes = !network ? chunk.Size : local != null && local.Covers(chunk) ? 0 : chunk.DownloadBytes;
                    weights[part.Chunk] = bytes;
                    total += bytes;
                    if (_journal.Applied[part.Chunk])
                        applied += bytes;
                }
            }
            _totalBytes = total;
            _appliedBytes = applied;
            return total > 0;
        }

        private void ReportProgress() =>
            _options.Progress?.Invoke(_appliedBytes, _totalBytes, Interlocked.Read(ref _downloadedBytes));

        private const string InPlaceNeeded =
            "This update has to change the game in place. Open the update again.";
        private const string Changed = "This game's update changed. Check it again.";

        public static SwitchOutcome Switch(string root, IManifestReader reader, string expectedOperation)
        {
            string state = Path.Combine(root, StateDirectory);
            using FolderLock folder = FolderLock.Take(state);
            string journalPath = Path.Combine(state, JournalFile);
            FolderState current = InstallJournal.Scan(journalPath);
            if (current == null || current.Published || !current.Generation.Staged || current.Generation.Base == null
                || !(current.Staged || current.Switching))
                throw new StoreException(StoreFailure.Failed, "This game has no update ready to finish.");
            if (!string.IsNullOrEmpty(expectedOperation) && current.Generation.Operation != expectedOperation)
                throw new StoreException(StoreFailure.Failed, Changed);

            PlanInventory target = ReadInventory(reader, ReadManifest(state, current.Generation.Source, null));
            PlanInventory baseFiles = ReadInventory(reader, ReadManifest(state, current.Generation.Base.Source, null));
            if (target == null || baseFiles == null)
                throw new StoreException(StoreFailure.Failed, "The update's file list is missing. Repair the game.");

            using InstallJournal journal = InstallJournal.Open(journalPath, target.ChunkCount, target.Files.Count);
            if (!journal.Switching)
            {
                string stage = Path.Combine(state, StageDirectory);
                List<int> lost = new();
                for (int f = 0; f < target.Files.Count; f++)
                {
                    FileInfo file = new(journal.Kept[f] ? InstallPlan.HostPath(root, target.Files[f].Path)
                        : Path.Combine(stage, f.ToString(CultureInfo.InvariantCulture)));
                    if (!file.Exists || file.Length != target.Files[f].Size)
                        lost.Add(f);
                }
                if (lost.Count > 0)
                {
                    journal.Reset(AllChunks(target.ChunkCount), lost);
                    return SwitchOutcome.NeedsDownload;
                }
                CheckBlockers(root, target.Files, baseFiles.Files, FolderNames(state));
                journal.MarkSwitching();
            }
            return SwitchSteps(root, state, journal, target, baseFiles);
        }

        private static SwitchOutcome SwitchSteps(string root, string state, InstallJournal journal, PlanInventory target,
            PlanInventory baseFiles)
        {
            string stage = Path.Combine(state, StageDirectory);
            List<string> remove = InstallPlan.RemovedPaths(target.Files, baseFiles.Files, FolderNames(state));
            RemoveFiles(root, remove, baseFiles.Files);

            List<int> missing = new();
            List<string> moved = new(remove);
            for (int f = 0; f < target.Files.Count; f++)
            {
                if (journal.Kept[f] || !journal.Verified[f])
                    continue;
                InventoryFile file = target.Files[f];
                string final = InstallPlan.HostPath(root, file.Path);
                string slot = Path.Combine(stage, f.ToString(CultureInfo.InvariantCulture));
                moved.Add(file.Path);
                try
                {
                    if (File.Exists(slot))
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(final));
                        File.Move(slot, final, true);
                    }
                    else if (!HashMatches(final, file.Size, file.Sha1, CancellationToken.None))
                    {
                        missing.Add(f);
                    }
                }
                catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
                {
                    throw new StoreException(StoreFailure.Failed, "Moving the update into place failed: " + failure.Message);
                }
            }

            AddPurge(state, moved);
            if (missing.Count > 0)
                journal.Reset(AllChunks(target.ChunkCount), missing);
            for (int f = 0; f < target.Files.Count; f++)
            {
                if (!journal.Verified[f])
                    return SwitchOutcome.NeedsDownload;
            }
            journal.Commit(Array.Empty<int>(), Array.Empty<int>(), true);
            Published(state, journal.Generation);
            return SwitchOutcome.Published;
        }

        private static int[] AllChunks(int count)
        {
            int[] chunks = new int[count];
            for (int i = 0; i < count; i++)
                chunks[i] = i;
            return chunks;
        }

        private static void CheckBlockers(string root, List<InventoryFile> target, List<InventoryFile> baseFiles,
            StringComparer names)
        {
            string blocker = FindBlocker(root, target, baseFiles, names);
            if (blocker != null)
                throw new StoreException(StoreFailure.Failed, $"{blocker} is in the way of the update.");
        }

        // Without the base's list any existing file may be the game's, so only a wrong file or folder shape blocks.
        private static void CheckShapes(string root, List<PlannedFile> target)
        {
            string previous = "";
            foreach (PlannedFile file in target)
            {
                string path = file.Path;
                for (int slash = path.IndexOf('/'); slash > 0; slash = path.IndexOf('/', slash + 1))
                {
                    if (previous.Length > slash && previous[slash] == '/' && previous.AsSpan(0, slash).SequenceEqual(path.AsSpan(0, slash)))
                        continue;
                    string prefix = path[..slash];
                    if (File.Exists(InstallPlan.HostPath(root, prefix)))
                        throw new StoreException(StoreFailure.Failed, $"{prefix} is in the way of the game's files.");
                }
                if (Directory.Exists(InstallPlan.HostPath(root, path)))
                    throw new StoreException(StoreFailure.Failed, $"{path} is in the way of the game's files.");
                previous = path;
            }
        }

        private static string FindBlocker(string root, List<InventoryFile> target, List<InventoryFile> baseFiles,
            StringComparer names)
        {
            HashSet<string> managed = new(baseFiles.Count, names);
            HashSet<string> managedFolders = new(names);
            foreach (InventoryFile file in baseFiles)
            {
                managed.Add(file.Path);
                for (int slash = file.Path.IndexOf('/'); slash > 0; slash = file.Path.IndexOf('/', slash + 1))
                    managedFolders.Add(file.Path[..slash]);
            }
            string rootFull = Path.GetFullPath(root);
            foreach (InventoryFile file in target)
            {
                for (int slash = file.Path.IndexOf('/'); slash > 0; slash = file.Path.IndexOf('/', slash + 1))
                {
                    string prefix = file.Path[..slash];
                    if (File.Exists(InstallPlan.HostPath(root, prefix)) && !managed.Contains(prefix))
                        return prefix;
                }
                string host = InstallPlan.HostPath(root, file.Path);
                if (File.Exists(host))
                {
                    if (!managed.Contains(file.Path))
                        return file.Path;
                    continue;
                }
                if (!Directory.Exists(host))
                    continue;
                if (!managedFolders.Contains(file.Path))
                    return file.Path;
                foreach (string inside in Directory.EnumerateFileSystemEntries(host, "*", SearchOption.AllDirectories))
                {
                    string relative = InstallPlan.NormalizePath(Path.GetRelativePath(rootFull, inside));
                    if (Directory.Exists(inside) ? !managedFolders.Contains(relative) : !managed.Contains(relative))
                        return relative;
                }
            }
            return null;
        }

        private static void RemoveFiles(string root, List<string> remove, List<InventoryFile> baseFiles)
        {
            try
            {
                foreach (string path in remove)
                {
                    string host = InstallPlan.HostPath(root, path);
                    if (File.Exists(host))
                        File.Delete(host);
                }
                SortedSet<string> folders = new(Comparer<string>.Create((a, b) =>
                {
                    int depth = Depth(b).CompareTo(Depth(a));
                    return depth != 0 ? depth : string.CompareOrdinal(a, b);
                }));
                foreach (InventoryFile file in baseFiles)
                {
                    for (int slash = file.Path.IndexOf('/'); slash > 0; slash = file.Path.IndexOf('/', slash + 1))
                        folders.Add(file.Path[..slash]);
                }
                foreach (string folder in folders)
                {
                    string host = InstallPlan.HostPath(root, folder);
                    if (Directory.Exists(host) && !Directory.EnumerateFileSystemEntries(host).Any())
                        Directory.Delete(host);
                }
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                throw new StoreException(StoreFailure.Failed, "Removing old game files failed: " + failure.Message);
            }
        }

        private static int Depth(string path)
        {
            int depth = 0;
            foreach (char c in path)
            {
                if (c == '/')
                    depth++;
            }
            return depth;
        }

        public static CancelOutcome Cancel(string root, IManifestReader reader, string expectedOperation)
        {
            string state = Path.Combine(root, StateDirectory);
            if (!Directory.Exists(state))
                return CancelOutcome.Nothing;
            using FolderLock folder = FolderLock.Take(state);
            string journalPath = Path.Combine(state, JournalFile);
            FolderState current = InstallJournal.Scan(journalPath);
            if (current == null || current.Published)
                return CancelOutcome.Nothing;
            if (!string.IsNullOrEmpty(expectedOperation) && current.Generation.Operation != expectedOperation)
                return CancelOutcome.Nothing;
            if (current.Switching)
                return CancelOutcome.Switching;
            if (!current.Generation.Staged || current.Generation.Base == null)
                return CancelOutcome.NeedsRepair;

            InstallGeneration restored = current.Generation.Base;
            PlanInventory baseFiles = ReadInventory(reader, ReadManifest(state, restored.Source, null));
            if (baseFiles == null)
                throw new StoreException(StoreFailure.Failed, "The installed version's file list is missing.");
            InstallJournal.Create(journalPath, restored, baseFiles.ChunkCount, baseFiles.Files.Count, Array.Empty<int>(), true)
                .Dispose();
            Published(state, restored);
            return CancelOutcome.Restored;
        }

        public static FolderState Inspect(string root, out bool busy)
        {
            using IDisposable folder = Hold(root, out FolderState state, out busy);
            return state;
        }

        public static void Remove(string root)
        {
            if (!Directory.Exists(root))
                throw new StoreException(StoreFailure.Failed, "Its folder is not there.");
            FolderState installed = Inspect(root, out bool busy);
            if (busy)
                throw new StoreException(StoreFailure.Busy, "A download still uses this game's folder.");
            if (installed == null || Path.GetPathRoot(root) == root)
                throw new StoreException(StoreFailure.Failed, "Brovan did not install this folder, so it does not delete it.");

            try
            {
                // On Windows the move fails while any file is open, so a game that runs keeps all of them.
                string moved = Path.TrimEndingDirectorySeparator(root) + ".removed-" + Guid.NewGuid().ToString("N")[..8];
                Directory.Move(root, moved);
                Directory.Move(moved, root);
                DeleteFolder(root);
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                throw new StoreException(StoreFailure.Busy, "The game's files are in use. Close the game first.");
            }
        }

        // The state folder goes last, so a removal that stopped in the middle still knows its folder.
        internal static void DeleteFolder(string root)
        {
            string state = Path.Combine(root, StateDirectory);
            foreach (string path in Directory.GetFileSystemEntries(root))
            {
                if (Path.GetFileName(path) != StateDirectory)
                    DeleteEntry(path);
            }
            if (Directory.Exists(state))
                DeleteEntry(state);
            Directory.Delete(root);
        }

        private static void DeleteEntry(string path)
        {
            FileAttributes attributes = File.GetAttributes(path);
            bool link = (attributes & FileAttributes.ReparsePoint) != 0;
            if (!link && (attributes & FileAttributes.ReadOnly) != 0)
                File.SetAttributes(path, attributes & ~FileAttributes.ReadOnly);
            if ((attributes & FileAttributes.Directory) == 0)
            {
                File.Delete(path);
                return;
            }
            if (!link)
            {
                foreach (string child in Directory.GetFileSystemEntries(path))
                    DeleteEntry(child);
            }
            Directory.Delete(path);
        }

        // Null when another call is in it, or when nothing was installed there.
        public static IDisposable Hold(string root, out FolderState folder, out bool busy)
        {
            folder = null;
            busy = false;
            string state = Path.Combine(root, StateDirectory);
            if (!Directory.Exists(state))
                return null;
            FolderLock held = FolderLock.TryTake(state);
            if (held == null)
            {
                busy = true;
                return null;
            }
            try
            {
                folder = InstallJournal.Scan(Path.Combine(state, JournalFile));
                return held;
            }
            catch
            {
                held.Dispose();
                throw;
            }
        }

        public static InstallEstimate Estimate(string root, InstallPlan target, string targetSource, IManifestReader reader,
            ManifestCache saved)
        {
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root))
                return new InstallEstimate(false, false, target.DownloadSize, target.InstallSize);
            string state = Path.Combine(root, StateDirectory);
            FolderState current = Inspect(root, out bool busy);
            if (busy)
                throw new StoreException(StoreFailure.Busy, "Another install is using this game's folder.");
            InstallGeneration installed = current is { Published: true } ? current.Generation
                : current is { Generation.Staged: true } ? current.Generation.Base : null;
            if (installed != null && installed.Source.Equals(targetSource, StringComparison.OrdinalIgnoreCase))
                return new InstallEstimate(false, false, target.DownloadSize, target.InstallSize);
            byte[] baseManifest = installed == null ? null : ReadManifest(state, installed.Source, saved);
            PlanInventory baseFiles = ReadInventory(reader, baseManifest);
            if (baseFiles == null)
            {
                long growth = 0;
                foreach (PlannedFile file in target.Files)
                {
                    FileInfo existing = new(InstallPlan.HostPath(root, file.Path));
                    growth += Math.Max(0, file.Size - (existing.Exists ? existing.Length : 0));
                }
                return new InstallEstimate(true, true, target.DownloadSize, growth);
            }

            bool[] kept = target.Kept(baseFiles.Files, _ => true);
            using LocalChunks local = LocalChunks.Bytes(baseFiles, true) <= MemoryBudget.StoreLocalChunkBytes
                ? TryLocal(reader, baseManifest, root)
                : null;
            bool[] counted = new bool[target.Chunks.Count];
            long download = 0;
            long extra = 0;
            for (int f = 0; f < target.Files.Count; f++)
            {
                if (kept[f])
                    continue;
                extra += target.Files[f].Size;
                foreach (PlannedPart part in target.Files[f].Parts)
                {
                    if (counted[part.Chunk])
                        continue;
                    counted[part.Chunk] = true;
                    PlannedChunk chunk = target.Chunks[part.Chunk];
                    if (local == null || !local.Covers(chunk))
                        download += chunk.DownloadBytes;
                }
            }
            return new InstallEstimate(true, false, download, extra);
        }

        private static LocalChunks TryLocal(IManifestReader reader, byte[] baseManifest, string root, IChunkSource network = null)
        {
            try
            {
                InstallPlan basePlan = reader.Plan(baseManifest);
                return new LocalChunks(network, basePlan, PartIndex.Build(basePlan), root, _ => true);
            }
            catch (StoreException)
            {
                return null;
            }
        }

        private static PlanInventory ReadInventory(IManifestReader reader, byte[] manifest)
        {
            if (manifest == null || reader == null)
                return null;
            try
            {
                return reader.Inventory(manifest);
            }
            catch (StoreException)
            {
                return null;
            }
        }

        public static void PurgeShadows(string root, Func<string, string> overlayPathOf)
        {
            string list = Path.Combine(root, StateDirectory, PurgeFile);
            if (!File.Exists(list))
                return;
            string mounted = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
            List<string> left = new();
            try
            {
                string[] paths = File.ReadAllLines(list);
                Array.Sort(paths, StringComparer.OrdinalIgnoreCase);
                for (int i = paths.Length - 1; i >= 0; i--)
                {
                    string line = paths[i];
                    if (!InstallPlan.IsSafeRelativePath(line))
                        continue;
                    string overlay = overlayPathOf(line);
                    if (overlay == null || Path.GetFullPath(overlay).StartsWith(mounted, StringComparison.Ordinal))
                        continue;
                    try
                    {
                        if (File.Exists(overlay))
                        {
                            File.Delete(overlay);
                        }
                        else if (Directory.Exists(overlay))
                        {
                            if (Directory.EnumerateFileSystemEntries(overlay).Any())
                            {
                                Brovan.Core.Helpers.Utils.LogError("store purge: the guest's folder hides a game file: " + line);
                                left.Add(line);
                            }
                            else
                            {
                                Directory.Delete(overlay);
                            }
                        }
                    }
                    catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
                    {
                        Brovan.Core.Helpers.Utils.LogError("store purge of " + line + " failed: " + failure.Message);
                        left.Add(line);
                    }
                }
                if (left.Count == 0)
                    File.Delete(list);
                else
                    WriteLines(list, left);
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Brovan.Core.Helpers.Utils.LogError("store purge of replaced game files failed: " + failure.Message);
            }
        }

        public static byte[] SavedManifest(string root, string source, ManifestCache saved) =>
            ReadManifest(Path.Combine(root, StateDirectory), source, saved);

        public static PlanInventory SavedInventory(string root, string source, ManifestCache saved, IManifestReader reader) =>
            ReadInventory(reader, SavedManifest(root, source, saved));

        public static void PurgeAll(string root, PlanInventory files) =>
            AddPurge(Path.Combine(root, StateDirectory), files.Files.ConvertAll(file => file.Path));

        private static string ManifestPath(string state, string source) =>
            Path.Combine(state, source.ToUpperInvariant() + ".manifest");

        private static byte[] ReadManifest(string state, string source, ManifestCache saved) =>
            ReadFolderManifest(state, source) ?? (ManifestCache.IsKey(source) ? saved?.Read(source) : null);

        private static byte[] ReadFolderManifest(string state, string source)
        {
            if (!ManifestCache.IsKey(source))
                return null;
            string path = ManifestPath(state, source);
            try
            {
                FileInfo info = new(path);
                if (info.Exists && info.Length <= InstallPlan.MaxManifestBytes)
                {
                    byte[] bytes = File.ReadAllBytes(path);
                    if (ManifestCache.Matches(source, SHA1.HashData(bytes)))
                        return bytes;
                }
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Brovan.Core.Helpers.Utils.LogError("store manifest read failed: " + failure.Message);
            }
            return null;
        }

        private static void WriteManifest(string state, string source, byte[] manifest)
        {
            string path = ManifestPath(state, source);
            if (File.Exists(path) && ReadManifest(state, source, null) != null)
                return;
            string temporary = path + ".tmp";
            using (FileStream file = new(temporary, FileMode.Create, FileAccess.Write, FileShare.None, 1, FileOptions.None))
            {
                file.Write(manifest);
                file.Flush(true);
            }
            File.Move(temporary, path, true);
        }

        private static void CollectManifests(string state, string keep, string alsoKeep)
        {
            foreach (string path in Directory.EnumerateFiles(state))
            {
                string name = Path.GetFileName(path);
                bool manifest = name.EndsWith(".manifest", StringComparison.OrdinalIgnoreCase);
                if (!manifest && !name.EndsWith(".tmp", StringComparison.OrdinalIgnoreCase))
                    continue;
                string source = manifest ? name[..^".manifest".Length] : null;
                if (source != null && (source.Equals(keep, StringComparison.OrdinalIgnoreCase)
                                       || (alsoKeep != null && source.Equals(alsoKeep, StringComparison.OrdinalIgnoreCase))))
                    continue;
                TryDelete(path);
            }
        }

        private static void AddPurge(string state, List<string> paths)
        {
            if (paths.Count == 0)
                return;
            string list = Path.Combine(state, PurgeFile);
            SortedSet<string> all = new(StringComparer.Ordinal);
            if (File.Exists(list))
            {
                foreach (string line in File.ReadLines(list))
                    all.Add(line);
            }
            foreach (string path in paths)
                all.Add(path);
            WriteLines(list, all);
        }

        private static void WriteLines(string path, IEnumerable<string> lines)
        {
            string temporary = path + ".tmp";
            using (FileStream file = new(temporary, FileMode.Create, FileAccess.Write, FileShare.None, 4096, FileOptions.None))
            {
                using (StreamWriter writer = new(file, leaveOpen: true))
                {
                    foreach (string line in lines)
                        writer.WriteLine(line);
                }
                file.Flush(true);
            }
            File.Move(temporary, path, true);
        }

        private static StringComparer FolderNames(string state)
        {
            string probe = Path.Combine(state, "case-probe");
            if (!File.Exists(probe))
                File.WriteAllBytes(probe, Array.Empty<byte>());
            return File.Exists(Path.Combine(state, "CASE-PROBE")) ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        }

        private static void TryDelete(string path)
        {
            try
            {
                File.Delete(path);
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Brovan.Core.Helpers.Utils.LogError("store file not removed: " + failure.Message);
            }
        }

        private static void TryDeleteDirectory(string path)
        {
            if (!Directory.Exists(path))
                return;
            try
            {
                Directory.Delete(path, true);
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                throw new StoreException(StoreFailure.Failed, "Clearing old update files failed: " + failure.Message);
            }
        }

        private sealed class FolderLock : IDisposable
        {
            private readonly FileStream _file;

            private FolderLock(FileStream file) => _file = file;

            public static FolderLock TryTake(string state)
            {
                try
                {
                    return new FolderLock(new FileStream(Path.Combine(state, LockFile), FileMode.OpenOrCreate, FileAccess.ReadWrite,
                        FileShare.None, 1, FileOptions.None));
                }
                catch (IOException)
                {
                    return null;
                }
            }

            public static FolderLock Take(string state)
            {
                for (int attempt = 0; attempt < 20; attempt++)
                {
                    FolderLock held = TryTake(state);
                    if (held != null)
                        return held;
                    Thread.Sleep(50);
                }
                throw new StoreException(StoreFailure.Busy, "Another install is using this game's folder.");
            }

            public void Dispose() => _file.Dispose();
        }

        private sealed class LocalChunks : IChunkSource, IDisposable
        {
            private const int MaxHandles = 64;
            private readonly IChunkSource _network;
            private readonly InstallPlan _base;
            private readonly PartIndex _index;
            private readonly Dictionary<string, int> _byKey;
            private readonly string _root;
            private readonly Func<int, bool> _eligible;
            private readonly ConcurrentDictionary<int, SafeFileHandle> _handles = new();

            public LocalChunks(IChunkSource network, InstallPlan basePlan, PartIndex index, string root, Func<int, bool> eligible)
            {
                _network = network;
                _base = basePlan;
                _index = index;
                _root = root;
                _eligible = eligible;
                _byKey = new Dictionary<string, int>(basePlan.Chunks.Count, StringComparer.Ordinal);
                for (int c = 0; c < basePlan.Chunks.Count; c++)
                    _byKey[basePlan.Chunks[c].Key] = c;
            }

            public static long Bytes(PlanInventory plan, bool parse) =>
                plan.ChunkCount * 96L + (parse ? plan.PlanBytes + PartIndex.Bytes(plan.ChunkCount, plan.PartCount) : 0);

            public bool Covers(PlannedChunk chunk) => Parts(chunk) != null;

            public long Cost(PlannedChunk chunk) => _network.Cost(chunk);

            public async Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel)
            {
                if (TryRead(chunk, destination.Span))
                    return 0;
                return await _network.FetchAsync(chunk, destination, cancel).ConfigureAwait(false);
            }

            private List<(int File, PlannedPart Part)> Parts(PlannedChunk chunk)
            {
                if (!_byKey.TryGetValue(chunk.Key, out int baseChunk) || _base.Chunks[baseChunk].Size != chunk.Size
                    || !_base.Chunks[baseChunk].Sha1.AsSpan().SequenceEqual(chunk.Sha1))
                    return null;
                List<(int, PlannedPart)> parts = new();
                for (int r = _index.Start[baseChunk]; r < _index.Start[baseChunk + 1]; r++)
                {
                    int file = _index.File[r];
                    if (_eligible(file))
                        parts.Add((file, _base.Files[file].Parts[_index.Part[r]]));
                }
                parts.Sort((a, b) => a.Item2.ChunkOffset.CompareTo(b.Item2.ChunkOffset));
                long covered = 0;
                List<(int, PlannedPart)> needed = new(parts.Count);
                foreach ((int file, PlannedPart part) in parts)
                {
                    if (part.ChunkOffset > covered)
                        return null;
                    if ((long)part.ChunkOffset + part.Size > covered)
                    {
                        needed.Add((file, part));
                        covered = (long)part.ChunkOffset + part.Size;
                    }
                }
                return covered >= chunk.Size ? needed : null;
            }

            private bool TryRead(PlannedChunk chunk, Span<byte> destination)
            {
                List<(int File, PlannedPart Part)> parts = Parts(chunk);
                if (parts == null)
                    return false;
                try
                {
                    foreach ((int file, PlannedPart part) in parts)
                    {
                        SafeFileHandle handle = Handle(file, out bool shared);
                        try
                        {
                            if (RandomAccess.Read(handle, destination.Slice(part.ChunkOffset, part.Size), part.FileOffset) != part.Size)
                                return false;
                        }
                        finally
                        {
                            if (!shared)
                                handle.Dispose();
                        }
                    }
                }
                catch (Exception failure) when (failure is IOException or UnauthorizedAccessException or StoreException)
                {
                    return false;
                }
                return InstallPlan.Matches(chunk, destination[..chunk.Size]);
            }

            private SafeFileHandle Handle(int file, out bool shared)
            {
                if (_handles.TryGetValue(file, out SafeFileHandle open))
                {
                    shared = true;
                    return open;
                }
                SafeFileHandle handle = File.OpenHandle(InstallPlan.HostPath(_root, _base.Files[file].Path), FileMode.Open,
                    FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                shared = _handles.Count < MaxHandles && _handles.TryAdd(file, handle);
                return handle;
            }

            public void Dispose()
            {
                foreach (SafeFileHandle handle in _handles.Values)
                    handle.Dispose();
                _handles.Clear();
            }
        }

        // Lock order: Entry.Gate before _open.
        private sealed class FileHandles : IDisposable
        {
            private sealed class Entry
            {
                public readonly object Gate = new();
                public SafeFileHandle Handle;
                public int Users;
                public bool Dirty;
            }

            private readonly InstallPlan _plan;
            private readonly Func<int, string> _path;
            private readonly int _limit;
            private readonly Dictionary<int, Entry> _open = new();
            private readonly HashSet<Entry> _dirty = new();
            private readonly List<int> _done = new();
            private readonly HashSet<string> _directories = new(StringComparer.Ordinal);
            private readonly Action _crowded;

            public FileHandles(InstallPlan plan, Func<int, string> path, int limit, Action crowded)
            {
                _plan = plan;
                _path = path;
                _limit = Math.Max(8, limit);
                _crowded = crowded;
            }

            public SafeFileHandle Acquire(int file)
            {
                Entry entry;
                lock (_open)
                {
                    if (!_open.TryGetValue(file, out entry))
                    {
                        if (_open.Count >= _limit)
                            EvictIdle();
                        entry = new Entry();
                        _open[file] = entry;
                    }
                    entry.Users++;
                }

                lock (entry.Gate)
                {
                    if (entry.Handle != null)
                        return entry.Handle;
                    try
                    {
                        bool changed = Open(file, out SafeFileHandle handle);
                        entry.Handle = handle;
                        if (changed)
                            Release(file, true, false);
                        return handle;
                    }
                    catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
                    {
                        lock (_open)
                        {
                            entry.Users--;
                            if (entry.Users == 0)
                                _open.Remove(file);
                        }
                        throw new StoreException(StoreFailure.Failed, "Creating the game's files failed: " + failure.Message);
                    }
                }
            }

            private bool Open(int file, out SafeFileHandle handle)
            {
                PlannedFile planned = _plan.Files[file];
                string path = _path(file);
                string directory = Path.GetDirectoryName(path);
                bool known;
                lock (_directories)
                    known = _directories.Contains(directory);
                if (!known)
                {
                    Directory.CreateDirectory(directory);
                    lock (_directories)
                        _directories.Add(directory);
                }

                bool created = false;
                if (File.Exists(path))
                {
                    handle = File.OpenHandle(path, FileMode.Open, FileAccess.ReadWrite, FileShare.Read);
                }
                else
                {
                    handle = File.OpenHandle(path, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read, FileOptions.None,
                        planned.Size);
                    created = true;
                }

                try
                {
                    if (RandomAccess.GetLength(handle) == planned.Size)
                        return created;
                    RandomAccess.SetLength(handle, planned.Size);
                    return true;
                }
                catch
                {
                    handle.Dispose();
                    throw;
                }
            }

            public void Release(int file, bool wrote) => Release(file, wrote, true);

            private void Release(int file, bool wrote, bool leave)
            {
                lock (_open)
                {
                    Entry entry = _open[file];
                    if (leave)
                        entry.Users--;
                    if (wrote && !entry.Dirty)
                    {
                        entry.Dirty = true;
                        _dirty.Add(entry);
                    }
                }
            }

            public void FlushDirty()
            {
                List<Entry> dirty;
                lock (_open)
                {
                    dirty = new List<Entry>(_dirty);
                    _dirty.Clear();
                    foreach (Entry entry in dirty)
                    {
                        entry.Dirty = false;
                        entry.Users++;
                    }
                }
                try
                {
                    foreach (Entry entry in dirty)
                        RandomAccess.FlushToDisk(entry.Handle);
                }
                finally
                {
                    lock (_open)
                    {
                        foreach (Entry entry in dirty)
                            entry.Users--;
                    }
                }
            }

            public void Forget(int file)
            {
                lock (_open)
                    _done.Add(file);
            }

            public void Trim()
            {
                lock (_open)
                {
                    for (int i = _done.Count - 1; i >= 0; i--)
                    {
                        int file = _done[i];
                        if (!_open.TryGetValue(file, out Entry entry))
                        {
                            _done.RemoveAt(i);
                        }
                        else if (entry.Users == 0 && !entry.Dirty)
                        {
                            entry.Handle?.Dispose();
                            _open.Remove(file);
                            _done.RemoveAt(i);
                        }
                    }
                    if (_open.Count > _limit)
                        EvictIdle();
                }
            }

            // Requires _open.
            private void EvictIdle()
            {
                List<int> clean = new();
                bool dirtyIdle = false;
                foreach (KeyValuePair<int, Entry> pair in _open)
                {
                    if (pair.Value.Users != 0 || pair.Value.Handle == null)
                        continue;
                    if (pair.Value.Dirty)
                        dirtyIdle = true;
                    else
                        clean.Add(pair.Key);
                }
                foreach (int file in clean)
                {
                    if (_open.Count < _limit)
                        return;
                    _open[file].Handle.Dispose();
                    _open.Remove(file);
                }
                if (dirtyIdle && _open.Count >= _limit)
                    _crowded();
            }

            public void Dispose()
            {
                lock (_open)
                {
                    foreach (Entry entry in _open.Values)
                        entry.Handle?.Dispose();
                    _open.Clear();
                    _dirty.Clear();
                }
            }
        }
    }
}
