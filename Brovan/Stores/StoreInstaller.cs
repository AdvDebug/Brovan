using System;
using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net.Http;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Microsoft.Win32.SafeHandles;

namespace Brovan.Stores
{
    internal interface IChunkSource
    {
        /// <summary>
        /// Fills <paramref name="destination"/> with the chunk's data, checked with <see cref="InstallPlan.Matches"/>, and
        /// returns how many bytes came over the network.
        /// </summary>
        Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel);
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

    internal sealed class StoreInstaller
    {
        public const string StateDirectory = ".brovan-install";
        private const int VerifyBlock = 1 << 20;
        private const int BudgetUnit = 1 << 20;

        private readonly InstallPlan _plan;
        private readonly IChunkSource _source;
        private readonly string _root;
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
        private Channel<int> _verify;
        private CancellationTokenSource _stop;
        private Exception _fault;
        private Exception _workerFailure;
        private volatile bool _commitNow;
        private long _appliedBytes;
        private long _totalBytes;
        private long _downloadedBytes;

        private StoreInstaller(InstallPlan plan, IChunkSource source, string root, InstallOptions options)
        {
            _plan = plan;
            _source = source;
            _root = root;
            _options = options;
            _remaining = new int[plan.Files.Count];
            _handles = new FileHandles(plan, root, options.MaxOpenFiles, () =>
            {
                _commitNow = true;
                _commitSignal.Release();
            });
            _budgetUnits = (int)Math.Clamp(options.MaxBufferedBytes / BudgetUnit, 2, int.MaxValue);
            _budget = new SemaphoreSlim(_budgetUnits);

            int chunks = plan.Chunks.Count;
            _refStart = new int[chunks + 1];
            foreach (PlannedFile file in plan.Files)
            {
                foreach (PlannedPart part in file.Parts)
                    _refStart[part.Chunk + 1]++;
            }
            for (int i = 0; i < chunks; i++)
                _refStart[i + 1] += _refStart[i];
            _refFile = new int[_refStart[chunks]];
            _refPart = new int[_refStart[chunks]];
            int[] fill = (int[])_refStart.Clone();
            for (int f = 0; f < plan.Files.Count; f++)
            {
                PlannedPart[] parts = plan.Files[f].Parts;
                for (int p = 0; p < parts.Length; p++)
                {
                    int slot = fill[parts[p].Chunk]++;
                    _refFile[slot] = f;
                    _refPart[slot] = p;
                }
            }
        }

        public static async Task RunAsync(InstallPlan plan, byte[] planDigest, IChunkSource source, string root,
            InstallOptions options, CancellationToken cancel)
        {
            Directory.CreateDirectory(Path.Combine(root, StateDirectory));
            StoreInstaller installer = new(plan, source, root, options);
            using InstallJournal journal = InstallJournal.Open(Path.Combine(root, StateDirectory, "journal"), planDigest,
                plan.Chunks.Count, plan.Files.Count);
            installer._journal = journal;
            try
            {
                await installer.InstallAsync(cancel).ConfigureAwait(false);
            }
            finally
            {
                installer._handles.Dispose();
            }
        }

        private async Task InstallAsync(CancellationToken cancel)
        {
            ReconcileFiles();
            if (_journal.Published)
            {
                CountProgress();
                ReportProgress();
                return;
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
                    Commit(true);
                    return;
                }
                Commit(false);
                if (pass >= _options.RepairPasses)
                    throw new StoreException(StoreFailure.Failed, "Some game files kept failing their check after download.");
                _journal.Reset(reset, Array.Empty<int>());
            }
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
            catch (OperationCanceledException)
            {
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
                FileInfo info = new(InstallPlan.HostPath(_root, planned.Path));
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
            long charge = (long)chunk.Size * 2 + 4096;
            int units = (int)Math.Min(_budgetUnits, (charge + BudgetUnit - 1) / BudgetUnit);
            await TakeBudgetAsync(units, cancel).ConfigureAwait(false);

            byte[] data = StoreBuffers.Rent(chunk.Size);
            try
            {
                int downloaded = await FetchAsync(chunk, data.AsMemory(0, chunk.Size), cancel).ConfigureAwait(false);
                Interlocked.Add(ref _downloadedBytes, downloaded);
                WriteParts(index, data);
            }
            finally
            {
                StoreBuffers.Return(data);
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

        // Every write a commit records is flushed first, and a failed flush or journal write ends the install attempt:
        // a later commit could otherwise record a chunk whose data never reached the disk.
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
                    _appliedBytes += _plan.Chunks[chunk].Size;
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
                if (RandomAccess.GetLength(handle) != planned.Size)
                    return false;
                using IncrementalHash sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA1);
                for (long offset = 0; offset < planned.Size;)
                {
                    cancel.ThrowIfCancellationRequested();
                    int read = RandomAccess.Read(handle, block.AsSpan(0, (int)Math.Min(VerifyBlock, planned.Size - offset)), offset);
                    if (read <= 0)
                        return false;
                    sha.AppendData(block, 0, read);
                    offset += read;
                }
                return sha.GetHashAndReset().AsSpan().SequenceEqual(planned.Sha1);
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

        // Progress covers every chunk the game uses, so it never moves backwards when a resumed install skips
        // verified files.
        private void CountProgress()
        {
            bool[] used = new bool[_plan.Chunks.Count];
            long total = 0;
            long applied = 0;
            foreach (PlannedFile file in _plan.Files)
            {
                foreach (PlannedPart part in file.Parts)
                {
                    if (used[part.Chunk])
                        continue;
                    used[part.Chunk] = true;
                    total += _plan.Chunks[part.Chunk].Size;
                    if (_journal.Applied[part.Chunk])
                        applied += _plan.Chunks[part.Chunk].Size;
                }
            }
            _totalBytes = total;
            _appliedBytes = applied;
        }

        private void ReportProgress() =>
            _options.Progress?.Invoke(_appliedBytes, _totalBytes, Interlocked.Read(ref _downloadedBytes));

        // Lock order: an entry's Gate before _open. Eviction only closes clean handles, so no flush runs under _open.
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
            private readonly string _root;
            private readonly int _limit;
            private readonly Dictionary<int, Entry> _open = new();
            private readonly HashSet<Entry> _dirty = new();
            private readonly List<int> _done = new();
            private readonly HashSet<string> _directories = new(StringComparer.Ordinal);
            private readonly Action _crowded;

            public FileHandles(InstallPlan plan, string root, int limit, Action crowded)
            {
                _plan = plan;
                _root = root;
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
                string path = InstallPlan.HostPath(_root, planned.Path);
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

            // Called with _open held. A dirty idle handle waits for the next commit, which _crowded asks for.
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
