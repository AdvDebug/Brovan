using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Helpers;

namespace Brovan.Stores
{
    internal enum DownloadState
    {
        Idle,
        Running,
        Done,
        Staged,
        Stopped,
        Failed,
    }

    internal sealed record DownloadStatus(string Key, DownloadState State, long Applied, long Total, long Downloaded,
        InstallGeneration Generation, StoreFailure Failure, string Message);

    internal static class StoreDownloads
    {
        private const int MaxPrepared = 2;

        private static readonly object Gate = new();
        private static readonly LinkedList<(string Key, PreparedInstall Install)> Prepared = new();
        private static Job _current;

        private sealed class Job
        {
            public string Key;
            public InstallGeneration Generation;
            public CancellationTokenSource Cancel;
            public long Applied;
            public long Total;
            public long Downloaded;
            public DownloadState State;
            public StoreFailure Failure;
            public string Message;
            public Task Work;
        }

        public static void Remember(string key, PreparedInstall install)
        {
            lock (Gate)
            {
                Remove(key, null);
                Prepared.AddFirst((key, install));
                while (Prepared.Count > MaxPrepared)
                    Prepared.RemoveLast();
            }
        }

        public static bool Running(string key)
        {
            lock (Gate)
                return _current is { State: DownloadState.Running } && _current.Key == key;
        }

        public static PreparedInstall Take(string key, string build)
        {
            lock (Gate)
                return Remove(key, build);
        }

        public static void ForgetPrepared(string store)
        {
            string prefix = store + ":";
            lock (Gate)
            {
                for (LinkedListNode<(string Key, PreparedInstall Install)> node = Prepared.First; node != null;)
                {
                    LinkedListNode<(string Key, PreparedInstall Install)> next = node.Next;
                    if (node.Value.Key.StartsWith(prefix, StringComparison.Ordinal))
                        Prepared.Remove(node);
                    node = next;
                }
            }
        }

        // Called with Gate held.
        private static PreparedInstall Remove(string key, string build)
        {
            for (LinkedListNode<(string Key, PreparedInstall Install)> node = Prepared.First; node != null; node = node.Next)
            {
                if (node.Value.Key != key)
                    continue;
                Prepared.Remove(node);
                return build == null || node.Value.Install.BuildKey.Equals(build, StringComparison.OrdinalIgnoreCase)
                    ? node.Value.Install : null;
            }
            return null;
        }

        // Starting the current request again succeeds. The job owns the source only when taken is true.
        public static bool Start(string key, InstallJob install, IChunkSource source, string root, int? downloads, out bool taken)
        {
            lock (Gate)
            {
                taken = false;
                if (_current is { State: DownloadState.Running })
                    return _current.Key == key;

                Job job = new()
                {
                    Key = key,
                    Generation = install.Generation,
                    Cancel = new CancellationTokenSource(),
                    State = DownloadState.Running,
                };
                InstallOptions options = new()
                {
                    Progress = (applied, total, downloaded) =>
                    {
                        Volatile.Write(ref job.Total, total);
                        Volatile.Write(ref job.Downloaded, downloaded);
                        Volatile.Write(ref job.Applied, applied);
                    },
                };
                if (downloads.HasValue)
                    options.Downloads = Math.Clamp(downloads.Value, 1, 16);
                job.Work = Task.Run(() => RunAsync(job, install, source, root, options));
                _current = job;
                taken = true;
                return true;
            }
        }

        private static async Task RunAsync(Job job, InstallJob install, IChunkSource source, string root, InstallOptions options)
        {
            DownloadState state;
            StoreFailure failure = StoreFailure.Failed;
            string message = null;
            try
            {
                InstallOutcome outcome = await StoreInstaller.RunAsync(install, source, root, options, job.Cancel.Token)
                    .ConfigureAwait(false);
                state = outcome == InstallOutcome.Staged ? DownloadState.Staged : DownloadState.Done;
                Volatile.Write(ref job.Generation, install.Installed ?? install.Generation);
            }
            catch (OperationCanceledException)
            {
                state = DownloadState.Stopped;
            }
            catch (StoreException error)
            {
                state = DownloadState.Failed;
                failure = error.Kind;
                message = error.Message;
            }
            catch (Exception error)
            {
                state = DownloadState.Failed;
                message = error.Message;
            }
            finally
            {
                try
                {
                    (source as IDisposable)?.Dispose();
                }
                catch (Exception release)
                {
                    Utils.LogError("[stores] A download source was not released: " + release.GetType().Name);
                }
            }
            lock (Gate)
            {
                job.Failure = failure;
                job.Message = message;
                job.State = state;
                job.Cancel.Dispose();
            }
        }

        public static void Stop(string key)
        {
            lock (Gate)
            {
                if (_current is { State: DownloadState.Running } job && (key == null || job.Key == key))
                    job.Cancel.Cancel();
            }
        }

        public static void StopAndWait(int milliseconds)
        {
            Task work;
            lock (Gate)
                work = _current is { State: DownloadState.Running } job ? job.Work : null;
            Stop(null);
            work?.Wait(milliseconds);
        }

        public static DownloadStatus Status()
        {
            lock (Gate)
            {
                Job job = _current;
                if (job == null)
                    return new DownloadStatus(null, DownloadState.Idle, 0, 0, 0, null, StoreFailure.Failed, null);
                return new DownloadStatus(job.Key, job.State, Volatile.Read(ref job.Applied), Volatile.Read(ref job.Total),
                    Volatile.Read(ref job.Downloaded), job.Generation, job.Failure, job.Message);
            }
        }
    }
}
