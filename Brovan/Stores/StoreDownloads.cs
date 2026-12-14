using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Brovan.Stores
{
    internal enum DownloadState
    {
        Idle,
        Running,
        Done,
        Stopped,
        Failed,
    }

    internal sealed record DownloadStatus(string Key, DownloadState State, long Applied, long Total, long Downloaded,
        string LaunchExe, string LaunchCommand, StoreFailure Failure, string Message);

    /// <summary>
    /// The one install that runs at a time in this process. Starting and stopping go through <see cref="StoreCommands"/>;
    /// the install itself runs outside its lock, so library and status calls stay quick while it downloads.
    /// </summary>
    internal static class StoreDownloads
    {
        private const int MaxPrepared = 2;

        private static readonly object Gate = new();
        private static readonly LinkedList<(string Key, PreparedInstall Install)> Prepared = new();
        private static Job _current;

        private sealed class Job
        {
            public string Key;
            public string LaunchExe;
            public string LaunchCommand;
            public CancellationTokenSource Cancel;
            public long Applied;
            public long Total;
            public long Downloaded;
            public DownloadState State;
            public StoreFailure Failure;
            public string Message;
        }

        public static void Remember(string key, PreparedInstall install)
        {
            lock (Gate)
            {
                Remove(key);
                Prepared.AddFirst((key, install));
                while (Prepared.Count > MaxPrepared)
                    Prepared.RemoveLast();
            }
        }

        /// <summary>Hands out a plan prepared for the install sheet once; a retry prepares again with fresh mirrors.</summary>
        public static PreparedInstall Take(string key)
        {
            lock (Gate)
                return Remove(key);
        }

        public static void ForgetPrepared()
        {
            lock (Gate)
                Prepared.Clear();
        }

        // Called with Gate held.
        private static PreparedInstall Remove(string key)
        {
            for (LinkedListNode<(string Key, PreparedInstall Install)> node = Prepared.First; node != null; node = node.Next)
            {
                if (node.Value.Key == key)
                {
                    Prepared.Remove(node);
                    return node.Value.Install;
                }
            }
            return null;
        }

        /// <summary>Returns false when another install is still running.</summary>
        public static bool Start(string key, PreparedInstall install, string root, int downloads)
        {
            lock (Gate)
            {
                if (_current is { State: DownloadState.Running })
                    return _current.Key == key;

                Job job = new()
                {
                    Key = key,
                    LaunchExe = install.Plan.LaunchExe,
                    LaunchCommand = install.Plan.LaunchCommand,
                    Cancel = new CancellationTokenSource(),
                    State = DownloadState.Running,
                };
                InstallOptions options = new()
                {
                    Downloads = Math.Clamp(downloads, 1, 16),
                    Progress = (applied, total, downloaded) =>
                    {
                        Volatile.Write(ref job.Total, total);
                        Volatile.Write(ref job.Downloaded, downloaded);
                        Volatile.Write(ref job.Applied, applied);
                    },
                };
                _current = job;
                _ = Task.Run(() => RunAsync(job, install, root, options));
                return true;
            }
        }

        private static async Task RunAsync(Job job, PreparedInstall install, string root, InstallOptions options)
        {
            DownloadState state;
            StoreFailure failure = StoreFailure.Failed;
            string message = null;
            try
            {
                await StoreInstaller.RunAsync(install.Plan, install.PlanDigest, install.Source, root, options, job.Cancel.Token)
                    .ConfigureAwait(false);
                state = DownloadState.Done;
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

        public static DownloadStatus Status()
        {
            lock (Gate)
            {
                Job job = _current;
                if (job == null)
                    return new DownloadStatus(null, DownloadState.Idle, 0, 0, 0, null, null, StoreFailure.Failed, null);
                return new DownloadStatus(job.Key, job.State, Volatile.Read(ref job.Applied), Volatile.Read(ref job.Total),
                    Volatile.Read(ref job.Downloaded), job.LaunchExe, job.LaunchCommand, job.Failure,
                    job.Message);
            }
        }
    }
}
