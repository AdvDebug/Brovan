using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Host work submitted under KernelLock. It runs off the lock, and a result it has is finished on the scheduler pass.
    internal abstract class HostJob
    {
        private const int Running = 0;
        private const int Finished = 1;
        private const int Claimed = 2;

        private int State;
        internal bool Counted;
        internal bool Reserved;
        internal long Bytes;
        internal Task Done;

        // Set when RunAsync threw or was cancelled.
        internal Exception Failure { get; set; }

        internal virtual bool LongRunning => false;

        // Off KernelLock. Uses only what the job captured and state behind its own lock.
        internal abstract Task RunAsync(CancellationToken Token);

        // Under KernelLock, on the pass.
        internal virtual void Complete(BinaryEmulator Instance)
        {
        }

        // Off KernelLock, for a result that is not completed because the guest has ended.
        internal virtual void Discard()
        {
        }

        internal void MarkFinished() => Volatile.Write(ref State, Finished);

        internal bool IsFinished => Volatile.Read(ref State) == Finished;

        internal bool TryClaim() => Interlocked.CompareExchange(ref State, Claimed, Finished) == Finished;
    }

    // The host jobs of one emulator. Admission ends at guest end (Close), cleanup admission after the rundown
    // (Seal). The client releases run once when sealed and nothing is outstanding.
    internal sealed class HostJobs
    {
        private readonly object Sync = new();
        private readonly List<HostJob> Outstanding = new List<HostJob>();
        private readonly List<Action> Releases = new List<Action>();
        private readonly CancellationTokenSource Cancel = new CancellationTokenSource();
        private readonly TaskCompletionSource ReleasesDone = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly WakeSignal Wake;

        // What one cleanup job keeps at most. A reservation charges it up front.
        internal const long CleanupSlotBytes = 4096;

        private int Ordinary;
        private int Cleanup;
        private long Bytes;
        private bool Closed;
        private bool Sealed;
        private bool Released;
        private int FinishedCount;
        private int OutstandingCount;

        internal HostJobs(WakeSignal Wake)
        {
            this.Wake = Wake;
        }

        internal bool HasFinished => Volatile.Read(ref FinishedCount) != 0;

        internal bool HasOutstanding => Volatile.Read(ref OutstandingCount) != 0;

        // Completes once sealed and every job has retired.
        internal Task Retired => ReleasesDone.Task;

        // A slot for a later cleanup job, so the cleanup is never refused. False once sealed or over the budget.
        internal bool TryReserveCleanup()
        {
            lock (Sync)
            {
                if (Sealed || Cleanup >= MemoryBudget.HostJobCleanup || CleanupSlotBytes > MemoryBudget.HostJobBytes - Bytes)
                    return false;

                Cleanup++;
                Bytes += CleanupSlotBytes;
                return true;
            }
        }

        internal void ReturnCleanup()
        {
            lock (Sync)
                ReturnCleanupLocked();
        }

        private void ReturnCleanupLocked()
        {
            Cleanup--;
            Bytes -= CleanupSlotBytes;
        }

        // An ordinary job. A refused start leaves any reservation with the caller.
        internal bool TryStart(HostJob Job, long RetainedBytes)
        {
            lock (Sync)
            {
                if (Closed || Ordinary >= MemoryBudget.HostJobs || RetainedBytes > MemoryBudget.HostJobBytes - Bytes)
                    return false;

                Ordinary++;
                Job.Bytes = RetainedBytes;
                Bytes += RetainedBytes;
                Admit(Job);
            }

            return Dispatch(Job);
        }

        // A cleanup job, which spends a reserved slot and keeps at most CleanupSlotBytes. The slot goes back when
        // the job retires, or here when the start is refused.
        internal bool TryStartCleanup(HostJob Job)
        {
            lock (Sync)
            {
                if (Sealed)
                {
                    ReturnCleanupLocked();
                    return false;
                }

                Job.Reserved = true;
                Admit(Job);
            }

            return Dispatch(Job);
        }

        private void Admit(HostJob Job)
        {
            Outstanding.Add(Job);
            OutstandingCount = Outstanding.Count;
        }

        // Only a job that never started is rolled back here. Once the worker runs, it owns the completion.
        private bool Dispatch(HostJob Job)
        {
            try
            {
                Func<Task> Body = () => Run(Job);
                Job.Done = Job.LongRunning
                    ? Task.Factory.StartNew(Body, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default).Unwrap()
                    : Task.Run(Body);
                return true;
            }
            catch (Exception Error)
            {
                Utils.LogError($"[-] A host job could not start: {Error.Message}");
                Retire(Job);
                return false;
            }
        }

        private async Task Run(HostJob Job)
        {
            try
            {
                await Job.RunAsync(Cancel.Token).ConfigureAwait(false);
            }
            catch (Exception Error)
            {
                Job.Failure = Error;
            }

            Finish(Job);
        }

        // A release that runs once the guest has ended and every job has retired.
        internal void RegisterRelease(Action Release)
        {
            lock (Sync)
            {
                if (!Releases.Contains(Release))
                    Releases.Add(Release);
            }
        }

        private void Finish(HostJob Job)
        {
            lock (Sync)
            {
                if (!Closed)
                {
                    Job.Counted = true;
                    Interlocked.Increment(ref FinishedCount);
                }
            }

            Job.MarkFinished();

            // Closed after the count above, the pass may not run again, so the result is given up here.
            bool Late;
            lock (Sync)
                Late = Closed;
            if (!Late)
            {
                Wake.Bump();
                return;
            }

            if (Job.TryClaim())
            {
                if (Job.Counted)
                    Interlocked.Decrement(ref FinishedCount);
                DiscardAndRetire(Job);
            }
        }

        // Under KernelLock.
        internal void Advance(BinaryEmulator Instance)
        {
            HostJob[] Ready;
            lock (Sync)
                Ready = Outstanding.ToArray();

            foreach (HostJob Job in Ready)
            {
                if (!Job.IsFinished || !Job.TryClaim())
                    continue;

                if (Job.Counted)
                    Interlocked.Decrement(ref FinishedCount);

                try
                {
                    Job.Complete(Instance);
                }
                catch (Exception Error)
                {
                    Utils.LogError($"[-] A host job could not finish: {Error.Message}");
                }

                Retire(Job);
            }
        }

        // Under KernelLock, at guest end.
        internal void Close()
        {
            lock (Sync)
                Closed = true;
        }

        // Under KernelLock, at guest end, after the rundown.
        internal void Seal()
        {
            lock (Sync)
            {
                Closed = true;
                Sealed = true;
            }
        }

        // Off KernelLock, after Seal. True once every job retired and the releases finished. False at the deadline:
        // a late result is then discarded and the releases run when the last job retires.
        internal bool Drain(int TimeoutMilliseconds)
        {
            Task.Run(GiveUpOutstanding);
            return ReleasesDone.Task.Wait(TimeoutMilliseconds);
        }

        // Off the caller, so a cancellation callback, a slow discard or a release cannot hold Drain past its deadline.
        private void GiveUpOutstanding()
        {
            Cancel.Cancel();

            HostJob[] Left;
            lock (Sync)
                Left = Outstanding.ToArray();

            List<Task> Running = new List<Task>(Left.Length);
            foreach (HostJob Job in Left)
            {
                if (Job.IsFinished && Job.TryClaim())
                {
                    if (Job.Counted)
                        Interlocked.Decrement(ref FinishedCount);
                    DiscardAndRetire(Job);
                }
                else if (Job.Done != null)
                {
                    Running.Add(Job.Done);
                }
            }

            try
            {
                Task.WaitAll(Running.ToArray());
            }
            catch (AggregateException Error)
            {
                Utils.LogError($"[-] A host job ended with an error: {Error.InnerException?.Message}");
            }

            RunReleasesIfDue();
        }

        private void DiscardAndRetire(HostJob Job)
        {
            try
            {
                Job.Discard();
            }
            catch (Exception Error)
            {
                Utils.LogError($"[-] A host job could not be given up: {Error.Message}");
            }

            Retire(Job);
            RunReleasesIfDue();
        }

        private void Retire(HostJob Job)
        {
            lock (Sync)
            {
                if (!Outstanding.Remove(Job))
                    return;

                if (Job.Reserved)
                {
                    ReturnCleanupLocked();
                }
                else
                {
                    Ordinary--;
                    Bytes -= Job.Bytes;
                }

                OutstandingCount = Outstanding.Count;
            }
        }

        private void RunReleasesIfDue()
        {
            Action[] Due;
            lock (Sync)
            {
                if (!Sealed || Released || Outstanding.Count != 0)
                    return;

                Released = true;
                Due = Releases.ToArray();
            }

            foreach (Action Release in Due)
            {
                try
                {
                    Release();
                }
                catch (Exception Error)
                {
                    Utils.LogError($"[-] A host job release failed: {Error.Message}");
                }
            }

            ReleasesDone.TrySetResult();
        }
    }
}
