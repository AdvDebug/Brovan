using System;
using System.Diagnostics;
using System.Threading;

namespace Brovan.Core.Emulation
{
    internal sealed class SliceDeadlines : IDisposable
    {
        // Wall-clock deadline for backends without an instruction budget.
        private const int BoundedSliceMilliseconds = 10;

        private const int SweepMilliseconds = 1;

        // Keeping the sweep active across short gaps avoids a wake per slice.
        private const int IdleAfterEmptySweeps = 64;

        private readonly ProcessorPool _pool;
        private readonly Action<GuestProcessor> _expire;
        private readonly string _threadName;
        private readonly Action? _sweep;
        private readonly object _sync = new();
        private Thread? _thread;
        private int _armed;
        private bool _idle;
        private bool _disposed;

        // An expiry between runs must still cancel the next run of that slice. The sweep action runs every millisecond while a
        // processor is armed.
        public SliceDeadlines(ProcessorPool pool, Action<GuestProcessor> expire, string threadName, Action? sweep = null)
        {
            _sweep = sweep;
            _pool = pool;
            _expire = expire;
            _threadName = threadName;
        }

        // Slice generations keep a late expiry from ending a later slice.
        public static long BeginSlice(GuestProcessor processor) => Interlocked.Increment(ref processor.SliceGeneration);

        // A run without a bound is armed too, so that it is swept.
        public void Arm(GuestProcessor processor, bool bounded = true)
        {
            EnsureThread();
            long deadline = bounded ? Stopwatch.GetTimestamp() + (Stopwatch.Frequency * BoundedSliceMilliseconds) / 1000 : long.MaxValue;
            Volatile.Write(ref processor.SliceDeadlineTimestamp, deadline);
            WakeIfIdle();
        }

        public static void Disarm(GuestProcessor processor) => Volatile.Write(ref processor.SliceDeadlineTimestamp, 0);

        public static bool HasExpired(GuestProcessor processor, long generation) =>
            Volatile.Read(ref processor.SliceExpiredGeneration) == generation;

        // An armed deadline already keeps the sweep active.
        public bool TryLimit(GuestProcessor processor, int microseconds)
        {
            long limit = Stopwatch.GetTimestamp() + (Stopwatch.Frequency * microseconds) / 1_000_000;
            while (true)
            {
                long deadline = Volatile.Read(ref processor.SliceDeadlineTimestamp);
                if (deadline == 0)
                    return false;
                if (limit >= deadline)
                    return true;
                if (Interlocked.CompareExchange(ref processor.SliceDeadlineTimestamp, limit, deadline) == deadline)
                    return true;
            }
        }

        // Publish _armed and _idle before reading the other flag to avoid a missed wake.
        private void WakeIfIdle()
        {
            Interlocked.Exchange(ref _armed, 1);
            if (!Volatile.Read(ref _idle))
                return;

            lock (_sync)
            {
                if (_idle)
                    Monitor.Pulse(_sync);
            }
        }

        private void EnsureThread()
        {
            if (Volatile.Read(ref _thread) != null)
                return;

            lock (_sync)
            {
                if (_thread != null || _disposed)
                    return;

                Thread thread = new Thread(Run)
                {
                    IsBackground = true,
                    Name = _threadName
                };
                Volatile.Write(ref _thread, thread);
                thread.Start();
            }
        }

        private void Run()
        {
            int emptySweeps = 0;
            while (true)
            {
                Interlocked.Exchange(ref _armed, 0);
                emptySweeps = Sweep() ? 0 : emptySweeps + 1;
                _sweep?.Invoke();
                if (emptySweeps < IdleAfterEmptySweeps)
                {
                    if (Volatile.Read(ref _disposed))
                        return;
                    Thread.Sleep(SweepMilliseconds);
                    continue;
                }

                emptySweeps = 0;

                lock (_sync)
                {
                    if (_disposed)
                        return;

                    Volatile.Write(ref _idle, true);
                    Interlocked.MemoryBarrier();
                    if (Volatile.Read(ref _armed) == 0)
                        Monitor.Wait(_sync);
                    Volatile.Write(ref _idle, false);
                }
            }
        }

        private bool Sweep()
        {
            GuestProcessor[] processors = _pool.Snapshot;
            long now = Stopwatch.GetTimestamp();
            bool anyArmed = false;
            for (int i = 0; i < processors.Length; i++)
            {
                GuestProcessor processor = processors[i];

                // Read the deadline first because Arm publishes it after the slice generation.
                long deadline = Volatile.Read(ref processor.SliceDeadlineTimestamp);
                long generation = Volatile.Read(ref processor.SliceGeneration);
                if (deadline == 0)
                    continue;

                if (now < deadline || Interlocked.CompareExchange(ref processor.SliceDeadlineTimestamp, 0, deadline) != deadline)
                {
                    anyArmed = true;
                    continue;
                }

                Volatile.Write(ref processor.SliceExpiredGeneration, generation);
                _expire(processor);
            }

            return anyArmed;
        }

        // Join before the caller releases resources used by the expiry callback.
        public void Dispose()
        {
            Thread? thread;
            lock (_sync)
            {
                if (_disposed)
                    return;

                Volatile.Write(ref _disposed, true);
                thread = _thread;
                Monitor.Pulse(_sync);
            }

            thread?.Join();
        }
    }
}
