using System;
using System.Collections.Generic;
using System.Text;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    // BrovVulkDevice takes the batches under its lock, on the replay thread or on the thread of the next other command.
    internal sealed class BrovVulkReplay
    {
        internal readonly record struct Batch(uint Id, byte[] Input, int PayloadLength, IGuestMemory Guest);

        // On two processors the thread takes time from the guest thread that it should free.
        private static readonly bool Enabled = Environment.ProcessorCount > 2
            && !string.Equals(Environment.GetEnvironmentVariable("BROVVULK_NO_REPLAY_THREAD"), "1", StringComparison.Ordinal);

        // Waking the thread costs more than it takes to run a batch this small. Calls that wait can alternate with them.
        private const int SmallBatch = 2048;

        private readonly object _lock = new object();
        private readonly Queue<Batch> _queue = new Queue<Batch>();
        private readonly Action _runNext;
        private int _count;
        private long _bytes;
        private bool _started;
        private bool _closed;

        internal BrovVulkReplay(Action RunNext) => _runNext = RunNext;

        internal bool TryAdd(in Batch Next, bool MayLeaveGuestThread)
        {
            if (!Enabled)
                return false;

            lock (_lock)
            {
                if (!MayLeaveGuestThread || _closed)
                {
                    Stats.Count(Outcome.NowDevice);
                    return false;
                }

                if (_bytes + Next.Input.Length > MemoryBudget.VulkanReplayBytes)
                {
                    Stats.Count(Outcome.NowFull);
                    return false;
                }

                if (_queue.Count == 0 && Next.PayloadLength < SmallBatch)
                {
                    Stats.Count(Outcome.NowSmall);
                    return false;
                }

                _queue.Enqueue(Next);
                _bytes += Next.Input.Length;
                Volatile.Write(ref _count, _queue.Count);
                if (!_started)
                {
                    _started = true;
                    Thread Host = new Thread(Loop, BinaryEmulator.SchedulerThreadStackSize) { IsBackground = true, Name = "BrovVulk replay" };
                    Host.Start();
                }
                else if (_queue.Count == 1)
                    Monitor.Pulse(_lock);
            }

            return true;
        }

        // Called under the device lock, so batches run in the order in which the guest sent them.
        internal bool TryTake(bool OnReplayThread, out Batch Next)
        {
            Next = default;
            if (Volatile.Read(ref _count) == 0)
                return false;

            lock (_lock)
            {
                if (!_queue.TryDequeue(out Next))
                    return false;

                _bytes -= Next.Input.Length;
                Volatile.Write(ref _count, _queue.Count);
                Stats.Count(OnReplayThread ? Outcome.Beside : Outcome.Drained);
                return true;
            }
        }

        // The guest is gone, and no submit can reach what is still queued.
        internal void Stop()
        {
            lock (_lock)
            {
                while (_queue.TryDequeue(out Batch Dropped))
                    NtDeviceIoControlFile.ReleaseInput(Dropped.Input);

                _bytes = 0;
                _count = 0;
                _closed = true;
                Monitor.Pulse(_lock);
            }
        }

        private void Loop()
        {
            while (true)
            {
                lock (_lock)
                {
                    while (_queue.Count == 0)
                    {
                        if (_closed)
                            return;

                        Monitor.Wait(_lock);
                    }
                }

                _runNext();
            }
        }

        internal static void ReportStats() => Stats.Report();

        // Beside is the only one that saved the guest a wait.
        private enum Outcome { Beside, Drained, NowSmall, NowFull, NowDevice }

        private static class Stats
        {
            private static readonly PeriodicStats Log = new PeriodicStats("BROVVULK_REPLAY_STATS", "BrovVulk replay stats:", Describe);

            private static readonly long[] _counts = new long[Enum.GetValues<Outcome>().Length];

            internal static void Count(Outcome What)
            {
                if (!Log.Enabled)
                    return;

                _counts[(int)What]++;
                Log.Tick();
            }

            internal static void Report()
            {
                if (Log.Enabled)
                    Log.Report();
            }

            private static void Describe(StringBuilder sb)
            {
                for (int k = 0; k < _counts.Length; k++)
                    sb.Append(' ').Append((Outcome)k).Append('=').Append(_counts[k]);
            }
        }
    }
}
