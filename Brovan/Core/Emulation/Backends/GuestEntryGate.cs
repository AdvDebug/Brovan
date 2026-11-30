using System;
using System.Threading;

namespace Brovan.Core.Emulation
{
    internal class GuestProcessor
    {
        // Odd while the processor is in the guest. Its gate writes it.
        public long EntrySequence;
        public long TlbGeneration;
        public bool TlbFlushPending;

        public ProcessorPool? Pool;
        public volatile bool StopRequested;
        public volatile bool Running;

        // Bumped when the processor leaves a guest thread. A selection made before the bump is stale.
        public long Binding;
    }

    internal static class SequenceSnapshot
    {
        // A sequence is odd while its owner is inside, so an owner seen inside has left once the sequence moves.
        public static bool Passed(long seen, long now) => (seen & 1) == 0 || now != seen;
    }

    public sealed class QuiescenceSnapshot
    {
        internal readonly object Source;
        internal readonly long[] Seen;

        internal QuiescenceSnapshot(object source, long[] seen)
        {
            Source = source;
            Seen = seen;
        }
    }

    internal interface IGuestEntryBackend
    {
        // Ends the processor's run in progress.
        void Kick(GuestProcessor processor);

        // On the processor's own thread, before it enters again.
        void FlushTlb(GuestProcessor processor);
    }

    public sealed class ProcessorHold : IDisposable
    {
        public static readonly ProcessorHold None = new(null);

        private readonly GuestEntryGate? _gate;
        private int _ended;

        internal ProcessorHold(GuestEntryGate? gate) => _gate = gate;

        public void Dispose()
        {
            if (_gate != null && Interlocked.Exchange(ref _ended, 1) == 0)
                _gate.EndHold();
        }
    }

    internal sealed class GuestEntryGate : IDisposable
    {
        private readonly IGuestEntryBackend _backend;
        private readonly ProcessorPool _pool;
        private readonly object _holdSync = new();
        private readonly ManualResetEventSlim _holdsEnded = new(true);
        private IBackendHost? _host;
        private RankedLock? _runLock;
        private long _tlbGeneration;
        private int _holds;

        // A run that calls hooks from inside, as on Unicorn, stays in the guest across them.
        [ThreadStatic]
        private static GuestProcessor? t_inside;

        public GuestEntryGate(IGuestEntryBackend backend, ProcessorPool pool)
        {
            _backend = backend;
            _pool = pool;
        }

        public void UseHost(IBackendHost host)
        {
            _host = host;
            _runLock = host.RunLock;
        }

        public bool HoldsRunLock => _runLock != null && _runLock.IsHeld;

        // On false the processor has not entered, the hold has ended and the run lock is held again.
        public bool TryEnterGuest(GuestProcessor processor, bool releaseRunLock)
        {
            if (releaseRunLock)
                _runLock!.Exit();

            // The mark goes up before the hold and TLB checks, and an evictor changes those before it reads the marks,
            // so neither misses the other.
            Interlocked.Increment(ref processor.EntrySequence);
            if (Volatile.Read(ref _holds) == 0 && processor.TlbGeneration == Volatile.Read(ref _tlbGeneration))
            {
                _host?.EnteringGuest();
                t_inside = processor;
                return true;
            }

            Volatile.Write(ref processor.EntrySequence, processor.EntrySequence + 1);
            while (Volatile.Read(ref _holds) != 0)
                _holdsEnded.Wait();

            if (releaseRunLock)
                _runLock!.Enter();
            return false;
        }

        public void EnterGuest(GuestProcessor processor, bool releaseRunLock)
        {
            while (!TryEnterGuest(processor, releaseRunLock))
                FlushTlbIfNeeded(processor);
        }

        public void FlushTlbIfNeeded(GuestProcessor processor)
        {
            if (NeedsTlbFlush(processor, out long generation))
            {
                _backend.FlushTlb(processor);
                TlbFlushed(processor, generation);
            }
        }

        public void LeaveGuest(GuestProcessor processor, bool releaseRunLock)
        {
            t_inside = null;
            _host?.LeftGuest();
            Volatile.Write(ref processor.EntrySequence, processor.EntrySequence + 1);
            if (releaseRunLock)
                _runLock!.Enter();
        }

        public bool NeedsTlbFlush(GuestProcessor processor, out long generation)
        {
            generation = Volatile.Read(ref _tlbGeneration);
            return processor.TlbFlushPending || processor.TlbGeneration != generation;
        }

        public static void TlbFlushed(GuestProcessor processor, long generation)
        {
            processor.TlbFlushPending = false;
            processor.TlbGeneration = generation;
        }

        // NT flushes every processor before a protect that removes access returns. A backend whose run contains its
        // hooks flushes the caller's own processor where it changes the map.
        public void ShootDownGuestTlbs()
        {
            long generation = Interlocked.Increment(ref _tlbGeneration);
            GuestProcessor? own = OwnProcessor;
            if (own != null)
                TlbFlushed(own, generation);
            EvictProcessors();
        }

        // The caller's own processor runs no guest code while the caller runs, and a hold ends before its run goes on.
        private GuestProcessor? OwnProcessor
        {
            get
            {
                GuestProcessor? processor = t_inside;
                return processor != null && ReferenceEquals(processor.Pool, _pool) ? processor : null;
            }
        }

        // What the caller made unreachable before the call stays unreachable for a processor that enters after it, and
        // for the caller's own processor when it goes on.
        public void EvictProcessors()
        {
            Interlocked.MemoryBarrier();
            GuestProcessor[] processors = _pool.Snapshot;
            GuestProcessor? own = OwnProcessor;
            Span<long> seen = processors.Length <= 256 ? stackalloc long[processors.Length] : new long[processors.Length];
            bool kicked = false;
            for (int i = 0; i < processors.Length; i++)
            {
                seen[i] = ReferenceEquals(processors[i], own) ? 0 : Volatile.Read(ref processors[i].EntrySequence);
                if ((seen[i] & 1) == 0)
                    continue;

                _backend.Kick(processors[i]);
                kicked = true;
            }

            if (!kicked)
                return;

            for (int i = 0; i < processors.Length; i++)
            {
                SpinWait spin = default;
                while (!SequenceSnapshot.Passed(seen[i], Volatile.Read(ref processors[i].EntrySequence)))
                    spin.SpinOnce(-1);
            }
        }

        public ProcessorHold HoldProcessorsOutOfGuest()
        {
            lock (_holdSync)
            {
                if (_holds++ == 0)
                    _holdsEnded.Reset();
            }

            EvictProcessors();
            return new ProcessorHold(this);
        }

        internal void EndHold()
        {
            lock (_holdSync)
            {
                if (--_holds == 0)
                    _holdsEnded.Set();
            }
        }

        public void Dispose() => _holdsEnded.Dispose();
    }
}
