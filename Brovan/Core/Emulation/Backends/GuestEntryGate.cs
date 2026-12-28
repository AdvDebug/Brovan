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

        public int PoolIndex;

        // 0 without a guest thread.
        public uint ThreadId;

        public ulong SyscallStubGpa;
        public IntPtr SyscallSpill;

        private readonly long[] _numbers = new long[2];

        public int Number
        {
            get => (int)Volatile.Read(ref NumberCell(0));
            set => Volatile.Write(ref NumberCell(0), value);
        }

        public int OwnNumber
        {
            get => (int)Volatile.Read(ref NumberCell(1));
            set => Volatile.Write(ref NumberCell(1), value);
        }

        private unsafe ref long NumberCell(int which)
            => ref SyscallSpill != IntPtr.Zero ? ref ((long*)SyscallSpill)[GuestSyscallStub.ProcessorNumberSlot + which] : ref _numbers[which];

        // Of GuestThreadSwitch. The park count that the host has seen, a stop inside a switch that has to go on, a start from a
        // save area, and registers that are still the ones of the pick.
        public long SeenParks;
        public bool RunsOn;
        public bool AtPick;
        public bool ArrivedAtPick;
        public int Worker;

        public volatile bool StopRequested;
        public volatile bool Running;

        // Bumped when the processor leaves a guest thread. A selection made before the bump is stale.
        public long Binding;

        public long SliceDeadlineTimestamp;
        public long SliceGeneration;
        public long SliceExpiredGeneration;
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

    public readonly ref struct ProcessorHold
    {
        private readonly GuestEntryGate? _gate;
        private readonly RankedLock.Scope _mappings;

        internal ProcessorHold(GuestEntryGate gate, RankedLock.Scope mappings)
        {
            _gate = gate;
            _mappings = mappings;
        }

        public void Dispose()
        {
            _mappings.Dispose();
            _gate?.EndHold();
        }
    }

    internal sealed class GuestEntryGate : IDisposable
    {
        private readonly IGuestEntryBackend _backend;
        private readonly ProcessorPool _pool;
        // Every hold end pulses it, and each waiter checks its own condition again.
        private readonly object _holdSync = new();
        private IBackendHost? _host;
        private RankedLock? _runLock;
        private long _tlbGeneration;
        private int _holds;
        private GuestProcessor? _sectionOwner;
        private volatile bool _disposed;

        // A run that calls hooks from inside, as on Unicorn, stays in the guest across them.
        [ThreadStatic]
        private static GuestProcessor? t_inside;

        private readonly bool _callbacksInsideRun;

        public GuestEntryGate(IGuestEntryBackend backend, ProcessorPool pool, bool callbacksInsideRun = false)
        {
            _backend = backend;
            _pool = pool;
            _callbacksInsideRun = callbacksInsideRun;
        }

        public bool RunsSeveralWorkers => _host != null && _host.RunsSeveralWorkers;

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
            if (MayEnter(processor) && processor.TlbGeneration == Volatile.Read(ref _tlbGeneration))
            {
                _host?.EnteringGuest();
                t_inside = processor;
                return true;
            }

            Volatile.Write(ref processor.EntrySequence, processor.EntrySequence + 1);
            if (!MayEnter(processor))
            {
                lock (_holdSync)
                {
                    while (!MayEnter(processor))
                        Monitor.Wait(_holdSync);
                }
            }

            if (releaseRunLock)
                _runLock!.Enter();
            return false;
        }

        // The owner of the exclusive section enters while its section is the only hold. Only the owner's own thread
        // raises and ends its section, so the owner check cannot change under that thread.
        private bool MayEnter(GuestProcessor processor)
        {
            int holds = Volatile.Read(ref _holds);
            return holds == 0 || (holds == 1 && ReferenceEquals(Volatile.Read(ref _sectionOwner), processor)) || _disposed;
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
            if (RankedLock.OrderChecked && _callbacksInsideRun && RunsSeveralWorkers)
                RankedLock.CheckMayEvict(nameof(EvictProcessors));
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

        // The mapping lock keeps out host writes to shared mappings. It is taken after the processors left, because on
        // Unicorn and FEX one of them can need it to leave.
        public ProcessorHold HoldProcessorsOutOfGuest(RankedLock? mappingLock)
        {
            lock (_holdSync)
                Volatile.Write(ref _holds, _holds + 1);

            EvictProcessors();
            return new ProcessorHold(this, mappingLock != null ? mappingLock.EnterScope() : default);
        }

        internal void EndHold()
        {
            lock (_holdSync)
            {
                Volatile.Write(ref _holds, _holds - 1);
                Monitor.PulseAll(_holdSync);
            }
        }

        // The exclusive section: a hold whose owner runs. The owner leaves the guest first, so a hold or a section
        // that waits for it, and the taker that waits for them, do not wait on each other. A hold raised while the
        // section is up evicts the owner as any other processor. False when the gate is disposed.
        public bool TakeSection(GuestProcessor processor)
        {
            LeaveGuest(processor, false);
            bool taken;
            lock (_holdSync)
            {
                while (Volatile.Read(ref _holds) != 0 && !_disposed)
                    Monitor.Wait(_holdSync);

                taken = !_disposed;
                if (taken)
                {
                    Volatile.Write(ref _sectionOwner, processor);
                    Volatile.Write(ref _holds, 1);
                }
            }

            if (taken)
                EvictProcessors();
            EnterGuest(processor, false);
            return taken;
        }

        public void GiveSection(GuestProcessor processor)
        {
            lock (_holdSync)
            {
                if (!ReferenceEquals(_sectionOwner, processor))
                    return;

                Volatile.Write(ref _sectionOwner, null);
                Volatile.Write(ref _holds, _holds - 1);
                Monitor.PulseAll(_holdSync);
            }
        }

        public void Dispose()
        {
            lock (_holdSync)
            {
                _disposed = true;
                Monitor.PulseAll(_holdSync);
            }
        }
    }
}
