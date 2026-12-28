using System;
using System.Collections.Generic;
using System.Threading;
using Brovan.Core.Helpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation
{
    /// <summary>
    /// Counts the state changes that can make a blocked guest thread runnable. The scheduler compares it against
    /// the value it last scanned at, so a slice that produced nothing skips the wakeup scan entirely.
    /// </summary>
    /// <remarks>
    /// The audio engine, the GUI thread and the host socket threads produce, so the counter is atomic. It only
    /// ever counts up: a missed bump costs latency until the fallback sweep, a spurious one costs a single scan.
    /// </remarks>
    public sealed class WakeSignal
    {
        [ThreadStatic]
        private static WakeSignal t_served;

        [ThreadStatic]
        private static long t_bumps;

        private long Counter;
        private long HostCounter;
        private long KickCounter;
        private int Sleeping;
        private readonly ManualResetEventSlim Gate = new(false, 0);

        // Producers that answer each other bump again within microseconds. A guest that slept through its last wait has none.
        private const int SpinsAfterBump = 35;
        private bool BumpEndedLastWait = true;

        // Ends the sweeper's wait for its next tick. Spin count 0, so the wait blocks at once and the tick stays on time while guest
        // processors load the cores.
        private readonly ManualResetEventSlim SweepKick = new(false, 0);
        private volatile HostDeadlineWait? Sleeper;

        internal void BeginRun() => Sleeper = new HostDeadlineWait();

        internal void EndRun()
        {
            Sleeper?.Dispose();
            Sleeper = null;
        }

        internal void KickSweep()
        {
            SweepKick.Set();
            Sleeper?.Interrupt();
        }

        internal void ResetSweep() => SweepKick.Reset();

        internal bool WaitForSweep(int Milliseconds, long Left) => Sleeper!.Wait(SweepKick, Left, Milliseconds);

        public long Current => Volatile.Read(ref Counter);

        // Counts only bumps from threads that did not call BeginServing.
        public long HostCurrent => Volatile.Read(ref HostCounter);

        // Counts the bumps from host threads that an idle worker serves at once.
        internal long HostKicks => Volatile.Read(ref KickCounter);

        internal static long BumpsByThisThread => t_bumps;

        public long Bump() => Bump(KicksSweeper: true);

        // For a host producer that can come thousands of times a second, such as a mouse. While a worker runs, the sweeper's next
        // tick serves it.
        public void BumpForTick() => Bump(KicksSweeper: false);

        private long Bump(bool KicksSweeper)
        {
            long Epoch = Interlocked.Increment(ref Counter);
            t_bumps++;
            if (!ReferenceEquals(t_served, this))
            {
                Interlocked.Increment(ref HostCounter);
                if (KicksSweeper)
                {
                    Interlocked.Increment(ref KickCounter);
                    KickSweep();
                }
            }

            if (Volatile.Read(ref Sleeping) != 0)
            {
                Gate.Set();
                Sleeper?.Interrupt();
            }

            return Epoch;
        }

        public void BeginServing() => t_served = this;

        public void EndServing()
        {
            if (ReferenceEquals(t_served, this))
                t_served = null;
        }

        // One waiter at a time. False when the counter had already moved.
        public bool WaitPast(long Observed, int Milliseconds, long Left = long.MaxValue) => WaitWhileUnchanged(ref Counter, Observed, Milliseconds, Left);

        public bool WaitPastHost(long ObservedHost, int Milliseconds, long Left = long.MaxValue) => WaitWhileUnchanged(ref HostCounter, ObservedHost, Milliseconds, Left);

        private bool WaitWhileUnchanged(ref long Count, long Observed, int Milliseconds, long Left)
        {
            Gate.Reset();
            Interlocked.Exchange(ref Sleeping, 1);
            bool Waits = Volatile.Read(ref Count) == Observed;
            if (Waits)
            {
                SpinWait Spinner = default;
                while (BumpEndedLastWait && !Gate.IsSet && Spinner.Count < SpinsAfterBump)
                    Spinner.SpinOnce(sleep1Threshold: -1);

                BumpEndedLastWait = Gate.IsSet || (Left < Milliseconds * TimeSpan.TicksPerMillisecond && Sleeper is HostDeadlineWait Fine
                    ? Fine.Wait(Gate, Left, Milliseconds) : Gate.Wait(Milliseconds));
            }

            Volatile.Write(ref Sleeping, 0);
            return Waits;
        }
    }

    public sealed class CpuContext
    {
        public ulong RAX, RBX, RCX, RDX, RSI, RDI, RBP, RSP;
        public ulong R8, R9, R10, R11, R12, R13, R14, R15;
        public ulong RIP;
        public ulong RFLAGS;
        public ulong MXCSR = 0x1F80;
        public ulong FPCW = 0x027F;
        public ulong FPSW;
        public ulong FPTAG = 0xFFFF;
        public ulong CS, DS, ES, FS, GS, SS;
        public ulong DR0, DR1, DR2, DR3, DR6, DR7;
        public readonly ulong[] Xmm = new ulong[32];
        public readonly ulong[] YmmHigh = new ulong[32];
        public readonly ulong[] X87 = new ulong[16];
    }

    public enum EmulatedThreadState
    {
        Ready,
        Running,
        Waiting,
        Suspended,
        Terminated,
        Exception
    }

    public partial class EmulatedThread
    {
        public uint ThreadId;
        public string Name;

        public ulong StackAddress;
        public ulong StackSize;
        public ulong StackLimit;

        public ulong StartAddress;
        public ulong Parameter;

        // No wake bump here: the sites that make a thread runnable bump at their choke point.
        public EmulatedThreadState State
        {
            get => _state;
            set
            {
                if (RankedLock.OrderChecked)
                    Owner?.CheckStateWrite(this, value);
                _state = value;
            }
        }
        private EmulatedThreadState _state;

        // Guest ring 0 parked the thread and still owns it.
        internal void NoteParkedInGuest() => _state = EmulatedThreadState.Waiting;

        public int BasePriority = 8;
        public int DynamicBoost;
        public int QueueLevel;
        public ulong AffinityMask = ulong.MaxValue;

        // Under SchedulerLock. One bit for each of the last eight runs between two waits, set when it was a long one. A new
        // thread counts as one that runs long.
        internal long TicksSinceWait;
        internal byte LongRuns = byte.MaxValue;
        public bool DisablePriorityBoost;
        public long LastReadyTick;
        public long LastRunTick = -1;
        public int HostWorker = -1;
        internal BinaryEmulator Owner;
        public bool ParkWaiting;
        public EmulatedThread ParkTarget;
        public bool Unreferenced;

        // Follows the order of BinaryEmulator.ThreadOrder.
        internal long OrderKey;

        internal long WaitArrival;
        internal bool InWakeScanList;

        public int EffectivePriority
        {
            get
            {
                int priority = BasePriority + DynamicBoost;
                if (priority < 0) return 0;
                if (priority > 31) return 31;
                return priority;
            }
        }

        public CpuContext Context;
        public ulong LastRIP;
        public ulong InstructionsExecuted;
        public long RunTicks;
        public int ExitCode;
        public int SuspendCount;
        public bool WaitActive;

        public List<ulong> WaitHandles
        {
            get => _waitHandles;
            set
            {
                _waitHandles = value;
                NewWaitGeneration();
            }
        }
        private List<ulong> _waitHandles;

        // Every new wait set moves it, so the wait-check cache keys on it.
        public long WaitGeneration { get; private set; }

        public void NewWaitGeneration() => WaitGeneration++;

        public bool WaitAll;
        internal int FiledDeadlineIndex = -1;
        internal long WaitDeadline100ns;
        public long WaitDeadline
        {
            get => WaitDeadline100ns < 0 || WaitDeadline100ns == long.MaxValue
                ? WaitDeadline100ns : WaitDeadline100ns / TimeSpan.TicksPerMillisecond;
            set => WaitDeadline100ns = BinaryEmulator.DeadlineFromMilliseconds(value);
        }
        public bool WaitTimedOut;
        public int WaitSatisfiedIndex = -1;
        // Satisfied by a waker while another worker ran the thread. That worker completes it.
        public bool WaitClaimed;
        public bool SwitchingContext;
        public object GuestState { get; set; }

        // The place in GuestThreadTable, 0 without one, and the word that ring 0 changes too.
        internal int Place;
        internal unsafe long* GuestWord;
    }
}