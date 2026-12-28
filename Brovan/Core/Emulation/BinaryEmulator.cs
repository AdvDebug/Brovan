using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Net;
using static Brovan.Core.Helpers.BinaryHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Emulation.Guests;
using Brovan.Core.Emulation.OS.SharedHelpers;
using System.Security.Cryptography;
using static Brovan.Core.Emulation.BinaryEmulator;
using System.Buffers.Binary;

namespace Brovan.Core.Emulation
{
    [Flags]
    public enum LogFlags
    {
        General = 1 << 0,

        Issues = 1 << 1,

        Syscall = 1 << 2,

        CPUID = 1 << 3,

        RDTSC = 1 << 4,

        RDTSCP = 1 << 5,

        Suspicious = 1 << 6,

        Important = 1 << 7,

        All = General | Issues | Syscall | CPUID | RDTSC | RDTSCP | Suspicious | Important,
    }

    public enum GuestConsoleOutputMode
    {
        Suppressed,

        /// <summary>
        /// Allow safe virtual terminal styling and cursor control, and drop every other escape sequence.
        /// </summary>
        LightEscaped,

        Escaped,

        Raw
    }

    public enum X87Precision
    {
        Automatic,

        Reduced,

        Full
    }

    public enum NetworkAccessMode
    {
        None,

        Loopback,

        Full
    }

    public sealed class NetworkAccessPolicy
    {
        private readonly HashSet<IPAddress> AllowedAddresses = new HashSet<IPAddress>();

        public NetworkAccessMode Mode { get; set; }

        /// <summary>
        /// Addresses allowed in addition to the base mode.
        /// </summary>
        public IReadOnlyCollection<IPAddress> Allowed => AllowedAddresses;

        public NetworkAccessPolicy(NetworkAccessMode Mode = NetworkAccessMode.None)
        {
            this.Mode = Mode;
        }

        public static NetworkAccessPolicy Full()
        {
            return new NetworkAccessPolicy(NetworkAccessMode.Full);
        }

        public static NetworkAccessPolicy None()
        {
            return new NetworkAccessPolicy(NetworkAccessMode.None);
        }

        public void AddAllowedAddress(IPAddress Address)
        {
            if (Address == null)
                return;

            AllowedAddresses.Add(NormalizeAddress(Address));
        }

        public bool HasAnyAccess()
        {
            return Mode != NetworkAccessMode.None || AllowedAddresses.Count != 0;
        }

        public bool ReachesBeyondLoopback()
        {
            if (Mode == NetworkAccessMode.Full)
                return true;

            foreach (IPAddress Allowed in AllowedAddresses)
            {
                if (!IPAddress.IsLoopback(Allowed))
                    return true;
            }

            return false;
        }

        public bool IsAddressAllowed(IPAddress Address)
        {
            if (Address == null)
                return false;

            if (Mode == NetworkAccessMode.Full)
                return true;

            IPAddress Normalized = NormalizeAddress(Address);

            if (AllowedAddresses.Contains(Normalized))
                return true;

            return Mode == NetworkAccessMode.Loopback && IPAddress.IsLoopback(Normalized);
        }

        public bool IsEndpointAllowed(EndPoint EndPointValue)
        {
            if (EndPointValue is IPEndPoint IpEndPoint)
                return IsAddressAllowed(IpEndPoint.Address);

            return Mode == NetworkAccessMode.Full;
        }

        public bool IsLocalBindAllowed(EndPoint EndPointValue)
        {
            if (!HasAnyAccess())
                return false;

            if (EndPointValue is IPEndPoint IpEndPoint && (IpEndPoint.Address.Equals(IPAddress.Any) || IpEndPoint.Address.Equals(IPAddress.IPv6Any)))
                return true;

            return IsEndpointAllowed(EndPointValue);
        }

        private static IPAddress NormalizeAddress(IPAddress Address)
        {
            if (Address.IsIPv4MappedToIPv6)
                return Address.MapToIPv4();

            return GuestNetworkInterfaces.WithoutScope(Address);
        }
    }

    public struct BinaryEmulatorSettings
    {
        public bool EmulateNetworking;

        /// <summary>
        /// When null, <see cref="EmulateNetworking"/> is used for compatibility.
        /// </summary>
        public NetworkAccessPolicy NetworkPolicy;

        /// <summary>
        /// Causes unimplemented syscalls to return STATUS_SUCCESS instead of STATUS_NOT_SUPPORTED.
        /// </summary>
        public bool FakeUnimplementedSyscalls;

        public LogFlags Flags;

        /// <summary>
        /// Holds every guest thread suspended until another session member resumes the process.
        /// </summary>
        public bool StartSuspended;

        public bool SplitStack;

        public bool HandleInvalidOperations;

        /// <summary>
        /// Specifies a callback used to decide whether invalid memory operations should stop emulation.
        /// </summary>
        public InvalidOperationHandler InvalidOperationsCallback;

        /// <summary>
        /// When set, the syscall handler does not emit its own event messages.
        /// </summary>
        public SyscallNotificationDelegate SyscallNotificationCallback;

        public MessageHandler OnMessageHandler;

        /// <summary>
        /// Raw command line passed to the emulated process, excluding argv[0].
        /// </summary>
        public string RawProgramArguments;

        public string WorkingDirectory;

        /// <summary>
        /// Parsed arguments passed to the emulated process, excluding argv[0].
        /// </summary>
        public string[] ProgramArguments;

        public GuestConsoleOutputMode ConsoleOutputMode;

        public bool Debug;

        /// <summary>
        /// Tells the binding to add only instruction hooks, such as syscalls, and the hooks for invalid memory,
        /// invalid instructions and interrupts.
        /// </summary>
        public bool NoHooks;

        public EmulationBackendKind BackendKind;

        /// <summary>Keeps every guest access of a FEX guest inside its memory window.</summary>
        public bool Contain;
        public X87Precision X87;
        public bool PipelineCache;
        public bool BackgroundCompile;

        /// <summary>Runs guest threads on several host threads at once. Hypervisor backends only.</summary>
        public bool Smp;

        /// <summary>Host threads that run guest code at once. Zero picks a count from the host.</summary>
        public int SmpWorkers;

        /// <summary>Lets a hypervisor backend serve some system calls inside the guest.</summary>
        public bool GuestKernel;

#pragma warning disable
        public BinaryEmulatorSettings()
        {
            SplitStack = true;
            Flags = LogFlags.General;
            HandleInvalidOperations = true;
            OnMessageHandler = null;
            InvalidOperationsCallback = null;
            SyscallNotificationCallback = null;
            RawProgramArguments = null;
            ProgramArguments = Array.Empty<string>();
            ConsoleOutputMode = GuestConsoleOutputMode.LightEscaped;
            EmulateNetworking = false;
            NetworkPolicy = null;
            Debug = false;
            BackendKind = EmulationBackendKind.Unicorn;
            Contain = true;
            Smp = true;
            GuestKernel = true;
#pragma warning restore
        }

        public NetworkAccessPolicy GetNetworkPolicy()
        {
            if (NetworkPolicy != null)
                return NetworkPolicy;

            return EmulateNetworking ? NetworkAccessPolicy.Full() : NetworkAccessPolicy.None();
        }
    }

    public partial class BinaryEmulator : IDisposable, IGuestMemory, IBackendHost
    {
        internal BinaryFile _binary;

        internal IEmulationBackend _emulator;

        private static readonly bool GuestKernelStats = Environment.GetEnvironmentVariable("BROVAN_GUEST_KERNEL_STATS") == "1";

        internal IGuestKernel GuestKernel => Settings.GuestKernel && !_settingsObserveDispatch && Guest.PassesArgumentsToGuestKernel(this) ? _emulator?.GuestKernel : null;

        // Dispatch is observed when host code sees each syscall or gets emulator messages. Such a run keeps the whole pass
        // under KernelLock.
        private readonly bool _settingsObserveDispatch;
        private volatile bool _dispatchObserved;
        private readonly object DispatchObservationLock = new();

        private static bool ObservesDispatch(in BinaryEmulatorSettings Settings) =>
            Settings.SyscallNotificationCallback != null
            || (Settings.Flags & (LogFlags.General | LogFlags.Syscall)) != 0
            || (Settings.OnMessageHandler != null && Settings.Flags != 0);

        internal void RefreshDispatchObservation()
        {
            lock (DispatchObservationLock)
            {
                bool Observed = _settingsObserveDispatch || Syscalls?.TraceEnabled == true || Syscalls?.HasRules == true;
                _dispatchObserved = Observed;
                if (_emulator?.GuestKernel is IGuestKernel Kernel)
                    Kernel.Enabled = !Observed;
            }
        }

        private void ReportGuestKernelStats()
        {
            if (!GuestKernelStats || _emulator?.GuestKernel is not IGuestKernel Kernel)
                return;

            foreach (GuestKernelCallStats Call in Kernel.Stats)
                Utils.LogError($"[GuestKernel] {Call.Name} served={Call.Served} aborted={Call.Aborted} declined={Call.Declined}");
            if (Kernel.ThreadSwitch is GuestThreadSwitch Threads)
            {
                GuestSwitchStats Switch = Threads.Stats;
                Utils.LogError($"[GuestKernel] thread switches parks={Switch.Parks} timed={Switch.TimedParks} switched={Switch.Switches} nobody={Switch.Nobody} forHost={Switch.ForHost} "
                    + $"wakes={Switch.Wakes} wakesLeft={Switch.WakesLeft}");
            }

            if (Guest.DescribeGuestKernel() is string Described)
                Utils.LogError($"[GuestKernel] {Described}");

            Utils.FlushLog();
        }

        internal readonly AddressSpace AddressSpace = new();
        internal RegionList<MemoryRegion> _memory => AddressSpace.Regions;
        // Sorted and coalesced. Change it only through AddFreedRegion and ConsumeFreedMemoryRange.
        internal RegionList<FreedRange> _freedmemory => AddressSpace.Freed;
        private readonly Queue<int>[] MlfqReadyQueues = new Queue<int>[32];
        private readonly HashSet<int> MlfqQueuedThreads = new();

        // The members of MlfqQueuedThreads whose next run is expected to take LongRunTicks or more. An average would not do.
        // Workers that wait for each other's locks make a few runs very long, and more workers would make them longer.
        private readonly HashSet<int> LongQueuedThreads = new();
        private static readonly long LongRunTicks = System.Diagnostics.Stopwatch.Frequency / 2_000;
        private const int LongRunsNeeded = 6;
        private const int WaitBoost = 2;
        private readonly uint[] MlfqQuanta = new uint[32];
        private readonly int[] MlfqLevelSkips = new int[32];
        private int MlfqLevels;
        internal readonly WakeSignal WakeSignal = CreateWakeSignal();
        internal readonly HostGamepads Gamepads;
        internal readonly FrameStats Frames = new();
        private long LastScannedWakeEpoch = -1;

        // HostEventQueue is process wide already, and it has to reach the signal from the GUI thread.
        private static WakeSignal CreateWakeSignal()
        {
            WakeSignal Signal = new WakeSignal();
            OS.SharedHelpers.HostEventQueue.WakeSignal = Signal;
            return Signal;
        }

        private long MlfqSchedulerTick;
        private long EarliestWaitDeadline = long.MaxValue;

        private void PublishWaitDeadline(long Deadline)
        {
            long Now = ElapsedPerformanceCounts;
            bool Earlier = Deadline < EarliestWaitDeadline || (EarliestWaitDeadline <= Now && Deadline > Now);
            EarliestWaitDeadline = Deadline;
            if (Earlier && SmpEnabled && IdleWorkers != 0 && Deadline - Now < SweepIntervalMs * TimeSpan.TicksPerMillisecond)
                WakeSignal.KickSweep();
        }

        private long NextDeadline
        {
            get
            {
                long Timer = Volatile.Read(ref EarliestWindowsTimerDue);
                return Timer >= 0 ? Math.Min(EarliestWaitDeadline, Timer) : EarliestWaitDeadline;
            }
        }

        private long LastFullWakeupScanTick;
        private uint SlicesSinceFullWakeupScan;

        private List<EmulatedThread> WakeScanList = new();
        private List<EmulatedThread> WakeScanMerged = new();
        private List<EmulatedThread> WakeScanWoken = new();
        private List<EmulatedThread> WakeScanRound = new();
        private bool WakeScanIterating;
        private bool PostedInWakeScan;

        // A message for a thread that the running scan already visited needs another scan.
        internal void NoteScanPost() => PostedInWakeScan |= WakeScanIterating;
        private int IndexedThreadOrderCount;
        private long NextThreadOrderKey;
        private long LastWaitArrival;

        // Under SchedulerLock.
        internal long NextWaitArrival() => ++LastWaitArrival;
        private bool ThreadOrderHasDead;
        private const int MaxWakeScanRounds = 8;
        private static readonly Comparer<EmulatedThread> _orderKeyComparer = Comparer<EmulatedThread>.Create((A, B) => A.OrderKey.CompareTo(B.OrderKey));

        private static readonly MemoryRegionBaseComparer _memoryRegionBaseComparer = new();

        private sealed class MemoryRegionBaseComparer : IComparer<MemoryRegion>
        {
            public int Compare(MemoryRegion x, MemoryRegion y)
            {
                if (x.BaseAddress < y.BaseAddress) return -1;
                if (x.BaseAddress > y.BaseAddress) return 1;
                return 0;
            }
        }

        private const int GprBatchCount = 18;
        private const int GprBatchCount32 = 10;
        private int[] _gprBatchRegs;
        internal BinaryEmulatorSettings Settings;
        private InstructionHookCallback Syscall;
        private InstructionHookCallback Privileged;
        private InterruptHookCallback Interrupt;
        private InstructionBoolHookCallback CPUID;
        private InstructionBoolHookCallback RDTSC;
        private InstructionBoolHookCallback RDTSCP;
        private MemoryHookCallback InvalidMemory;
        private InstructionHookCallback InvalidInstruction;
        public delegate void MessageHandler(string Message, LogFlags Flags);
        public delegate bool InvalidOperationHandler(BackendMemoryAccessType Type, ulong Address, uint Size, ulong value);
        public delegate void SyscallNotificationDelegate(ulong Address, ulong Syscall, string Name, ulong ReturnValue);
        public SyscallManager Syscalls;
        internal IGuestEnvironment Guest { get; }
        private bool Disposed = false;
        public bool IsDisposed { get { return Disposed; } }

        public bool Debug { get; set; }

        public string RawProgramArguments { get; }
        public string WorkingDirectory { get; }
        public string[] ProgramArguments { get; }

        /// <summary>
        /// Path of the emulated image as the guest sees it, which is not the host path when the host is not Windows.
        /// </summary>
        public string GuestImagePath { get; }

        public int IPRegister { get; private set; }
        public Arch BackendArch { get; private set; }
        public Mode BackendMode { get; private set; }
        public bool IsX86Guest => BackendArch == Arch.X86 && BackendMode == Mode.MODE_32;
        public bool IsArmGuest => BackendArch == Arch.ARM;
        public bool IsX64Guest => BackendArch == Arch.X86 && BackendMode == Mode.MODE_64;
        public bool IsArchX86Guest => BackendArch == Arch.X86;
        public readonly ulong BaseAddress = 0x10000000UL;

        public ulong MaxAddress
        {
            get
            {
                ulong Limit = IsArchX86Guest && _binary.FileFormat == BinaryFormat.PE
                    ? (IsX86Guest
                        ? (_binary.PE.Characteristics.HasFlag(System.Reflection.PortableExecutable.Characteristics.LargeAddressAware) ? 0xBFFF0000UL : 0x7FFF0000UL)
                        : 0x7FFFFFFEFFFFUL)
                    : 0x7FFFFFFFFUL;

                ulong Mappable = _emulator != null ? _emulator.MaxMappableAddress : ulong.MaxValue;
                return Limit < Mappable ? Limit : Mappable;
            }
        }

        // MaxAddress is inclusive on x64 and exclusive on x86.
        public ulong UserAddressEnd => AlignUp(MaxAddress, PageSize);

        // Held by every host thread that touches guest object or OS layer state. On Split only the work that needs it
        // takes it (EnterKernelLockScope).
        internal readonly RankedLock KernelLock = new("KernelLock", RankedLock.BigRank, CountsCalls: true);

        // Held by every change of a hypervisor backend's mappings. Skipped while one processor runs.
        internal RankedLock MappingLock { get; private set; }

        // Held by every write of scheduler state, ranked after KernelLock. Skipped while one processor runs.
        internal RankedLock SchedulerLock { get; private set; }

        private static readonly bool BigLockForced = Environment.GetEnvironmentVariable("BROVAN_BIG_LOCK") == "1";

        internal bool SmpEnabled { get; private set; }

        internal enum LockRegime
        {
            SingleProcessor,
            WholePass,
            Split,
        }

        private readonly bool _splitCapable;

        internal LockRegime Regime =>
            !SmpEnabled ? LockRegime.SingleProcessor
            : _splitCapable && !_dispatchObserved ? LockRegime.Split
            : LockRegime.WholePass;

        private volatile bool SchedulerExiting;
        private int IdleWorkers;

        // Idle workers that were pulsed and have not left their wait. One of them takes every kick made until then.
        private int ComingWorkers;

        private int ParkWaiters;
        private int DispatchedThreads;
        private int DeferredWaitChecks;
        private int SmpWorkerCount;

        // A hook that runs inside its processor's run takes its concurrent path only while this is true.
        internal bool RunsSeveralWorkers => SmpEnabled && SmpWorkerCount > 1;

        // A backend without residency runs one worker while a debugger hook exists, read at each scheduler start. The
        // debugger adds hooks at its prompt, with the scheduler stopped, or from a hook of its own.
        private readonly HashSet<IntPtr> _debuggerHooks = new();
        private volatile int _debuggerHookCount;

        public IntPtr AddDebuggerCodeHook(ulong Begin, ulong End, CodeHookCallback Callback)
            => NoteDebuggerHook(_emulator.AddCodeHook(Begin, End, Callback));

        public IntPtr AddDebuggerMemoryHook(ulong Begin, ulong End, BackendHookType Type, MemoryHookCallback Callback)
            => NoteDebuggerHook(_emulator.AddMemoryHook(Begin, End, Type, Callback));

        public bool RemoveDebuggerHook(IntPtr Hook)
        {
            bool Removed = _emulator.RemoveHook(Hook);
            lock (_debuggerHooks)
            {
                if (_debuggerHooks.Remove(Hook))
                    _debuggerHookCount = _debuggerHooks.Count;
            }
            return Removed;
        }

        private IntPtr NoteDebuggerHook(IntPtr Hook)
        {
            if (Hook == IntPtr.Zero)
                return Hook;

            lock (_debuggerHooks)
            {
                _debuggerHooks.Add(Hook);
                _debuggerHookCount = _debuggerHooks.Count;
            }
            return Hook;
        }

        private ulong _instructions;

        // Counted by the instruction hook, per worker while several run.
        public ulong Instruction
        {
            get
            {
                ulong Sum = Volatile.Read(ref _instructions);
                foreach (SchedulerWorker Worker in Volatile.Read(ref _runWorkers))
                    Sum += Volatile.Read(ref Worker.Instructions);
                return Sum;
            }
            set
            {
                _instructions = value;
                foreach (SchedulerWorker Worker in Volatile.Read(ref _runWorkers))
                    Worker.Instructions = 0;
            }
        }

        internal void CountInstruction()
        {
            if (RunsSeveralWorkers && OwnWorker is SchedulerWorker Own)
                Own.Instructions++;
            else
                _instructions++;
        }

        private ulong _schedulerTotal;
        private uint _schedulerSlices;
        private ulong _schedulerPendingInstructions;

        private const int IdleWaitBackstopMs = 1000;

        // Work that nobody announces and no client of HostWorkDelayMs names can come this late.
        private const int IdleSleepLimitMs = 50;
        private const int DeferredFreeBackstopMs = 50;
        internal const int SweepIntervalMs = 1;
        internal const int SchedulerThreadStackSize = 4 * 1024 * 1024;

        private bool IdleWaitSkipped;

        private long ParkedEpoch;
        private int ParkedSleepMs = SweepIntervalMs;
        internal readonly IdleGapCheck IdleGaps;

        // The host kicks that a worker serves in a pass it still has to begin.
        private long HostKicksTaken;

        private static readonly bool KeepsIdleTick = Environment.GetEnvironmentVariable("BROVAN_NO_IDLE_SLEEP") == "1";

        private int IdleLimitMs => IdleGaps != null ? IdleGapCheck.SleepLimitMs : KeepsIdleTick ? HostWorkDelay.Tick : IdleSleepLimitMs;

        private int SleepUntilDue(int Milliseconds, long PassEpoch)
        {
            IdleGaps?.BeginSleep(this, PassEpoch);

            // A wait that another worker started since Milliseconds was chosen can end sooner.
            int Delay = Math.Min(Guest.HostWorkDelayMs(this), DelayMilliseconds(EarliestWaitDeadline - ElapsedPerformanceCounts));
            return Math.Clamp(Delay, SweepIntervalMs, Milliseconds);
        }

        // An idle worker sleeps until a producer or the sweeper pulses it. The timeout is only a backstop
        // against a lost pulse.
        private void IdleWait(int Milliseconds, long PassEpoch, long PassHostEpoch)
        {
            if (!SmpEnabled)
            {
                // A bump from the pass itself ends one wait, never two in a row. A host bump always ends it.
                Milliseconds = SleepUntilDue(Milliseconds, PassEpoch);
                long Left = NextDeadline - ElapsedPerformanceCounts;
                IdleWaitSkipped = IdleWaitSkipped
                    ? !WakeSignal.WaitPastHost(PassHostEpoch, Milliseconds, Left)
                    : !WakeSignal.WaitPast(PassEpoch, Milliseconds, Left);
                return;
            }

            EnterQuiescentSpan();
            if (_emulator.HasDeferredFrees)
                _emulator.CompleteDeferredFrees(false);

            using (SchedulerLock.EnterScope())
            {
                // A kick that came during the pass found nobody idle, so this worker makes one more pass for it.
                if (WakeSignal.HostKicks != HostKicksTaken && ComingWorkers == 0)
                {
                    HostKicksTaken = WakeSignal.HostKicks;
                }
                else if (!SchedulerExiting)
                {
                    IdleWorkers++;
                    PublishIdle();
                    Interlocked.MemoryBarrier();

                    // Ring 0 leaves a thread for an awake worker, and this one was the last to look awake.
                    if (GuestThreads is { HasReady: true })
                    {
                        IdleWorkers--;
                        PublishIdle();
                        LeaveQuiescentSpan();
                        return;
                    }

                    if (IdleWorkers == SmpWorkerCount)
                    {
                        ParkedEpoch = PassEpoch;

                        // Read here, because the pass of another worker can bring a due time nearer without a bump.
                        ParkedSleepMs = SleepUntilDue(Milliseconds, PassEpoch);
                        WakeSignal.KickSweep();
                    }

                    SchedulerLock.WaitLeavingOthers(_rankedLocks, IdleWaitBackstopMs);
                    IdleWorkers--;
                    ComingWorkers = Math.Clamp(ComingWorkers - 1, 0, IdleWorkers);
                    PublishIdle();
                    HostKicksTaken = WakeSignal.HostKicks;
                }
            }
            LeaveQuiescentSpan();
        }

        // Published before the workers start and replaced after the join.
        private SchedulerWorker[] _runWorkers = Array.Empty<SchedulerWorker>();
        private int _deferredFreeWaiters;
        private int _deferredFreeWaitDue;
        private readonly ManualResetEventSlim _deferredFreesPassed = new(false, 0);

        private void EnterQuiescentSpan()
        {
            if (!_passWithoutBig || OwnWorker is not SchedulerWorker Own || (Own.Quiescence & 1) == 0)
                return;

            Volatile.Write(ref Own.Quiescence, Own.Quiescence + 1);
            if (Volatile.Read(ref _deferredFreeWaiters) != 0)
                _deferredFreesPassed.Set();
        }

        private void LeaveQuiescentSpan()
        {
            if (_passWithoutBig && OwnWorker is SchedulerWorker Own && (Own.Quiescence & 1) == 0)
                Volatile.Write(ref Own.Quiescence, Own.Quiescence + 1);
        }

        // A worker entering a quiescent span, or a backend run ending, stores its sequence and reads the waiter count with
        // no fence, so the waiter registers, fences every processor and only then checks. What waits for the caller's own
        // run cannot pass inside it, so there the wait stays due for the pass start.
        private void WaitForDeferredFrees(SchedulerWorker Self)
        {
            if (_emulator.IsInsideRun)
                return;

            Self.DeferredFreeWaitDue = false;
            Volatile.Write(ref _deferredFreeWaitDue, 0);
            // On WholePass a run the wait covers can need KernelLock to end.
            RankedLock.LeftLocks Left = RankedLock.TryLeaveAll(_rankedLocks);
            RankedLock.AssertNoneHeld(nameof(WaitForDeferredFrees));
            EnterQuiescentSpan();
            Interlocked.Increment(ref _deferredFreeWaiters);
            try
            {
                while (!SchedulerExiting)
                {
                    _deferredFreesPassed.Reset();
                    Interlocked.MemoryBarrierProcessWide();
                    if (!_emulator.CompleteDeferredFrees(false))
                        return;

                    _deferredFreesPassed.Wait(DeferredFreeBackstopMs);
                }
            }
            finally
            {
                Interlocked.Decrement(ref _deferredFreeWaiters);
                LeaveQuiescentSpan();
                Left.Restore();
            }
        }

        private bool DeferredFreeWaitDue(SchedulerWorker Self) => Self.DeferredFreeWaitDue || Volatile.Read(ref _deferredFreeWaitDue) != 0;

        bool IFreeQuiescence.DefersHostFrees => _passWithoutBig;

        bool IBackendHost.MayReadPagesWithoutLock => _passWithoutBig && OwnWorker is SchedulerWorker Own && (Own.Quiescence & 1) != 0;

        QuiescenceSnapshot IFreeQuiescence.TakeQuiescence()
        {
            SchedulerWorker[] Workers = Volatile.Read(ref _runWorkers);
            SchedulerWorker Own = OwnWorker;
            long[] Seen = new long[Workers.Length];
            if (Workers.Length > (Own != null ? 1 : 0))
            {
                Interlocked.MemoryBarrierProcessWide();
                for (int i = 0; i < Workers.Length; i++)
                    Seen[i] = ReferenceEquals(Workers[i], Own) ? 0 : Volatile.Read(ref Workers[i].Quiescence);
            }

            return new QuiescenceSnapshot(Workers, Seen);
        }

        bool IFreeQuiescence.HasPassed(QuiescenceSnapshot Snapshot)
        {
            SchedulerWorker[] Workers = (SchedulerWorker[])Snapshot.Source;
            // The workers of an earlier run are joined.
            if (!ReferenceEquals(Workers, Volatile.Read(ref _runWorkers)))
                return true;

            for (int i = 0; i < Workers.Length; i++)
            {
                if (!SequenceSnapshot.Passed(Snapshot.Seen[i], Volatile.Read(ref Workers[i].Quiescence)))
                    return false;
            }

            return true;
        }

        void IFreeQuiescence.RequestQuiescentWait()
        {
            if (OwnWorker is SchedulerWorker Own)
                Own.DeferredFreeWaitDue = true;
            else
                Volatile.Write(ref _deferredFreeWaitDue, 1);
        }

        void IBackendHost.EnteringGuest() => EnterQuiescentSpan();

        void IBackendHost.LeftGuest() => LeaveQuiescentSpan();

        bool IBackendHost.RunsSeveralWorkers => RunsSeveralWorkers;

        void IBackendHost.DeferredFreesMayHavePassed()
        {
            if (Volatile.Read(ref _deferredFreeWaiters) != 0)
                _deferredFreesPassed.Set();
        }

        // Set while the workers run on Split, where the pass and the slice run without KernelLock.
        private bool _passWithoutBig;

        // Set while no scheduler worker runs. No lock stops a worker on Split, so dispose waits for this.
        private readonly ManualResetEventSlim _workersStopped = new(true);

        internal RankedLock.Scope EnterKernelLockScope() =>
            _passWithoutBig && !KernelLock.IsHeld ? KernelLock.EnterScope() : default;

        internal bool KernelLockCovered => !_passWithoutBig || KernelLock.IsHeld;

        // Only the thread's own park sets a kind that needs no KernelLock, so an earlier answer stays valid.
        private bool WaitNeedsKernelLock(EmulatedThread Thread) => Thread.WaitActive && Guest.WaitNeedsKernelLock(this, Thread);

        internal void AssertWaitLockHeld(EmulatedThread Thread, string Where)
        {
            if (!RankedLock.OrderChecked)
                return;
            if (Guest.WaitNeedsKernelLock(this, Thread))
                AssertKernelLockHeld(Where);
            else
                SchedulerLock.AssertHeld(Where);
        }

        // A guest kernel finish runs in a backend exit and writes guest memory, so it runs under KernelLock.
        internal bool RegisterGuestKernelSyscall(IGuestKernel Kernel, uint Number, string Name, Action<GuestKernelCallBuilder> Emit, GuestKernelFinish Finish) =>
            Kernel.RegisterSyscall(Number, Name, Emit, Saved =>
            {
                using RankedLock.Scope KernelScope = EnterKernelLockScope();
                Finish(Saved);
            });

        // A dispatched thread is invisible to every scan, so a worker leaving its slice by any route, an
        // escaping exception included, has to give it back.
        private void ReleaseDispatch(SchedulerWorker Worker)
        {
            EmulatedThread Dispatched = Worker.DispatchedThread;
            if (Dispatched == null)
                return;

            Worker.DispatchedThread = null;
            if (Dispatched.HostWorker == Worker.Index)
                ReleaseOwnership(Dispatched);
            else
                DispatchedThreads--;
        }

        private void ReleaseOwnership(EmulatedThread Thread)
        {
            Thread.HostWorker = -1;
            DispatchedThreads--;
            if (ParkWaiters != 0)
                SchedulerLock.PulseAll();
        }

        internal readonly struct ThreadClaim : IDisposable
        {
            private readonly BinaryEmulator _owner;
            private readonly EmulatedThread _thread;
            internal readonly bool Parked;

            internal ThreadClaim(bool Parked)
            {
                _owner = null;
                _thread = null;
                this.Parked = Parked;
            }

            internal ThreadClaim(BinaryEmulator Owner, EmulatedThread Thread)
            {
                _owner = Owner;
                _thread = Thread;
                Parked = true;
            }

            // The scope ends on the host thread that took the claim.
            public void Dispose() => _owner?.ReleaseHeldThread(_thread);
        }

        private SchedulerWorker OwnWorker
        {
            get
            {
                SchedulerWorker Bound = t_worker;
                return Bound != null && ReferenceEquals(Bound.Owner, this) ? Bound : null;
            }
        }

        internal bool OwnsThread(EmulatedThread Thread) => OwnWorker is SchedulerWorker Own && Thread.HostWorker == Own.Index;

        internal bool OnOwnWorker => OwnWorker != null;

        // A claim owns a thread no worker runs, as a dispatch does: no worker dispatches it and a waker leaves its wait
        // to the release. Only a worker claims, and it holds one claim at a time.
        private bool TryClaimThread(EmulatedThread Thread, out ThreadClaim Claim)
        {
            SchedulerLock.AssertHeld(nameof(TryClaimThread));
            Claim = default;
            SchedulerWorker Self = OwnWorker;
            GuestThreads?.TakeBack(Thread);
            if (Self == null || Thread.HostWorker != -1)
                return false;
            if (Self.HeldThread != null)
            {
                Utils.LogError($"[Scheduler] Worker {Self.Index} already holds thread {Self.HeldThread.ThreadId} and cannot claim thread {Thread.ThreadId}.");
                return false;
            }

            Thread.HostWorker = Self.Index;
            Self.HeldThread = Thread;
            DispatchedThreads++;
            Claim = new ThreadClaim(this, Thread);
            return true;
        }

        // The release checks an active wait, which can reach guest code, so it takes KernelLock first when the wait needs it.
        private void ReleaseHeldThread(EmulatedThread Thread)
        {
            using RankedLock.Scope KernelScope = WaitNeedsKernelLock(Thread) ? EnterKernelLockScope() : default;
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            SchedulerWorker Self = OwnWorker;
            if (Self == null || !ReferenceEquals(Self.HeldThread, Thread))
                return;

            Self.HeldThread = null;
            ReleaseOwnership(Thread);
            if (Thread.State != EmulatedThreadState.Terminated && MlfqLevels > 0)
                CheckOwnWaitAndEnqueue(Thread, MlfqReadyQueues, MlfqQueuedThreads, MlfqLevels, MlfqSchedulerTick);
        }

        // Scans skip an owned thread, so a wait a waker claimed meanwhile completes when the owner lets it go.
        private void CheckOwnWaitAndEnqueue(EmulatedThread Thread, Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, long SchedulerTick)
        {
            if (SmpEnabled && Thread.State == EmulatedThreadState.Waiting && Thread.WaitActive)
            {
                long EarliestDeadline = EarliestWaitDeadline;
                UpdateMlfqThreadWakeup(Thread, ReadyQueues, InQueue, Levels, SchedulerTick, ElapsedPerformanceCounts, WakeSignal.Current, ref EarliestDeadline);
                PublishWaitDeadline(EarliestDeadline);
            }

            if (Thread.State == EmulatedThreadState.Ready || Thread.State == EmulatedThreadState.Exception)
                EnqueueMlfqThread(Thread, ReadyQueues, InQueue, Levels, SchedulerTick);

            if (Thread.State == EmulatedThreadState.Waiting && Thread.WaitActive
                && Thread.WaitDeadline100ns != -1 && Thread.WaitDeadline100ns < EarliestWaitDeadline)
                PublishWaitDeadline(Thread.WaitDeadline100ns);
        }

        // A worker that comes for a long thread in the host's queue is not one for ring 0.
        private void PublishIdle() => GuestThreads?.Switch.NoteIdle(IdleWorkers, Math.Max(0, ComingWorkers - LongQueuedThreads.Count), SmpWorkerCount);

        private void WakeIdleWorker()
        {
            ComingWorkers = Math.Min(ComingWorkers + 1, IdleWorkers);
            PublishIdle();
            if (ParkWaiters != 0)
                SchedulerLock.PulseAll();
            else
                SchedulerLock.Pulse();
        }

        private bool IdlePassDue()
        {
            SchedulerLock.AssertHeld(nameof(IdlePassDue));
            long Now = EmulatedTickCount64;
            if (MlfqQueuedThreads.Count != 0 || GuestThreads is { HasReady: true } || WakeSignal.Current != LastScannedWakeEpoch || ElapsedPerformanceCounts >= EarliestWaitDeadline
                || _emulator.HasDeferredFrees)
                return true;

            // A pass sees the change behind a Tick only in its scan.
            int HostDelay = Guest.HostWorkDelayMs(this);
            return HostDelay == HostWorkDelay.Due || Now - LastFullWakeupScanTick >= (HostDelay <= HostWorkDelay.Tick ? HostWorkDelay.Tick : IdleLimitMs);
        }

        private void RunSweeper()
        {
            try
            {
                SweepLoop();
            }
            catch (Exception Failure)
            {
                EndGuestAfter(Failure, "The sweeper");
                SignalSchedulerExit();
            }
        }

        private void EndGuestAfter(Exception Failure, string HostThread)
        {
            Utils.LogError($"[Scheduler] {HostThread} stopped on an unhandled {Failure.GetType().Name}: {Failure.Message}");
            MarkGuestEnded();
        }

        // Timed wakes have no producer, so a thread has to look for them.
        private void SweepLoop()
        {
            bool Pulse = true;
            bool WasAllParked = true;
            while (!SchedulerExiting)
            {
                bool AllParked;
                long Observed;
                int SleepMs;
                long Deadline;
                bool WokeForDeadline;
                using (SchedulerLock.EnterScope())
                {
                    WakeSignal.ResetSweep();
                    GuestThreads?.CollectDeadlines();
                    bool Kicked = WakeSignal.HostKicks != HostKicksTaken && ComingWorkers == 0;
                    bool Woken = IdleWorkers != 0 && (Kicked || (Pulse && (WasAllParked || KeepsIdleTick || IdlePassDue())));
                    if (Woken)
                    {
                        WakeIdleWorker();
                        ParkedEpoch = WakeSignal.Current;
                    }

                    WokeForDeadline = Woken || ComingWorkers != 0;
                    AllParked = ComingWorkers == 0 && IdleWorkers == SmpWorkerCount;
                    Observed = ParkedEpoch;
                    SleepMs = ParkedSleepMs;
                    Deadline = IdleWorkers == 0 ? long.MaxValue : NextDeadline;
                }

                WasAllParked = AllParked;
                if (AllParked)
                {
                    WakeSignal.WaitPast(Observed, SleepMs, Deadline - ElapsedPerformanceCounts);
                    Pulse = true;
                }
                else
                {
                    // NT moves the shared clock page at each clock interrupt, also while a thread computes.
                    Guest.RefreshGuestClock(this);
                    long Left = Deadline - ElapsedPerformanceCounts;
                    Pulse = Left <= 0 && !WokeForDeadline || !WakeSignal.WaitForSweep(SweepIntervalMs, Left > 0 ? Left : long.MaxValue);
                }
            }
        }

        private void SignalSchedulerExit()
        {
            SchedulerExiting = true;
            WakeSignal.Bump();
            _emulator.StopAllProcessors();
            using (SchedulerLock.EnterScope())
                SchedulerLock.PulseAll();
        }

        private static Thread StartSchedulerThread(string Name, ThreadStart Body)
        {
            Thread Started = new Thread(Body, SchedulerThreadStackSize)
            {
                IsBackground = true,
                Name = Name
            };
            Started.Start();
            return Started;
        }

        private int ResolveSmpWorkerCount()
        {
            int Requested = Settings.SmpWorkers > 0 ? Settings.SmpWorkers : BackendFactory.AllButOneProcessor();

            // With residency one processor stays free, so a thread past the limit can always evict a parked one.
            int Limit = _emulator.SupportsThreadResidency ? _emulator.ProcessorLimit - 1 : _emulator.ProcessorLimit;
            // Without residency the hooks run inside their processor's run, and some read Core state that the workers
            // change.
            if (!_emulator.SupportsThreadResidency && (_debuggerHookCount != 0 || !Guest.InRunCallbacksAllowWorkers(this)))
                Limit = 1;
            return Math.Max(1, Math.Min(Requested, Limit));
        }

        // NT answers a context request on a running thread only once it reaches a safe point. A claim that is not
        // Parked means the thread never reached one, so the saved context is not the one it runs on.
        internal ThreadClaim WaitUntilParked(EmulatedThread Thread)
        {
            if (!SmpEnabled || Thread == null || ReferenceEquals(Thread, CurrentThread))
                return new ThreadClaim(true);

            // The last check and the claim are one section, so no worker dispatches the thread between them.
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            GuestThreads?.TakeBack(Thread);
            if (Thread.HostWorker != -1 && !WaitForPark(Thread))
                return new ThreadClaim(false);

            return TryClaimThread(Thread, out ThreadClaim Claim) ? Claim : new ThreadClaim(false);
        }

        // Without residency a stop names the worker that dispatched the thread. A claimed thread runs no slice, so it gets
        // no stop. The lookup and the stop are in one hold, so the worker cannot move on to another thread between them.
        internal void StopThreadRun(EmulatedThread Thread)
        {
            if (!SmpEnabled || _emulator.SupportsThreadResidency)
            {
                if (GuestThreads?.TryStop(Thread) != true)
                    _emulator.StopThread(Thread.ThreadId);
                return;
            }

            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            SchedulerWorker[] Workers = Volatile.Read(ref _runWorkers);
            int Worker = Thread.HostWorker;
            if ((uint)Worker < (uint)Workers.Length && ReferenceEquals(Workers[Worker].DispatchedThread, Thread))
                _emulator.StopWorkerProcessor(Worker);
        }

        // Lets go of KernelLock while it waits, so the target's worker can hand it back.
        private bool WaitForPark(EmulatedThread Thread)
        {
            SchedulerLock.AssertHeld(nameof(WaitForPark));

            EmulatedThread Self = CurrentThread;
            if (Self != null)
            {
                Self.ParkTarget = Thread;
                Self.ParkWaiting = true;
            }
            ParkWaiters++;
            try
            {
                long Deadline = System.Diagnostics.Stopwatch.GetTimestamp() + System.Diagnostics.Stopwatch.Frequency / 4;
                while (Thread.HostWorker != -1 && !SchedulerExiting)
                {
                    // Two threads inspecting each other are both inside a handler, so neither parks.
                    if (Self != null && Thread.ParkWaiting && ReferenceEquals(Thread.ParkTarget, Self))
                        return false;
                    if (System.Diagnostics.Stopwatch.GetTimestamp() >= Deadline)
                        return false;

                    // A slice clears a stop that came after its dispatch and before it started, so the stop goes again.
                    StopThreadRun(Thread);
                    EnterQuiescentSpan();
                    SchedulerLock.WaitLeavingOthers(_rankedLocks, 1);
                    LeaveQuiescentSpan();
                    GuestThreads?.TakeBack(Thread);
                }

                return Thread.HostWorker == -1;
            }
            finally
            {
                ParkWaiters--;
                if (Self != null)
                {
                    Self.ParkWaiting = false;
                    Self.ParkTarget = null;
                }
            }
        }

        // The thread stays dispatched with the lock out, so WaitUntilParked waits for it as for a thread in the guest.
        internal RankedLock.LeftLocks TryLeaveKernelLock()
        {
            if (!_passWithoutBig || !KernelLock.IsHeld)
                return default;

            RankedLock.LeftLocks Left = RankedLock.TryLeaveAll(_rankedLocks);
            if (Left.Any)
                EnterQuiescentSpan();
            return Left;
        }

        internal void ReturnKernelLock(RankedLock.LeftLocks Left)
        {
            if (Left.Any)
                LeaveQuiescentSpan();
            Left.Restore();
        }

        // The console thread's view of the guest follows the thread it last ran once the workers are gone.
        private void ReselectCurrentThread()
        {
            SchedulerWorker Main = _mainWorker;
            if (Main.CurrentThreadId == -1 && Main.LastThreadId != -1)
                Main.CurrentThreadId = Main.LastThreadId;

            EmulatedThread Current = CurrentThread;
            if (Current == null || Current.Context == null)
                return;

            // Without residency the thread's registers are in its saved context, not on processor 0.
            if (!_emulator.SupportsThreadResidency)
            {
                _emulator.SelectWorker(0);
                if (Current.State != EmulatedThreadState.Terminated)
                {
                    LoadContext(Current, true);
                    CurrentContextSaved = true;
                }
                return;
            }

            if (!_emulator.IsThreadResident(Current.ThreadId) && Current.State != EmulatedThreadState.Terminated && BindThreadProcessor(Current))
            {
                _emulator.SelectThread(Current.ThreadId);
                LoadContext(Current, true);
                CurrentContextSaved = true;
                return;
            }

            _emulator.SelectThread(Current.ThreadId);
        }

        // A producer completes the waiters it woke before its own slice resumes. The thread it runs on is
        // dispatched, so the scan skips it and its worker checks it after the slice.
        private void ScanWakeupsAfterCallback(long EpochBeforeCallback)
        {
            if (!SmpEnabled || MlfqLevels == 0 || WakeSignal.Current == EpochBeforeCallback)
                return;

            using (SchedulerLock.EnterScope())
            {
                if (WakeSignal.Current == LastScannedWakeEpoch)
                    return;

                long Mark = HoldMark();
                UpdateMlfqWakeups(MlfqReadyQueues, MlfqQueuedThreads, MlfqLevels, MlfqSchedulerTick);
                NoteHold(HoldSite.ProducerScan, Mark);
            }

            CheckDeferredWaits(MlfqReadyQueues, MlfqQueuedThreads, MlfqLevels, MlfqSchedulerTick);
        }

        private enum HoldSite { PollHostWork, WakeScan, Dispatch, Slice, SliceEnd, GuestCallback, ProducerScan, DeferredWaitCheck }

        private static readonly string[] HoldSiteNames =
            { "host work poll", "wake scan", "dispatch", "slice", "slice end", "guest callback", "producer scan", "deferred wait check" };

        private long HoldMark() => KernelLock.CountsHolds ? KernelLock.HeldTicks() : 0;

        private void NoteHold(HoldSite Site, long Mark)
        {
            if (KernelLock.CountsHolds)
                KernelLock.NoteSite((int)Site, HoldSiteNames[(int)Site], Mark);
        }

        internal const ulong TscTicksPerQpcTick =
            GuestTimestampCounter.CyclesPerMillisecond / (ulong)(OS.Windows.KuserSharedDataManager.QpcFrequency / 1000);

        private readonly long EmulatedSystemTimeBaseFileTimeUtc = DateTime.UtcNow.ToFileTimeUtc();

        private readonly long WallClockStart = System.Diagnostics.Stopwatch.GetTimestamp();

        private readonly System.Diagnostics.Stopwatch _wallClock = System.Diagnostics.Stopwatch.StartNew();

        /// <summary>
        /// Current guest tick count in milliseconds.
        /// </summary>
        internal long EmulatedTickCount64 => _wallClock.ElapsedMilliseconds;

        internal long GetEmulatedSystemTimeFileTimeUtc() => GetEmulatedSystemTimeFileTimeUtc(out _);

        internal long GetEmulatedSystemTimeFileTimeUtc(out ulong PerformanceCounter)
        {
            long Elapsed = EmulatedTickCount64 * 10000;
            PerformanceCounter = (ulong)(ToPerformanceCounts(WallClockStart) + Elapsed);
            return EmulatedSystemTimeBaseFileTimeUtc + Elapsed;
        }

        internal static long DeadlineFromMilliseconds(long Milliseconds) => Milliseconds < 0 ? -1
            : Milliseconds > long.MaxValue / TimeSpan.TicksPerMillisecond ? long.MaxValue : Milliseconds * TimeSpan.TicksPerMillisecond;

        private static int DelayMilliseconds(long Remaining) => Remaining <= 0 ? 0
            : (int)Math.Min(int.MaxValue, 1 + (Remaining - 1) / TimeSpan.TicksPerMillisecond);

        internal static long AddInterval(long Now, long Interval) =>
            Interval > long.MaxValue - Now ? long.MaxValue : Now + Interval;

        // The system time that the guest reads moves in milliseconds.
        internal long AbsoluteDeadline100ns(long FileTime) =>
            DeadlineFromMilliseconds((Math.Max(0, FileTime - EmulatedSystemTimeBaseFileTimeUtc) + TimeSpan.TicksPerMillisecond - 1) / TimeSpan.TicksPerMillisecond);

        // The current tick began before now, so a wait counts from the next one.
        internal long CreateEmulatedDeadlineMilliseconds(long Milliseconds) => Milliseconds <= 0
            ? EmulatedTickCount64 : AddInterval((ElapsedPerformanceCounts + TimeSpan.TicksPerMillisecond - 1) / TimeSpan.TicksPerMillisecond, Milliseconds);

        internal bool IsEmulatedDeadlineExpired(long Deadline)
        {
            return Deadline != -1 && Deadline != long.MaxValue && EmulatedTickCount64 >= Deadline;
        }

        internal static bool IsDeadlineExpired(long Deadline, long Now)
        {
            return Deadline != -1 && Deadline != long.MaxValue && Now >= Deadline;
        }

        // NT: the counter is one for the whole system, and programs compare it between processes. The host clock is what
        // all guest processes share.
        internal ulong GetEmulatedPerformanceCounter() => (ulong)ToPerformanceCounts(System.Diagnostics.Stopwatch.GetTimestamp());

        // EmulatedTickCount64 in the unit of the performance counter.
        internal long ElapsedPerformanceCounts => ToPerformanceCounts(_wallClock.ElapsedTicks);

        internal long ElapsedAt(long Timestamp) => ToPerformanceCounts(Math.Clamp(Timestamp - WallClockStart, 0, _wallClock.ElapsedTicks));

        private static long ToPerformanceCounts(long HostTicks)
        {
            const long QpcFrequency = OS.Windows.KuserSharedDataManager.QpcFrequency;
            long HostFrequency = System.Diagnostics.Stopwatch.Frequency;
            return HostFrequency == QpcFrequency
                ? HostTicks
                : HostTicks / HostFrequency * QpcFrequency + HostTicks % HostFrequency * QpcFrequency / HostFrequency;
        }

        // Only a hook-free run takes it. With hooks on, the RDTSC handler has to see every execution.
        private void PublishTimestampCounterSource()
        {
            if (!Settings.NoHooks)
                return;

            const long QpcFrequency = OS.Windows.KuserSharedDataManager.QpcFrequency;
            _emulator.ConfigureEmulatedTimestampCounter(hostStart: 0, System.Diagnostics.Stopwatch.Frequency, QpcFrequency, TscTicksPerQpcTick, skewCounts: 0);
        }

        public event MessageHandler OnMessage;

        internal readonly Dictionary<uint, EmulatedThread> Threads = new();

        private bool StartSuspendedApplied;

        private bool StartSuspendedReleased;
        internal readonly List<int> ThreadOrder = new();

        // Threads and ThreadOrder change with KernelLock and SchedulerLock held, so a holder of either reads them.
        internal void InsertThread(EmulatedThread Thread)
        {
            AssertKernelLockHeld(nameof(InsertThread));

            using (SchedulerLock.EnterScope())
            {
                Threads[Thread.ThreadId] = Thread;
                ThreadOrder.Add((int)Thread.ThreadId);
                Thread.Owner = this;
                WakeSignal.Bump();
            }
        }

        private bool ChecksSchedulerWrites => SmpEnabled && _splitCapable;

        // A thread's State changes under SchedulerLock, except before InsertThread, on one processor, on a guest that
        // keeps KernelLock for the whole pass, and on the writer's own dispatched thread when it does not start a wait.
        [System.Runtime.CompilerServices.MethodImpl(System.Runtime.CompilerServices.MethodImplOptions.NoInlining)]
        internal void CheckStateWrite(EmulatedThread Thread, EmulatedThreadState Value)
        {
            if (GuestThreads is GuestThreadTable Table && Table.Holds(Thread))
                RankedLock.FailOrder($"Setting thread {Thread.ThreadId} to {Value} while guest ring 0 owns it.");
            if (!ChecksSchedulerWrites || SchedulerLock.IsHeld)
                return;
            if (OwnsThread(Thread) && KernelLock.IsHeld && Value != EmulatedThreadState.Waiting)
                return;

            SchedulerLock.AssertHeld($"Setting thread {Thread.ThreadId} to {Value}");
        }

        internal void CheckObjectWrite(object Object)
        {
            if (!ChecksSchedulerWrites || SchedulerLock.IsHeld)
                return;

            SchedulerLock.AssertHeld($"Writing the state of a {Object.GetType().Name}");
        }

        private void AssertKernelLockHeld(string Where)
        {
            if (RankedLock.OrderChecked && SmpEnabled)
                KernelLock.AssertHeld(Where);
        }

        internal void ForgetThread(uint ThreadId)
        {
            AssertKernelLockHeld(nameof(ForgetThread));

            using (SchedulerLock.EnterScope())
                Threads.Remove(ThreadId);
        }

        internal int NextThreadId = 1;
        internal volatile bool EscapeScheduler;
        private int TerminationRequested;
        private int GuestEnded;
        private int GuestEndReported;

        internal int CurrentThreadId { get => Worker.CurrentThreadId; set => Worker.CurrentThreadId = value; }

        // Without several workers the last thread stays current between its slices, and no guest callback can start in it there.
        internal readonly ref struct NoCurrentThread
        {
            private readonly BinaryEmulator Instance;
            private readonly int Kept;

            internal NoCurrentThread(BinaryEmulator Instance)
            {
                this.Instance = Instance;
                Kept = Instance.CurrentThreadId;
                Instance.CurrentThreadId = -1;
            }

            public void Dispose() => Instance.CurrentThreadId = Kept;
        }

        private bool SchedulerRefreshRequested { get => Worker.RefreshRequested; set => Worker.RefreshRequested = value; }

        // Threads keeps a terminated entry while something still refers to it, so a thread-id lookup made
        // with a handle open stays valid. ThreadOrder is the live set.
        internal LiveThreadCollection LiveThreads => new LiveThreadCollection(this);

        internal readonly struct LiveThreadCollection
        {
            private readonly BinaryEmulator Owner;

            internal LiveThreadCollection(BinaryEmulator Owner)
            {
                this.Owner = Owner;
            }

            public Enumerator GetEnumerator() => new Enumerator(Owner);

            internal struct Enumerator
            {
                private readonly BinaryEmulator Owner;
                private int Index;

                internal Enumerator(BinaryEmulator Owner)
                {
                    this.Owner = Owner;
                    Index = -1;
                    Current = null;
                }

                public EmulatedThread Current { get; private set; }

                public bool MoveNext()
                {
                    List<int> Order = Owner.ThreadOrder;
                    while (++Index < Order.Count)
                    {
                        if (Owner.Threads.TryGetValue((uint)Order[Index], out EmulatedThread Thread) && Thread != null)
                        {
                            Current = Thread;
                            return true;
                        }
                    }

                    Current = null;
                    return false;
                }
            }
        }

        // Never lowered. Windows releases the request when the process exits.
        private static bool _hostTimerPeriodRaised;

        private sealed class SchedulerWorker
        {
            public readonly BinaryEmulator Owner;
            public readonly int Index;
            public int CurrentThreadId = -1;
            public int LastThreadId = -1;
            public EmulatedThread CurrentThreadCache;
            public bool ContextSaved;
            public bool RefreshRequested;
            public bool SuppressStatusWrite;
            public bool WakeupScanRequired;
            public EmulatedThread DispatchedThread;

            // Guest ring 0 put another thread on the processor during the slice.
            public bool ThreadChanged;
            public bool StartedFromSaveArea;
            public long SliceStart;
            public EmulatedThread HeldThread;
            public ulong[] GprScratch;
            public object GuestCallState;

            // Odd while the worker may copy guest memory through a page it found, even in the guest and in waits that
            // read none. Only this worker writes it.
            public long Quiescence = 1;
            public bool DeferredFreeWaitDue;
            public ulong Instructions;

            public readonly List<(EmulatedThread Thread, long Generation)> DeferredWaits = new();

            public SchedulerWorker(BinaryEmulator Owner, int Index)
            {
                this.Owner = Owner;
                this.Index = Index;
            }
        }

        [ThreadStatic]
        private static SchedulerWorker t_worker;
        private SchedulerWorker _mainWorker;

        private SchedulerWorker Worker
        {
            get
            {
                SchedulerWorker Bound = t_worker;
                return Bound != null && ReferenceEquals(Bound.Owner, this) ? Bound : _mainWorker;
            }
        }

        private void BindMainWorker()
        {
            _mainWorker = new SchedulerWorker(this, 0);
            t_worker = _mainWorker;
        }

        private EmulatedThread CurrentThreadCache { get => Worker.CurrentThreadCache; set => Worker.CurrentThreadCache = value; }

        private bool CurrentContextSaved { get => Worker.ContextSaved; set => Worker.ContextSaved = value; }

        // One per worker, so a syscall on another worker never replaces it.
        internal object WorkerCallState
        {
            get
            {
                SchedulerWorker Bound = t_worker;
                return Bound != null && ReferenceEquals(Bound.Owner, this) ? Bound.GuestCallState : _hostCallState;
            }
            set
            {
                SchedulerWorker Bound = t_worker;
                if (Bound != null && ReferenceEquals(Bound.Owner, this))
                    Bound.GuestCallState = value;
                else
                    _hostCallState = value;
            }
        }

        private object _hostCallState;

        internal EmulatedThread CurrentThread
        {
            get
            {
                SchedulerWorker W = Worker;
                int tid = W.CurrentThreadId;
                if (tid == -1) return null;
                EmulatedThread Cached = W.CurrentThreadCache;
                if (Cached != null && (int)Cached.ThreadId == tid)
                    return Cached;
                RankedLock.AssertOneHeld(KernelLock, SchedulerLock, nameof(CurrentThread));
                if (Threads.TryGetValue((uint)tid, out EmulatedThread t))
                { W.CurrentThreadCache = t; return t; }
                W.CurrentThreadCache = null;
                return null;
            }
        }

        internal TGuest GetGuest<TGuest>() where TGuest : class, IGuestEnvironment
        {
            return Guest as TGuest;
        }

        public BinaryEmulator(BinaryFile Binary, BinaryEmulatorSettings Settings)
        {
            if (Binary == null || Binary.Location == null)
                throw new NullReferenceException("The binary cannot be null.");

            if (Binary.FileFormat == BinaryFormat.Unknown)
                throw new BadImageFormatException("Unknown file format used.");

            if (Binary.Architecture == BinaryArchitecture.Unknown)
                throw new BadImageFormatException("Unsupported binary architecture.");

            BindMainWorker();
            Gamepads = new HostGamepads(WakeSignal);
            _binary = Binary;
            BackendArch = Arch.X86;
            BackendMode = Binary.Architecture == BinaryArchitecture.x64 ? Mode.MODE_64 : Mode.MODE_32;
            GeneralHelper.IO.BeginGuest(Binary.FileFormat, Binary.Architecture);
            GuestImagePath = ResolveGuestImagePath(Binary);
            _emulator = BackendFactory.Create(ref Settings.BackendKind, BackendArch, BackendMode, ref Settings.NoHooks, GuestImagePath, Binary.Location,
                RequestedProcessors(Settings), Settings.Contain, ReducedX87(Settings, Binary.FileFormat));
            HandOverToBackend();
            _emulator.NoHooks = Settings.NoHooks;
            this.Settings = Settings;
            Debug = Settings.Debug;
            RawProgramArguments = Settings.RawProgramArguments ?? string.Empty;
            WorkingDirectory = Settings.WorkingDirectory;
            ProgramArguments = Settings.ProgramArguments?.ToArray() ?? Array.Empty<string>();

            if (_binary.Architecture == BinaryArchitecture.x64)
                IPRegister = (int)Registers.UC_X86_REG_RIP;
            else if (_binary.Architecture == BinaryArchitecture.x86)
                IPRegister = (int)Registers.UC_X86_REG_EIP;

            this.Syscalls = new SyscallManager(this);
            Guest = GuestFactory.Create(Binary);
            IdleGaps = IdleGapCheck.Open(Guest);
            _settingsObserveDispatch = ObservesDispatch(Settings);
            _splitCapable = Guest.SupportsConcurrentSyscalls && !BigLockForced;

            if (Settings.OnMessageHandler != null)
                OnMessage += Settings.OnMessageHandler;

            InitializeEmulationEnvironment(this.Settings);
            RefreshDispatchObservation();
        }

        // A backend without residency makes a processor per worker. Zero leaves the count to the backend.
        private static int RequestedProcessors(BinaryEmulatorSettings Settings) => Settings.Smp ? Settings.SmpWorkers : 1;

        // Windows starts x86 threads at 53-bit x87 precision; glibc keeps 64-bit and uses long double itself.
        private static bool ReducedX87(BinaryEmulatorSettings Settings, BinaryFormat Format) =>
            Settings.X87 == X87Precision.Reduced || (Settings.X87 == X87Precision.Automatic && Format == BinaryFormat.PE);

        // This emulator's ranked locks, in rank order.
        private RankedLock[] _rankedLocks = Array.Empty<RankedLock>();

        private void HandOverToBackend()
        {
            SchedulerLock = new RankedLock("Scheduler", RankedLock.SchedulerRank, this, CountsCalls: true);
            MappingLock = new RankedLock("BackendMapping", RankedLock.BackendMappingRank, this);
            _rankedLocks = new[] { KernelLock, SchedulerLock, MappingLock };
            _emulator.UseHost(this);
        }

        // A guest lock ranks after Core's locks, and is added before any worker runs.
        internal void AddRankedLock(RankedLock Lock)
        {
            RankedLock[] Locks = new RankedLock[_rankedLocks.Length + 1];
            _rankedLocks.CopyTo(Locks, 0);
            Locks[^1] = Lock;
            _rankedLocks = Locks;
        }

        RankedLock IBackendHost.RunLock => KernelLock;

        RankedLock IBackendHost.MappingLock => MappingLock;


        public BinaryEmulator(IGuestEnvironment Guest, BinaryEmulatorSettings Settings, Mode mode, Arch arch, BinaryFile Binary)
        {
            if (Binary == null)
                throw new NullReferenceException(nameof(Binary));

            BindMainWorker();
            Gamepads = new HostGamepads(WakeSignal);
            _binary = Binary;
            BackendArch = arch;
            BackendMode = mode;
            GeneralHelper.IO.BeginGuest(Binary.FileFormat, Binary.Architecture);
            GuestImagePath = ResolveGuestImagePath(_binary, Guest);
            _emulator = BackendFactory.Create(ref Settings.BackendKind, arch, mode, ref Settings.NoHooks, GuestImagePath, _binary.Location,
                RequestedProcessors(Settings), Settings.Contain, ReducedX87(Settings, Binary.FileFormat));
            HandOverToBackend();
            this.Settings = Settings;
            Debug = Settings.Debug;
            RawProgramArguments = Settings.RawProgramArguments ?? string.Empty;
            WorkingDirectory = Settings.WorkingDirectory;
            ProgramArguments = Settings.ProgramArguments?.ToArray() ?? Array.Empty<string>();

            if (Guest is GenericGuest Generic)
            {
                IPRegister = Generic.ProgramCounterRegister;
            }
            else if (arch == Arch.X86)
            {
                IPRegister = mode == Mode.MODE_64 ? (int)Registers.UC_X86_REG_RIP : (int)Registers.UC_X86_REG_EIP;
            }

            this.Syscalls = new SyscallManager(this);
            this.Guest = Guest;
            IdleGaps = IdleGapCheck.Open(Guest);
            _settingsObserveDispatch = ObservesDispatch(Settings);
            _splitCapable = Guest.SupportsConcurrentSyscalls && !BigLockForced;

            if (Settings.OnMessageHandler != null)
                OnMessage += Settings.OnMessageHandler;

            InitializeEmulationEnvironment(this.Settings);
            RefreshDispatchObservation();
        }

        public string GetDump()
        {
            if (Disposed || _emulator.Disposed)
                return string.Empty;

            if (Guest is GenericGuest Generic && Generic.IsArm)
                return Generic.GetRegisterDump(this);

            StringBuilder Builder = new StringBuilder();

            if (_binary.Architecture == BinaryArchitecture.x64)
            {
                Builder.AppendLine("Registers:");
                Builder.AppendLine($"RAX: 0x{ReadRegister(Registers.UC_X86_REG_RAX):X16}");
                Builder.AppendLine($"RBX: 0x{ReadRegister(Registers.UC_X86_REG_RBX):X16}");
                Builder.AppendLine($"RCX: 0x{ReadRegister(Registers.UC_X86_REG_RCX):X16}");
                Builder.AppendLine($"RDX: 0x{ReadRegister(Registers.UC_X86_REG_RDX):X16}");
                Builder.AppendLine($"RSI: 0x{ReadRegister(Registers.UC_X86_REG_RSI):X16}");
                Builder.AppendLine($"RDI: 0x{ReadRegister(Registers.UC_X86_REG_RDI):X16}");
                Builder.AppendLine($"RBP: 0x{ReadRegister(Registers.UC_X86_REG_RBP):X16}");
                Builder.AppendLine($"RSP: 0x{ReadRegister(Registers.UC_X86_REG_RSP):X16}");
                Builder.AppendLine($"R8:  0x{ReadRegister(Registers.UC_X86_REG_R8):X16}");
                Builder.AppendLine($"R9:  0x{ReadRegister(Registers.UC_X86_REG_R9):X16}");
                Builder.AppendLine($"R10: 0x{ReadRegister(Registers.UC_X86_REG_R10):X16}");
                Builder.AppendLine($"R11: 0x{ReadRegister(Registers.UC_X86_REG_R11):X16}");
                Builder.AppendLine($"R12: 0x{ReadRegister(Registers.UC_X86_REG_R12):X16}");
                Builder.AppendLine($"R13: 0x{ReadRegister(Registers.UC_X86_REG_R13):X16}");
                Builder.AppendLine($"R14: 0x{ReadRegister(Registers.UC_X86_REG_R14):X16}");
                Builder.AppendLine($"R15: 0x{ReadRegister(Registers.UC_X86_REG_R15):X16}");
                Builder.AppendLine($"RIP: 0x{ReadRegister(Registers.UC_X86_REG_RIP):X16}");
                Builder.AppendLine($"EFLAGS: 0x{ReadRegister(Registers.UC_X86_REG_RFLAGS):X8}");
                Builder.AppendLine($"MXCSR: 0x{ReadRegister(Registers.UC_X86_REG_MXCSR):X8}");
                Builder.AppendLine($"FPCW: 0x{ReadRegister(Registers.UC_X86_REG_FPCW):X4}");
                Builder.AppendLine($"FPSW: 0x{ReadRegister(Registers.UC_X86_REG_FPSW):X4}");
            }
            else if (_binary.Architecture == BinaryArchitecture.x86)
            {
                Builder.AppendLine("Registers:");
                Builder.AppendLine($"EAX: 0x{ReadRegister(Registers.UC_X86_REG_EAX):X8}");
                Builder.AppendLine($"EBX: 0x{ReadRegister(Registers.UC_X86_REG_EBX):X8}");
                Builder.AppendLine($"ECX: 0x{ReadRegister(Registers.UC_X86_REG_ECX):X8}");
                Builder.AppendLine($"EDX: 0x{ReadRegister(Registers.UC_X86_REG_EDX):X8}");
                Builder.AppendLine($"ESI: 0x{ReadRegister(Registers.UC_X86_REG_ESI):X8}");
                Builder.AppendLine($"EDI: 0x{ReadRegister(Registers.UC_X86_REG_EDI):X8}");
                Builder.AppendLine($"EBP: 0x{ReadRegister(Registers.UC_X86_REG_EBP):X8}");
                Builder.AppendLine($"ESP: 0x{ReadRegister(Registers.UC_X86_REG_ESP):X8}");
                Builder.AppendLine($"EIP: 0x{ReadRegister(Registers.UC_X86_REG_EIP):X8}");
                Builder.AppendLine($"EFLAGS: 0x{ReadRegister(Registers.UC_X86_REG_EFLAGS):X8}");
            }

            return Builder.ToString();
        }

        public void TriggerEventMessage(string Message, LogFlags FlagType)
        {
            if ((Settings.Flags & FlagType) != 0)
                OnMessage?.Invoke(Message, FlagType);
        }

        public void TriggerEventMessage(Func<string> MessageFactory, LogFlags FlagType)
        {
            if ((Settings.Flags & FlagType) == 0 || MessageFactory == null)
                return;

            try { OnMessage?.Invoke(MessageFactory(), FlagType); }
            catch (Exception ex) { OnMessage?.Invoke($"[event] msg factory failed: {ex.GetType().Name}: {ex.Message}", FlagType); }
        }

        internal void TriggerDebugMessage(string Message)
        {
            if (Debug && (Settings.Flags & LogFlags.General) != 0)
                TriggerEventMessage($"[DBG] {Message}", LogFlags.General);
        }

        private const ulong PageSize = 0x1000;

        public static ulong AlignUp(ulong Value, ulong Align)
        {
            return (Value + Align - 1) & ~(Align - 1);
        }

        private static bool RegionsOverlap(ulong ABase, ulong ASize, ulong BBase, ulong BSize)
        {
            ulong AEnd = GetRangeEnd(ABase, ASize);
            ulong BEnd = GetRangeEnd(BBase, BSize);
            return ABase < BEnd && AEnd > BBase;
        }

        private void ConsumeFreedMemoryRange(ulong Address, ulong Size)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (Size == 0 || _freedmemory.Count == 0)
                return;

            ulong End = GetRangeEnd(Address, Size);

            int lo = 0, hi = _freedmemory.Count - 1, firstCandidate = -1;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                ulong midEnd = GetRangeEnd(_freedmemory[mid].BaseAddress, _freedmemory[mid].Size);
                if (midEnd > Address)
                {
                    firstCandidate = mid;
                    hi = mid - 1;
                }
                else
                {
                    lo = mid + 1;
                }
            }

            if (firstCandidate < 0)
                return;

            for (int i = firstCandidate; i < _freedmemory.Count; i++)
            {
                FreedRange Freed = _freedmemory[i];
                ulong FreedEnd = GetRangeEnd(Freed.BaseAddress, Freed.Size);

                if (Freed.BaseAddress >= End)
                    break;

                if (!RegionsOverlap(Address, Size, Freed.BaseAddress, Freed.Size))
                    continue;

                bool KeepLeft = Address > Freed.BaseAddress;
                bool KeepRight = End < FreedEnd;

                if (KeepLeft)
                    _freedmemory[i] = new FreedRange(Freed.BaseAddress, Address - Freed.BaseAddress);

                if (KeepRight)
                {
                    FreedRange Right = new FreedRange(End, FreedEnd - End);
                    if (KeepLeft)
                        _freedmemory.Insert(++i, Right);
                    else
                        _freedmemory[i] = Right;
                }

                if (!KeepLeft && !KeepRight)
                    _freedmemory.RemoveAt(i--);
            }
        }

        internal void AddMemoryRegion(MemoryRegion Region)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            int idx = RegionSearch.ByBase(_memory.AsSpan(), Region.BaseAddress);
            if (idx < 0) idx = ~idx;
            _memory.Insert(idx, Region);
        }

        internal bool RemoveMemoryRegion(MemoryRegion Region)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            ReadOnlySpan<MemoryRegion> Regions = _memory.AsSpan();
            int Index = RegionSearch.ByBase(Regions, Region.BaseAddress);
            if (Index < 0)
                return false;

            int First = Index;
            while (First > 0 && Regions[First - 1].BaseAddress == Region.BaseAddress)
                First--;

            for (int i = First; i < Regions.Length && Regions[i].BaseAddress == Region.BaseAddress; i++)
            {
                if (!Regions[i].Equals(Region))
                    continue;

                _memory.RemoveAt(i);
                return true;
            }

            return false;
        }

        internal void RemoveMemoryRegionAt(int Index)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            _memory.RemoveAt(Index);
        }

        internal int RemoveMemoryRegions(Predicate<MemoryRegion> Match)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            return _memory.RemoveAll(Match);
        }

        internal void SetMemoryRegion(int Index, MemoryRegion Region)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (Index < 0 || Index >= _memory.Count)
                return;

            ulong OldBase = _memory[Index].BaseAddress;
            _memory[Index] = Region;

            if (Region.BaseAddress != OldBase)
                _memory.Sort(_memoryRegionBaseComparer);
        }

        // A probe reads the region list without the lock, and reads again when a change ran under it.
        internal bool TryFindMemoryRegion(ulong Address, out MemoryRegion Region)
        {
            while (true)
            {
                long Sequence = AddressSpace.BeginRead();
                ReadOnlySpan<MemoryRegion> Regions = _memory.Snapshot;
                int Index = FindRegionIndex(Regions, Address);
                Region = Index >= 0 ? Regions[Index] : default;
                if (AddressSpace.EndRead(Sequence))
                    return Index >= 0;
            }
        }

        internal ulong AccessibleLength(ulong Address, ulong Length, bool Write)
        {
            if (Length == 0)
                return 0;

            while (true)
            {
                long Sequence = AddressSpace.BeginRead();
                ulong Done = AccessibleLength(_memory.Snapshot, Address, Length, Write);
                if (AddressSpace.EndRead(Sequence))
                    return Done;
            }
        }

        private static ulong AccessibleLength(ReadOnlySpan<MemoryRegion> Regions, ulong Address, ulong Length, bool Write)
        {
            MemoryProtection Needed = Write ? MemoryProtection.Write : MemoryProtection.Read | MemoryProtection.Execute;
            ulong Done = 0;

            // A region can end partway into its last page, so the lookup starts at the page base.
            int Index = FindRegionIndex(Regions, Address & ~(PageSize - 1));
            if (Index < 0)
                return 0;

            while (true)
            {
                ref readonly MemoryRegion Region = ref Regions[Index];
                if ((Region.Protections & Needed) == 0 || (Region.SpecialProtections & SpecialProtections.Guard) != 0)
                    break;

                ulong Current = Address + Done;
                ulong RegionEnd = Region.BaseAddress + AlignUp(Region.Size, PageSize);
                if (RegionEnd <= Current)
                    break;

                Done = Math.Min(Length, RegionEnd - Address);
                if (Done >= Length)
                    break;

                ulong NextPage = (Address + Done) & ~(PageSize - 1);
                int Next = Index;
                while (Next + 1 < Regions.Length && Regions[Next + 1].BaseAddress <= NextPage)
                    Next++;

                if (Next == Index || NextPage >= GetRangeEnd(Regions[Next].BaseAddress, Regions[Next].Size))
                    break;
                Index = Next;
            }

            return Done;
        }

        internal bool IsAccessible(ulong Address, ulong Length, bool Write)
            => Address + Length >= Address && AccessibleLength(Address, Length, Write) == Length;

        internal bool TryFindMemoryRegionIndex(ulong Address, out int Index)
        {
            AddressSpace.AssertLocked(nameof(TryFindMemoryRegionIndex));
            Index = FindRegionIndex(_memory.AsSpan(), Address);
            return Index >= 0;
        }

        private static int FindRegionIndex(ReadOnlySpan<MemoryRegion> Regions, ulong Address)
        {
            int Left = 0;
            int Right = Regions.Length - 1;
            int Candidate = -1;

            while (Left <= Right)
            {
                int Middle = Left + ((Right - Left) >> 1);

                if (Regions[Middle].BaseAddress <= Address)
                {
                    Candidate = Middle;
                    Left = Middle + 1;
                }
                else
                {
                    Right = Middle - 1;
                }
            }

            if (Candidate < 0)
                return -1;

            ref readonly MemoryRegion Found = ref Regions[Candidate];
            return Address >= Found.BaseAddress && Address < GetRangeEnd(Found.BaseAddress, Found.Size) ? Candidate : -1;
        }

        internal bool TryFindMemoryRegionByBase(ulong BaseAddress, out int Index, out MemoryRegion Region)
        {
            AddressSpace.AssertLocked(nameof(TryFindMemoryRegionByBase));
            ReadOnlySpan<MemoryRegion> Regions = _memory.AsSpan();
            int Found = RegionSearch.ByBase(Regions, BaseAddress);
            if (Found >= 0)
            {
                Index = Found;
                Region = Regions[Found];
                return true;
            }

            Index = -1;
            Region = default;
            return false;
        }

        internal bool TryFindOverlappingMemoryRegion(ulong Address, ulong Size, out MemoryRegion Region)
        {
            while (true)
            {
                long Sequence = AddressSpace.BeginRead();
                bool Found = TryFindOverlappingRegion(_memory.Snapshot, Address, Size, out Region);
                if (AddressSpace.EndRead(Sequence))
                    return Found;
            }
        }

        private static bool TryFindOverlappingRegion(ReadOnlySpan<MemoryRegion> Regions, ulong Address, ulong Size, out MemoryRegion Region)
        {
            Region = default;

            if (Size == 0)
                return false;

            ulong End = GetRangeEnd(Address, Size);
            for (int i = FirstRegionStartingBefore(Regions, End); i >= 0; i--)
            {
                ref readonly MemoryRegion Candidate = ref Regions[i];
                ulong CandidateEnd = GetRangeEnd(Candidate.BaseAddress, Candidate.Size);

                if (CandidateEnd <= Address)
                    break;

                if (Address < CandidateEnd && End > Candidate.BaseAddress)
                {
                    Region = Candidate;
                    return true;
                }
            }

            return false;
        }

        internal void AddOverlappingMemoryRegions(ulong Address, ulong Size, List<MemoryRegion> Destination)
        {
            AddressSpace.AssertLocked(nameof(AddOverlappingMemoryRegions));
            if (Destination == null || Size == 0)
                return;

            if (_memory.Count == 0)
                return;

            ulong End = GetRangeEnd(Address, Size);
            int Start = FindFirstRegionStartingBefore(End);
            if (Start < 0)
                return;

            for (int i = Start; i >= 0; i--)
            {
                MemoryRegion Region = _memory[i];
                ulong RegionEnd = GetRangeEnd(Region.BaseAddress, Region.Size);

                if (RegionEnd <= Address)
                    break;

                if (Address < RegionEnd && End > Region.BaseAddress)
                    Destination.Add(Region);
            }
        }

        /// <summary>
        /// Returns true if the whole address range is covered by mapped memory regions.
        /// </summary>
        internal bool IsMemoryRangeMapped(ulong Address, ulong Size)
        {
            if (Size == 0)
                return true;

            while (true)
            {
                long Sequence = AddressSpace.BeginRead();
                bool Mapped = IsRangeCovered(_memory.Snapshot, Address, GetRangeEnd(Address, Size), Committed: false);
                if (AddressSpace.EndRead(Sequence))
                    return Mapped;
            }
        }

        private static bool IsRangeCovered(ReadOnlySpan<MemoryRegion> Regions, ulong Current, ulong End, bool Committed)
        {
            while (Current < End)
            {
                int Index = FindRegionIndex(Regions, Current);
                if (Index < 0)
                    return false;

                ref readonly MemoryRegion Region = ref Regions[Index];
                if (Committed && Region.IsReserved && !Region.IsCommitted)
                    return false;

                ulong RegionEnd = GetRangeEnd(Region.BaseAddress, Region.Size);
                if (RegionEnd <= Current)
                    return false;

                Current = RegionEnd;
            }

            return true;
        }

        private static bool IsRangeCovered(ReadOnlySpan<MemoryRegion> Regions, ulong Current, ulong End)
        {
            while (Current < End)
            {
                int Index = FindRegionIndex(Regions, Current);
                if (Index < 0)
                    return false;

                ulong RegionEnd = GetRangeEnd(Regions[Index].BaseAddress, Regions[Index].Size);
                if (RegionEnd <= Current)
                    return false;

                Current = RegionEnd;
            }

            return true;
        }

        internal bool TryFindNextMemoryRegionBase(ulong Address, out ulong BaseAddress)
        {
            while (true)
            {
                long Sequence = AddressSpace.BeginRead();
                ReadOnlySpan<MemoryRegion> Regions = _memory.Snapshot;
                int Index = FirstRegionStartingAfter(Regions, Address);
                BaseAddress = Index >= 0 ? Regions[Index].BaseAddress : 0;
                if (AddressSpace.EndRead(Sequence))
                    return Index >= 0;
            }
        }

        private static int FirstRegionStartingAfter(ReadOnlySpan<MemoryRegion> Regions, ulong Address)
        {
            int Left = 0;
            int Right = Regions.Length - 1;
            int Candidate = -1;

            while (Left <= Right)
            {
                int Middle = Left + ((Right - Left) >> 1);

                if (Regions[Middle].BaseAddress > Address)
                {
                    Candidate = Middle;
                    Right = Middle - 1;
                }
                else
                {
                    Left = Middle + 1;
                }
            }

            return Candidate;
        }

        internal IEnumerable<MemoryRegion> EnumerateMemoryRegionsByBase()
        {
            AddressSpace.AssertLocked(nameof(EnumerateMemoryRegionsByBase));
            for (int i = 0; i < _memory.Count; i++)
                yield return _memory[i];
        }

        // NT splits these: a reserved-only region counts towards the virtual size and not the committed size.
        internal void SumGuestMemoryUsage(out ulong VirtualSize, out ulong CommittedSize)
        {
            while (true)
            {
                long Sequence = AddressSpace.BeginRead();
                ulong Reserved = 0;
                ulong Committed = 0;

                foreach (ref readonly MemoryRegion Region in _memory.Snapshot)
                {
                    Reserved += Region.Size;

                    if (Region.IsCommitted)
                        Committed += Region.Size;
                }

                VirtualSize = Reserved;
                CommittedSize = Committed;
                if (AddressSpace.EndRead(Sequence))
                    return;
            }
        }

        internal int FindFirstRegionStartingBefore(ulong Address)
        {
            AddressSpace.AssertLocked(nameof(FindFirstRegionStartingBefore));
            return FirstRegionStartingBefore(_memory.AsSpan(), Address);
        }

        private static int FirstRegionStartingBefore(ReadOnlySpan<MemoryRegion> Regions, ulong Address)
        {
            int Left = 0;
            int Right = Regions.Length - 1;
            int Candidate = -1;

            while (Left <= Right)
            {
                int Middle = Left + ((Right - Left) >> 1);

                if (Regions[Middle].BaseAddress < Address)
                {
                    Candidate = Middle;
                    Left = Middle + 1;
                }
                else
                {
                    Right = Middle - 1;
                }
            }

            return Candidate;
        }

        internal static ulong GetRangeEnd(ulong Address, ulong Size)
        {
            return Address > ulong.MaxValue - Size ? ulong.MaxValue : Address + Size;
        }

        /// <summary>
        /// True when any region overlaps the range. Reserved-only regions count, so this is not a commit check.
        /// </summary>
        public bool IsRegionInUse(ulong Address, ulong Size)
        {
            return TryFindOverlappingMemoryRegion(Address, Size, out _);
        }

        internal bool TryFindFreeBaseAddress(ulong Size, ulong Alignment, ulong MinAddress, ulong MaxAddress, out ulong Result)
        {
            AddressSpace.AssertLocked(nameof(TryFindFreeBaseAddress));
            Result = 0;
            if (Size == 0 || Alignment == 0 || Size > MaxAddress)
                return false;

            ulong Limit = MaxAddress - Size;
            ulong Candidate = AlignUp(MinAddress, Alignment);
            if (Candidate < MinAddress || Candidate > Limit)
                return false;

            ReadOnlySpan<MemoryRegion> Regions = _memory.AsSpan();
            int First = Math.Max(FindFirstRegionStartingBefore(Candidate), 0);

            // A window of up to two alignment units never gallops, so it gets a loop without the gallop branch.
            ulong GallopBelow = Size >> 1;
            if (GallopBelow <= Alignment)
            {
                for (int i = First; i < Regions.Length; i++)
                {
                    ref readonly MemoryRegion Region = ref Regions[i];

                    ulong RegionEnd = GetRangeEnd(Region.BaseAddress, Region.Size);
                    if (RegionEnd <= Candidate)
                        continue;

                    if (Region.BaseAddress > Candidate && Region.BaseAddress - Candidate >= Size)
                        break;

                    ulong Next = AlignUp(RegionEnd, Alignment);
                    if (Next < RegionEnd || Next > Limit)
                        return false;

                    Candidate = Next;
                }
            }
            else
            {
                for (int i = First; i < Regions.Length; i++)
                {
                    ref readonly MemoryRegion Region = ref Regions[i];

                    ulong RegionEnd = GetRangeEnd(Region.BaseAddress, Region.Size);
                    if (RegionEnd <= Candidate)
                        continue;

                    if (Region.BaseAddress > Candidate && Region.BaseAddress - Candidate >= Size)
                        break;

                    ulong Next = AlignUp(RegionEnd, Alignment);
                    if (Next - Candidate < GallopBelow)
                    {
                        i = GallopLastRegionStartingBefore(Regions, i, Candidate + Size, out RegionEnd);
                        Next = AlignUp(RegionEnd, Alignment);
                    }

                    if (Next < RegionEnd || Next > Limit)
                        return false;

                    Candidate = Next;
                }
            }

            Result = Candidate;
            return true;
        }

        internal bool TryFindHighestFreeBaseAddress(ulong Size, ulong Alignment, ulong MinAddress, ulong EndAddress, out ulong Result)
        {
            AddressSpace.AssertLocked(nameof(TryFindHighestFreeBaseAddress));
            Result = 0;
            if (Size == 0 || Alignment == 0 || Size > EndAddress)
                return false;

            ulong Mask = ~(Alignment - 1);
            ulong Candidate = (EndAddress - Size) & Mask;
            ReadOnlySpan<MemoryRegion> Regions = _memory.AsSpan();
            for (int i = FindFirstRegionStartingBefore(Candidate + Size); i >= 0; i--)
            {
                ref readonly MemoryRegion Region = ref Regions[i];
                if (GetRangeEnd(Region.BaseAddress, Region.Size) <= Candidate)
                    break;

                // The alignment leaves a gap under the last region, and this one can be in it.
                if (Region.BaseAddress >= Candidate + Size)
                    continue;

                if (Region.BaseAddress < Size)
                    return false;

                Candidate = (Region.BaseAddress - Size) & Mask;
            }

            if (Candidate < MinAddress)
                return false;

            Result = Candidate;
            return true;
        }

        [MethodImpl(MethodImplOptions.AggressiveInlining)]
        private static int GallopLastRegionStartingBefore(ReadOnlySpan<MemoryRegion> Regions, int First, ulong Address, out ulong LastEnd)
        {
            int Last = First;
            int Step = 1;
            while (Step < Regions.Length - Last && Regions[Last + Step].BaseAddress < Address)
            {
                Last += Step;
                LastEnd = GetRangeEnd(Regions[Last].BaseAddress, Regions[Last].Size);
                if (LastEnd >= Address)
                    return Last;

                Step = Last - First;
            }

            for (Step >>= 1; Step > 0; Step >>= 1)
            {
                if (Step < Regions.Length - Last && Regions[Last + Step].BaseAddress < Address)
                    Last += Step;
            }

            LastEnd = GetRangeEnd(Regions[Last].BaseAddress, Regions[Last].Size);
            return Last;
        }

        public bool IsRegionCommitted(ulong Address, ulong Size)
        {
            if (Size == 0)
                return true;

            while (true)
            {
                long Sequence = AddressSpace.BeginRead();
                bool Committed = IsRangeCovered(_memory.Snapshot, Address, GetRangeEnd(Address, Size), Committed: true);
                if (AddressSpace.EndRead(Sequence))
                    return Committed;
            }
        }

        /// <param name="Address">Address to map memory at, or 0 for auto-allocation.</param>
        /// <returns>The page-aligned base of the mapping, or 0 on failure.</returns>
        public ulong MapMemoryRegion(ulong Address, ulong Size, MemoryProtection Protection)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong AlignedSize = AlignToPageSize(Size);
            if (Address != 0)
            {
                ulong AlignedAddress = Address & ~0xFFFUL;
                if (_emulator.MapMemory(AlignedAddress, AlignedSize, Protection))
                {
                    ConsumeFreedMemoryRange(AlignedAddress, AlignedSize);

                    MemoryRegion Region = new MemoryRegion()
                    {
                        BaseAddress = AlignedAddress,
                        Size = Size,
                        InitialProtections = Protection,
                        Protections = Protection,
                    };

                    if (Size < AlignedSize)
                    {
                        Region.PoisonedMemory = (AlignedAddress + Size, AlignedAddress + AlignedSize);
                    }

                    AddMemoryRegion(Region);
                    if (Debug)
                        TriggerDebugMessage($"memory: mapped base=0x{AlignedAddress:X} size=0x{Size:X} aligned=0x{AlignedSize:X} prot={Protection}");
                    return AlignedAddress;
                }

                if (Debug)
                    TriggerDebugMessage($"memory: map failed base=0x{AlignedAddress:X} size=0x{AlignedSize:X} prot={Protection} error={GetLastError()}");
                return 0;
            }
            else
            {
                return MapUniqueAddress(Size, Protection);
            }
        }

        public ulong MapUniqueAddress(ulong Size, MemoryProtection Protection)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong AlignedSize = AlignToPageSize(Size);
            if (!TryMapAnywhere(AlignedSize, Protection, out ulong CurrentAddress))
            {
                if (Debug)
                    TriggerDebugMessage($"memory: unique map failed size=0x{AlignedSize:X} prot={Protection}");
                return 0;
            }

            ConsumeFreedMemoryRange(CurrentAddress, AlignedSize);

            MemoryRegion Region = new MemoryRegion()
            {
                BaseAddress = CurrentAddress,
                Size = Size,
                AllocationBase = CurrentAddress,
                InitialProtections = Protection,
                Protections = Protection,
            };

            if (Size < AlignedSize)
            {
                Region.PoisonedMemory = (CurrentAddress + Size, CurrentAddress + AlignedSize);
            }

            AddMemoryRegion(Region);
            if (Debug)
                TriggerDebugMessage($"memory: mapped unique base=0x{CurrentAddress:X} size=0x{Size:X} aligned=0x{AlignedSize:X} prot={Protection}");
            return CurrentAddress;
        }

        // Without host memory every further address fails too.
        internal bool TryMapAnywhere(ulong AlignedSize, MemoryProtection Protection, out ulong Address)
        {
            ulong SearchFrom = BaseAddress;
            while (TryFindFreeBaseAddress(AlignedSize, PageSize, SearchFrom, MaxAddress, out Address))
            {
                if (_emulator.MapMemory(Address, AlignedSize, Protection))
                    return true;

                if (_emulator.GetLastError() == BackendError.OutOfMemory)
                    break;

                SearchFrom = Address + AlignedSize;
            }

            Address = 0;
            return false;
        }

        /// <summary>
        /// True when any byte of the range is in a region. It does not prove that the whole range is mapped.
        /// </summary>
        public bool IsRegionMapped(ulong Address, ulong Size)
        {
            return TryFindOverlappingMemoryRegion(Address, Size, out _);
        }

        public IntPtr GetHostPointer(ulong Address, ulong Size)
        {
            return _emulator.GetHostPointer(Address, Size);
        }

        public IntPtr PinBacking(IntPtr HostPointer, ulong Size)
        {
            return _emulator.PinBacking(HostPointer, Size);
        }

        public void UnpinBacking(IntPtr Pin)
        {
            _emulator.UnpinBacking(Pin);
        }

        /// <param name="WholeMemory">True matches an address inside a freed range, false only the start of one.</param>
        public bool IsRegionFreed(ulong BaseAddress, bool WholeMemory)
        {
            while (true)
            {
                long Sequence = AddressSpace.BeginRead();
                bool Freed = IsRegionFreed(_freedmemory.Snapshot, BaseAddress, WholeMemory);
                if (AddressSpace.EndRead(Sequence))
                    return Freed;
            }
        }

        private static bool IsRegionFreed(ReadOnlySpan<FreedRange> Ranges, ulong BaseAddress, bool WholeMemory)
        {
            int lo = 0, hi = Ranges.Length - 1;
            if (WholeMemory)
            {
                int cand = -1;
                while (lo <= hi)
                {
                    int mid = lo + ((hi - lo) >> 1);
                    if (Ranges[mid].BaseAddress <= BaseAddress) { cand = mid; lo = mid + 1; }
                    else hi = mid - 1;
                }
                if (cand < 0) return false;
                FreedRange r = Ranges[cand];
                return BaseAddress >= r.BaseAddress && BaseAddress < r.BaseAddress + r.Size;
            }

            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                ulong mb = Ranges[mid].BaseAddress;
                if (mb == BaseAddress) return true;
                if (mb < BaseAddress) lo = mid + 1;
                else hi = mid - 1;
            }
            return false;
        }

        public bool UnmapMemoryRegion(ulong Address, bool UnmapImage = false)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (Address == 0)
                return false;

            if (!TryFindMemoryRegion(Address, out MemoryRegion Region) || Region.BaseAddress != Address)
            {
                if (Debug)
                    TriggerDebugMessage($"memory: unmap failed, base not found 0x{Address:X}");
                return false;
            }

            if (!UnmapImage && Region.Flags.HasFlag(AllocationType.Image))
            {
                if (Debug)
                    TriggerDebugMessage($"memory: unmap denied image base=0x{Address:X} size=0x{Region.Size:X}");
                return false;
            }

            bool HostBacked = Region.IsCommitted || !Region.IsReserved;
            if (HostBacked && !_emulator.UnmapMemory(Address, AlignToPageSize(Region.Size)))
            {
                if (Debug)
                    TriggerDebugMessage($"memory: unmap failed base=0x{Address:X} size=0x{Region.Size:X} error={GetLastError()}");
                return false;
            }

            RemoveMemoryRegion(Region);
            AddFreedRegion(Region.BaseAddress, Region.Size);
            if (Debug)
                TriggerDebugMessage($"memory: unmapped base=0x{Address:X} size=0x{Region.Size:X}");
            return true;
        }

        public void AddFreedRegion(ulong BaseAddress, ulong Size)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (BaseAddress == 0 || Size == 0)
                return;

            ulong Start = BaseAddress;
            ulong End = BaseAddress + Size;

            int lo = 0, hi = _freedmemory.Count - 1, firstTouch = _freedmemory.Count;
            while (lo <= hi)
            {
                int mid = lo + ((hi - lo) >> 1);
                ulong midEnd = _freedmemory[mid].BaseAddress + _freedmemory[mid].Size;
                if (midEnd >= Start)
                {
                    firstTouch = mid;
                    hi = mid - 1;
                }
                else
                {
                    lo = mid + 1;
                }
            }

            int lastTouch = firstTouch;
            for (; lastTouch < _freedmemory.Count && _freedmemory[lastTouch].BaseAddress <= End; lastTouch++)
            {
                FreedRange Region = _freedmemory[lastTouch];
                Start = Math.Min(Start, Region.BaseAddress);
                End = Math.Max(End, Region.BaseAddress + Region.Size);
            }

            FreedRange Merged = new FreedRange(Start, End - Start);
            if (lastTouch == firstTouch)
            {
                _freedmemory.Insert(firstTouch, Merged);
                return;
            }

            _freedmemory[firstTouch] = Merged;
            if (lastTouch - firstTouch > 1)
                _freedmemory.RemoveRange(firstTouch + 1, lastTouch - firstTouch - 1);
        }

        public ulong GetSuitableBaseAddress(ulong Size, ulong Alignment, ulong Lowest)
        {
            ulong AlignedSize = AlignToPageSize(Size);
            ulong SearchFrom = Lowest;

            while (TryFindFreeBaseAddress(AlignedSize, Alignment, SearchFrom, MaxAddress, out ulong Candidate))
            {
                if (!IsRegionFreed(Candidate, WholeMemory: false))
                    return Candidate;

                SearchFrom = Candidate + Alignment;
            }

            return 0;
        }

        private void PrivilegedInstructionHandler()
        {
            using RankedLock.Scope KernelScope = EnterKernelLockScope();
            SchedulerRefreshRequested = true;
            if (Debug)
                TriggerDebugMessage($"cpu: privileged instruction at 0x{ReadRegister(IPRegister):X}");
            Guest.HandlePrivilegedInstruction(this);
        }

        private void InvalidInstructionHandler()
        {
            using RankedLock.Scope KernelScope = EnterKernelLockScope();
            SchedulerRefreshRequested = true;
            if (Debug)
                TriggerDebugMessage($"cpu: invalid instruction at 0x{ReadRegister(IPRegister):X}");
            Guest.HandleInvalidInstruction(this);
        }

        private bool InterruptHandler(uint interrupt_number)
        {
            if (interrupt_number == Guest.SyscallGateVector)
                return RunGuestSyscall(interrupt_number);

            bool Handled = false;
            using (EnterKernelLockScope())
            {
                if (Debug)
                    TriggerDebugMessage($"cpu: interrupt 0x{interrupt_number:X} at 0x{ReadRegister(IPRegister):X}");
                long EpochBeforeCallback = WakeSignal.Current;
                long Mark = HoldMark();
                try
                {
                    // An unhandled vector leaves IP on the faulting instruction, which re-faults forever.
                    Handled = Guest.TryHandleInterrupt(this, interrupt_number);
                    if (!Handled && (Settings.Flags & LogFlags.Issues) != 0)
                        TriggerEventMessage($"[-] Unhandled CPU interrupt 0x{interrupt_number:X} at 0x{ReadRegister(IPRegister):X}.", LogFlags.Issues);
                }
                catch (Exception ex)
                {
                    SchedulerRefreshRequested = true;
                    Utils.LogError($"[GuestInterrupt] Error: {ex.Message}");
                }

                NoteHold(HoldSite.GuestCallback, Mark);
                ScanWakeupsAfterCallback(EpochBeforeCallback);
            }

            if (OwnWorker is SchedulerWorker Own && Own.DeferredFreeWaitDue)
                WaitForDeferredFrees(Own);
            return Handled;
        }

        /// <summary>
        /// Makes a thread that the running thread woke runnable. Real hardware runs the woken thread on another
        /// core at once. A waker whose slice can be capped keeps running, because it usually wakes more threads
        /// or blocks soon. Otherwise its slice ends here, so the woken thread does not wait for the full quantum.
        /// </summary>
        internal void YieldSliceAfterWake(EmulatedThread WokenThread, bool EndSlice = false)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            if (WokenThread != null && MlfqLevels > 0)
                EnqueueMlfqThread(WokenThread, MlfqReadyQueues, MlfqQueuedThreads, MlfqLevels, MlfqSchedulerTick, WokeThread: true);
            else
                SchedulerRefreshRequested = true;

            if (!EndSlice && _emulator.TryLimitSlice(WakeSliceLimitMicroseconds))
                return;

            if (CurrentThread != null && CurrentThread.State == EmulatedThreadState.Running)
                CurrentThread.State = EmulatedThreadState.Ready;

            _emulator.StopEmulation();
        }

        // For a wake whose woken threads the scheduler already holds.
        internal void LimitSliceAfterWake()
        {
            if (!_emulator.TryLimitSlice(WakeSliceLimitMicroseconds))
                _emulator.StopEmulation();
        }

        private const int WakeSliceLimitMicroseconds = 500;

        // NT only yields to a thread that is ready to run (KeYieldExecution).
        internal bool HasThreadReadyForYield()
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            if (SchedulerRefreshRequested || WakeSignal.Current != LastScannedWakeEpoch || ElapsedPerformanceCounts >= EarliestWaitDeadline
                || GuestThreads is { HasReady: true })
                return true;

            foreach (int Tid in MlfqQueuedThreads)
            {
                if (Threads.TryGetValue((uint)Tid, out EmulatedThread Thread) && IsMlfqRunnableThread(Thread))
                    return true;
            }

            return false;
        }

        private void StopAfterSyntheticInstruction(ulong NextIp)
        {
            SchedulerRefreshRequested = true;
            if (Debug)
                TriggerDebugMessage($"cpu: synthetic instruction stop nextIp=0x{NextIp:X}");
            WriteRegister(IPRegister, NextIp);
            _emulator.StopEmulation();
        }

        private const string ProcessorBrandString = "Intel(R) Core(TM) i7-9700K CPU @ 3.60GHz";

        private static (uint Eax, uint Ebx, uint Ecx, uint Edx) ReadProcessorBrandLeaf(uint Leaf)
        {
            Span<byte> Chunk = stackalloc byte[16];
            int BaseOffset = (int)(Leaf - 0x80000002u) * 16;
            for (int Index = 0; Index < Chunk.Length; Index++)
            {
                int StringIndex = BaseOffset + Index;
                Chunk[Index] = StringIndex < ProcessorBrandString.Length ? (byte)ProcessorBrandString[StringIndex] : (byte)0;
            }

            return (BinaryPrimitives.ReadUInt32LittleEndian(Chunk), BinaryPrimitives.ReadUInt32LittleEndian(Chunk.Slice(4)),
                BinaryPrimitives.ReadUInt32LittleEndian(Chunk.Slice(8)), BinaryPrimitives.ReadUInt32LittleEndian(Chunk.Slice(12)));
        }

        // Instruction sets that the Unicorn processor model translates and that need no OS enable.
        private const uint TranslatedLeaf1Ecx = (1u << 0) | (1u << 1) | (1u << 9) | (1u << 13) | (1u << 19) | (1u << 20) | (1u << 22) | (1u << 23) | (1u << 25) | (1u << 30);
        private const uint TranslatedLeaf1Edx = (1u << 0) | (1u << 4) | (1u << 5) | (1u << 8) | (1u << 15) | (1u << 19) | (1u << 23) | (1u << 24) | (1u << 25) | (1u << 26);
        private const uint TranslatedLeaf7Ebx = (1u << 3) | (1u << 8) | (1u << 9);
        private const uint TranslatedExtendedEcx = (1u << 0) | (1u << 5) | (1u << 8);
        private const uint LongModeBit = 1u << 29;
        private const uint TranslatedExtendedEdx = (1u << 11) | (1u << 20) | (1u << 27) | LongModeBit;

        private const uint ExtendedLeafBase = 0x80000000;
        private const uint ExtendedFeatureLeaf = 0x80000001;
        private const uint LastHostExtendedLeaf = 0x80000006;
        private const uint CacheLeaf = 4;
        private const uint StructuredFeatureLeaf = 7;
        private const uint MaxCacheSubLeaves = 16;

        private static readonly Dictionary<ulong, (uint Eax, uint Ebx, uint Ecx, uint Edx)> ProcessorLeaves = BuildProcessorLeaves();

        private static ulong ProcessorLeafKey(uint Leaf, uint SubLeaf) => ((ulong)Leaf << 32) | SubLeaf;

        private static Dictionary<ulong, (uint Eax, uint Ebx, uint Ecx, uint Edx)> BuildProcessorLeaves()
        {
            var Leaves = System.Runtime.Intrinsics.X86.X86Base.IsSupported ? ReadHostProcessorLeaves() : FixedProcessorLeaves();
            Leaves[ProcessorLeafKey(0x80000007, 0)] = (0, 0, 0, 1u << 8);
            Leaves[ProcessorLeafKey(0x80000008, 0)] = (0x00003030, 0, 0, 0);
            return Leaves;
        }

        private static Dictionary<ulong, (uint Eax, uint Ebx, uint Ecx, uint Edx)> ReadHostProcessorLeaves()
        {
            static (uint Eax, uint Ebx, uint Ecx, uint Edx) Read(uint Leaf, uint SubLeaf)
            {
                (int Eax, int Ebx, int Ecx, int Edx) = System.Runtime.Intrinsics.X86.X86Base.CpuId(unchecked((int)Leaf), unchecked((int)SubLeaf));
                return ((uint)Eax, (uint)Ebx, (uint)Ecx, (uint)Edx);
            }

            var Leaves = new Dictionary<ulong, (uint Eax, uint Ebx, uint Ecx, uint Edx)>();
            var Basic = Read(0, 0);
            var Extended = Read(ExtendedLeafBase, 0);
            Leaves[ProcessorLeafKey(0, 0)] = Basic;
            Leaves[ProcessorLeafKey(ExtendedLeafBase, 0)] = (Math.Max(Extended.Eax, 0x80000008), Extended.Ebx, Extended.Ecx, Extended.Edx);

            var Features = Read(1, 0);
            Leaves[ProcessorLeafKey(1, 0)] = (Features.Eax, (Features.Ebx & 0xFF00) | (1u << 16), Features.Ecx & TranslatedLeaf1Ecx, Features.Edx & TranslatedLeaf1Edx);

            if (Basic.Eax >= 2)
                Leaves[ProcessorLeafKey(2, 0)] = Read(2, 0);

            if (Basic.Eax >= CacheLeaf)
            {
                for (uint SubLeaf = 0; SubLeaf < MaxCacheSubLeaves; SubLeaf++)
                {
                    var Cache = Read(CacheLeaf, SubLeaf);
                    if ((Cache.Eax & 0x1F) == 0)
                        break;

                    // EAX[31:14] count the processors and cores that share the cache, and the guest has one processor.
                    Leaves[ProcessorLeafKey(CacheLeaf, SubLeaf)] = (Cache.Eax & 0x3FFF, Cache.Ebx, Cache.Ecx, Cache.Edx);
                }
            }

            if (Basic.Eax >= StructuredFeatureLeaf)
                Leaves[ProcessorLeafKey(StructuredFeatureLeaf, 0)] = (0, Read(StructuredFeatureLeaf, 0).Ebx & TranslatedLeaf7Ebx, 0, 0);

            if (Extended.Eax >= ExtendedFeatureLeaf)
            {
                var ExtendedFeatures = Read(ExtendedFeatureLeaf, 0);
                Leaves[ProcessorLeafKey(ExtendedFeatureLeaf, 0)] = (ExtendedFeatures.Eax, ExtendedFeatures.Ebx, ExtendedFeatures.Ecx & TranslatedExtendedEcx, ExtendedFeatures.Edx & TranslatedExtendedEdx);
            }

            for (uint Leaf = ExtendedFeatureLeaf + 1; Leaf <= LastHostExtendedLeaf && Leaf <= Extended.Eax; Leaf++)
                Leaves[ProcessorLeafKey(Leaf, 0)] = Read(Leaf, 0);

            return Leaves;
        }

        private static Dictionary<ulong, (uint Eax, uint Ebx, uint Ecx, uint Edx)> FixedProcessorLeaves()
        {
            var Leaves = new Dictionary<ulong, (uint Eax, uint Ebx, uint Ecx, uint Edx)>
            {
                [ProcessorLeafKey(0, 0)] = (0x00000019, 0x756E6547, 0x6C65746E, 0x49656E69),
                [ProcessorLeafKey(1, 0)] = (0x000106A5, (8u << 8) | (1u << 16), (1u << 0) | (1u << 9) | (1u << 13) | (1u << 19) | (1u << 20) | (1u << 23), TranslatedLeaf1Edx),
                [ProcessorLeafKey(StructuredFeatureLeaf, 0)] = (0, 1u << 9, 0, 0),
                [ProcessorLeafKey(ExtendedLeafBase, 0)] = (0x80000008, 0, 0, 0),
                [ProcessorLeafKey(ExtendedFeatureLeaf, 0)] = (0, 0, 1u << 0, TranslatedExtendedEdx),
            };

            for (uint Leaf = 0x80000002; Leaf <= 0x80000004; Leaf++)
                Leaves[ProcessorLeafKey(Leaf, 0)] = ReadProcessorBrandLeaf(Leaf);

            return Leaves;
        }

        private static (uint Eax, uint Ebx, uint Ecx, uint Edx) ReadProcessorLeaf(uint Leaf, uint SubLeaf, bool LongMode)
        {
            ProcessorLeaves.TryGetValue(ProcessorLeafKey(Leaf, HasSubLeaves(Leaf) ? SubLeaf : 0), out var Values);
            if (Leaf == ExtendedFeatureLeaf && !LongMode)
                Values.Edx &= ~LongModeBit;

            return Values;
        }

        private static bool HasSubLeaves(uint Leaf) => Leaf == CacheLeaf || Leaf == StructuredFeatureLeaf;

        private static CpuIdLeaf[] BuildCpuIdTable(bool LongMode)
        {
            CpuIdLeaf[] Table = new CpuIdLeaf[ProcessorLeaves.Count];
            int Index = 0;
            foreach (ulong Key in ProcessorLeaves.Keys)
            {
                uint Leaf = (uint)(Key >> 32);
                uint SubLeaf = (uint)Key;
                var (Eax, Ebx, Ecx, Edx) = ReadProcessorLeaf(Leaf, SubLeaf, LongMode);
                Table[Index++] = new CpuIdLeaf(Leaf, SubLeaf, HasSubLeaves(Leaf), Eax, Ebx, Ecx, Edx);
            }
            return Table;
        }

        private bool CPUID_Handler()
        {
            if (_emulator.CpuIdSource != CpuIdSource.CoreHook)
                return false;

            bool Is64BitGuest = _binary.Architecture == BinaryArchitecture.x64;
            uint Leaf = Is64BitGuest ? (uint)ReadRegister(Registers.UC_X86_REG_RAX) : ReadRegister32(Registers.UC_X86_REG_EAX);
            uint SubLeaf = Is64BitGuest ? (uint)ReadRegister(Registers.UC_X86_REG_RCX) : ReadRegister32(Registers.UC_X86_REG_ECX);

            void WriteCpuidOutputs(uint Eax, uint Ebx, uint Ecx, uint Edx)
            {
                if (Is64BitGuest)
                {
                    WriteRegister(Registers.UC_X86_REG_RAX, Eax);
                    WriteRegister(Registers.UC_X86_REG_RBX, Ebx);
                    WriteRegister(Registers.UC_X86_REG_RCX, Ecx);
                    WriteRegister(Registers.UC_X86_REG_RDX, Edx);
                    return;
                }

                WriteRegister32(Registers.UC_X86_REG_EAX, Eax);
                WriteRegister32(Registers.UC_X86_REG_EBX, Ebx);
                WriteRegister32(Registers.UC_X86_REG_ECX, Ecx);
                WriteRegister32(Registers.UC_X86_REG_EDX, Edx);
            }

            try
            {
                var (out_eax, out_ebx, out_ecx, out_edx) = ReadProcessorLeaf(Leaf, SubLeaf, Is64BitGuest);
                WriteCpuidOutputs(out_eax, out_ebx, out_ecx, out_edx);
                if ((Settings.Flags & LogFlags.CPUID) != 0)
                    TriggerEventMessage($"[+] CPUID instruction was executed with the leaf 0x{Leaf:X}, subleaf 0x{SubLeaf:X} at 0x{ReadRegister(IPRegister):X}. => EAX=0x{out_eax:X} EBX=0x{out_ebx:X} ECX=0x{out_ecx:X} EDX=0x{out_edx:X}", LogFlags.CPUID);
                return true;
            }
            catch
            {
                WriteCpuidOutputs(0, 0, 0, 0);
                return true;
            }
        }

        internal ulong GetEmulatedTimestampCounter()
        {
            ulong Counter = GetEmulatedPerformanceCounter();
            return Counter > ulong.MaxValue / TscTicksPerQpcTick ? ulong.MaxValue : Counter * TscTicksPerQpcTick;
        }

        // A backend with a real TSC answers from it, so a thread's clock never steps into another domain.
        private ulong ReadGuestTimestampCounter()
        {
            if (!_emulator.TimestampCounterIsEmulated && _emulator.TryReadTimestampCounter(out ulong Counter) && Counter != 0)
                return Counter;

            return GetEmulatedTimestampCounter();
        }

        private bool RDTSC_Handler()
        {
            ulong IP = ReadRegister(IPRegister);
            ulong ticks = ReadGuestTimestampCounter();

            if (_binary.Architecture == BinaryArchitecture.x64)
            {
                WriteRegister(Registers.UC_X86_REG_RAX, (uint)ticks);
                WriteRegister(Registers.UC_X86_REG_RDX, (uint)(ticks >> 32));
            }
            else
            {
                WriteRegister32(Registers.UC_X86_REG_EAX, (uint)ticks);
                WriteRegister32(Registers.UC_X86_REG_EDX, (uint)(ticks >> 32));
            }

            if ((Settings.Flags & LogFlags.RDTSC) != 0)
                TriggerEventMessage($"[+] RDTSC Instruction Executed at 0x{IP:X}.", LogFlags.RDTSC);

            return true;
        }

        private bool RDTSCP_Handler()
        {
            ulong IP = ReadRegister(IPRegister);
            ulong ticks = ReadGuestTimestampCounter();

            if (_binary.Architecture == BinaryArchitecture.x64)
            {
                WriteRegister(Registers.UC_X86_REG_RAX, (uint)ticks);
                WriteRegister(Registers.UC_X86_REG_RDX, (uint)(ticks >> 32));
                WriteRegister(Registers.UC_X86_REG_RCX, (uint)CurrentProcessorNumber);
            }
            else
            {
                WriteRegister32(Registers.UC_X86_REG_EAX, (uint)ticks);
                WriteRegister32(Registers.UC_X86_REG_EDX, (uint)(ticks >> 32));
                WriteRegister32(Registers.UC_X86_REG_ECX, (uint)CurrentProcessorNumber);
            }

            if ((Settings.Flags & LogFlags.RDTSCP) != 0)
                TriggerEventMessage($"[+] RDTSCP Instruction Executed at 0x{IP:X}.", LogFlags.RDTSCP);

            return true;
        }

        internal ulong AllocateThreadStack(ulong StackSize)
        {
            return MapUniqueAddress(StackSize, MemoryProtection.ReadWrite);
        }

        public EmulatedThread CreateEmulatedThread(ulong StartAddress, string Name = null!, ulong Parameter = 0, ulong? StackSizeOverride = null, int BasePriority = 8)
        {
            return Guest.CreateEmulatedThread(this, StartAddress, Name, Parameter, StackSizeOverride, BasePriority);
        }

        private int[] GetGprBatchRegs()
        {
            int[] Regs = _gprBatchRegs;
            if (Regs == null)
            {
                Regs = IsX86Guest
                    ? new int[GprBatchCount32]
                    {
                        (int)Registers.UC_X86_REG_EAX, (int)Registers.UC_X86_REG_EBX,
                        (int)Registers.UC_X86_REG_ECX, (int)Registers.UC_X86_REG_EDX,
                        (int)Registers.UC_X86_REG_ESI, (int)Registers.UC_X86_REG_EDI,
                        (int)Registers.UC_X86_REG_EBP, (int)Registers.UC_X86_REG_ESP,
                        IPRegister,                    (int)Registers.UC_X86_REG_EFLAGS
                    }
                    : new int[GprBatchCount]
                    {
                        (int)Registers.UC_X86_REG_RAX, (int)Registers.UC_X86_REG_RBX,
                        (int)Registers.UC_X86_REG_RCX, (int)Registers.UC_X86_REG_RDX,
                        (int)Registers.UC_X86_REG_RSI, (int)Registers.UC_X86_REG_RDI,
                        (int)Registers.UC_X86_REG_RBP, (int)Registers.UC_X86_REG_RSP,
                        (int)Registers.UC_X86_REG_R8,  (int)Registers.UC_X86_REG_R9,
                        (int)Registers.UC_X86_REG_R10, (int)Registers.UC_X86_REG_R11,
                        (int)Registers.UC_X86_REG_R12, (int)Registers.UC_X86_REG_R13,
                        (int)Registers.UC_X86_REG_R14, (int)Registers.UC_X86_REG_R15,
                        IPRegister,                    (int)Registers.UC_X86_REG_EFLAGS
                    };
                _gprBatchRegs = Regs;
            }
            return Regs;
        }

        public void SaveContext(EmulatedThread t)
        {
            if (t == null || t.Context == null) return;
            SaveContext(t, _emulator.IsThreadResident(t.ThreadId));
        }

        // A resident thread's processor keeps its vector state, so only its general registers are read back.
        private void SaveContext(EmulatedThread t, bool Resident)
        {
            if (t == null || t.Context == null) return;
            ReadGprBatch(t.Context);
            if (!Resident)
                SaveFloatingPointState(t.Context);
        }

        internal ulong[] RegisterScratch => Worker.GprScratch ??= new ulong[GprBatchCount];

        private ulong[] ReadRegisters(int[] Batch)
        {
            ulong[] Vals = RegisterScratch;
            Array.Clear(Vals, 0, Batch.Length);
            _emulator.ReadRegisterBatch(Batch, Vals, Batch.Length);
            return Vals;
        }

        private void SaveFloatingPointState(CpuContext c)
        {
            _emulator.ReadVectorState(c.Xmm, c.YmmHigh);
            _emulator.ReadX87State(c.X87, ref c.FPSW, ref c.FPTAG);
            ulong[] Vals = ReadRegisters(FpControlWordsBatch);
            c.FPCW = Vals[0];
            c.MXCSR = Vals[1];
        }

        private void LoadFloatingPointState(CpuContext c)
        {
            _emulator.WriteVectorState(c.Xmm, c.YmmHigh);
            _emulator.WriteX87State(c.X87, c.FPSW, c.FPTAG);
            ulong[] Vals = RegisterScratch;
            Vals[0] = c.FPCW;
            Vals[1] = c.MXCSR;
            _emulator.WriteRegisterBatch(FpControlWordsBatch, Vals, FpControlWordsBatch.Length);
        }

        // FPSW is saved and loaded with the x87 state.
        private static readonly int[] FpControlWordsBatch = { (int)Registers.UC_X86_REG_FPCW, (int)Registers.UC_X86_REG_MXCSR };

        /// <param name="ymmHigh">Pass null to read only XMM0-15 and skip the XSAVE transfer.</param>
        public bool ReadThreadVectorState(EmulatedThread t, ulong[] xmm, ulong[] ymmHigh, bool FromSavedContext = false)
        {
            if (t == null || t.Context == null) return false;
            EmulatedThread current = CurrentThread;
            if (!FromSavedContext && ReferenceEquals(t, current))
                return ReadProcessorVectorState(xmm, ymmHigh);

            if (!FromSavedContext && _emulator.IsThreadResident(t.ThreadId))
            {
                _emulator.SelectThread(t.ThreadId);
                bool read = ReadProcessorVectorState(xmm, ymmHigh);
                if (current != null) _emulator.SelectThread(current.ThreadId);
                return read;
            }

            Array.Copy(t.Context.Xmm, xmm, t.Context.Xmm.Length);
            if (ymmHigh != null)
                Array.Copy(t.Context.YmmHigh, ymmHigh, t.Context.YmmHigh.Length);
            return true;
        }

        private bool ReadProcessorVectorState(ulong[] xmm, ulong[] ymmHigh)
            => ymmHigh == null ? _emulator.ReadXmmRegisters(xmm) : _emulator.ReadVectorState(xmm, ymmHigh);

        // SaveContext does not copy FPCW, FPSW and MXCSR out of a resident thread's processor.
        public void RefreshThreadFpControl(EmulatedThread t)
        {
            EmulatedThread current = CurrentThread;
            if (t == null || t.Context == null || ReferenceEquals(t, current) || !_emulator.IsThreadResident(t.ThreadId))
                return;

            _emulator.SelectThread(t.ThreadId);
            ReadFpControl(out t.Context.FPCW, out t.Context.FPSW, out t.Context.MXCSR);
            if (current != null) _emulator.SelectThread(current.ThreadId);
        }

        public void StoreThreadFpControl(EmulatedThread t)
        {
            EmulatedThread current = CurrentThread;
            if (t == null || t.Context == null || ReferenceEquals(t, current) || !_emulator.IsThreadResident(t.ThreadId))
                return;

            _emulator.SelectThread(t.ThreadId);
            WriteFpControl(t.Context.FPCW, t.Context.FPSW, t.Context.MXCSR);
            if (current != null) _emulator.SelectThread(current.ThreadId);
        }

        private static readonly int[] FpControlBatch =
        {
            (int)Registers.UC_X86_REG_FPCW, (int)Registers.UC_X86_REG_FPSW, (int)Registers.UC_X86_REG_MXCSR,
        };

        public void ReadFpControl(out ulong Fpcw, out ulong Fpsw, out ulong MxCsr)
        {
            ulong[] Vals = ReadRegisters(FpControlBatch);
            Fpcw = Vals[0]; Fpsw = Vals[1]; MxCsr = Vals[2];
        }

        public void WriteFpControl(ulong Fpcw, ulong Fpsw, ulong? MxCsr)
        {
            ulong[] Vals = RegisterScratch;
            Vals[0] = Fpcw; Vals[1] = Fpsw; Vals[2] = MxCsr.GetValueOrDefault();
            _emulator.WriteRegisterBatch(FpControlBatch, Vals, MxCsr.HasValue ? 3 : 2);
        }

        public void WriteThreadDebugRegisters(EmulatedThread t)
        {
            if (t == null || t.Context == null) return;
            EmulatedThread current = CurrentThread;
            if (ReferenceEquals(t, current))
            {
                WriteDebugRegisterBatch(t.Context, DebugRegisterBatch.Length);
                GuestThreads?.NoteHostOnly(t);
                return;
            }

            if (!_emulator.IsThreadResident(t.ThreadId))
                return;

            _emulator.SelectThread(t.ThreadId);
            WriteDebugRegisterBatch(t.Context, DebugRegisterBatch.Length);
            if (current != null) _emulator.SelectThread(current.ThreadId);
        }

        public bool WriteThreadVectorState(EmulatedThread t, ulong[] xmm, ulong[] ymmHigh)
        {
            if (t == null || t.Context == null) return false;
            Array.Copy(xmm, t.Context.Xmm, t.Context.Xmm.Length);
            Array.Copy(ymmHigh, t.Context.YmmHigh, t.Context.YmmHigh.Length);

            EmulatedThread current = CurrentThread;
            if (ReferenceEquals(t, current))
                return _emulator.WriteVectorState(xmm, ymmHigh);

            if (!_emulator.IsThreadResident(t.ThreadId))
                return true;

            _emulator.SelectThread(t.ThreadId);
            bool written = _emulator.WriteVectorState(xmm, ymmHigh);
            if (current != null) _emulator.SelectThread(current.ThreadId);
            return written;
        }

        public bool ReadGprBatch(CpuContext c)
        {
            if (c == null) return false;
            int[] Regs = GetGprBatchRegs();
            ulong[] Vals = RegisterScratch;
            if (!_emulator.ReadRegisterBatch(Regs, Vals, Regs.Length))
                return false;
            c.RAX = Vals[0]; c.RBX = Vals[1]; c.RCX = Vals[2]; c.RDX = Vals[3];
            c.RSI = Vals[4]; c.RDI = Vals[5]; c.RBP = Vals[6]; c.RSP = Vals[7];
            if (Regs.Length == GprBatchCount32)
            {
                c.RIP = Vals[8]; c.RFLAGS = Vals[9];
                return true;
            }
            c.R8 = Vals[8]; c.R9 = Vals[9]; c.R10 = Vals[10]; c.R11 = Vals[11];
            c.R12 = Vals[12]; c.R13 = Vals[13]; c.R14 = Vals[14]; c.R15 = Vals[15];
            c.RIP = Vals[16]; c.RFLAGS = Vals[17];
            return true;
        }

        public void WriteGprBatch(CpuContext c)
        {
            if (c == null) return;
            int[] Regs = GetGprBatchRegs();
            ulong[] Vals = RegisterScratch;
            Vals[0] = c.RAX; Vals[1] = c.RBX; Vals[2] = c.RCX; Vals[3] = c.RDX;
            Vals[4] = c.RSI; Vals[5] = c.RDI; Vals[6] = c.RBP; Vals[7] = c.RSP;
            if (Regs.Length == GprBatchCount32)
            {
                Vals[8] = c.RIP; Vals[9] = c.RFLAGS;
            }
            else
            {
                Vals[8] = c.R8; Vals[9] = c.R9; Vals[10] = c.R10; Vals[11] = c.R11;
                Vals[12] = c.R12; Vals[13] = c.R13; Vals[14] = c.R14; Vals[15] = c.R15;
                Vals[16] = c.RIP; Vals[17] = c.RFLAGS;
            }
            _emulator.WriteRegisterBatch(Regs, Vals, Regs.Length);
        }

        public void LoadContext(EmulatedThread t)
        {
            if (t == null) return;
            LoadContext(t, !_emulator.IsThreadResident(t.ThreadId));
        }

        // A resident thread's processor still holds its vector state and debug registers, so a switch does not reload them.
        private void LoadContext(EmulatedThread t, bool LoadVectorState)
        {
            if (t == null || t.Context == null) return;

            EnterSwitchedContext(t);
            WriteGprBatch(t.Context);
            if (LoadVectorState)
            {
                LoadFloatingPointState(t.Context);
                LoadDebugRegisters(t.Context);
            }
            Guest.OnThreadContextLoaded(this, t);
        }

        private void EnterSwitchedContext(EmulatedThread t)
        {
            if (!t.SwitchingContext)
                return;

            if (!IsX86Guest)
                t.Context.RIP = t.Context.RIP - 2;
            t.SwitchingContext = false;
        }

        // DR6 is last so that a load can skip it.
        private static readonly int[] DebugRegisterBatch =
        {
            (int)Registers.UC_X86_REG_DR0, (int)Registers.UC_X86_REG_DR1, (int)Registers.UC_X86_REG_DR2,
            (int)Registers.UC_X86_REG_DR3, (int)Registers.UC_X86_REG_DR7, (int)Registers.UC_X86_REG_DR6,
        };

        private void LoadDebugRegisters(CpuContext c) => WriteDebugRegisterBatch(c, DebugRegisterBatch.Length - 1);

        // Returned in CONTEXT order, where DR6 comes before DR7.
        public void ReadLiveDebugRegisters(CpuContext c, Span<ulong> Values)
        {
            ulong[] Vals = ReadRegisters(DebugRegisterBatch);
            Values[0] = Vals[0]; Values[1] = Vals[1]; Values[2] = Vals[2]; Values[3] = Vals[3];
            Values[4] = Vals[5]; Values[5] = Vals[4];
            if (c == null)
                return;

            Span<ulong> Requested = stackalloc ulong[] { c.DR0, c.DR1, c.DR2, c.DR3 };
            ulong Limit = _emulator.MaxMappableAddress;
            for (int i = 0; i < Requested.Length; i++)
            {
                if (Requested[i] > Limit)
                {
                    Values[i] = Requested[i];
                    Values[5] |= c.DR7 & BreakpointEnables(i);
                }
            }
        }

        private static readonly int[] SelectorBatch =
        {
            (int)Registers.UC_X86_REG_CS, (int)Registers.UC_X86_REG_SS, (int)Registers.UC_X86_REG_DS,
            (int)Registers.UC_X86_REG_ES, (int)Registers.UC_X86_REG_FS, (int)Registers.UC_X86_REG_GS,
        };

        public void ReadLiveSelectors(CpuContext c)
        {
            ulong[] Vals = ReadRegisters(SelectorBatch);
            c.CS = Vals[0]; c.SS = Vals[1]; c.DS = Vals[2]; c.ES = Vals[3]; c.FS = Vals[4]; c.GS = Vals[5];
        }

        // A kernel enters user code on the code selector of the guest, also when the thread was in the other code mode. Unicorn
        // runs on selectors of its own, with RPL 0.
        internal void EnterUserCode(ulong CodeSelector)
        {
            ulong Current = ReadRegister(Registers.UC_X86_REG_CS);
            if ((Current & 3) == 3 && Current != CodeSelector)
                WriteRegister(Registers.UC_X86_REG_CS, CodeSelector);
        }

        // Only the backend's own pages sit above MaxMappableAddress, so a breakpoint there could never hit guest memory.
        private void WriteDebugRegisterBatch(CpuContext c, int Count)
        {
            ulong[] Vals = RegisterScratch;
            Vals[0] = c.DR0; Vals[1] = c.DR1; Vals[2] = c.DR2; Vals[3] = c.DR3; Vals[4] = c.DR7; Vals[5] = c.DR6;
            ulong Limit = _emulator.MaxMappableAddress;
            for (int i = 0; i < 4; i++)
            {
                if (Vals[i] > Limit)
                {
                    Vals[i] = 0;
                    Vals[4] &= ~BreakpointEnables(i);
                }
            }

            _emulator.WriteRegisterBatch(DebugRegisterBatch, Vals, Count);
        }

        private static ulong BreakpointEnables(int Index) => 3UL << (Index * 2);

        private void SwitchToThread(EmulatedThread next, bool BoundThisSwitch = false, bool? WasResident = null)
        {
            EmulatedThread cur = CurrentThreadCache;
            if (!SmpEnabled && cur != null && !CurrentContextSaved && cur.State != EmulatedThreadState.Terminated)
                SaveContext(cur);
            CurrentContextSaved = false;
            CurrentThreadId = (int)next.ThreadId;
            CurrentThreadCache = next;
            bool Resident = WasResident ?? _emulator.IsThreadResident(next.ThreadId);
            bool FirstResidentLoad = BoundThisSwitch || (!Resident && BindThreadProcessor(next));
            if (!SmpEnabled || _emulator.SupportsThreadResidency)
                _emulator.SelectThread(next.ThreadId);
            MoveToAffinity(next);
            SchedulerWorker Self = Worker;
            Self.StartedFromSaveArea = FirstResidentLoad && TryStartFromSaveArea(next);
            if (!Self.StartedFromSaveArea)
                LoadContext(next, FirstResidentLoad || !Resident);
            GuestThreads?.Attach(next);
        }

        // NT: the number that a thread reads is always one that its affinity allows.
        private static int AllowedProcessor(EmulatedThread? Thread, int Own)
            => Thread == null || (Thread.AffinityMask >> Own & 1) != 0 ? Own : System.Numerics.BitOperations.TrailingZeroCount(Thread.AffinityMask);

        private void MoveToAffinity(EmulatedThread Thread)
        {
            if (_emulator.ProcessorIndex is not int Index)
                return;

            int Own = Index % Guest.ReportedProcessors;
            _emulator.SetProcessorNumber(Own, AllowedProcessor(Thread, Own));
        }

        internal void SetThreadAffinity(EmulatedThread Thread, ulong Mask)
        {
            using (SchedulerLock.EnterScope())
            {
                Thread.AffinityMask = Mask;
                GuestThreads?.NoteAffinity(Thread);
            }

            if (ReferenceEquals(Thread, CurrentThread))
                MoveToAffinity(Thread);
            else
                StopThreadRun(Thread);
        }

        internal int CurrentProcessorNumber => AllowedProcessor(CurrentThread, (_emulator.ProcessorIndex ?? WorkerIndex) % Guest.ReportedProcessors);

        private bool _threadProcessorsExhausted;

        private bool BindThreadProcessor(EmulatedThread Thread)
        {
            if (!_emulator.SupportsThreadResidency || Thread.State == EmulatedThreadState.Terminated)
                return false;

            // The pool flag changes with the binds it describes, so a release between a failed bind and the flag
            // cannot lose its reset.
            using (MappingLock.EnterScope())
            {
                if (_threadProcessorsExhausted)
                    return false;
                if (_emulator.TryBindThread(Thread.ThreadId))
                    return true;
            }

            using (SchedulerLock.EnterScope())
            {
                foreach (EmulatedThread Other in Threads.Values)
                    if (Other.State == EmulatedThreadState.Terminated && Other.HostWorker == -1)
                        ReleaseThreadProcessor(Other);
            }

            if (_emulator.TryBindThread(Thread.ThreadId))
                return true;

            bool Evicted = EvictLeastRecentlyRunProcessor(Thread);
            using (MappingLock.EnterScope())
            {
                if (Evicted && _emulator.TryBindThread(Thread.ThreadId))
                    return true;

                _threadProcessorsExhausted = true;
                return false;
            }
        }

        // A resident thread's saved context has no vector state, so read the victim's before eviction.
        private bool EvictLeastRecentlyRunProcessor(EmulatedThread Thread)
        {
            // The victim is claimed, so no worker dispatches it while its processor goes. Terminated threads are not
            // candidates, as the sweep before eviction unbinds them.
            EmulatedThread Victim = null;
            ThreadClaim Claim;
            using (SchedulerLock.EnterScope())
            {
                using (MappingLock.EnterScope())
                {
                    for (int i = 0; i < ThreadOrder.Count; i++)
                    {
                        if (!Threads.TryGetValue((uint)ThreadOrder[i], out EmulatedThread Candidate))
                            continue;
                        if (ReferenceEquals(Candidate, Thread) || Candidate.HostWorker != -1 || Candidate.State == EmulatedThreadState.Terminated
                            || Candidate.Context == null || !_emulator.IsThreadResident(Candidate.ThreadId))
                            continue;
                        if (Victim == null || Candidate.LastRunTick < Victim.LastRunTick)
                            Victim = Candidate;
                    }
                }

                if (Victim == null || !TryClaimThread(Victim, out Claim))
                    return false;
            }

            using ThreadClaim VictimClaim = Claim;
            UnbindSaved(Victim);
            return true;
        }

        private void UnbindSaved(EmulatedThread Thread)
        {
            _emulator.SelectThread(Thread.ThreadId);
            SaveFloatingPointState(Thread.Context);
            _emulator.UnbindThread(Thread.ThreadId);
        }

        // Under SchedulerLock, for a thread that no worker runs. Its whole state is in Context then.
        internal void TakeProcessorFrom(EmulatedThread Thread)
        {
            if (!_emulator.IsThreadResident(Thread.ThreadId))
                return;

            EmulatedThread Current = CurrentThread;
            using (MappingLock.EnterScope())
            {
                UnbindSaved(Thread);
                _threadProcessorsExhausted = false;
            }

            if (Current != null)
                _emulator.SelectThread(Current.ThreadId);
        }

        internal void ReleaseThreadProcessor(EmulatedThread Thread)
        {
            GuestThreads?.ClosePlace(Thread);
            using RankedLock.Scope MappingScope = MappingLock.EnterScope();
            if (!_emulator.IsThreadResident(Thread.ThreadId))
                return;
            _emulator.UnbindThread(Thread.ThreadId);
            _threadProcessorsExhausted = false;
        }

        public List<EmulatedThread> GetThreadsSnapshot()
        {
            List<EmulatedThread> Snapshot = new List<EmulatedThread>(Threads.Count);
            foreach (var Thread in Threads.Values)
                Snapshot.Add(Thread);

            Snapshot.Sort((a, b) => a.ThreadId.CompareTo(b.ThreadId));
            return Snapshot;
        }

        public bool TryGetThread(uint ThreadId, out EmulatedThread Thread)
        {
            return Threads.TryGetValue(ThreadId, out Thread);
        }

        public bool TrySwitchToThread(uint ThreadId)
        {
            if (!Threads.TryGetValue(ThreadId, out EmulatedThread Thread) || Thread == null || Thread.Context == null)
                return false;

            if (Thread.State == EmulatedThreadState.Terminated || Thread.HostWorker != -1)
                return false;

            CurrentContextSaved = false;
            SwitchToThread(Thread);
            return CurrentThreadId == (int)ThreadId;
        }

        public bool TrySuspendThread(uint ThreadId, out int PreviousSuspendCount)
        {
            PreviousSuspendCount = 0;
            if (!Threads.TryGetValue(ThreadId, out EmulatedThread Thread) || Thread == null || Thread.State == EmulatedThreadState.Terminated)
                return false;

            SuspendThread(Thread, out PreviousSuspendCount, false);
            SchedulerRefreshRequested = true;
            return true;
        }

        /// <summary>
        /// Releases the threads that <see cref="BinaryEmulatorSettings.StartSuspended"/> holds. For a process
        /// created suspended, this is what a resume of its initial thread means.
        /// </summary>
        public void ResumeSuspendedStart()
        {
            if (StartSuspendedReleased)
                return;

            // The resume can arrive before the scheduler ever held the threads, so record it either way.
            StartSuspendedReleased = true;

            if (!StartSuspendedApplied)
                return;

            StartSuspendedApplied = false;

            foreach (EmulatedThread Thread in Threads.Values)
                ResumeThread(Thread, out _);

            SchedulerRefreshRequested = true;
        }

        public bool TryResumeThread(uint ThreadId, out int PreviousSuspendCount)
        {
            PreviousSuspendCount = 0;
            if (!Threads.TryGetValue(ThreadId, out EmulatedThread Thread) || Thread == null || Thread.State == EmulatedThreadState.Terminated)
                return false;

            ResumeThread(Thread, out PreviousSuspendCount);
            SchedulerRefreshRequested = true;
            return true;
        }

        public bool TryTerminateThread(uint ThreadId, int ExitCode = 0)
        {
            if (!Threads.TryGetValue(ThreadId, out EmulatedThread Thread) || Thread == null || Thread.State == EmulatedThreadState.Terminated)
                return false;

            bool Current = CurrentThreadId == (int)ThreadId;
            if (Current && Thread.Context != null)
                SaveContext(Thread);
            using ThreadClaim Claim = Current ? default : WaitUntilParked(Thread);

            using (SchedulerLock.EnterScope())
            {
                if (Thread.State == EmulatedThreadState.Terminated)
                    return false;

                Thread.ExitCode = ExitCode;
                MarkThreadTerminated(Thread);
            }
            SchedulerRefreshRequested = true;
            return true;
        }

        // Every thread end goes through here, so waiters see it and the wake epoch moves.
        internal void MarkThreadTerminated(EmulatedThread Thread)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            GuestThreads?.TakeBack(Thread);
            Thread.State = EmulatedThreadState.Terminated;
            Guest.OnThreadEnded(this, Thread);
            Thread.WaitActive = false;
            Thread.WaitHandles = null;
            Thread.WaitDeadline = -1;
            WakeSignal.Bump();
        }

        private static int ClampInt(int Value, int Min, int Max)
        {
            if (Value < Min) return Min;
            if (Value > Max) return Max;
            return Value;
        }

        internal void SuspendThread(EmulatedThread Thread, out int PreviousSuspendCount, bool StopIfCurrentThread)
        {
            PreviousSuspendCount = 0;

            if (Thread == null)
                return;

            using (SchedulerLock.EnterScope())
            {
                GuestThreads?.TakeBack(Thread);
                PreviousSuspendCount = Thread.SuspendCount;
                Thread.SuspendCount = PreviousSuspendCount + 1;

                if (Thread.SuspendCount > 0
                    && (Thread.State == EmulatedThreadState.Ready || Thread.State == EmulatedThreadState.Running || Thread.State == EmulatedThreadState.Exception))
                    Thread.State = EmulatedThreadState.Suspended;
            }

            if (StopIfCurrentThread)
            {
                if (!IsX86Guest)
                    _emulator.WriteRegister(IPRegister, _emulator.ReadRegister(IPRegister) + 2);
                _emulator.StopEmulation();
            }
            else
            {
                StopThreadRun(Thread);
            }
        }

        internal void ResumeThread(EmulatedThread Thread, out int PreviousSuspendCount)
        {
            PreviousSuspendCount = 0;

            if (Thread == null)
                return;

            using (SchedulerLock.EnterScope())
            {
                PreviousSuspendCount = Thread.SuspendCount;

                if (Thread.SuspendCount > 0)
                    Thread.SuspendCount--;

                if (Thread.SuspendCount == 0 && Thread.State == EmulatedThreadState.Suspended)
                {
                    UnfileWait(Thread);
                    Thread.State = EmulatedThreadState.Ready;
                    WakeSignal.Bump();
                }
            }
        }

        private static int GetMlfqLevelForPriority(int Priority, int Levels)
        {
            if (Levels <= 1)
                return 0;

            Priority = ClampInt(Priority, 0, 31);

            // Level 0 is highest priority, Level (Levels - 1) is lowest priority.
            int Level = ((31 - Priority) * Levels) / 32;

            if (Level < 0) return 0;
            if (Level >= Levels) return Levels - 1;
            return Level;
        }

        private static void BuildMlfqQuanta(uint BaseQuantumInstructions, int Levels, uint[] Quanta)
        {
            if (Levels < 1 || Quanta == null || Quanta.Length == 0)
                return;

            Quanta[0] = BaseQuantumInstructions == 0 ? 1U : BaseQuantumInstructions;

            for (int i = 1; i < Levels && i < Quanta.Length; i++)
            {
                uint Prev = Quanta[i - 1];
                if (Prev > uint.MaxValue / 2)
                    Quanta[i] = uint.MaxValue;
                else
                    Quanta[i] = Prev * 2;
            }
        }

        private bool IsMlfqRunnableThread(EmulatedThread Thread)
        {
            SchedulerLock.AssertHeld(nameof(IsMlfqRunnableThread));
            if (Thread == null || Thread.HostWorker != -1)
                return false;

            if (Thread.State == EmulatedThreadState.Terminated)
                return false;

            if (Thread.SuspendCount > 0 || Thread.State == EmulatedThreadState.Suspended)
                return false;

            if (GuestThreads?.Holds(Thread) == true)
                return false;

            if (Guest.HasPendingGuestWork(this, Thread))
                return true;

            return Thread.State == EmulatedThreadState.Ready ||
                   Thread.State == EmulatedThreadState.Running ||
                   Thread.State == EmulatedThreadState.Exception;
        }

        internal void CompleteThreadWait(EmulatedThread Thread)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            if (Debug && Thread != null)
            {
                if (Debug)
                    TriggerDebugMessage($"scheduler: wait satisfied tid={Thread.ThreadId} index={Thread.WaitSatisfiedIndex} timedOut={Thread.WaitTimedOut}");
            }

            UnfileWait(Thread);
            AssertWaitLockHeld(Thread, nameof(IGuestEnvironment.OnThreadWaitSatisfied));
            Guest.OnThreadWaitSatisfied(this, Thread);

            Thread.WaitActive = false;
            Thread.WaitHandles = null;
            Thread.WaitDeadline = -1;
            Thread.WaitAll = false;
            Thread.WaitTimedOut = false;
            Thread.WaitSatisfiedIndex = -1;
            Thread.WaitClaimed = false;
            Thread.State = EmulatedThreadState.Ready;
        }

        // A waker without KernelLock leaves a wait that needs it to the scan that its signal's bump starts.
        internal bool TryWakeWaiter(EmulatedThread Thread)
        {
            if (WaitCheckNeedsKernelLock(Thread))
                return false;

            if (Thread.HostWorker != -1 && Thread != CurrentThread)
            {
                TryClaimWait(Thread, ElapsedPerformanceCounts);
                return false;
            }

            if (!TrySatisfyThreadWait(Thread, ElapsedPerformanceCounts))
                return false;

            CompleteThreadWait(Thread);
            return true;
        }

        // A waker that finds the wait of a thread another worker runs satisfies it, as NT's dispatcher does, and
        // leaves the completion to that worker, whose SaveContext would overwrite one written into Context now.
        internal bool TryClaimWait(EmulatedThread Thread, long Now)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            if (Thread == CurrentThread || Thread.WaitClaimed || Thread.State != EmulatedThreadState.Waiting || !Thread.WaitActive)
                return false;

            if (CanSkipWaitCheck(Thread, Now) || !TrySatisfyThreadWait(Thread, Now))
                return false;

            Thread.WaitClaimed = true;
            return true;
        }

        private bool UpdateMlfqThreadWakeup(EmulatedThread Thread, Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, long SchedulerTick, long Now, long ScanEpoch, ref long EarliestDeadline)
        {
            SchedulerLock.AssertHeld(nameof(UpdateMlfqThreadWakeup));
            bool Changed = false;

            if (Thread == null)
                return false;

            if (Thread.HostWorker != -1)
            {
                // A claim refuses the current thread, so its own wait is not deferred for one.
                if (Thread == CurrentThread || !DeferWaitCheck(Thread))
                    TryClaimWait(Thread, Now);
                return false;
            }

            if (Thread.WaitClaimed && Thread.WaitActive
                && (Thread.State == EmulatedThreadState.Waiting || (Thread.State == EmulatedThreadState.Suspended && Thread.SuspendCount == 0)))
            {
                CompleteThreadWait(Thread);
                Changed = true;
            }
            else if (Thread.State == EmulatedThreadState.Suspended && Thread.SuspendCount == 0)
            {
                if (Debug)
                    TriggerDebugMessage($"scheduler: resumed suspended tid={Thread.ThreadId}");

                Thread.State = EmulatedThreadState.Ready;
                Changed = true;
            }
            else if (Thread.State == EmulatedThreadState.Waiting && Thread.WaitActive && !DeferWaitCheck(Thread))
            {
                bool Check = !CanSkipWaitCheck(Thread, Now);
                if (Check && TrySatisfyThreadWait(Thread, Now))
                {
                    if (IdleGaps != null && !IsDeadlineExpired(Thread.WaitDeadline100ns, Now))
                    {
                        if (WakeScanIterating && ScanHasSeenAll)
                            IdleGaps.FoundUnannounced(this, LastScannedWakeEpoch, Now / TimeSpan.TicksPerMillisecond - LastFullWakeupScanTick, "wait " + WaitKindOf(Thread));
                        else
                            IdleGaps.WaitEnded(this, Worker.Index, WaitKindOf(Thread));
                    }

                    CompleteThreadWait(Thread);
                    Changed = true;
                }
                else
                {
                    if (Check)
                        NoteWaitCheckFailed(Thread, ScanEpoch);

                    if (TryFileWait(Thread, Now))
                        return false;
                }
            }

            if (Thread.State == EmulatedThreadState.Waiting && Thread.WaitActive && Thread.WaitDeadline100ns != -1 && Thread.WaitDeadline100ns < EarliestDeadline)
                EarliestDeadline = Thread.WaitDeadline100ns;

            if (!Changed && WakeScanIterating)
                CheckReadyAnnounced(Thread, InQueue);
            EnqueueMlfqThread(Thread, ReadyQueues, InQueue, Levels, SchedulerTick, WokeThread: Changed);
            return Changed;
        }

        // A wait on a deferred list was visited by the last scan but not checked.
        private bool ScanHasSeenAll => WakeSignal.Current == LastScannedWakeEpoch && DeferredWaitChecks == 0;

        private void CheckReadyAnnounced(EmulatedThread Thread, HashSet<int> InQueue)
        {
            if (IdleGaps != null && ScanHasSeenAll && IsMlfqRunnableThread(Thread) && !InQueue.Contains((int)Thread.ThreadId))
                IdleGaps.FoundUnannounced(this, LastScannedWakeEpoch, EmulatedTickCount64 - LastFullWakeupScanTick, "ready thread");
        }

        private bool DeferWaitCheck(EmulatedThread Thread)
        {
            if (!WaitCheckNeedsKernelLock(Thread))
                return false;

            Worker.DeferredWaits.Add((Thread, Thread.WaitGeneration));
            DeferredWaitChecks++;
            return true;
        }

        private bool WaitCheckNeedsKernelLock(EmulatedThread Thread) =>
            !KernelLockCovered && Thread.WaitActive && (Guest.WaitNeedsKernelLock(this, Thread) || Guest.WaitPrefersKernelLock(this, Thread));

        // Runs with no lock held. A wait that ended or started again since the scan is skipped.
        private void CheckDeferredWaits(Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, long SchedulerTick)
        {
            SchedulerWorker Self = Worker;
            if (Self.DeferredWaits.Count == 0)
                return;

            using (EnterKernelLockScope())
            using (SchedulerLock.EnterScope())
            {
                long Mark = HoldMark();
                long Now = ElapsedPerformanceCounts;
                long Epoch = WakeSignal.Current;
                long EarliestDeadline = EarliestWaitDeadline;
                foreach ((EmulatedThread Thread, long Generation) in Self.DeferredWaits)
                {
                    if (Thread.WaitGeneration == Generation && Thread.WaitActive && !IsWaitFiled(Thread))
                        UpdateMlfqThreadWakeup(Thread, ReadyQueues, InQueue, Levels, SchedulerTick, Now, Epoch, ref EarliestDeadline);
                }

                PublishWaitDeadline(EarliestDeadline);
                DeferredWaitChecks -= Self.DeferredWaits.Count;
                Self.DeferredWaits.Clear();
                NoteHold(HoldSite.DeferredWaitCheck, Mark);
            }
        }

        private bool UpdateMlfqWakeups(Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, long SchedulerTick)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            long ScanEpoch = WakeSignal.Current;
            long OwnBumps = WakeSignal.BumpsByThisThread;
            bool OthersBumped;
            bool Changed = false;
            long EarliestDeadline = long.MaxValue;
            long Now = ElapsedPerformanceCounts;

            IndexNewThreads();

            WakeScanIterating = true;
            UnfileWokenWaits(Now);
            if (Now - LastFiledWaitSweepTick >= FiledWaitSweepIntervalMs * TimeSpan.TicksPerMillisecond)
                SweepFiledWaits(Now);

            (WakeScanWoken, WakeScanRound) = (WakeScanRound, WakeScanWoken);
            WakeScanRound.Sort(_orderKeyComparer);

            List<EmulatedThread> Merged = WakeScanMerged;
            int Listed = 0;
            int Woken = 0;
            while (Listed < WakeScanList.Count || Woken < WakeScanRound.Count)
            {
                EmulatedThread Thread = Woken >= WakeScanRound.Count || (Listed < WakeScanList.Count && WakeScanList[Listed].OrderKey < WakeScanRound[Woken].OrderKey)
                    ? WakeScanList[Listed++]
                    : WakeScanRound[Woken++];

                Changed |= VisitWakeScanThread(Thread, ReadyQueues, InQueue, Levels, SchedulerTick, Now, ScanEpoch, ref EarliestDeadline, out bool Keep);
                if (Keep)
                    Merged.Add(Thread);
            }

            WakeScanMerged = WakeScanList;
            WakeScanMerged.Clear();
            WakeScanList = Merged;
            WakeScanRound.Clear();

            // A visit can signal objects with filed waiters.
            long Served;
            int Rounds = 0;
            while (true)
            {
                Served = WakeSignal.Current;
                OthersBumped = Served - ScanEpoch != WakeSignal.BumpsByThisThread - OwnBumps;
                UnfileWokenWaits(Now);
                if (WakeScanWoken.Count == 0)
                    break;

                (WakeScanWoken, WakeScanRound) = (WakeScanRound, WakeScanWoken);
                if (++Rounds > MaxWakeScanRounds)
                {
                    for (int i = 0; i < WakeScanRound.Count; i++)
                        InsertByOrderKey(WakeScanList, WakeScanRound[i]);
                    WakeScanRound.Clear();
                    Served = ScanEpoch;
                    break;
                }

                WakeScanRound.Sort(_orderKeyComparer);
                for (int i = 0; i < WakeScanRound.Count; i++)
                {
                    EmulatedThread Thread = WakeScanRound[i];
                    Changed |= VisitWakeScanThread(Thread, ReadyQueues, InQueue, Levels, SchedulerTick, Now, ScanEpoch, ref EarliestDeadline, out bool Keep);
                    if (Keep)
                        InsertByOrderKey(WakeScanList, Thread);
                }

                WakeScanRound.Clear();
            }

            WakeScanIterating = false;

            // A producer without SchedulerLock can end a wait that this scan had visited before.
            if (PostedInWakeScan || OthersBumped)
            {
                PostedInWakeScan = false;
                Served = ScanEpoch;
            }

            if (Debug)
            {
                int LiveInMap = 0;
                foreach (var kvp in Threads)
                {
                    if (kvp.Value != null && kvp.Value.State != EmulatedThreadState.Terminated)
                        LiveInMap++;
                }

                int LiveInOrder = 0;
                foreach (EmulatedThread Thread in LiveThreads)
                {
                    if (Thread.State != EmulatedThreadState.Terminated)
                        LiveInOrder++;
                }

                if (LiveInMap != LiveInOrder)
                    TriggerDebugMessage($"scheduler: thread order mismatch map={LiveInMap} order={LiveInOrder}");
            }

            PublishWaitDeadline(Math.Min(EarliestFiledDeadline, EarliestDeadline));
            LastScannedWakeEpoch = Served;
            LastFullWakeupScanTick = EmulatedTickCount64;
            SlicesSinceFullWakeupScan = 0;

            return Changed;
        }

        // A guest without Windows thread state decides its waits by handle value.
        private bool TrySatisfyGuestHandles(EmulatedThread Thread, List<ulong> Handles)
        {
            if (Thread.WaitAll)
            {
                for (int i = 0; i < Handles.Count; i++)
                {
                    if (!Guest.IsHandleSignaled(this, Handles[i]))
                        return false;
                }

                Thread.WaitSatisfiedIndex = 0;
                return true;
            }

            for (int i = 0; i < Handles.Count; i++)
            {
                if (!Guest.IsHandleSignaled(this, Handles[i]))
                    continue;

                Thread.WaitSatisfiedIndex = i;
                return true;
            }

            return false;
        }

        private bool VisitWakeScanThread(EmulatedThread Thread, Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, long SchedulerTick, long Now, long ScanEpoch, ref long EarliestDeadline, out bool Keep)
        {
            bool Changed = false;
            if (Thread.State == EmulatedThreadState.Terminated && Thread.HostWorker == -1)
                ThreadOrderHasDead = true;
            else if (!IsWaitFiled(Thread))
                Changed = UpdateMlfqThreadWakeup(Thread, ReadyQueues, InQueue, Levels, SchedulerTick, Now, ScanEpoch, ref EarliestDeadline);

            // The take-back of a thread that waits in guest ring 0 lists it again.
            Keep = Thread.State != EmulatedThreadState.Terminated && !IsWaitFiled(Thread) && (Thread.Place == 0 || !GuestThreads!.Holds(Thread));
            if (!Keep)
                Thread.InWakeScanList = false;

            return Changed;
        }

        internal void AddToWakeScan(EmulatedThread Thread)
        {
            SchedulerLock.AssertHeld(nameof(AddToWakeScan));
            if (Thread == null || Thread.InWakeScanList)
                return;

            if (Thread.State == EmulatedThreadState.Terminated)
            {
                ThreadOrderHasDead = true;
                return;
            }

            if (Thread.OrderKey == 0)
                Thread.OrderKey = ++NextThreadOrderKey;

            Thread.InWakeScanList = true;
            if (WakeScanIterating)
                WakeScanWoken.Add(Thread);
            else
                InsertByOrderKey(WakeScanList, Thread);
        }

        private static void InsertByOrderKey(List<EmulatedThread> List, EmulatedThread Thread)
        {
            int Count = List.Count;
            if (Count == 0 || List[Count - 1].OrderKey < Thread.OrderKey)
            {
                List.Add(Thread);
                return;
            }

            int Index = List.BinarySearch(Thread, _orderKeyComparer);
            List.Insert(Index < 0 ? ~Index : Index, Thread);
        }

        // NT: the first thread that waited for an object is the first that gets it.
        private static void SortByArrivalDistinct(List<EmulatedThread> List)
        {
            List.Sort(static (A, B) => A.WaitArrival.CompareTo(B.WaitArrival));

            int Kept = 0;
            for (int i = 0; i < List.Count; i++)
            {
                if (Kept != 0 && ReferenceEquals(List[Kept - 1], List[i]))
                    continue;

                List[Kept++] = List[i];
            }

            List.RemoveRange(Kept, List.Count - Kept);
        }

        // While the scheduler runs, ThreadOrder only grows at its end and only TrimDeadThreadsFromOrder removes
        // from it. Returns the WakeScanList index of the first added thread.
        private int IndexNewThreads()
        {
            if (IndexedThreadOrderCount > ThreadOrder.Count)
            {
                RebuildWakeScan();
                return 0;
            }

            int First = WakeScanList.Count;
            for (int i = IndexedThreadOrderCount; i < ThreadOrder.Count; i++)
            {
                if (Threads.TryGetValue((uint)ThreadOrder[i], out EmulatedThread Thread) && Thread != null && !Thread.InWakeScanList)
                {
                    Thread.OrderKey = ++NextThreadOrderKey;
                    AddToWakeScan(Thread);
                }
            }

            IndexedThreadOrderCount = ThreadOrder.Count;
            return First;
        }

        // The debugger can rewrite ThreadOrder while the scheduler is stopped.
        private void RebuildWakeScan()
        {
            UnfileAllWaits();

            for (int i = 0; i < WakeScanList.Count; i++)
                WakeScanList[i].InWakeScanList = false;

            foreach (EmulatedThread Thread in Threads.Values)
            {
                if (Thread == null)
                    continue;

                Thread.InWakeScanList = false;
                Thread.OrderKey = 0;
            }

            WakeScanList.Clear();
            WakeScanWoken.Clear();
            NextThreadOrderKey = 0;
            IndexedThreadOrderCount = 0;
            IndexNewThreads();
        }

        private bool TryGetNextWaitSleepMs(out int SleepMs, int MaxSleepMs = 10)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            SleepMs = 0;

            long Now = ElapsedPerformanceCounts;
            long BestDelta = FiledDeadlineCount != 0 ? EarliestFiledDeadline - Now : long.MaxValue;
            if (BestDelta <= 0)
                return true;

            for (int i = 0; i < WakeScanList.Count; i++)
            {
                EmulatedThread Thread = WakeScanList[i];
                if (Thread.State != EmulatedThreadState.Waiting || !Thread.WaitActive || Thread.WaitDeadline100ns == -1)
                    continue;

                long Delta = Thread.WaitDeadline100ns - Now;

                if (Delta <= 0)
                    return true;

                if (Delta < BestDelta)
                    BestDelta = Delta;
            }

            if (TryGetNextWindowsTimerSleepMs(out int TimerSleepMs, MaxSleepMs))
            {
                if (BestDelta == long.MaxValue || TimerSleepMs < DelayMilliseconds(BestDelta))
                {
                    SleepMs = TimerSleepMs;
                    return true;
                }
            }

            if (BestDelta == long.MaxValue)
                return false;

            SleepMs = Math.Clamp(DelayMilliseconds(BestDelta), 1, MaxSleepMs);

            return true;
        }

        private void TrimDeadThreadsFromOrder()
        {
            AssertKernelLockHeld(nameof(TrimDeadThreadsFromOrder));

            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            ThreadOrderHasDead = false;
            for (int i = ThreadOrder.Count - 1; i >= 0; i--)
            {
                int Tid = ThreadOrder[i];
                if (!Threads.TryGetValue((uint)Tid, out EmulatedThread Thread) || Thread == null || Thread.State == EmulatedThreadState.Terminated)
                {
                    ThreadOrder.RemoveAt(i);
                    if (i < IndexedThreadOrderCount)
                        IndexedThreadOrderCount--;
                }
            }
        }

        private void EnqueueMlfqThread(EmulatedThread t, Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, long SchedulerTick,
            bool WokeThread = false)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            if (t == null)
                return;

            if (!IsMlfqRunnableThread(t))
                return;

            int Tid = (int)t.ThreadId;
            if (!InQueue.Add(Tid))
                return;

            int Level = GetMlfqLevelForPriority(t.EffectivePriority, Levels);
            t.QueueLevel = Level;
            t.LastReadyTick = SchedulerTick;

            ReadyQueues[Level].Enqueue(Tid);
            PublishQueuedLevel();

            if (t.TicksSinceWait >= LongRunTicks || System.Numerics.BitOperations.PopCount(t.LongRuns) >= LongRunsNeeded)
                LongQueuedThreads.Add(Tid);

            // Threads that hand over after a few microseconds run fastest on the workers that are awake. A longer run is
            // worth the wake of a worker of its own.
            int Wanted = LongQueuedThreads.Count;
            if (IdleWorkers == SmpWorkerCount || (WokeThread && InQueue.Count == 1 && IdleWorkers == SmpWorkerCount - 1))
                Wanted = Math.Max(Wanted, 1);
            Wanted = Math.Min(Wanted, IdleWorkers);
            while (ComingWorkers < Wanted)
                WakeIdleWorker();
        }

        private void EnsureMlfqRunnableThreadsEnqueued(Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, long SchedulerTick)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            for (int i = IndexNewThreads(); i < WakeScanList.Count; i++)
            {
                CheckReadyAnnounced(WakeScanList[i], InQueue);
                EnqueueMlfqThread(WakeScanList[i], ReadyQueues, InQueue, Levels, SchedulerTick);
            }
        }

        // The dequeue, the claim and the change to Running are one section, so no other worker sees the thread
        // between them.
        private bool TryDispatchMlfqThread(SchedulerWorker Self, Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, out EmulatedThread Thread, out int SelectedLevel, out EmulatedThreadState StateBefore)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            StateBefore = EmulatedThreadState.Ready;
            bool Found = TryDequeueMlfqThread(ReadyQueues, InQueue, Levels, out Thread, out SelectedLevel);
            PublishQueuedLevel();
            if (!Found)
                return false;

            UnfileWait(Thread);
            AddToWakeScan(Thread);
            Thread.HostWorker = Self.Index;
            Self.DispatchedThread = Thread;
            DispatchedThreads++;
            StateBefore = Thread.State;
            Thread.State = EmulatedThreadState.Running;
            return true;
        }

        private static void NoteRun(EmulatedThread Thread, long Ticks)
        {
            Thread.TicksSinceWait += Ticks;
            if (Thread.State != EmulatedThreadState.Waiting)
                return;

            Thread.LongRuns = (byte)(Thread.LongRuns << 1 | (Thread.TicksSinceWait >= LongRunTicks ? 1 : 0));
            Thread.TicksSinceWait = 0;
        }

        private bool TryDequeueMlfqThread(Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, out EmulatedThread Thread, out int SelectedLevel)
        {
            SchedulerLock.AssertHeld(nameof(TryDequeueMlfqThread));
            Thread = null;
            SelectedLevel = -1;
            if (Volatile.Read(ref GuestEnded) != 0)
                return false;

            int Tried = 0;
            int Level;
            while ((Level = PickMlfqLevel(ReadyQueues, Levels, Tried)) >= 0)
            {
                if (TryTakeReadyThread(ReadyQueues[Level], InQueue, Level, out Thread))
                {
                    ChargeMlfqLevelSkips(ReadyQueues, Levels, Level);
                    SelectedLevel = Level;
                    return true;
                }

                Tried |= 1 << Level;
            }

            return false;
        }

        private bool TryDequeueLevel(Queue<int> ReadyQueue, HashSet<int> InQueue, out EmulatedThread Thread)
        {
            while (ReadyQueue.Count > 0)
            {
                int Tid = ReadyQueue.Dequeue();
                InQueue.Remove(Tid);
                LongQueuedThreads.Remove(Tid);

                if (Threads.TryGetValue((uint)Tid, out Thread) && IsMlfqRunnableThread(Thread))
                    return true;
            }

            Thread = null;
            return false;
        }

        // Guest wait deadlines run on host wall time. Emulator overhead keeps short sleepers always expired, so
        // they enter the boosted queues again on every dispatch and strict priority order never reaches a lower
        // queue. A limit on how often a level is skipped gives the lower queues a share of the dispatches.
        private const int MlfqStarvationSkipLimit = 24;

        private int PickMlfqLevel(Queue<int>[] ReadyQueues, int Levels, int Tried)
        {
            int Best = -1;

            for (int Level = 0; Level < Levels; Level++)
            {
                if ((Tried & (1 << Level)) != 0 || !HasReadyThread(ReadyQueues, Level))
                    continue;

                if (Best < 0)
                    Best = Level;

                if (MlfqLevelSkips[Level] >= MlfqStarvationSkipLimit)
                    return Level;
            }

            return Best;
        }

        private void ChargeMlfqLevelSkips(Queue<int>[] ReadyQueues, int Levels, int SelectedLevel)
        {
            MlfqLevelSkips[SelectedLevel] = 0;

            for (int Level = SelectedLevel + 1; Level < Levels; Level++)
            {
                if (HasReadyThread(ReadyQueues, Level) && MlfqLevelSkips[Level] < int.MaxValue)
                    MlfqLevelSkips[Level]++;
            }
        }

        private const ulong SchedulerRescanInstructions = 1_000_000;
        private const uint FullWakeupScanSliceLimit = 1024;

        private void NoteSliceEnd(uint Work, out bool TimedWaitScanDue)
        {
            _schedulerSlices++;
            _schedulerTotal += Work;
            SlicesSinceFullWakeupScan++;
            if (Work > 1 && (_schedulerPendingInstructions += Work) >= SchedulerRescanInstructions)
            {
                _schedulerPendingInstructions = 0;
                TimedWaitScanDue = true;
                return;
            }

            // A guest whose threads all block early never accumulates instructions, so the fallback sweep is
            // bounded by wall time. The slice count is a second bound that does not depend on the clock.
            TimedWaitScanDue = SlicesSinceFullWakeupScan >= FullWakeupScanSliceLimit
                || ElapsedPerformanceCounts >= EarliestWaitDeadline;
        }

        private bool HasLiveMlfqThread()
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            for (int i = 0; i < ThreadOrder.Count; i++)
            {
                int Tid = ThreadOrder[i];
                if (Threads.TryGetValue((uint)Tid, out EmulatedThread Thread) && Thread != null && Thread.State != EmulatedThreadState.Terminated)
                    return true;
            }

            return false;
        }

        private void RebuildMlfqReadyQueues(Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, long SchedulerTick, long AgingThresholdBudget, int AgingBoost)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            for (int i = 0; i < Levels && i < ReadyQueues.Length; i++)
                ReadyQueues[i]?.Clear();

            InQueue.Clear();
            LongQueuedThreads.Clear();
            if (ThreadOrderHasDead)
                TrimDeadThreadsFromOrder();
            IndexNewThreads();

            for (int i = 0; i < WakeScanList.Count; i++)
            {
                EmulatedThread t = WakeScanList[i];
                if (!IsMlfqRunnableThread(t))
                    continue;

                if (AgingThresholdBudget > 0 && SchedulerTick - t.LastRunTick >= AgingThresholdBudget)
                    t.DynamicBoost = ClampInt(t.DynamicBoost + AgingBoost, -16, 16);

                EnqueueMlfqThread(t, ReadyQueues, InQueue, Levels, SchedulerTick);
            }

            PublishQueuedLevel();
            if (Debug)
                TriggerDebugMessage($"scheduler: rebuilt queues live={ThreadOrder.Count} queued={InQueue.Count} tick={SchedulerTick}");
        }

        public bool RunMlfqScheduler(uint BaseQuantumInstructions = 200000, int Levels = 4, ulong MaxTotalInstructions = 0, uint MaxSlices = 0, long AgingThresholdSlices = 50)
        {
            if (HasEndedForGood)
            {
                TriggerDebugMessage("scheduler: the guest has ended");
                return false;
            }

            if (Volatile.Read(ref GuestEndReported) != 0)
            {
                Volatile.Write(ref GuestEnded, 0);
                Volatile.Write(ref GuestEndReported, 0);
            }

            try
            {
                WakeSignal.BeginRun();
                return RunMlfqSchedulerUntilStop(BaseQuantumInstructions, Levels, MaxTotalInstructions, MaxSlices, AgingThresholdSlices);
            }
            catch
            {
                MarkGuestEnded();
                throw;
            }
            finally
            {
                WakeSignal.EndRun();
                if (Volatile.Read(ref GuestEnded) != 0 && Interlocked.Exchange(ref GuestEndReported, 1) == 0)
                {
                    Guest?.OnGuestEnded(this);
                    if (HasEndedForGood)
                        Gamepads?.StopSources();
                }
            }
        }

        private bool RunMlfqSchedulerUntilStop(uint BaseQuantumInstructions, int Levels, ulong MaxTotalInstructions, uint MaxSlices, long AgingThresholdSlices)
        {
            _emulator.RestoreCodeCache();
            PublishTimestampCounterSource();
            TrimDeadThreadsFromOrder();
            RebuildWakeScan();
            if (ThreadOrder.Count == 0)
            {
                TriggerDebugMessage("scheduler: no threads to run");
                return false;
            }

            if (Levels < 1)
                Levels = 1;
            if (Levels > 32)
                Levels = 32;

            BuildMlfqQuanta(BaseQuantumInstructions, Levels, MlfqQuanta);
            MlfqLevels = Levels;

            Queue<int>[] ReadyQueues = MlfqReadyQueues;
            for (int i = 0; i < Levels; i++)
            {
                if (ReadyQueues[i] == null)
                    ReadyQueues[i] = new Queue<int>();
                else
                    ReadyQueues[i].Clear();

                MlfqLevelSkips[i] = 0;
            }

            HashSet<int> InQueue = MlfqQueuedThreads;
            InQueue.Clear();
            LongQueuedThreads.Clear();

            long AgingThresholdBudget = AgingThresholdSlices <= 0 ? 0 : AgingThresholdSlices;
            int KnownThreadOrderCount = ThreadOrder.Count;

            if (Debug)
                TriggerDebugMessage($"scheduler: start threads={ThreadOrder.Count} levels={Levels} baseQuantum={BaseQuantumInstructions} maxInstructions={MaxTotalInstructions} maxSlices={MaxSlices}");

            if (Settings.StartSuspended && !StartSuspendedApplied && !StartSuspendedReleased)
            {
                StartSuspendedApplied = true;

                foreach (EmulatedThread Thread in Threads.Values)
                    SuspendThread(Thread, out _, false);
            }

            RebuildMlfqReadyQueues(ReadyQueues, InQueue, Levels, 0, AgingThresholdBudget, 1);
            SchedulerRefreshRequested = false;

            // A register written from outside the loop is only captured by a fresh save.
            CurrentContextSaved = false;

            if (!_hostTimerPeriodRaised)
                _hostTimerPeriodRaised = GeneralHelper.BeginHostTimerPeriod();

            _schedulerTotal = 0;
            _schedulerSlices = 0;
            _schedulerPendingInstructions = 0;
            MlfqSchedulerTick = 0;

            SchedulerExiting = false;
            IdleWorkers = 0;
            ComingWorkers = 0;
            HostKicksTaken = WakeSignal.HostKicks;
            ParkWaiters = 0;
            DispatchedThreads = 0;
            DeferredWaitChecks = 0;
            foreach (EmulatedThread Dispatched in Threads.Values)
                Dispatched.HostWorker = -1;

            SmpEnabled = Settings.Smp && (_emulator.SupportsThreadResidency || _emulator.ProcessorLimit > 1);
            if (!SmpEnabled)
            {
                WakeSignal.BeginServing();
                Frames.Hint?.Join();
                try
                {
                    return RunSchedulerLoop(ReadyQueues, InQueue, Levels, MaxTotalInstructions, MaxSlices, AgingThresholdSlices, AgingThresholdBudget, KnownThreadOrderCount);
                }
                finally
                {
                    Frames.Hint?.Leave();
                    WakeSignal.EndServing();
                    ReleaseDispatch(_mainWorker);
                }
            }

            // Another worker may dispatch the thread before this one switches again, so the context loaded
            // before the run is captured here.
            EmulatedThread Loaded;
            using (SchedulerLock.EnterScope())
                Loaded = CurrentThread;
            if (Loaded != null && !CurrentContextSaved && Loaded.State != EmulatedThreadState.Terminated)
                SaveContext(Loaded);
            CurrentContextSaved = true;

            int WorkerCount = ResolveSmpWorkerCount();
            SmpWorkerCount = WorkerCount;
            _workersStopped.Reset();
            _passWithoutBig = Regime == LockRegime.Split;
            SchedulerWorker[] Workers = new SchedulerWorker[WorkerCount];
            Workers[0] = _mainWorker;
            _mainWorker.Quiescence |= 1;
            GuestThreads?.Begin(on: !_dispatchObserved, locksToGoOn: !_passWithoutBig, WorkerCount);
            for (int i = 1; i < WorkerCount; i++)
                Workers[i] = new SchedulerWorker(this, i);
            Volatile.Write(ref _runWorkers, Workers);

            Thread[] Helpers = new Thread[WorkerCount];
            try
            {
                try
                {
                    Helpers[0] = StartSchedulerThread("BrovanSchedulerSweep", RunSweeper);
                    for (int i = 1; i < WorkerCount; i++)
                    {
                        SchedulerWorker Extra = Workers[i];
                        Helpers[i] = StartSchedulerThread($"BrovanScheduler-{i}",
                            () => RunSchedulerWorker(Extra, ReadyQueues, InQueue, Levels, MaxTotalInstructions, MaxSlices, AgingThresholdSlices, AgingThresholdBudget));
                    }
                }
                catch
                {
                    SignalSchedulerExit();
                    throw;
                }

                return RunSchedulerWorker(_mainWorker, ReadyQueues, InQueue, Levels, MaxTotalInstructions, MaxSlices, AgingThresholdSlices, AgingThresholdBudget);
            }
            finally
            {
                for (int i = 0; i < Helpers.Length; i++)
                    Helpers[i]?.Join();

                GuestThreads?.End();
                _passWithoutBig = false;
                _emulator.CompleteDeferredFrees(true);
                foreach (SchedulerWorker Joined in Workers)
                {
                    _instructions += Joined.Instructions;
                    Joined.Instructions = 0;
                }
                Volatile.Write(ref _runWorkers, Array.Empty<SchedulerWorker>());
                SmpEnabled = false;
                ReselectCurrentThread();
                _workersStopped.Set();
            }
        }

        private bool RunSchedulerWorker(SchedulerWorker Worker, Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, ulong MaxTotalInstructions, uint MaxSlices, long AgingThresholdSlices, long AgingThresholdBudget)
        {
            t_worker = Worker;
            if (!_emulator.SupportsThreadResidency)
                _emulator.SelectWorker(Worker.Index);
            WakeSignal.BeginServing();
            Frames.Hint?.Join();
            using (_passWithoutBig ? default : KernelLock.EnterScope())
            {
                try
                {
                    return RunSchedulerLoop(ReadyQueues, InQueue, Levels, MaxTotalInstructions, MaxSlices, AgingThresholdSlices, AgingThresholdBudget, ThreadOrder.Count);
                }
                catch (Exception ex) when (Worker.Index != 0)
                {
                    EndGuestAfter(ex, $"Worker {Worker.Index}");
                    return false;
                }
                finally
                {
                    using (SchedulerLock.EnterScope())
                    {
                        ReleaseDispatch(Worker);
                        if (Worker.HeldThread != null)
                        {
                            ReleaseOwnership(Worker.HeldThread);
                            Worker.HeldThread = null;
                        }
                    }

                    // Any worker leaving ends the run for all of them.
                    SignalSchedulerExit();
                    Frames.Hint?.Leave();
                    WakeSignal.EndServing();
                }
            }
        }

        private bool RunSchedulerLoop(Queue<int>[] ReadyQueues, HashSet<int> InQueue, int Levels, ulong MaxTotalInstructions, uint MaxSlices, long AgingThresholdSlices, long AgingThresholdBudget, int KnownThreadOrderCount)
        {
            SchedulerWorker Self = Worker;
            Self.WakeupScanRequired = true;

            while (true)
            {
                if (DeferredFreeWaitDue(Self))
                    WaitForDeferredFrees(Self);

                // Before the flags, so a bump that follows one after its test ends the idle wait.
                long PassEpoch = WakeSignal.Current;
                long PassHostEpoch = WakeSignal.HostCurrent;
                if (SchedulerExiting)
                    return true;

                // A debugger pause asked for while every thread waits has no slice to end after.
                if (EscapeScheduler)
                {
                    EscapeScheduler = false;
                    return true;
                }

                long SchedulerTick;
                using (SchedulerLock.EnterScope())
                    SchedulerTick = ++MlfqSchedulerTick;
                if (IdleGaps != null)
                {
                    using (SchedulerLock.EnterScope())
                        IdleGaps.BeginPass(this, Self.Index);
                }

                // Code cache upkeep belongs to worker 0, and its resolve clears only the jump caches of the processor
                // that worker 0 runs.
                if (Self.Index == 0)
                    _emulator.MaintainCodeCache();

                long Mark;
                bool HostWorkFinished = false;
                if (Volatile.Read(ref TerminationRequested) != 0 || Guest.HostWorkDelayMs(this) == HostWorkDelay.Due)
                {
                    using (EnterKernelLockScope())
                    {
                        Mark = HoldMark();
                        AssertKernelLockHeld(nameof(IGuestEnvironment.PollHostWork));
                        HostWorkFinished = Guest.PollHostWork(this);
                        NoteHold(HoldSite.PollHostWork, Mark);

                        if (Volatile.Read(ref TerminationRequested) != 0 && Interlocked.Exchange(ref TerminationRequested, 0) != 0)
                        {
                            AssertKernelLockHeld(nameof(IGuestEnvironment.OnTerminationRequested));
                            Guest.OnTerminationRequested(this);
                            StopEmulation();
                            if (Volatile.Read(ref GuestEnded) != 0)
                                return true;
                        }
                    }
                }

                // The aging rebuild takes KernelLock. The wake scan does not.
                bool AgingDue = AgingThresholdSlices > 0 && SchedulerTick % AgingThresholdSlices == 0;
                bool ScanDue;
                bool Scanned = false;
                using (SchedulerLock.EnterScope())
                {
                    GuestThreads?.CollectDeadlines();
                    if (!AgingDue && ThreadOrder.Count != KnownThreadOrderCount)
                    {
                        if (Debug)
                            TriggerDebugMessage($"scheduler: thread list changed old={KnownThreadOrderCount} new={ThreadOrder.Count}");
                        EnsureMlfqRunnableThreadsEnqueued(ReadyQueues, InQueue, Levels, SchedulerTick);
                        KnownThreadOrderCount = ThreadOrder.Count;
                    }

                    ScanDue = !AgingDue && (Self.WakeupScanRequired || SchedulerRefreshRequested || WakeSignal.Current != LastScannedWakeEpoch || HostWorkFinished
                        || ElapsedPerformanceCounts >= EarliestWaitDeadline);
                }

                if (AgingDue)
                {
                    using (EnterKernelLockScope())
                    using (SchedulerLock.EnterScope())
                    {
                        RebuildMlfqReadyQueues(ReadyQueues, InQueue, Levels, SchedulerTick, AgingThresholdBudget, 1);
                        KnownThreadOrderCount = ThreadOrder.Count;
                        Self.WakeupScanRequired = false;
                    }
                }
                else if (ScanDue)
                {
                    Scanned = true;
                    using (SchedulerLock.EnterScope())
                    {
                        if (Debug)
                            TriggerDebugMessage($"scheduler: wakeup scan required={Self.WakeupScanRequired} refresh={SchedulerRefreshRequested} tick={SchedulerTick}");

                        Mark = HoldMark();
                        UpdateMlfqWakeups(ReadyQueues, InQueue, Levels, SchedulerTick);
                        NoteHold(HoldSite.WakeScan, Mark);
                        KnownThreadOrderCount = ThreadOrder.Count;
                        SchedulerRefreshRequested = false;
                        Self.WakeupScanRequired = false;
                    }

                    CheckDeferredWaits(ReadyQueues, InQueue, Levels, SchedulerTick);
                }

                if (!TryDispatchMlfqThread(Self, ReadyQueues, InQueue, Levels, out EmulatedThread ImmaBeEmulatedOOO, out int SelectedLevel, out EmulatedThreadState StateBeforeSlice))
                {
                    // The scan above and its deferred checks saw every wait that this one would, unless something bumped since.
                    if (!Scanned || WakeSignal.Current != Volatile.Read(ref LastScannedWakeEpoch))
                    {
                        using RankedLock.Scope KernelScope = EnterKernelLockScope();
                        using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
                        Mark = HoldMark();
                        UpdateMlfqWakeups(ReadyQueues, InQueue, Levels, SchedulerTick);
                        NoteHold(HoldSite.WakeScan, Mark);
                        KnownThreadOrderCount = ThreadOrder.Count;
                        SchedulerRefreshRequested = false;
                        Self.WakeupScanRequired = false;
                    }

                    if (!TryDispatchMlfqThread(Self, ReadyQueues, InQueue, Levels, out ImmaBeEmulatedOOO, out SelectedLevel, out StateBeforeSlice))
                    {
                        // The checks that end the run are one section under both locks, so no hand-back, host completion
                        // or handler on another worker falls between them.
                        int WaitMs = -1;
                        using (EnterKernelLockScope())
                        using (SchedulerLock.EnterScope())
                        {
                            if (Volatile.Read(ref GuestEnded) != 0)
                                return true;

                            GuestThreads?.CollectDeadlines();
                            if (ThreadOrderHasDead)
                                TrimDeadThreadsFromOrder();
                            KnownThreadOrderCount = ThreadOrder.Count;

                            // A process created suspended has no runnable thread by design, and it still has to serve
                            // session requests until its creator resumes or ends it. A slice on another worker can still make
                            // threads runnable, and a thread made ready since the dispatch runs on the next pass. A wait
                            // check that a scan deferred to its worker can also make one ready.
                            if (InQueue.Count != 0 || GuestThreads is { HasReady: true })
                                WaitMs = 0;
                            else if (DispatchedThreads != 0 || DeferredWaitChecks != 0)
                                WaitMs = SweepIntervalMs;
                            else if (StartSuspendedApplied && !StartSuspendedReleased)
                                WaitMs = TryGetNextWaitSleepMs(out int NextMs, IdleLimitMs) ? NextMs : IdleLimitMs;
                            else if (!HasLiveMlfqThread())
                            {
                                MarkGuestEnded();
                                if (Debug)
                                    TriggerDebugMessage($"scheduler: finished no live threads total={_schedulerTotal} slices={_schedulerSlices}");
                            }
                            // A wait that another worker completed after the scan above is seen on the next pass.
                            else if (WakeSignal.Current != LastScannedWakeEpoch)
                                WaitMs = 0;
                            else if (TryGetNextWaitSleepMs(out int SleepMs, int.MaxValue))
                            {
                                if (Debug)
                                    TriggerDebugMessage($"scheduler: no runnable thread, waiting up to {SleepMs}ms");
                                WaitMs = Math.Min(SleepMs, IdleLimitMs);
                            }
                            else
                            {
                                AssertKernelLockHeld(nameof(IGuestEnvironment.AwaitsHostWork));
                                if (Guest.AwaitsHostWork(this))
                                    WaitMs = IdleLimitMs;
                                else if (Debug)
                                    TriggerDebugMessage($"scheduler: no runnable thread and no pending wakeup total={_schedulerTotal} slices={_schedulerSlices}");
                            }
                        }

                        if (WaitMs < 0)
                            return true;

                        if (WaitMs > 0)
                            IdleWait(WaitMs, PassEpoch, PassHostEpoch);
                        Guest.RefreshGuestClock(this);
                        Self.WakeupScanRequired = true;
                        continue;
                    }
                }

                Mark = HoldMark();

                // Without a processor of its own the thread waits for one rather than sharing processor 0. While this
                // worker owns the thread nothing else binds or evicts it, so its residency is read once per dispatch.
                bool BoundThisSwitch = false;
                bool? ResidentAtDispatch = null;
                if (SmpEnabled && _emulator.SupportsThreadResidency)
                    ResidentAtDispatch = _emulator.IsThreadResident(ImmaBeEmulatedOOO.ThreadId);
                if (ResidentAtDispatch == false)
                {
                    if (!BindThreadProcessor(ImmaBeEmulatedOOO))
                    {
                        using (SchedulerLock.EnterScope())
                        {
                            if (ImmaBeEmulatedOOO.State == EmulatedThreadState.Running)
                                ImmaBeEmulatedOOO.State = StateBeforeSlice;
                            ReleaseDispatch(Self);
                            EnqueueMlfqThread(ImmaBeEmulatedOOO, ReadyQueues, InQueue, Levels, SchedulerTick);
                        }
                        IdleWait(SweepIntervalMs, PassEpoch, PassHostEpoch);
                        Guest.RefreshGuestClock(this);

                        // Every processor may have been busy with a dispatched thread only for the moment of the bind,
                        // so the next attempt looks for a victim again.
                        using (MappingLock.EnterScope())
                            _threadProcessorsExhausted = false;
                        Self.WakeupScanRequired = true;
                        continue;
                    }

                    BoundThisSwitch = true;
                }

                if (CurrentThreadId != (int)ImmaBeEmulatedOOO.ThreadId)
                {
                    if ((Settings.Flags & LogFlags.General) != 0)
                        TriggerEventMessage($"[!] Switching to thread with ID {ImmaBeEmulatedOOO.ThreadId}", LogFlags.General);
                    if (Debug)
                        TriggerDebugMessage($"scheduler: switch {CurrentThreadId} -> {ImmaBeEmulatedOOO.ThreadId} queue={SelectedLevel} state={ImmaBeEmulatedOOO.State} rip=0x{ImmaBeEmulatedOOO.Context?.RIP ?? 0:X}");
                }

                SwitchToThread(ImmaBeEmulatedOOO, BoundThisSwitch, ResidentAtDispatch);

                ulong RipBeforeSlice = ImmaBeEmulatedOOO.Context?.RIP ?? 0;

                uint QuantumInstructions = MlfqQuanta[Math.Max(0, SelectedLevel)];

                if (Debug && (_schedulerSlices < 64 || (_schedulerSlices & 0xFF) == 0))
                {
                    TriggerDebugMessage($"scheduler: run tid={ImmaBeEmulatedOOO.ThreadId} queue={SelectedLevel} quantum={QuantumInstructions} priority={ImmaBeEmulatedOOO.EffectivePriority} boost={ImmaBeEmulatedOOO.DynamicBoost} rip=0x{RipBeforeSlice:X}");
                }
                bool State = false;
                bool SliceRequestedRefresh = false;

                SchedulerRefreshRequested = false;
                Self.SliceStart = _wallClock.ElapsedTicks;
                Self.ThreadChanged = false;
                NoteHold(HoldSite.Dispatch, Mark);
                Mark = HoldMark();
                try
                {
                    Guest.ExecuteThreadSlice(this, ImmaBeEmulatedOOO, QuantumInstructions, out State);
                }
                catch (Exception ex) when (Self.DispatchedThread == null)
                {
                    Utils.LogError($"[Scheduler] Worker {Self.Index} failed between two threads with an unhandled {ex.GetType().Name}: {ex.Message}");
                    SchedulerRefreshRequested = true;
                }
                catch (Exception ex)
                {
                    ImmaBeEmulatedOOO = Self.DispatchedThread;
                    if (Debug)
                        TriggerDebugMessage($"scheduler: slice exception tid={ImmaBeEmulatedOOO.ThreadId} {ex.GetType().Name}: {ex.Message}");

                    Utils.LogError($"[Scheduler] Thread {ImmaBeEmulatedOOO.ThreadId} terminated by an unhandled {ex.GetType().Name}: {ex.Message}");

                    if (ImmaBeEmulatedOOO.State != EmulatedThreadState.Terminated)
                    {
                        ImmaBeEmulatedOOO.ExitCode = unchecked((int)(uint)ImmaBeEmulatedOOO.Context.RAX);
                        MarkThreadTerminated(ImmaBeEmulatedOOO);
                    }

                    SchedulerRefreshRequested = true;
                }
                finally
                {
                    SliceRequestedRefresh = SchedulerRefreshRequested;
                    SchedulerRefreshRequested = false;
                }

                NoteHold(HoldSite.Slice, Mark);
                Mark = HoldMark();
                GuestThreads?.KeepClock();
                Self.StartedFromSaveArea = false;
                if (Self.ThreadChanged)
                {
                    if (Self.DispatchedThread == null)
                    {
                        CurrentContextSaved = true;
                        bool EmptySliceScanDue;
                        using (SchedulerLock.EnterScope())
                            NoteSliceEnd(1, out EmptySliceScanDue);
                        Self.WakeupScanRequired = EmptySliceScanDue || SliceRequestedRefresh;
                        Guest.RefreshGuestClock(this);
                        continue;
                    }

                    ImmaBeEmulatedOOO = Self.DispatchedThread;
                }

                long SliceTicks = _wallClock.ElapsedTicks - Self.SliceStart;
                ImmaBeEmulatedOOO.RunTicks += SliceTicks;
                if (SmpEnabled && _emulator.SupportsThreadResidency)
                    SaveContext(ImmaBeEmulatedOOO, true);
                else
                    SaveContext(ImmaBeEmulatedOOO);
                CurrentContextSaved = true;
                GuestThreads?.Detach(ImmaBeEmulatedOOO);

                // One section hands the thread back, so no other worker sees it released before its state after the
                // slice. A thread that ended keeps its claim until its termination is done.
                bool Escape;
                bool NullCall = false;
                bool Ended = false;
                bool TimedWaitRescanDue = false;
                bool OrderChanged = false;
                bool TotalBudgetReached = false;
                bool SliceBudgetReached = false;
                uint SchedulerSliceWork = 1;

                // A wait the slice started is checked in the section and can reach guest code. Suspend and resume write the
                // state of a dispatched thread, but only the thread's own park entries set WaitActive.
                using (WaitNeedsKernelLock(ImmaBeEmulatedOOO) ? EnterKernelLockScope() : default)
                using (SchedulerLock.EnterScope())
                {
                    ForgetGuestDeadline(ImmaBeEmulatedOOO);
                    Escape = EscapeScheduler;
                    if (Escape)
                        ReleaseDispatch(Self);
                    else
                    {
                        if (State && ImmaBeEmulatedOOO.State != EmulatedThreadState.Terminated)
                        {
                            bool StoppedBeforeQuantum = ImmaBeEmulatedOOO.State != EmulatedThreadState.Running || ImmaBeEmulatedOOO.Context == null || ImmaBeEmulatedOOO.Context.RIP == 0;

                            if (!StoppedBeforeQuantum)
                                SchedulerSliceWork = Math.Max(1U, QuantumInstructions);
                        }

                        ImmaBeEmulatedOOO.InstructionsExecuted += SchedulerSliceWork;
                        NoteSliceEnd(SchedulerSliceWork, out TimedWaitRescanDue);
                        ImmaBeEmulatedOOO.LastRunTick = SchedulerTick;
                        NoteRun(ImmaBeEmulatedOOO, SliceTicks);

                        if (ImmaBeEmulatedOOO.Context?.RIP == 0 && ImmaBeEmulatedOOO.State != EmulatedThreadState.Exception)
                        {
                            if (ImmaBeEmulatedOOO.State != EmulatedThreadState.Terminated)
                            {
                                ImmaBeEmulatedOOO.ExitCode = unchecked((int)(uint)ImmaBeEmulatedOOO.Context!.RAX);
                                NullCall = WinHelper != null;
                                MarkThreadTerminated(ImmaBeEmulatedOOO);
                            }
                        }
                        else if (ImmaBeEmulatedOOO.State == EmulatedThreadState.Running)
                        {
                            ImmaBeEmulatedOOO.State = EmulatedThreadState.Ready;
                        }

                        if (ImmaBeEmulatedOOO.State == EmulatedThreadState.Waiting)
                            ImmaBeEmulatedOOO.DynamicBoost = ClampInt(ImmaBeEmulatedOOO.DynamicBoost + WaitBoost, -16, 16);
                        else if (ImmaBeEmulatedOOO.State == EmulatedThreadState.Exception)
                            ImmaBeEmulatedOOO.DynamicBoost = ClampInt(ImmaBeEmulatedOOO.DynamicBoost - 1, -16, 16);
                        else if (ImmaBeEmulatedOOO.State != EmulatedThreadState.Terminated)
                            ImmaBeEmulatedOOO.DynamicBoost = ClampInt(ImmaBeEmulatedOOO.DynamicBoost - 1, -16, 16);

                        Ended = ImmaBeEmulatedOOO.State == EmulatedThreadState.Terminated;
                        if (!Ended)
                        {
                            ReleaseDispatch(Self);
                            CheckOwnWaitAndEnqueue(ImmaBeEmulatedOOO, ReadyQueues, InQueue, Levels, SchedulerTick);
                        }

                        OrderChanged = ThreadOrder.Count != KnownThreadOrderCount;
                        TotalBudgetReached = MaxTotalInstructions != 0 && _schedulerTotal >= MaxTotalInstructions;
                        SliceBudgetReached = MaxSlices != 0 && _schedulerSlices >= MaxSlices;
                    }
                }

                if (Escape)
                {
                    if (Debug)
                        TriggerDebugMessage($"scheduler: escape requested after slice tid={ImmaBeEmulatedOOO.ThreadId}");

                    EscapeScheduler = false;
                    return true;
                }

                Guest.RefreshGuestClock(this);

                if (NullCall || Ended)
                {
                    using RankedLock.Scope TailScope = EnterKernelLockScope();
                    if (NullCall)
                    {
                        TriggerEventMessage($"[-] Thread {ImmaBeEmulatedOOO.ThreadId} jumped to a NULL address from 0x{RipBeforeSlice:X}.", LogFlags.Issues);
                        TraceCallStack("[-] NULL call");
                    }

                    if (Ended)
                    {
                        AssertKernelLockHeld(nameof(IGuestEnvironment.OnThreadTerminated));
                        Guest.OnThreadTerminated(this, ImmaBeEmulatedOOO);
                        ReleaseThreadProcessor(ImmaBeEmulatedOOO);
                        // A thread that ended its own slice stays in the table until the slice is fully over.
                        if (ImmaBeEmulatedOOO.Unreferenced)
                            ForgetThread(ImmaBeEmulatedOOO.ThreadId);
                        TrimDeadThreadsFromOrder();
                        KnownThreadOrderCount = ThreadOrder.Count;
                        OrderChanged = false;

                        using (SchedulerLock.EnterScope())
                            ReleaseDispatch(Self);
                    }
                }

                Self.WakeupScanRequired = SliceRequestedRefresh || TimedWaitRescanDue || OrderChanged;
                NoteHold(HoldSite.SliceEnd, Mark);

                if (Debug && (_schedulerSlices <= 64 || (_schedulerSlices & 0xFF) == 0 || ImmaBeEmulatedOOO.State != StateBeforeSlice || SliceRequestedRefresh || TimedWaitRescanDue))
                {
                    TriggerDebugMessage($"scheduler: slice tid={ImmaBeEmulatedOOO.ThreadId} {StateBeforeSlice}->{ImmaBeEmulatedOOO.State} work={SchedulerSliceWork} total={_schedulerTotal} rip=0x{RipBeforeSlice:X}->0x{ImmaBeEmulatedOOO.Context?.RIP ?? 0:X} refresh={SliceRequestedRefresh} rescanDue={TimedWaitRescanDue} boost={ImmaBeEmulatedOOO.DynamicBoost}");
                }

                // Between slices a worker runs no thread, so nothing may treat the parked one as current.
                if (SmpEnabled)
                {
                    Self.LastThreadId = Self.CurrentThreadId;
                    Self.CurrentThreadId = -1;
                    Self.CurrentThreadCache = null;
                }

                if ((TotalBudgetReached || SliceBudgetReached) && !HasLiveMlfqThread())
                    MarkGuestEnded();
                if (TotalBudgetReached)
                {
                    if (Debug)
                        TriggerDebugMessage($"scheduler: max instruction budget reached total={_schedulerTotal} slices={_schedulerSlices}");
                    return true;
                }
                if (SliceBudgetReached)
                {
                    if (Debug)
                        TriggerDebugMessage($"scheduler: max slice budget reached total={_schedulerTotal} slices={_schedulerSlices}");
                    return true;
                }
            }
        }

        private string GetAction(BackendMemoryAccessType Type)
        {
            return Type switch
            {
                BackendMemoryAccessType.ReadUnmapped => "read",
                BackendMemoryAccessType.WriteUnmapped => "write",
                BackendMemoryAccessType.FetchUnmapped => "fetch",
                BackendMemoryAccessType.ReadProtected => "read (protected)",
                BackendMemoryAccessType.WriteProtected => "write (protected)",
                BackendMemoryAccessType.FetchProtected => "fetch (protected)",
                _ => "action (unknown)"
            };
        }

        private bool InvalidMemoryHandler(BackendMemoryAccessType Type, ulong Address, uint Size, ulong value)
        {
            using RankedLock.Scope KernelScope = EnterKernelLockScope();
            if (Type == BackendMemoryAccessType.FetchUnmapped && Address == 0 && Guest.EndsThreadOnNullFetch((uint)CurrentThreadId))
                return false;

            if (TryHandleGuardPageViolation(Type, Address, out bool Resume) || TryGrantExecute(Type, Address, out Resume))
            {
                SchedulerRefreshRequested = true;

                if (Resume)
                    _emulator.StopEmulation();

                return false;
            }

            ulong Rip = ReadRegister(IPRegister);
            if ((Settings.Flags & LogFlags.Issues) != 0)
            {
                string RegionInfo = TryFindMemoryRegion(Address, out MemoryRegion FaultRegion)
                    ? $" [region 0x{FaultRegion.BaseAddress:X}+0x{FaultRegion.Size:X} prot={FaultRegion.Protections} win=0x{FaultRegion.Protect:X} special={FaultRegion.SpecialProtections} reserved={FaultRegion.IsReserved} committed={FaultRegion.IsCommitted}]"
                    : " [no region]";
                TriggerEventMessage($"[-] Invalid memory {GetAction(Type)} related to the address 0x{Address:X} at {(WinHelper != null ? DescribeAddress(Rip) : $"0x{Rip:X}")}.{RegionInfo}", LogFlags.Issues);
                if (WinHelper != null)
                    TraceCallStack("[-] Invalid memory");
            }

            bool Continue = false;
            if (Settings.InvalidOperationsCallback != null)
                Continue = Settings.InvalidOperationsCallback.Invoke(Type, Address, Size, value);

            if (Continue)
                return true;

            SchedulerRefreshRequested = true;
            return Guest.HandleInvalidMemory(this, Type, Address, Size, value);
        }

        private void InitializeEmulationEnvironment(BinaryEmulatorSettings Settings)
        {
            if (Settings.HandleInvalidOperations)
            {
                InvalidMemory = InvalidMemoryHandler;
                if (_emulator.AddMemoryHook(1, 0, BackendHookType.MemoryUnmapped | BackendHookType.MemoryProtected, InvalidMemory) == IntPtr.Zero)
                    Utils.LogError($"Couldn't add the invalid-memory hook: {_emulator.GetLastError()}.");
            }

            Interrupt = InterruptHandler;
            if (_emulator.AddInterruptHook(Interrupt) == IntPtr.Zero)
                Utils.LogError($"Couldn't add the interrupt hook: {_emulator.GetLastError()}.");
            _emulator.SetUserInterruptGates(Guest.RaisableFromUserMode);

            if (BackendArch == Arch.X86)
            {
                Syscall = SyscallInstructionHandler;
                if (_emulator.AddInstructionHook(BackendInstructionHook.Syscall, Syscall) == IntPtr.Zero)
                    Utils.LogError($"Couldn't add the syscall hook: {_emulator.GetLastError()}.");

                if (_emulator.CpuIdSource == CpuIdSource.Table)
                {
                    if (!_emulator.ConfigureCpuIdTable(BuildCpuIdTable(_binary.Architecture == BinaryArchitecture.x64)))
                        Utils.LogError($"Couldn't give the backend its CPUID table: {_emulator.GetLastError()}.");
                }
                else
                {
                    CPUID = CPUID_Handler;
                    if (_emulator.AddInstructionBoolHook(BackendInstructionHook.CpuId, CPUID) == IntPtr.Zero)
                        Utils.LogError($"Couldn't add the CPUID hook: {_emulator.GetLastError()}.");
                }

                RDTSC = RDTSC_Handler;
                if (_emulator.AddInstructionBoolHook(BackendInstructionHook.Rdtsc, RDTSC) == IntPtr.Zero)
                    Utils.LogError($"Couldn't add the RDTSC hook: {_emulator.GetLastError()}.");

                RDTSCP = RDTSCP_Handler;
                if (_emulator.AddInstructionBoolHook(BackendInstructionHook.Rdtscp, RDTSCP) == IntPtr.Zero)
                    Utils.LogError($"Couldn't add the RDTSCP hook: {_emulator.GetLastError()}.");

                Privileged = PrivilegedInstructionHandler;
                if (_emulator.AddInstructionHook(BackendInstructionHook.In, Privileged) == IntPtr.Zero)
                    Utils.LogError($"Couldn't add the IN instruction hook: {_emulator.GetLastError()}.");
                if (_emulator.AddInstructionHook(BackendInstructionHook.Out, Privileged) == IntPtr.Zero)
                    Utils.LogError($"Couldn't add the OUT instruction hook: {_emulator.GetLastError()}.");
            }

            InvalidInstruction = InvalidInstructionHandler;
            if (_emulator.AddInstructionHook(BackendInstructionHook.Invalid, InvalidInstruction) == IntPtr.Zero)
                Utils.LogError($"Couldn't add the invalid-instruction hook: {_emulator.GetLastError()}.");

            Guest.Initialize(this, _binary);
            if (IsArchX86Guest)
            {
                if (IsX64Guest)
                {
                    _emulator.WriteRegister(Registers.UC_X86_REG_RFLAGS, 0x202);
                }
                else
                {
                    _emulator.WriteRegister(Registers.UC_X86_REG_EFLAGS, 0x202);
                }
            }
        }

        private void SyscallInstructionHandler() => RunGuestSyscall(NoSyscallGate);

        private const uint NoSyscallGate = uint.MaxValue;

        // A guest without a gate vector, such as Linux with int 0x80, serves its call as an interrupt.
        private bool RunGuestSyscall(uint GateVector)
        {
            if (Debug)
                TriggerDebugMessage($"cpu: syscall at 0x{ReadRegister(IPRegister):X}");
            long EpochBeforeCallback = WakeSignal.Current;
            long Mark = HoldMark();
            bool Handled = true;
            try
            {
                Handled = GateVector == NoSyscallGate ? Guest.TryHandleSyscall(this) : Guest.TryHandleSyscallGate(this, GateVector);
            }
            catch (Exception ex)
            {
                // A handler that threw got partway through whatever it was doing, so its bumps cannot be
                // trusted to be complete.
                SchedulerRefreshRequested = true;
                Utils.LogError($"[GuestSyscall] Error: {ex.Message}");
            }

            NoteHold(HoldSite.GuestCallback, Mark);
            ScanWakeupsAfterCallback(EpochBeforeCallback);

            if (OwnWorker is SchedulerWorker Own && Own.DeferredFreeWaitDue)
                WaitForDeferredFrees(Own);
            return Handled;
        }

        public void Start()
        {
            Guest.Start(this);

            // The guest has stopped here. Dispose() is not a reliable hook: the menu's
            // "exit" command calls Environment.Exit.
            _emulator.PersistCodeCache();
            _emulator.ReportStats();
            IdleGaps?.Report();
            ReportGuestKernelStats();
            PageMirror.ReportStats();
            foreach (RankedLock Lock in _rankedLocks)
                Lock.Report();
            AddressSpace.Lock.Report();
            ReadSequenceStats.ReportAll();
            WinHelper?.ReportDisplayStats();
        }

        public ulong AlignToPageSize(ulong Size)
        {
            return (Size + 0xFFF) & ~0xFFFUL;
        }

        public bool IsAlignedToPageSize(ulong value)
        {
            return (value & 0xFFFUL) == 0;
        }

        public MemoryProtection GetMemoryProtection(SectionCharacteristics Characteristics)
        {
            MemoryProtection Protection = MemoryProtection.None;

            if (Characteristics.HasFlag(SectionCharacteristics.MemRead))
                Protection |= MemoryProtection.Read;

            if (Characteristics.HasFlag(SectionCharacteristics.MemWrite))
                Protection |= MemoryProtection.Write;

            if (Characteristics.HasFlag(SectionCharacteristics.MemExecute))
                Protection |= MemoryProtection.Execute;

            return Protection != MemoryProtection.None ? Protection : MemoryProtection.All;
        }

        public MemoryProtection GetMemoryProtection(ElfSectionCharacteristics Characteristics)
        {
            MemoryProtection Protection = MemoryProtection.None;

            if (Characteristics.HasFlag(ElfSectionCharacteristics.Alloc))
                Protection |= MemoryProtection.Read;

            if (Characteristics.HasFlag(ElfSectionCharacteristics.Write))
                Protection |= MemoryProtection.Write;

            if (Characteristics.HasFlag(ElfSectionCharacteristics.ExecInstr))
                Protection |= MemoryProtection.Execute;

            return Protection != MemoryProtection.None ? Protection : MemoryProtection.All;
        }

        public BackendError GetLastError() => _emulator.GetLastError();

        public bool WriteRegister(Registers Register, ulong Value) => _emulator.WriteRegister(Register, Value);

        public bool WriteRegister(int Register, ulong Value) => _emulator.WriteRegister(Register, Value);

        public bool WriteRegister32(Registers Register, uint Value) => _emulator.WriteRegister32(Register, Value);

        public bool WriteRegister32(int Register, uint Value) => _emulator.WriteRegister32(Register, Value);

        public bool WriteRegisterByte(Registers Register, byte Value) => _emulator.WriteRegisterByte(Register, Value);

        public bool WriteRegisterByte(int Register, byte Value) => _emulator.WriteRegisterByte(Register, Value);

        public bool WriteRegisterByte(Registers Register, byte[] Value) => _emulator.WriteRegisterByte(Register, Value);

        public ulong ReadRegister(Registers Register) => _emulator.ReadRegister(Register);

        public ulong ReadRegister(int Register) => _emulator.ReadRegister(Register);

        public uint ReadRegister32(Registers Register) => _emulator.ReadRegister32(Register);

        public uint ReadRegister32(int Register) => _emulator.ReadRegister32(Register);

        public byte ReadRegisterByte(Registers Register) => _emulator.ReadRegisterByte(Register);

        public byte ReadRegisterByte(int Register) => _emulator.ReadRegisterByte(Register);

        private static readonly Registers[] GeneralRegisters64 =
        {
            Registers.UC_X86_REG_RAX, Registers.UC_X86_REG_RCX, Registers.UC_X86_REG_RDX, Registers.UC_X86_REG_RBX,
            Registers.UC_X86_REG_RSP, Registers.UC_X86_REG_RBP, Registers.UC_X86_REG_RSI, Registers.UC_X86_REG_RDI,
            Registers.UC_X86_REG_R8, Registers.UC_X86_REG_R9, Registers.UC_X86_REG_R10, Registers.UC_X86_REG_R11,
            Registers.UC_X86_REG_R12, Registers.UC_X86_REG_R13, Registers.UC_X86_REG_R14, Registers.UC_X86_REG_R15,
        };

        private static readonly Registers[] GeneralRegisters32 =
        {
            Registers.UC_X86_REG_EAX, Registers.UC_X86_REG_ECX, Registers.UC_X86_REG_EDX, Registers.UC_X86_REG_EBX,
            Registers.UC_X86_REG_ESP, Registers.UC_X86_REG_EBP, Registers.UC_X86_REG_ESI, Registers.UC_X86_REG_EDI,
        };

        public ulong ReadGeneralRegister(int Index)
            => IsX86Guest ? ReadRegister32(GeneralRegisters32[Index]) : ReadRegister(GeneralRegisters64[Index]);

        public static ulong LowBytesMask(int Size) => Size >= sizeof(ulong) ? ulong.MaxValue : (1UL << (Size * 8)) - 1;

        public void WriteGeneralRegister(int Index, ulong Value, int Size)
        {
            ulong Mask = LowBytesMask(Size);
            if (IsX86Guest)
            {
                Registers Register32 = GeneralRegisters32[Index];
                uint Kept32 = Size >= sizeof(uint) ? 0 : ReadRegister32(Register32) & ~(uint)Mask;
                WriteRegister32(Register32, Kept32 | (uint)(Value & Mask));
                return;
            }

            Registers Register = GeneralRegisters64[Index];
            ulong Kept = Size >= sizeof(ulong) ? 0 : ReadRegister(Register) & ~Mask;
            WriteRegister(Register, Kept | (Value & Mask));
        }

        public const int MaxInstructionLength = 15;

        public int ReadInstructionBytes(ulong Address, Span<byte> Code)
        {
            int Length = (int)Math.Min((ulong)Code.Length, PageSize - (Address & (PageSize - 1)));
            if (!ReadMemory(Address, Code.Slice(0, Length)))
                return 0;
            if (Length < Code.Length && ReadMemory(Address + (ulong)Length, Code.Slice(Length)))
                Length = Code.Length;
            return Length;
        }

        public bool WriteMemory(ulong Address, byte[] Data) => _emulator.WriteMemory(Address, Data);

        public bool WriteMemory(ulong Address, ReadOnlySpan<byte> Data) => _emulator.WriteMemory(Address, Data);

        /// <param name="Size">Number of bytes to read, or zero to read the full span.</param>
        public bool ReadMemory(ulong Address, Span<byte> Data, uint Size = 0) => _emulator.ReadMemory(Address, Data, Size);

        public byte[] ReadMemory(ulong Address, uint Size) => _emulator.ReadMemory(Address, Size);

        public ulong ReadMemoryULong(ulong Address) => _emulator.ReadMemoryULong(Address);

        public uint ReadMemoryUInt(ulong Address) => _emulator.ReadMemoryUInt(Address);

        /// <param name="Timeout">Timeout in microseconds, or 0 for none. Only the Unicorn backend applies it.</param>
        /// <param name="Count">Instruction count limit, or 0 for none.</param>
        public bool StartEmulation(ulong StartAddress, ulong EndAddress, uint Timeout = 0, uint Count = 0, bool LogErrors = true)
        {
            if (Disposed || HasEndedForGood)
                return false;

            _emulator.RestoreCodeCache();
            if (Debug)
                TriggerDebugMessage($"emu: start 0x{StartAddress:X}->0x{EndAddress:X} timeout={Timeout} count={Count}");
            bool Result = _emulator.Emulate(StartAddress, EndAddress, Timeout, Count);
            if (!Result && LogErrors)
            {
                Utils.LogError($"[BinaryEmulator] Emulation failed: {GetLastError()}");
            }
            if (Debug)
                TriggerDebugMessage($"emu: stop result={Result} ip=0x{ReadRegister(IPRegister):X} error={GetLastError()}");
            return Result;
        }

        public void RequestTermination()
        {
            Interlocked.Exchange(ref TerminationRequested, 1);
            WakeSignal.Bump();
        }

        internal void MarkGuestEnded() => Volatile.Write(ref GuestEnded, 1);

        internal bool HasEndedForGood => Volatile.Read(ref GuestEndReported) != 0 && Guest is { StaysEnded: true };

        internal void TakeThreadsBack()
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            foreach (EmulatedThread Thread in Threads.Values)
                GuestThreads?.TakeBack(Thread);
        }

        public bool StopEmulation()
        {
            SchedulerRefreshRequested = true;
            if (Debug)
                TriggerDebugMessage($"emu: stop requested threads={Threads.Count}");
            using (SchedulerLock.EnterScope())
            {
                TakeThreadsBack();
                // A stop is not a thread end. A debugger pause restores these states, waits included.
                foreach (EmulatedThread EmuThread in Threads.Values)
                    EmuThread.State = EmulatedThreadState.Terminated;
                WakeSignal.Bump();
            }
            _emulator.StopAllProcessors();
            return _emulator.StopEmulation();
        }

        private static readonly Registers[] EssentialRegistersX64 =
        {
            Registers.UC_X86_REG_RAX, Registers.UC_X86_REG_RBX, Registers.UC_X86_REG_RCX,
            Registers.UC_X86_REG_RDX, Registers.UC_X86_REG_RSI, Registers.UC_X86_REG_RDI,
            Registers.UC_X86_REG_RBP, Registers.UC_X86_REG_RSP, Registers.UC_X86_REG_R8,
            Registers.UC_X86_REG_R9,  Registers.UC_X86_REG_R10, Registers.UC_X86_REG_R11,
            Registers.UC_X86_REG_R12, Registers.UC_X86_REG_R13, Registers.UC_X86_REG_R14,
            Registers.UC_X86_REG_R15, Registers.UC_X86_REG_RIP, Registers.UC_X86_REG_EFLAGS
        };

        private static readonly Registers[] EssentialRegistersX86 =
        {
            Registers.UC_X86_REG_EAX, Registers.UC_X86_REG_EBX, Registers.UC_X86_REG_ECX,
            Registers.UC_X86_REG_EDX, Registers.UC_X86_REG_ESI, Registers.UC_X86_REG_EDI,
            Registers.UC_X86_REG_EBP, Registers.UC_X86_REG_ESP, Registers.UC_X86_REG_EIP,
            Registers.UC_X86_REG_EFLAGS
        };

        public EmulatorSnapshot TakeSnapshot()
        {
            if (Disposed || !IsX86Guest)
                return null;

            EmulatorSnapshot Snapshot = new EmulatorSnapshot
            {
                Registers = new Dictionary<Registers, ulong>(),
                MemoryRegions = new Dictionary<ulong, byte[]>(),
                OriginalRegionAddresses = new HashSet<ulong>()
            };

            Registers[] Essential = _binary.Architecture == BinaryArchitecture.x64 ? EssentialRegistersX64 : EssentialRegistersX86;

            foreach (Registers Reg in Essential)
            {
                try { Snapshot.Registers[Reg] = ReadRegister(Reg); }
                catch { continue; }
            }

            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            foreach (MemoryRegion Region in _memory)
            {
                byte[] Data = _emulator.ReadMemory(Region.BaseAddress, Region.Size);
                Snapshot.MemoryRegions[Region.BaseAddress] = Data;
                Snapshot.OriginalRegionAddresses.Add(Region.BaseAddress);
            }

            return Snapshot;
        }

        public void RestoreSnapshot(EmulatorSnapshot Snapshot)
        {
            if (Snapshot == null || _emulator.Disposed || Disposed)
                return;

            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            List<MemoryRegion> RegionsToDelete = new List<MemoryRegion>();

            foreach (MemoryRegion Region in _memory)
            {
                if (!Snapshot.OriginalRegionAddresses.Contains(Region.BaseAddress))
                    RegionsToDelete.Add(Region);
            }

            for (int i = 0; i < RegionsToDelete.Count; i++)
            {
                UnmapMemoryRegion(RegionsToDelete[i].BaseAddress);
            }

            if (Snapshot.Registers != null && Snapshot.Registers.Count > 0)
            {
                foreach (var kvp in Snapshot.Registers)
                {
                    try { WriteRegister(kvp.Key, kvp.Value); }
                    catch { continue; }
                }
                Guest?.OnDebuggerRegistersWritten(this, CurrentThread);
            }

            if (Snapshot.MemoryRegions != null && Snapshot.MemoryRegions.Count > 0)
            {
                foreach (var kvp in Snapshot.MemoryRegions)
                {
                    if (kvp.Value != null)
                        _emulator.WriteMemory(kvp.Key, kvp.Value);
                }
            }
        }

        private Dictionary<ulong, byte[]> RegionSnapshots = new Dictionary<ulong, byte[]>();

        private bool SnapMemoryMonitor(BackendMemoryAccessType Type, ulong Address, uint Size, ulong value)
        {
            try
            {
                MemoryRegion Region = new MemoryRegion();
                TryFindMemoryRegion(Address, out Region);

                if (Region.BaseAddress != 0 && !RegionSnapshots.TryGetValue(Region.BaseAddress, out _))
                {
                    RegionSnapshots[Region.BaseAddress] = _emulator.ReadMemory(Region.BaseAddress, Region.Size);
                }
            }
            catch
            {
            }
            return true;
        }

        private static readonly Registers[] Win64ArgumentRegisters =
        {
            Registers.UC_X86_REG_RCX, Registers.UC_X86_REG_RDX, Registers.UC_X86_REG_R8, Registers.UC_X86_REG_R9
        };

        private static readonly Registers[] SysVArgumentRegisters =
        {
            Registers.UC_X86_REG_RDI, Registers.UC_X86_REG_RSI, Registers.UC_X86_REG_RDX,
            Registers.UC_X86_REG_RCX, Registers.UC_X86_REG_R8, Registers.UC_X86_REG_R9
        };

        private void SetupCallArguments(ulong[] Arguments)
        {
            if (Arguments == null || Arguments.Length == 0)
                return;

            if (_binary.Architecture == BinaryArchitecture.x64)
            {
                Registers[] ArgumentRegisters;
                ulong ShadowSpace;
                if (_binary.FileFormat == BinaryFormat.PE)
                {
                    ArgumentRegisters = Win64ArgumentRegisters;
                    ShadowSpace = 32;
                }
                else if (_binary.FileFormat == BinaryFormat.ELF)
                {
                    ArgumentRegisters = SysVArgumentRegisters;
                    ShadowSpace = 0;
                }
                else
                    return;

                int RegisterCount = Math.Min(Arguments.Length, ArgumentRegisters.Length);
                for (int i = 0; i < RegisterCount; i++)
                    _emulator.WriteRegister(ArgumentRegisters[i], Arguments[i]);

                ulong StackArgumentsSize = (ulong)(Arguments.Length - RegisterCount) * 8;
                ulong CallSiteRsp = (_emulator.ReadRegister(Registers.UC_X86_REG_RSP) - ShadowSpace - StackArgumentsSize) & ~0xFUL;
                ulong StackArguments = CallSiteRsp + ShadowSpace;
                for (int i = RegisterCount; i < Arguments.Length; i++)
                    _emulator.WriteMemory(StackArguments + (ulong)(i - RegisterCount) * 8, Arguments[i], 8);

                _emulator.WriteRegister(Registers.UC_X86_REG_RSP, CallSiteRsp - 8);
            }
            else
            {
                ulong ESP = _emulator.ReadRegister(Registers.UC_X86_REG_ESP);
                for (int i = Arguments.Length - 1; i >= 0; i--)
                {
                    ESP -= 4;
                    _emulator.WriteMemory(ESP, (uint)Arguments[i], 4);
                }
                ESP -= 4;
                _emulator.WriteRegister(Registers.UC_X86_REG_ESP, ESP);
            }
        }

        // Set by the guest at shutdown when a host thread may still read backend memory.
        internal Task HostReadersDone;

        private static readonly List<IEmulationBackend> KeptBackends = new();

        // The list roots the backend, so neither dispose nor its finalizer frees memory the readers may still use.
        internal static void KeepBackendUntil(IEmulationBackend Backend, Task Done)
        {
            lock (KeptBackends)
                KeptBackends.Add(Backend);

            Done.ContinueWith(_ =>
            {
                lock (KeptBackends)
                    KeptBackends.Remove(Backend);

                try
                {
                    Backend.Dispose();
                }
                catch (Exception Error)
                {
                    Utils.LogError($"[-] A backend kept for a host reader failed to dispose: {Error.Message}");
                }
            }, TaskScheduler.Default);
        }

        public void Dispose()
        {
            if (!Disposed)
            {
                WinHelper?.AfdRequests.Dispose();
                Gamepads?.Dispose();
                if (WinHelper != null)
                    OS.Windows.WinSysHelper.EndBrovVulkParks();

                if (_emulator != null)
                {
                    _emulator.StopEmulation();
                    bool WorkersStopped = true;
                    if (!_workersStopped.IsSet && OwnWorker == null)
                    {
                        SignalSchedulerExit();
                        WorkersStopped = _workersStopped.Wait(5000);
                    }

                    // A worker that never stopped may still run a slice, so the backend stays.
                    if (WorkersStopped)
                    {
                        DropGuestThreads();
                        Guest?.Shutdown(this);
                        _emulator.PersistCodeCache();
                        if (HostReadersDone == null || HostReadersDone.IsCompleted)
                            _emulator.Dispose();
                        else
                            KeepBackendUntil(_emulator, HostReadersDone);
                    }
                    else
                        Utils.LogError("[Scheduler] The workers did not stop before dispose, so the backend is kept.");
                }

                Frames.Hint?.Dispose();

                // Release retained driver pointers only after all processors stop.
                WinHelper?.ReleaseHostResources();
                foreach (RankedLock Lock in _rankedLocks)
                    Lock.Dispose();
                _workersStopped.Dispose();
                _deferredFreesPassed.Dispose();

                AddressSpace.Clear();
                AddressSpace.Lock.Dispose();
                _emulator = null;
                _binary = null;
                Win32kStateCache = null;
                Disposed = true;
                GC.SuppressFinalize(this);
            }
        }
    }

    internal static class RegionSearch
    {
        public static int ByBase(ReadOnlySpan<MemoryRegion> Regions, ulong BaseAddress)
        {
            int Low = 0;
            int High = Regions.Length - 1;
            while (Low <= High)
            {
                int Middle = Low + ((High - Low) >> 1);
                ulong Base = Regions[Middle].BaseAddress;
                if (Base == BaseAddress)
                    return Middle;

                if (Base < BaseAddress)
                    Low = Middle + 1;
                else
                    High = Middle - 1;
            }

            return ~Low;
        }
    }
}
