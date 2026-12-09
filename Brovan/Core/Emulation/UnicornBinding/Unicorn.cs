using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection.Metadata.Ecma335;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;
using static Brovan.Core.Emulation.Native;
using Brovan.Core.Emulation;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using System.Buffers;

namespace Brovan.Core.Emulation
{
    public class UnicornException : SystemException
    {
        public UnicornException(string message) : base(message)
        {

        }

        public UnicornException() : base("Unicorn Emulation Engine exception occured.")
        {

        }
    }

    public class Unicorn : IDisposable, IWriteWatchBackend, IGuestEntryBackend, IFreeQuiescence
    {
        private IntPtr _uc;
        private Mode mode;
        [ThreadStatic]
        private static UCErrors t_error;
        private readonly ProcessorPool _pool;
        private readonly GuestEntryGate _gate;

        private sealed unsafe class UnicornProcessor : GuestProcessor
        {
            public uint Id;
            public readonly System.Threading.Lock RegisterLock = new();
            public IntPtr[]? XmmSlots;
            public IntPtr[]? X87Slots;
            public IntPtr[]? DirectRegisters;
            public byte[]? DirectRegisterState;
            public int* Budget;
            public volatile long* RunSequence;
            public uint ArmedBudget;
            public uint SliceLimit;
            public long SliceStart;
            public double InstructionsPerMicrosecond = 200;
            public uc_x86_mmr Gdtr;
            // On WholePass with several workers the run lets go of the run lock, and an exit takes it again.
            public bool ReleasesRunLock;
        }

        // With one worker, one host thread runs the engine's processors, and a register access reads this field. With a
        // processor per worker (SelectWorker) each worker's thread names its own through the pool.
        private UnicornProcessor _current;
        private bool _workerProcessors;
        private UnicornProcessor CurrentProcessor => _workerProcessors ? (UnicornProcessor)_pool.Current : _current;
        // The worker count changes only at a scheduler start, with no run in progress, so a run reads it once at its
        // start and its hooks read this.
        private bool _runSeveral;

        // The host blocks, under _mapsLock. A free waits for the end of the run that may still hold a pointer into it.
        private readonly BackingTable<BackingBlock> _table = new BackingTable<BackingBlock>();
        private readonly BackingFrees<BackingBlock> _frees;
        // The thread that runs the engine, recorded only under BROVAN_LOCK_ORDER=1.
        private int _runnerThread;
        private readonly List<MappedRegion> _unmapSurvivors = new List<MappedRegion>();
        // The mapped regions, sorted by address. Writers hold _mapsLock. Readers search with no lock through the
        // sequence.
        private ulong[] _regionStarts = new ulong[64];
        private MappedRegion?[] _regionItems = new MappedRegion?[64];
        private int _regionCount;
        private static readonly ReadSequenceStats RegionReads = new("BROVAN_ADDRESS_SPACE_STATS", "Unicorn region reads:");
        private ReadSequence _regionSequence = new(RegionReads);
        private static long _lastInstanceId;
        private readonly long _instanceId = Interlocked.Increment(ref _lastInstanceId);
        [ThreadStatic]
        private static RegionCache? t_regionCache;

        private sealed class MappedRegion
        {
            public ulong Address;
            public ulong Size;
            public IntPtr Ptr;
            public IntPtr BufferBase;
            public bool Aliased;
        }

        private sealed class RegionCache
        {
            public long OwnerId;
            public long Sequence;
            public MappedRegion? Region;
        }

        private struct WatchedPage
        {
            public WatchState State;
            public GuestPagePermission Permission;
        }

        private const ulong WatchPageSize = 0x1000;

        // Paging is off, so a clean watched page is mapped without write and its first write faults.
        private readonly Dictionary<ulong, WatchedPage> _watchedPages = new Dictionary<ulong, WatchedPage>();
        private readonly WriteWatch _watch;
        private ulong _watchLow = ulong.MaxValue;
        private ulong _watchHigh;

        // Protection changes are joined into runs, because the engine does not merge regions.
        private ulong _protectStart;
        private ulong _protectEnd;
        private MemoryProtection _protectRun;
        private bool _protectFailed;
        private bool _protectChanged;
        private unsafe int* _flushPending;
        private unsafe BrovRetireState* _retireState;
        private readonly HostFreeQuiescence _hostFrees;
        private IBackendHost? _host;
        // The engine's user pointer for the exclusive section, freed after uc_close.
        private GCHandle _self;

        [ThreadStatic]
        private static UnicornProcessor? t_running;

        private readonly record struct HookEntry(IDisposable Owner, ulong Begin, ulong End, bool InTranslatedCode, bool Access);

        private const Hooks AccessHookTypes =
            Hooks.UC_HOOK_MEM_READ | Hooks.UC_HOOK_MEM_WRITE | Hooks.UC_HOOK_MEM_FETCH | Hooks.UC_HOOK_MEM_READ_AFTER;
        // Under _hooksLock.
        private int _accessHooks;

        private readonly Dictionary<IntPtr, HookEntry> _hooks = new Dictionary<IntPtr, HookEntry>();
        // A removed hook keeps its owner until the run that can still call it ends.
        private readonly List<(IDisposable Owner, QuiescenceSnapshot Runs)> _retiredHooks = new List<(IDisposable, QuiescenceSnapshot)>();
        // Thunks that a translated block may still call inline, kept until the engine closes.
        private readonly List<IDisposable> _strandedHooks = new List<IDisposable>();
        private readonly object _hooksLock = new object();
        // Kick holds it, so the engine does not close under a stop.
        private readonly object _closeLock = new object();
        private readonly RankedLock _mapsLock = new RankedLock("UnicornMaps", RankedLock.BackendMapsRank);
        private int _disposed;
        private int _disposing;
        public bool NoHooks;

        public bool Disposed => Volatile.Read(ref _disposed) == 1;
        private bool Disposing => Volatile.Read(ref _disposing) == 1;

        public static bool ThrowDisposed = true;

        // Processors above one need parallel blocks, which the engine refuses once a block exists.
        public Unicorn(Arch arch, Mode mode, int processors = 1)
        {
            _watch = new WriteWatch(this);
            _pool = new ProcessorPool(this);
            _gate = new GuestEntryGate(this, _pool, callbacksInsideRun: true);
            _current = OpenProcessor(0);
            _frees = new BackingFrees<BackingBlock>(_table, new FreeSite(this));
            _hostFrees = new HostFreeQuiescence(this);
            _frees.UseHost(_hostFrees);
            _stepStats = OpenStepStats();
            UCErrors Opened = uc_open(arch, mode, out _uc);
            if (Opened != UCErrors.UC_ERR_OK)
                throw new UnicornException($"Couldn't open a unicorn instance (error {Opened})");

            // A full TCG code buffer flushes every translated block. The engine clamps this size to its maximum.
            SetTcgBufferSize(uint.MaxValue);
            OpenEnginePointers();

            int Processors = Math.Clamp(processors, 1, MemoryBudget.UnicornProcessors);
            if (ParallelBlocks || Processors > 1)
            {
                UCErrors Parallel = brov_set_parallel(_uc, 1);
                if (Parallel != UCErrors.UC_ERR_OK)
                    Utils.LogError($"[Unicorn] The engine refused parallel blocks ({Parallel}), so it translates without them.");
            }

            if (!UsesBackingFile && !NoDirectMemory && GuestMemory.Open(MemoryBudget.GuestBackingFileBytes, MemoryBudget.WindowMappings))
            {
                UsesBackingFile = true;
                brov_window_attach(MemoryBudget.WindowSites, MemoryBudget.WindowNarrowedPages);
            }

            this.mode = mode;

            if (Processors > 1)
                SetExclusiveSection();
            for (int i = 1; i < Processors; i++)
            {
                UCErrors Created = brov_processor_create(_uc, (uint)Processors, MemoryBudget.UnicornBlockEntries, out uint Id);
                if (Created != UCErrors.UC_ERR_OK)
                {
                    Utils.LogError($"[Unicorn] The engine refused processor {i} ({Created}), so it runs {i}.");
                    break;
                }
                EnsureRunSequence(OpenProcessor(Id));
            }
        }

        public Unicorn(IntPtr instance)
        {
            if (instance == IntPtr.Zero)
                throw new UnicornException("Invalid unicorn instance.");

            _watch = new WriteWatch(this);
            _pool = new ProcessorPool(this);
            _gate = new GuestEntryGate(this, _pool, callbacksInsideRun: true);
            _current = OpenProcessor(0);
            _frees = new BackingFrees<BackingBlock>(_table, new FreeSite(this));
            _hostFrees = new HostFreeQuiescence(this);
            _frees.UseHost(_hostFrees);
            _stepStats = OpenStepStats();
            _uc = instance;
            OpenEnginePointers();
        }

        public void UseHost(IBackendHost Host)
        {
            _gate.UseHost(Host);
            _host = Host;
        }

        // The exclusive step with several processors runs inside this section (GuestEntryGate.TakeSection).
        private unsafe void SetExclusiveSection()
        {
            _self = GCHandle.Alloc(this);
            UCErrors Error = brov_set_exclusive(_uc, (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, uint, byte>)&TakeExclusive,
                (IntPtr)(delegate* unmanaged[Cdecl]<IntPtr, uint, void>)&GiveExclusive, GCHandle.ToIntPtr(_self));
            if (Error != UCErrors.UC_ERR_OK)
                Utils.LogError($"[Unicorn] The engine refused the exclusive section ({Error}), so it runs one processor.");
        }

        // A refused take ends the run in the engine.
        [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
        private static byte TakeExclusive(IntPtr User, uint Id)
        {
            try
            {
                Unicorn Owner = (Unicorn)GCHandle.FromIntPtr(User).Target!;
                return Owner.Disposing || Owner.ProcessorById(Id) is not UnicornProcessor Processor || !Owner._gate.TakeSection(Processor)
                    ? (byte)0
                    : (byte)1;
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[Unicorn] The exclusive section take of processor {Id} failed: {Ex.Message}");
                return 0;
            }
        }

        [UnmanagedCallersOnly(CallConvs = new[] { typeof(CallConvCdecl) })]
        private static void GiveExclusive(IntPtr User, uint Id)
        {
            try
            {
                Unicorn Owner = (Unicorn)GCHandle.FromIntPtr(User).Target!;
                if (Owner.ProcessorById(Id) is UnicornProcessor Processor)
                    Owner._gate.GiveSection(Processor);
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[Unicorn] The exclusive section give of processor {Id} failed: {Ex.Message}");
            }
        }

        private UnicornProcessor? ProcessorById(uint Id)
        {
            GuestProcessor[] Processors = _pool.Snapshot;
            return Id < (uint)Processors.Length && ((UnicornProcessor)Processors[Id]).Id == Id ? (UnicornProcessor)Processors[Id] : null;
        }

        private UnicornProcessor OpenProcessor(uint Id)
        {
            UnicornProcessor Processor = new UnicornProcessor { Id = Id };
            using (_mapsLock.EnterScope())
                _pool.Add(Processor);
            return Processor;
        }

        public void SelectWorker(int Worker)
        {
            GuestProcessor[] Processors = _pool.Snapshot;
            ProcessorPool.Select(Processors[(uint)Worker < (uint)Processors.Length ? Worker : 0]);
            _workerProcessors = true;
        }

        public void StopWorkerProcessor(int Worker)
        {
            GuestProcessor[] Processors = _pool.Snapshot;
            if ((uint)Worker < (uint)Processors.Length)
                _pool.Stop(Processors[Worker]);
        }

        // Core reselects the thread that ran last without loading its context, so each thread keeps one processor.
        internal void SelectThread(uint ThreadId)
        {
            _workerProcessors = false;
            GuestProcessor[] Processors = _pool.Snapshot;
            if (Processors.Length > 1)
                _current = (UnicornProcessor)Processors[(ThreadId + (ThreadId >> 2)) % (uint)Processors.Length];
        }

        // A stop ends the run the processor has entered, or the next one when it races that run's end. None is sent between
        // runs, as WHP drops one sent before its slice starts.
        void IGuestEntryBackend.Kick(GuestProcessor Processor)
        {
            lock (_closeLock)
            {
                if (_uc == IntPtr.Zero)
                    return;

                long Sequence = ReadRunSequence((UnicornProcessor)Processor);
                if ((Sequence & 1) != 0)
                    brov_processor_stop(_uc, ((UnicornProcessor)Processor).Id, (ulong)Sequence);
            }
        }

        // The engine's run sequence, odd for the whole brov_emu_start, hooks included, names a run for stops and frees.
        // The gate's sequence serves shootdowns and holds. A processor that never ran reads 0.
        private unsafe long ReadRunSequence(UnicornProcessor Processor)
        {
            long* Sequence = Processor.RunSequence;
            return Sequence == null ? 0 : Volatile.Read(ref *Sequence);
        }

        // Processor 0 gets its CPU when the engine initializes, which waits for the first run so the setup calls come
        // first. A processor made later has its CPU already.
        private unsafe void EnsureRunSequence(UnicornProcessor Processor)
        {
            if (Processor.RunSequence == null && brov_run_seq_ptr(_uc, Processor.Id, out IntPtr Pointer) == UCErrors.UC_ERR_OK)
                Processor.RunSequence = (long*)Pointer;
        }

        private unsafe void OpenEnginePointers()
        {
            if (brov_retire_state_ptr(_uc, out IntPtr State) == UCErrors.UC_ERR_OK)
                _retireState = (BrovRetireState*)State;
            if (brov_flush_pending_ptr(_uc, out IntPtr Pending) == UCErrors.UC_ERR_OK)
                _flushPending = (int*)Pending;
        }

        // uc_close frees what these point to.
        private unsafe void ForgetEnginePointers()
        {
            _retireState = null;
            _flushPending = null;
            foreach (GuestProcessor Processor in _pool.Snapshot)
                ((UnicornProcessor)Processor).RunSequence = null;
        }

        // Under _mapsLock, which serializes the drains.
        private unsafe void DrainEngineRetires()
        {
            BrovRetireState* State = _retireState;
            if (State != null && Volatile.Read(ref State->Entries) != 0)
                brov_retire_drain(_uc);
        }

        public void EvictProcessors()
        {
            if (!DisposedCheck())
                _gate.EvictProcessors();
        }

        public ProcessorHold HoldProcessorsOutOfGuest() => DisposedCheck() ? ProcessorHold.None : _gate.HoldProcessorsOutOfGuest();

        public int ProcessorCount => _pool.Snapshot.Length;

        void IGuestEntryBackend.FlushTlb(GuestProcessor Processor)
        {
            UCErrors Error = brov_processor_flush(_uc, ((UnicornProcessor)Processor).Id);
            if (Error != UCErrors.UC_ERR_OK)
                Utils.LogError($"[Unicorn] The engine refused a TLB flush of processor {((UnicornProcessor)Processor).Id} ({Error}).");
        }

        // Never throws, so a hook thunk and the deferred free path can call it.
        internal void StopRun()
        {
            if (!Disposed)
                _pool.Stop(CurrentProcessor);
        }

        // A run can hold a host pointer past the hook that freed its block: the store path keeps its TLB entry across
        // the write hooks. So every free waits for the runs that were in progress, the freeing thread's own included.
        bool IFreeQuiescence.DefersHostFrees => true;

        // The run marks itself odd with a full fence before the engine reads the map, and a sealer fences before it reads
        // the marks, so neither misses the other: the run sees the unmap, or the sealer waits for the run.
        QuiescenceSnapshot IFreeQuiescence.TakeQuiescence()
        {
            Interlocked.MemoryBarrier();
            GuestProcessor[] Processors = _pool.Snapshot;
            long[] Seen = new long[Processors.Length];
            for (int i = 0; i < Processors.Length; i++)
                Seen[i] = ReadRunSequence((UnicornProcessor)Processors[i]);
            return new QuiescenceSnapshot(Processors, Seen);
        }

        bool IFreeQuiescence.HasPassed(QuiescenceSnapshot Snapshot)
        {
            GuestProcessor[] Processors = (GuestProcessor[])Snapshot.Source;
            for (int i = 0; i < Processors.Length; i++)
            {
                if (!SequenceSnapshot.Passed(Snapshot.Seen[i], ReadRunSequence((UnicornProcessor)Processors[i])))
                    return false;
            }
            return true;
        }

        // A wait in a hook would never see its own run end, so the run ends. With several processors every run the wait
        // covers ends.
        void IFreeQuiescence.RequestQuiescentWait()
        {
            if (_pool.Snapshot.Length > 1)
                _pool.StopAll();
            else
                StopRun();
        }

        // Host memory also waits for the scheduler workers while the host defers its frees, because on Split a worker
        // reads guest pages between its runs.
        private sealed class HostFreeQuiescence : IFreeQuiescence
        {
            private readonly Unicorn _owner;

            public HostFreeQuiescence(Unicorn Owner) => _owner = Owner;

            private sealed record Composed(QuiescenceSnapshot Runs, QuiescenceSnapshot Workers);

            private IFreeQuiescence Runs => _owner;

            private IBackendHost? Workers => _owner._host is IBackendHost Host && Host.DefersHostFrees ? Host : null;

            public bool DefersHostFrees => true;

            public QuiescenceSnapshot TakeQuiescence()
            {
                QuiescenceSnapshot RunSnapshot = Runs.TakeQuiescence();
                IBackendHost? Host = Workers;
                return Host == null ? RunSnapshot : new QuiescenceSnapshot(new Composed(RunSnapshot, Host.TakeQuiescence()), Array.Empty<long>());
            }

            public bool HasPassed(QuiescenceSnapshot Snapshot)
            {
                if (Snapshot.Source is not Composed Both)
                    return Runs.HasPassed(Snapshot);

                return Runs.HasPassed(Both.Runs) && _owner._host!.HasPassed(Both.Workers);
            }

            public void RequestQuiescentWait()
            {
                Runs.RequestQuiescentWait();
                Workers?.RequestQuiescentWait();
            }
        }

        private sealed class FreeSite : IBackingFreeSite<BackingBlock>
        {
            private readonly Unicorn _owner;

            public FreeSite(Unicorn Owner) => _owner = Owner;

            public bool IsBackingStillMapped(IntPtr Start, ulong Size) => _owner.IsHostRangeMapped(Start, Size);

            public void ForgetBlock(IntPtr Base, BackingBlock Block)
            {
            }

            public void FreeBlock(IntPtr Base, BackingBlock Block) => Unicorn.FreeBlock(Base, Block);

            public void DiscardRun(HostDiscardRuns.Run Run, BackingBlock Block) => DiscardBacking(Run.Start, Run.Size);

            // A block keeps the pages that left while it was pinned or aliased until it goes.
            public void DiscardableAgain(BackingBlock Block)
            {
            }
        }

        // The calling thread's last failure. A run stores its result, and the map, unmap, protect, watch and storage calls
        // reset it first. Other calls set it only on failure.
        public UCErrors GetLastError() => t_error;

        private static bool Succeeded(UCErrors Error)
        {
            if (Error == UCErrors.UC_ERR_OK)
                return true;

            t_error = Error;
            return false;
        }

        private static void Record(UCErrors Error)
        {
            if (Error != UCErrors.UC_ERR_OK)
                t_error = Error;
        }

        public bool MapMemoryShared(ulong address, ulong size, MemoryProtection protection, IntPtr hostPointer)
        {
            t_error = UCErrors.UC_ERR_OK;
            if (hostPointer == IntPtr.Zero)
                return false;

            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                IntPtr OwnerBuffer = _table.Find(hostPointer);
                bool Aliased = OwnerBuffer != IntPtr.Zero && IsBufferMapped(OwnerBuffer);
                if (Aliased && !RegisterAliases(OwnerBuffer, address, size, hostPointer))
                    return false;

                if (!Succeeded(uc_mem_map_ptr(_uc, address, new UIntPtr(size), protection, hostPointer)))
                {
                    if (Aliased)
                        brov_mem_alias_remove(_uc, address, size);
                    return false;
                }

                InsertMappedRegion(new MappedRegion { Address = address, Size = size, Ptr = hostPointer, BufferBase = OwnerBuffer, Aliased = Aliased });
                return true;
            }
        }

        // Unicorn tracks translated code per mapping, not per host page.
        private bool RegisterAliases(IntPtr Buffer, ulong Address, ulong Size, IntPtr HostPointer)
        {
            for (int i = 0; i < _regionCount; i++)
            {
                MappedRegion Region = _regionItems[i]!;
                if (Region.BufferBase != Buffer || Region.Aliased)
                    continue;

                if (!Succeeded(brov_mem_alias_add(_uc, Region.Address, Region.Size, Region.Ptr)))
                    return false;

                Region.Aliased = true;
            }

            return Succeeded(brov_mem_alias_add(_uc, Address, Size, HostPointer));
        }

        private bool IsBufferMapped(IntPtr Buffer)
        {
            for (int i = 0; i < _regionCount; i++)
            {
                if (_regionItems[i]!.BufferBase == Buffer)
                    return true;
            }

            return false;
        }

        private unsafe bool IsHostRangeMapped(IntPtr Start, ulong Size)
        {
            byte* From = (byte*)Start;
            byte* To = From + Size;
            for (int i = 0; i < _regionCount; i++)
            {
                MappedRegion Region = _regionItems[i]!;
                byte* RegionStart = (byte*)Region.Ptr;
                if (Region.Ptr != IntPtr.Zero && RegionStart < To && From < RegionStart + Region.Size)
                    return true;
            }

            return false;
        }

        public unsafe IntPtr AllocateSharedStorage(ulong size)
        {
            t_error = UCErrors.UC_ERR_OK;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return IntPtr.Zero;

                byte* ptr = AllocateBacking((nuint)size);
                if (ptr == null)
                {
                    t_error = UCErrors.UC_ERR_NOMEM;
                    return IntPtr.Zero;
                }

                _table.Add((IntPtr)ptr, new BackingBlock { Size = size, Held = true });
                return (IntPtr)ptr;
            }
        }

        public IntPtr AdoptSharedStorage(IntPtr hostPointer, ulong size, IDisposable owner)
        {
            t_error = UCErrors.UC_ERR_OK;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return IntPtr.Zero;

                if (hostPointer == IntPtr.Zero || owner == null || size == 0 || _table.Find(hostPointer) != IntPtr.Zero)
                {
                    t_error = UCErrors.UC_ERR_ARG;
                    return IntPtr.Zero;
                }

                _table.Add(hostPointer, new BackingBlock { Size = size, Owner = owner, Held = true });
                return hostPointer;
            }
        }

        // The direct window views only the backing file.
        public unsafe bool AdoptedStorageMissesFastPath
        {
            get
            {
                if (!UsesBackingFile)
                    return false;

                ulong* Counts = stackalloc ulong[(int)DirectWindowStats];
                return brov_window_stats(Counts, DirectWindowStats, out IntPtr CloseReason) == UCErrors.UC_ERR_OK &&
                       CloseReason == IntPtr.Zero;
            }
        }

        public void ReleaseSharedStorage(IntPtr storage)
        {
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return;

                _frees.ReleaseHold(storage);
            }
        }

        private static volatile bool UsesBackingFile;

        private static int _backingFileFull;

        private static unsafe byte* AllocateBacking(nuint size)
        {
            if (UsesBackingFile)
            {
                IntPtr FromFile = GuestMemory.Alloc(size);
                if (FromFile != IntPtr.Zero)
                    return (byte*)FromFile;

                if (Interlocked.Exchange(ref _backingFileFull, 1) == 0)
                    Utils.LogError($"[Unicorn] The guest backing file has no room for 0x{(ulong)size:X} bytes; such blocks get their own host memory.");
            }

            if (GeneralHelper.IsWindows)
                return (byte*)VirtualAlloc(IntPtr.Zero, size, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

            IntPtr Mapped = Mmap(IntPtr.Zero, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            return Mapped == IntPtr.Zero || Mapped == new IntPtr(-1) ? null : (byte*)Mapped;
        }

        private static unsafe void FreeBacking(byte* pointer, nuint size)
        {
            if (UsesBackingFile && GuestMemory.Free((IntPtr)pointer, size))
                return;

            if (GeneralHelper.IsWindows)
                VirtualFree((IntPtr)pointer, UIntPtr.Zero, MEM_RELEASE);
            else
                Munmap((IntPtr)pointer, size);
        }

        private static void DiscardBacking(IntPtr start, ulong size)
        {
            if (!UsesBackingFile || !GuestMemory.Discard(start, size))
                HostDiscard.Release(start, size);
        }

        public IntPtr PinBacking(IntPtr hostPointer, ulong size)
        {
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return IntPtr.Zero;

                IntPtr Buffer = _table.FindRange(hostPointer, size, out BackingBlock Block);
                if (Buffer == IntPtr.Zero)
                    return IntPtr.Zero;

                Block.Pins++;
                return Buffer;
            }
        }

        public void UnpinBacking(IntPtr pin)
        {
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return;

                _frees.Unpin(pin);
            }
        }

        private static unsafe void FreeBlock(IntPtr buffer, BackingBlock Block)
        {
            if (Block.Owner != null)
                Block.Owner.Dispose();
            else
                FreeBacking((byte*)buffer, (nuint)Block.Size);
        }

        public unsafe bool MapMemory(ulong address, ulong size, MemoryProtection protection)
        {
            t_error = UCErrors.UC_ERR_OK;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                nuint nativeSize = (nuint)size;
                byte* ptr = AllocateBacking(nativeSize);
                if (ptr != null)
                {
                    if (Succeeded(uc_mem_map_ptr(_uc, address, new UIntPtr(size), protection, (IntPtr)ptr)))
                    {
                        _table.Add((IntPtr)ptr, new BackingBlock { Size = size });
                        InsertMappedRegion(new MappedRegion { Address = address, Size = size, Ptr = (IntPtr)ptr, BufferBase = (IntPtr)ptr });
                        return true;
                    }
                    FreeBacking(ptr, nativeSize);
                }

                t_error = UCErrors.UC_ERR_OK;
                if (Succeeded(uc_mem_map(_uc, address, new UIntPtr(size), protection)))
                {
                    InsertMappedRegion(new MappedRegion { Address = address, Size = size, Ptr = IntPtr.Zero, BufferBase = IntPtr.Zero });
                    return true;
                }
            }
            return false;
        }

        public unsafe bool UnmapMemory(ulong address, ulong size)
        {
            t_error = UCErrors.UC_ERR_OK;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                if (Succeeded(uc_mem_unmap(_uc, address, new UIntPtr(size))))
                {
                    FlushTlb();
                    _gate.ShootDownGuestTlbs();
                    TrimMappedRegions(address, size);
                    if (_watch.HasWatchedPages)
                        ForgetWatchedPages(address, size);
                    return true;
                }
            }
            return false;
        }

        private void TrimMappedRegions(ulong address, ulong size)
        {
            bool changed;
            bool aliased;

            _unmapSurvivors.Clear();

            // At most a head and a tail survive, so the window never grows the arrays.
            EnsureRegionCapacity(_regionCount + 2);

            // One window for the group, so that a reader does not see a survivor as unmapped.
            OpenRegionWindow();
            try
            {
                changed = TrimRegionIndex(address, address + size, out aliased);
            }
            finally
            {
                _regionSequence.Close();
            }

            if (!changed)
                return;

            if (aliased)
                brov_mem_alias_remove(_uc, address, size);

            _frees.Flush();
        }

        private unsafe bool TrimRegionIndex(ulong address, ulong end, out bool aliased)
        {
            bool changed = false;
            aliased = false;

            for (int i = _regionCount - 1; i >= 0; i--)
            {
                MappedRegion Region = _regionItems[i]!;
                ulong RegionEnd = Region.Address + Region.Size;
                if (RegionEnd <= address || end <= Region.Address)
                    continue;

                ulong OverlapStart = Region.Address > address ? Region.Address : address;
                ulong OverlapEnd = RegionEnd < end ? RegionEnd : end;

                RemoveMappedRegion(i);
                changed = true;
                aliased |= Region.Aliased;

                if (Region.Ptr != IntPtr.Zero && Region.BufferBase != IntPtr.Zero && !Region.Aliased
                    && _table.TryGet(Region.BufferBase, out BackingBlock Block) && Block.IsDiscardable)
                    _frees.Discards.Add(Region.BufferBase, (IntPtr)((byte*)Region.Ptr + (OverlapStart - Region.Address)), OverlapEnd - OverlapStart);

                if (OverlapStart > Region.Address)
                {
                    _unmapSurvivors.Add(new MappedRegion
                    {
                        Address = Region.Address,
                        Size = OverlapStart - Region.Address,
                        Ptr = Region.Ptr,
                        BufferBase = Region.BufferBase,
                        Aliased = Region.Aliased
                    });
                }

                if (RegionEnd > OverlapEnd)
                {
                    IntPtr TailPtr = Region.Ptr == IntPtr.Zero
                        ? IntPtr.Zero
                        : (IntPtr)((byte*)Region.Ptr + (OverlapEnd - Region.Address));

                    _unmapSurvivors.Add(new MappedRegion
                    {
                        Address = OverlapEnd,
                        Size = RegionEnd - OverlapEnd,
                        Ptr = TailPtr,
                        BufferBase = Region.BufferBase,
                        Aliased = Region.Aliased
                    });
                }

                if (Region.BufferBase != IntPtr.Zero)
                    _frees.Released(Region.BufferBase);
            }

            for (int i = 0; i < _unmapSurvivors.Count; i++)
                InsertMappedRegion(_unmapSurvivors[i]);

            return changed;
        }

        /// <param name="length">Number of bytes to write. A value of 0 writes the full byte array.</param>
        public unsafe bool WriteMemory(ulong address, byte[] value, uint length = 0)
        {
            if (value == null)
                return false;

            uint writeLen = length == 0 ? (uint)value.Length : length;
            if (writeLen == 0 || writeLen > (uint)value.Length)
                writeLen = (uint)value.Length;

            if (writeLen == 0)
                return false;

            if (TryGetHostPointer(address, (int)writeLen, true, out byte* dst, out long offset))
            {
                fixed (byte* src = value)
                    Unsafe.CopyBlockUnaligned(dst + offset, src, writeLen);
                return true;
            }

            if (DisposedCheck())
                return false;

            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                if (_uc == IntPtr.Zero)
                    return false;

                GCHandle handle = default;
                try
                {
                    handle = GCHandle.Alloc(value, GCHandleType.Pinned);
                    IntPtr ptr = handle.AddrOfPinnedObject();
                    if (!Succeeded(uc_mem_write_ptr(_uc, address, ptr, new UIntPtr(writeLen))))
                        return false;
                    if (_watch.HasWatchedPages) RecordHostAccess(address, writeLen, true);
                    return true;
                }
                finally
                {
                    if (handle.IsAllocated)
                        handle.Free();
                }
            }
        }

        public unsafe bool WriteMemory(ulong Address, byte[] Value, int Offset, int Length)
        {
            if (Value == null)
                return false;

            if ((uint)Offset > (uint)Value.Length)
                return false;

            if (Length < 0)
                return false;

            int Remaining = Value.Length - Offset;
            if (Length > Remaining)
                Length = Remaining;

            if (Length == 0)
                return true;

            if (TryGetHostPointer(Address, Length, true, out byte* dst, out long dstOffset))
            {
                fixed (byte* src = Value)
                    Unsafe.CopyBlockUnaligned(dst + dstOffset, src + Offset, (uint)Length);
                return true;
            }

            if (DisposedCheck())
                return false;

            using (_mapsLock.EnterScope())
            {
                if (_uc == IntPtr.Zero || DisposedCheck())
                    return false;

                GCHandle Handle = default;
                try
                {
                    Handle = GCHandle.Alloc(Value, GCHandleType.Pinned);

                    IntPtr BasePtr = Handle.AddrOfPinnedObject();
                    IntPtr Ptr = IntPtr.Add(BasePtr, Offset);

                    if (!Succeeded(uc_mem_write_ptr(_uc, Address, Ptr, new UIntPtr((uint)Length))))
                        return false;
                    if (_watch.HasWatchedPages) RecordHostAccess(Address, (ulong)Length, true);
                    return true;
                }
                finally
                {
                    if (Handle.IsAllocated)
                        Handle.Free();
                }
            }
        }

        public unsafe bool WriteMemory(ulong address, ReadOnlySpan<byte> value, uint length = 0)
        {
            uint writeLen = length == 0 ? (uint)value.Length : length;
            if (writeLen == 0 || writeLen > (uint)value.Length)
                writeLen = (uint)value.Length;

            if (writeLen == 0)
                return false;

            if (TryGetHostPointer(address, (int)writeLen, true, out byte* dst, out long offset))
            {
                fixed (byte* src = value)
                    Unsafe.CopyBlockUnaligned(dst + offset, src, writeLen);
                return true;
            }

            if (DisposedCheck())
                return false;

            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                if (_uc == IntPtr.Zero)
                    return false;

                fixed (byte* ptr = value)
                {
                    if (!Succeeded(uc_mem_write_ptr(_uc, address, (IntPtr)ptr, new UIntPtr(writeLen))))
                        return false;
                    if (_watch.HasWatchedPages) RecordHostAccess(address, writeLen, true);
                    return true;
                }
            }
        }

        /// <param name="length">Number of bytes to write. A value of 0 writes the full value.</param>
        public bool WriteMemory(ulong address, ulong value, uint length = 0)
        {
            return WriteScalar(address, value, sizeof(ulong), length);
        }

        private unsafe bool WriteScalar(ulong Address, ulong Value, uint ValueBytes, uint Length)
        {
            uint WriteLen = Length == 0 || Length > ValueBytes ? ValueBytes : Length;

            if (TryGetHostPointer(Address, (int)WriteLen, true, out byte* Destination, out long Offset))
            {
                byte* Target = Destination + Offset;

                if (WriteLen == ValueBytes)
                {
                    switch (ValueBytes)
                    {
                        case 8: Unsafe.WriteUnaligned(Target, Value); return true;
                        case 4: Unsafe.WriteUnaligned(Target, (uint)Value); return true;
                        case 2: Unsafe.WriteUnaligned(Target, (ushort)Value); return true;
                    }
                }

                Unsafe.CopyBlockUnaligned(Target, (byte*)&Value, WriteLen);
                return true;
            }

            Span<byte> Buffer = stackalloc byte[sizeof(ulong)];
            BitConverter.TryWriteBytes(Buffer, Value);
            return WriteMemory(Address, Buffer.Slice(0, (int)WriteLen));
        }

        public bool WriteMemory(ulong address, string value, Encoding EncodingType)
        {
            if (DisposedCheck())
                return false;
            byte[] StringValue = EncodingType.GetBytes(value);
            return WriteMemory(address, StringValue);
        }

        /// <param name="length">Number of bytes to write. A value of 0 writes the full value.</param>
        public bool WriteMemory(ulong address, uint value, uint length = 0)
        {
            return WriteScalar(address, value, sizeof(uint), length);
        }

        /// <param name="value">Byte value to repeat across the target memory range.</param>
        public bool WriteMemoryByte(ulong address, byte value, uint length = 0)
        {
            if (DisposedCheck())
                return false;

            if (length == 0)
                return false;

            Span<byte> StackBuffer = stackalloc byte[256];
            StackBuffer.Fill(value);

            ulong Current = address;
            uint Remaining = length;
            while (Remaining != 0)
            {
                int Count = (int)Math.Min((uint)StackBuffer.Length, Remaining);
                if (!WriteMemory(Current, StackBuffer.Slice(0, Count)))
                    return false;

                Current += (ulong)Count;
                Remaining -= (uint)Count;
            }

            return true;
        }

        /// <param name="length">Number of bytes to write. A value of 0 writes the full value.</param>
        public bool WriteMemory(ulong address, int value, uint length = 0)
        {
            return WriteScalar(address, unchecked((uint)value), sizeof(int), length);
        }

        /// <param name="length">Number of bytes to write. A value of 0 writes the full value.</param>
        public bool WriteMemory(ulong address, ushort value, uint length = 0)
        {
            return WriteScalar(address, value, sizeof(ushort), length);
        }

        public unsafe byte[] ReadMemory(ulong address, ulong length)
        {
            if (DisposedCheck())
                return Array.Empty<byte>();
            if (length > int.MaxValue)
                return null;
            byte[] value = new byte[length];
            if (TryGetHostPointer(address, (int)length, false, out byte* src, out long offset))
            {
                if (length > 0)
                    Unsafe.CopyBlockUnaligned(ref value[0], ref Unsafe.AsRef<byte>(src + offset), (uint)length);
                return value;
            }
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return Array.Empty<byte>();
                if (_watch.HasUntouchedPages) RecordHostAccess(address, length, false);
                Record(uc_mem_read(_uc, address, value, new UIntPtr(length)));
            }
            return value;
        }

        public unsafe byte[] ReadMemory(ulong address, uint length)
        {
            if (DisposedCheck())
                return Array.Empty<byte>();
            if (length > int.MaxValue)
                return null;
            byte[] value = new byte[length];
            if (TryGetHostPointer(address, (int)length, false, out byte* src, out long offset))
            {
                if (length > 0)
                    Unsafe.CopyBlockUnaligned(ref value[0], ref Unsafe.AsRef<byte>(src + offset), length);
                return value;
            }
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return Array.Empty<byte>();
                if (_watch.HasUntouchedPages) RecordHostAccess(address, length, false);
                Record(uc_mem_read(_uc, address, value, length));
            }
            return value;
        }

        public unsafe bool ReadMemory(ulong address, Span<byte> value, uint length = 0)
        {
            uint ReadLen = length == 0 ? (uint)value.Length : length;
            if (ReadLen == 0 || ReadLen > (uint)value.Length)
                ReadLen = (uint)value.Length;

            if (ReadLen == 0)
                return false;

            if (TryGetHostPointer(address, (int)ReadLen, false, out byte* src, out long offset))
            {
                fixed (byte* dst = value)
                    Unsafe.CopyBlockUnaligned(dst, src + offset, ReadLen);
                return true;
            }

            if (DisposedCheck())
                return false;

            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                if (_uc == IntPtr.Zero)
                    return false;

                fixed (byte* Ptr = value)
                {
                    if (_watch.HasUntouchedPages) RecordHostAccess(address, ReadLen, false);
                    return Succeeded(uc_mem_read_ptr(_uc, address, (IntPtr)Ptr, new UIntPtr(ReadLen)));
                }
            }
        }

        public unsafe ulong ReadMemoryULong(ulong address)
        {
            if (TryGetHostPointer(address, sizeof(ulong), false, out byte* ptr, out long offset))
            {
                return *(ulong*)(ptr + offset);
            }
            ulong value = 0;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return 0;
                if (_watch.HasUntouchedPages) RecordHostAccess(address, sizeof(ulong), false);
                Record(uc_mem_read(_uc, address, out value, sizeof(ulong)));
            }
            return value;
        }

        public unsafe uint ReadMemoryUInt(ulong address)
        {
            if (TryGetHostPointer(address, sizeof(uint), false, out byte* ptr, out long offset))
            {
                return *(uint*)(ptr + offset);
            }
            uint value = 0;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return 0;
                if (_watch.HasUntouchedPages) RecordHostAccess(address, sizeof(uint), false);
                Record(uc_mem_read(_uc, address, out value, sizeof(uint)));
            }
            return value;
        }

        public unsafe ushort ReadMemoryUShort(ulong address)
        {
            if (TryGetHostPointer(address, sizeof(ushort), false, out byte* ptr, out long offset))
            {
                return *(ushort*)(ptr + offset);
            }
            ushort value = 0;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return 0;
                if (_watch.HasUntouchedPages) RecordHostAccess(address, sizeof(ushort), false);
                Record(uc_mem_read(_uc, address, out value, sizeof(ushort)));
            }
            return value;
        }

        /// <param name="length">Maximum length in bytes, not characters.</param>
        public unsafe string ReadMemoryString(ulong address, int length, Encoding encoding)
        {
            if (DisposedCheck())
                return null;

            if (address == 0 || length <= 0)
                return string.Empty;

            if (TryGetHostPointer(address, length, false, out byte* src, out long offset))
            {
                return DecodeMemoryString(new ReadOnlySpan<byte>(src + offset, length), encoding);
            }

            byte[] Buffer = ArrayPool<byte>.Shared.Rent(length);
            try
            {
                UCErrors Read;
                using (_mapsLock.EnterScope())
                {
                    if (DisposedCheck())
                        return null;
                    if (_watch.HasUntouchedPages) RecordHostAccess(address, (ulong)length, false);
                    Read = uc_mem_read(_uc, address, Buffer, (uint)length);
                }
                if (!Succeeded(Read))
                    return string.Empty;

                return DecodeMemoryString(new ReadOnlySpan<byte>(Buffer, 0, length), encoding);
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Buffer);
            }
        }

        private static string DecodeMemoryString(ReadOnlySpan<byte> Bytes, Encoding encoding)
        {
            int BytesRead;
            if (encoding == Encoding.Unicode || encoding == Encoding.BigEndianUnicode)
            {
                int NulIdx = SimdStringHelpers.IndexOfUtf16Nul(Bytes);
                BytesRead = NulIdx < 0 ? Bytes.Length & ~1 : NulIdx;
            }
            else
            {
                int TerminatorIndex = Bytes.IndexOf((byte)0);
                BytesRead = TerminatorIndex >= 0 ? TerminatorIndex : Bytes.Length;
            }

            if (BytesRead == 0)
                return string.Empty;

            return encoding.GetString(Bytes.Slice(0, BytesRead));
        }

        public bool WriteRegister(Registers register, ulong value)
        {
            return WriteRegister((int)register, value);
        }

        // Hypervisor backends run a 32-bit guest in compatibility mode, where the 64-bit names reach the same registers.
        private static int To32BitRegister(int Register) => Register switch
        {
            (int)Registers.UC_X86_REG_RAX => (int)Registers.UC_X86_REG_EAX,
            (int)Registers.UC_X86_REG_RBX => (int)Registers.UC_X86_REG_EBX,
            (int)Registers.UC_X86_REG_RCX => (int)Registers.UC_X86_REG_ECX,
            (int)Registers.UC_X86_REG_RDX => (int)Registers.UC_X86_REG_EDX,
            (int)Registers.UC_X86_REG_RSI => (int)Registers.UC_X86_REG_ESI,
            (int)Registers.UC_X86_REG_RDI => (int)Registers.UC_X86_REG_EDI,
            (int)Registers.UC_X86_REG_RBP => (int)Registers.UC_X86_REG_EBP,
            (int)Registers.UC_X86_REG_RSP => (int)Registers.UC_X86_REG_ESP,
            (int)Registers.UC_X86_REG_RIP => (int)Registers.UC_X86_REG_EIP,
            (int)Registers.UC_X86_REG_RFLAGS => (int)Registers.UC_X86_REG_EFLAGS,
            _ => Register,
        };

        public unsafe bool WriteRegister(int Register, ulong Value)
        {
            if (DisposedCheck())
                return false;

            UnicornProcessor Processor = CurrentProcessor;
            if (mode == Mode.MODE_32)
            {
                Register = To32BitRegister(Register);
                if (Register == (int)Registers.UC_X86_REG_FS_BASE)
                    return WriteFsBase32(Processor, Value);
            }

            ulong* Slot = DirectRegister(Processor, Register, DirectWritable);
            if (Slot != null)
            {
                *Slot = Value;
                return true;
            }

            UCErrors Written;
            lock (Processor.RegisterLock)
            {
                Written = brov_reg_write_raw(_uc, Processor.Id, Register, ref Value);
            }

            return Succeeded(Written);
        }

        public bool WriteGdtr(int Index, ulong Base, uint Limit)
        {
            if (DisposedCheck())
                return false;

            GuestProcessor[] Processors = _pool.Snapshot;
            if ((uint)Index >= (uint)Processors.Length)
            {
                t_error = UCErrors.UC_ERR_ARG;
                return false;
            }

            return WriteGdtr((UnicornProcessor)Processors[Index], new uc_x86_mmr { selector = 0, Base = Base, limit = Limit, flags = 0 });
        }

        private bool WriteGdtr(UnicornProcessor Processor, uc_x86_mmr Gdtr)
        {
            lock (Processor.RegisterLock)
            {
                if (!Succeeded(brov_reg_write_mmr(_uc, Processor.Id, Registers.UC_X86_REG_GDTR, ref Gdtr)))
                    return false;

                Processor.Gdtr = Gdtr;
                return true;
            }
        }

        // The engine has no FS_BASE write in 32-bit mode. The base goes into the descriptor that FS names in this
        // processor's own GDT, and FS is loaded again.
        private bool WriteFsBase32(UnicornProcessor Processor, ulong Base)
        {
            ulong Selector = ReadRegister((int)Registers.UC_X86_REG_FS);
            ulong Offset = Selector & ~7UL;
            if ((Selector & 4) != 0 || Offset == 0 || Offset + 8 > (ulong)Processor.Gdtr.limit + 1 ||
                SharesDescriptor(Offset, Registers.UC_X86_REG_CS) || SharesDescriptor(Offset, Registers.UC_X86_REG_SS) ||
                SharesDescriptor(Offset, Registers.UC_X86_REG_DS) || SharesDescriptor(Offset, Registers.UC_X86_REG_ES))
            {
                t_error = UCErrors.UC_ERR_ARG;
                return false;
            }

            Span<byte> Descriptor = stackalloc byte[8];
            ulong Address = Processor.Gdtr.Base + Offset;
            if (!ReadMemory(Address, Descriptor))
                return false;

            SegmentDescriptor.WriteBase(Descriptor, Base);
            return WriteMemory(Address, Descriptor) && WriteRegister((int)Registers.UC_X86_REG_FS, Selector);
        }

        private bool SharesDescriptor(ulong Offset, Registers Segment) => (ReadRegister((int)Segment) & ~7UL) == Offset;

        public bool WriteRegister32(Registers register, uint value) => WriteRegister32((int)register, value);

        public bool WriteRegister32(int Register, uint Value)
        {
            if (DisposedCheck())
                return false;
            return Succeeded(brov_reg_write_raw(_uc, CurrentProcessor.Id, Register, ref Value));
        }

        public bool WriteRegisterByte(Registers register, byte value)
        {
            if (DisposedCheck())
                return false;
            return Succeeded(brov_reg_write(_uc, CurrentProcessor.Id, register, ref value));
        }

        public bool WriteRegisterByte(int Register, byte Value)
        {
            if (DisposedCheck())
                return false;
            return Succeeded(brov_reg_write_raw(_uc, CurrentProcessor.Id, Register, ref Value));
        }

        public bool WriteRegisterByte(Registers register, byte[] value)
        {
            if (DisposedCheck())
                return false;
            return Succeeded(brov_reg_write(_uc, CurrentProcessor.Id, register, value));
        }

        public ulong ReadRegister(Registers register)
        {
            return ReadRegister((int)register);
        }

        public unsafe ulong ReadRegister(int Register)
        {
            if (DisposedCheck())
                return 0;

            if (_uc == IntPtr.Zero)
                throw new InvalidOperationException("Unicorn engine is not initialized.");

            if (mode == Mode.MODE_32)
                Register = To32BitRegister(Register);

            TryReadRegister(Register, out ulong Value);
            return Value;
        }

        private unsafe bool TryReadRegister(int Register, out ulong Value)
        {
            UnicornProcessor Processor = CurrentProcessor;
            ulong* Slot = DirectRegister(Processor, Register, DirectReadable);
            if (Slot != null)
            {
                Value = *Slot;
                return true;
            }

            return Succeeded(brov_reg_read_raw(_uc, Processor.Id, Register, out Value));
        }

        public uint ReadRegister32(Registers register)
        {
            if (DisposedCheck())
                return 0;

            uint value = 0;
            Record(brov_reg_read(_uc, CurrentProcessor.Id, register, out value));
            return value;
        }

        public uint ReadRegister32(int Register)
        {
            if (DisposedCheck())
                return 0;

            uint Value = 0;
            Record(brov_reg_read_raw(_uc, CurrentProcessor.Id, Register, out Value));
            return Value;
        }

        public byte ReadRegisterByte(Registers register)
        {
            if (DisposedCheck())
                return 0;

            byte value = 0;
            Record(brov_reg_read(_uc, CurrentProcessor.Id, register, out value));
            return value;
        }

        public byte ReadRegisterByte(int Register)
        {
            if (DisposedCheck())
                return 0;

            byte Value = 0;
            Record(brov_reg_read_raw(_uc, CurrentProcessor.Id, Register, out Value));
            return Value;
        }

        public unsafe bool ReadRegisterBatch(int[] Registers, ulong[] Values, int Count)
        {
            if (DisposedCheck())
                return false;

            if (!RegisterBatch.IsValid(Registers, Values, Count))
                return false;

            fixed (int* RegsPtr = Registers)
            fixed (ulong* ValsPtr = Values)
            {
                int* NativeRegs = stackalloc int[Count];
                void** PtrArray = stackalloc void*[Count];
                int NativeCount = 0;
                UnicornProcessor Processor = CurrentProcessor;

                for (int i = 0; i < Count; i++)
                {
                    ulong* Slot = DirectRegister(Processor, RegsPtr[i], DirectReadable);
                    if (Slot != null)
                    {
                        ValsPtr[i] = *Slot;
                        continue;
                    }

                    // A narrow register such as a selector fills only the low bytes of its slot.
                    ValsPtr[i] = 0;
                    NativeRegs[NativeCount] = RegsPtr[i];
                    PtrArray[NativeCount] = &ValsPtr[i];
                    NativeCount++;
                }

                if (NativeCount == 0)
                {
                    return true;
                }

                lock (Processor.RegisterLock)
                {
                    if (_uc == IntPtr.Zero)
                        return false;

                    return Succeeded(brov_reg_read_batch(_uc, Processor.Id, NativeRegs, PtrArray, NativeCount));
                }
            }
        }

        public unsafe bool WriteRegisterBatch(int[] Registers, ulong[] Values, int Count)
        {
            if (DisposedCheck())
                return false;

            if (!RegisterBatch.IsValid(Registers, Values, Count))
                return false;

            fixed (int* RegsPtr = Registers)
            fixed (ulong* ValsPtr = Values)
            {
                int* NativeRegs = stackalloc int[Count];
                void** PtrArray = stackalloc void*[Count];
                int NativeCount = 0;
                UnicornProcessor Processor = CurrentProcessor;

                for (int i = 0; i < Count; i++)
                {
                    ulong* Slot = DirectRegister(Processor, RegsPtr[i], DirectWritable);
                    if (Slot != null)
                    {
                        *Slot = ValsPtr[i];
                        continue;
                    }

                    NativeRegs[NativeCount] = RegsPtr[i];
                    PtrArray[NativeCount] = &ValsPtr[i];
                    NativeCount++;
                }

                if (NativeCount == 0)
                {
                    return true;
                }

                lock (Processor.RegisterLock)
                {
                    if (_uc == IntPtr.Zero)
                        return false;

                    return Succeeded(brov_reg_write_batch(_uc, Processor.Id, NativeRegs, PtrArray, NativeCount));
                }
            }
        }

        internal const int XmmRegisterCount = 16;

        private static int[] _xmmBatchRegs;

        private static int[] GetXmmBatchRegs()
        {
            int[] Regs = _xmmBatchRegs;
            if (Regs == null)
            {
                Regs = new int[XmmRegisterCount];
                for (int i = 0; i < XmmRegisterCount; i++)
                    Regs[i] = (int)Registers.UC_X86_REG_XMM0 + i;
                _xmmBatchRegs = Regs;
            }
            return Regs;
        }

        private IntPtr[] GetRegisterSlots(uint Id, ref IntPtr[]? Cache, int FirstRegister, int Count, ulong Bytes)
        {
            IntPtr[]? Slots = Cache;
            if (Slots != null)
                return Slots;

            Slots = new IntPtr[Count];
            for (int i = 0; i < Count; i++)
            {
                if (brov_reg_ptr(_uc, Id, FirstRegister + i, out IntPtr Pointer, out UIntPtr Size, out uint Flags) != UCErrors.UC_ERR_OK
                    || Pointer == IntPtr.Zero || (ulong)Size != Bytes || (Flags & BROV_REG_WRITABLE) == 0)
                {
                    Slots = Array.Empty<IntPtr>();
                    break;
                }
                Slots[i] = Pointer;
            }

            Cache = Slots;
            return Slots;
        }

        /// <summary>
        /// Transfers XMM0-15 as 32 qwords, low half of each register first.
        /// </summary>
        public unsafe bool TransferXmmRegisters(ulong[] Values, bool Write)
        {
            if (DisposedCheck() || Values == null || Values.Length < XmmRegisterCount * 2)
                return false;

            UnicornProcessor Processor = CurrentProcessor;
            IntPtr[] Slots = GetRegisterSlots(Processor.Id, ref Processor.XmmSlots, (int)Registers.UC_X86_REG_XMM0, XmmRegisterCount, 16);
            if (Slots.Length == XmmRegisterCount)
            {
                fixed (ulong* ValsPtr = Values)
                {
                    for (int i = 0; i < XmmRegisterCount; i++)
                    {
                        if (Write)
                            Unsafe.CopyBlockUnaligned((void*)Slots[i], &ValsPtr[i * 2], 16);
                        else
                            Unsafe.CopyBlockUnaligned(&ValsPtr[i * 2], (void*)Slots[i], 16);
                    }
                }
                return true;
            }

            lock (Processor.RegisterLock)
            {
                if (_uc == IntPtr.Zero)
                    return false;

                int[] Regs = GetXmmBatchRegs();

                fixed (int* RegsPtr = Regs)
                fixed (ulong* ValsPtr = Values)
                {
                    void** PtrArray = stackalloc void*[XmmRegisterCount];
                    for (int i = 0; i < XmmRegisterCount; i++)
                        PtrArray[i] = &ValsPtr[i * 2];

                    return Succeeded(Write
                        ? brov_reg_write_batch(_uc, Processor.Id, RegsPtr, PtrArray, XmmRegisterCount)
                        : brov_reg_read_batch(_uc, Processor.Id, RegsPtr, PtrArray, XmmRegisterCount));
                }
            }
        }

        internal const int X87RegisterCount = 8;

        /// <summary>
        /// Transfers R0-R7 as 16 qwords, significand first. TOP in the status word selects ST0.
        /// </summary>
        public unsafe bool TransferX87State(ulong[] Values, ref ulong StatusWord, ref ulong TagWord, bool Write)
        {
            if (DisposedCheck() || Values == null || Values.Length < X87RegisterCount * 2)
                return false;

            UnicornProcessor Processor = CurrentProcessor;
            IntPtr[] Slots = GetRegisterSlots(Processor.Id, ref Processor.X87Slots, (int)Registers.UC_X86_REG_FP0, X87RegisterCount, 10);
            if (Slots.Length != X87RegisterCount)
                return false;

            for (int i = 0; i < X87RegisterCount; i++)
            {
                byte* Slot = (byte*)Slots[i];
                if (Write)
                {
                    Unsafe.WriteUnaligned(Slot, Values[i * 2]);
                    Unsafe.WriteUnaligned(Slot + 8, (ushort)Values[i * 2 + 1]);
                }
                else
                {
                    Values[i * 2] = Unsafe.ReadUnaligned<ulong>(Slot);
                    Values[i * 2 + 1] = Unsafe.ReadUnaligned<ushort>(Slot + 8);
                }
            }

            if (Write)
                return WriteRegister((int)Registers.UC_X86_REG_FPSW, StatusWord) && WriteRegister((int)Registers.UC_X86_REG_FPTAG, TagWord);

            return TryReadRegister((int)Registers.UC_X86_REG_FPSW, out StatusWord) &&
                TryReadRegister((int)Registers.UC_X86_REG_FPTAG, out TagWord);
        }

        public CPUFlags GetCPUFlags()
        {
            if (mode == Mode.MODE_64)
            {
                return (CPUFlags)ReadRegister(Registers.UC_X86_REG_RFLAGS);
            }
            else
            {
                return (CPUFlags)ReadRegister(Registers.UC_X86_REG_EFLAGS);
            }
        }

        public bool SetCPUFlags(CPUFlags Flags)
        {
            if (mode == Mode.MODE_64)
            {
                return WriteRegister(Registers.UC_X86_REG_RFLAGS, (ulong)Flags);
            }
            else
            {
                return WriteRegister(Registers.UC_X86_REG_EFLAGS, (ulong)Flags);
            }
        }

        public bool SetMemoryProtection(ulong Address, ulong Size, MemoryProtection Protection)
        {
            t_error = UCErrors.UC_ERR_OK;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                if (_watch.HasWatchedPages && Address < _watchHigh && Address + Size > _watchLow)
                    return ProtectWatchedRange(Address, Size, Protection);

                if (!Succeeded(uc_mem_protect(_uc, Address, Size, Protection)))
                    return false;

                _gate.ShootDownGuestTlbs();
                return true;
            }
        }

        private bool ProtectWatchedRange(ulong Address, ulong Size, MemoryProtection Protection)
        {
            ulong End = Address + Size;
            ulong Low = Math.Max(Address, _watchLow);
            ulong High = Math.Min(End, _watchHigh);
            GuestPagePermission Permission = GuestPagePermissions.FromProtection(Protection);

            QueueProtect(Address, Low - Address, Protection);
            for (ulong Page = Low; Page < High; Page += WatchPageSize)
            {
                MemoryProtection Effective = Protection;
                ref WatchedPage Watch = ref CollectionsMarshal.GetValueRefOrNullRef(_watchedPages, Page);
                if (!Unsafe.IsNullRef(ref Watch))
                {
                    Watch.Permission = Permission;
                    Effective = WatchedProtection(Watch.State, Permission);
                }
                QueueProtect(Page, Math.Min(WatchPageSize, High - Page), Effective);
            }
            QueueProtect(High, End - High, Protection);

            return FlushProtectRuns();
        }

        // NT: an untouched page has no valid PTE, and a clean page has no write bit.
        private static MemoryProtection WatchedProtection(in WatchState State, GuestPagePermission Permission)
            => GuestPagePermissions.ToProtection(State.Untouched ? GuestPagePermission.None
                : State.Written ? Permission : Permission & ~GuestPagePermission.Write);

        private bool ProtectRun(ulong Address, ulong Size, MemoryProtection Protection)
        {
            if (Size == 0)
                return true;

            if (!Succeeded(uc_mem_protect(_uc, Address, Size, Protection)))
                return false;

            _protectChanged = true;
            return true;
        }

        private void QueueProtect(ulong Address, ulong Size, MemoryProtection Protection)
        {
            CheckProtectQueueHeld();
            if (Size == 0)
                return;

            if (Address == _protectEnd && Protection == _protectRun && _protectEnd != _protectStart)
            {
                _protectEnd += Size;
                return;
            }

            FlushProtect();
            _protectStart = Address;
            _protectEnd = Address + Size;
            _protectRun = Protection;
        }

        // After a failure the rest is skipped, so the error stays the engine's first.
        private void FlushProtect()
        {
            if (_protectEnd != _protectStart && !_protectFailed && !ProtectRun(_protectStart, _protectEnd - _protectStart, _protectRun))
                _protectFailed = true;
            _protectStart = 0;
            _protectEnd = 0;
        }

        private void CheckProtectQueueHeld()
        {
            if (RankedLock.OrderChecked && !_mapsLock.IsHeld)
                RankedLock.FailOrder("The Unicorn protect queue is used without _mapsLock.");
        }

        private bool FlushProtectRuns()
        {
            CheckProtectQueueHeld();
            FlushProtect();
            bool Applied = !_protectFailed;
            _protectFailed = false;
            if (_protectChanged)
            {
                _protectChanged = false;
                _gate.ShootDownGuestTlbs();
            }
            return Applied;
        }

        public bool WatchWrites(ulong Address, ulong Size, MemoryProtection Protection)
        {
            t_error = UCErrors.UC_ERR_OK;
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                return SetWatchStatus(_watch.Watch(Address, Size, GuestPagePermissions.FromProtection(Protection)));
            }
        }

        public bool QueryWrites(ulong Address, ulong PageCount, Span<ulong> Written)
        {
            using (_mapsLock.EnterScope())
                return SetWatchStatus(_watch.Query(Address, PageCount, Written));
        }

        public bool ResetWrites(ulong Address, ulong PageCount, ReadOnlySpan<ulong> Pages)
        {
            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                return SetWatchStatus(_watch.Reset(Address, PageCount, Pages));
            }
        }

        private bool SetWatchStatus(WriteWatchStatus Status)
        {
            if (Status == WriteWatchStatus.InvalidArgument)
                t_error = UCErrors.UC_ERR_ARG;
            else if (Status == WriteWatchStatus.Unmapped)
                t_error = UCErrors.UC_ERR_NOMEM;
            return Status == WriteWatchStatus.Ok;
        }

        public bool TryCompleteWatchedAccess(ulong Address, BackendMemoryAccessType Type)
        {
            if (!_watch.HasWatchedPages)
                return false;

            GuestPagePermission Needed = Type switch
            {
                BackendMemoryAccessType.WriteProtected => GuestPagePermission.Write,
                BackendMemoryAccessType.FetchProtected => GuestPagePermission.Execute,
                _ => GuestPagePermission.Read,
            };

            using (_mapsLock.EnterScope())
            {
                // A fault hook calls this, so it must not throw.
                if (Disposing || _uc == IntPtr.Zero)
                    return false;

                ulong Page = Address & ~(WatchPageSize - 1);
                ref WatchedPage Watch = ref CollectionsMarshal.GetValueRefOrNullRef(_watchedPages, Page);
                return !Unsafe.IsNullRef(ref Watch) && _watch.CompleteGuestAccess(Page, ref Watch.State, Watch.Permission, Needed);
            }
        }

        private void RecordHostAccess(ulong Address, ulong Length, bool Write)
        {
            if (Length == 0 || Address >= _watchHigh || Address + Length <= _watchLow)
                return;

            using (_mapsLock.EnterScope())
                _watch.RecordHostAccess(Address, Length, Write);
        }

        private void ForgetWatchedPages(ulong Address, ulong Size)
        {
            ulong End = Math.Min(Address + Size, _watchHigh);
            for (ulong Page = Math.Max(Address, _watchLow); Page < End; Page += WatchPageSize)
            {
                if (_watchedPages.Remove(Page, out WatchedPage Removed))
                    _watch.Forget(Removed.State);
            }

            if (!_watch.HasWatchedPages)
            {
                _watchLow = ulong.MaxValue;
                _watchHigh = 0;
            }
        }

        ref WatchState IWriteWatchBackend.FindWatch(ulong PageBase, out GuestPagePermission Permission)
        {
            ref WatchedPage Watch = ref CollectionsMarshal.GetValueRefOrNullRef(_watchedPages, PageBase);
            if (Unsafe.IsNullRef(ref Watch))
            {
                Permission = GuestPagePermission.None;
                return ref Unsafe.NullRef<WatchState>();
            }

            Permission = Watch.Permission;
            return ref Watch.State;
        }

        ref WatchState IWriteWatchBackend.BeginWatch(ulong PageBase, GuestPagePermission Permission, out GuestPagePermission PagePermission)
        {
            ref WatchedPage Watch = ref CollectionsMarshal.GetValueRefOrAddDefault(_watchedPages, PageBase, out bool Exists);
            if (!Exists)
            {
                Watch.Permission = Permission;
                _watchLow = Math.Min(_watchLow, PageBase);
                _watchHigh = Math.Max(_watchHigh, PageBase + WatchPageSize);
            }

            PagePermission = Watch.Permission;
            return ref Watch.State;
        }

        bool IWriteWatchBackend.Arm(ulong PageBase, GuestPagePermission Permission)
        {
            if (Permission != GuestPagePermission.None)
                QueueProtect(PageBase, WatchPageSize, MemoryProtection.None);
            return false;
        }

        // A host touch only records. The page keeps faulting until the guest accesses it once.
        void IWriteWatchBackend.Reveal(ulong PageBase, GuestPagePermission Permission, in WatchState State, bool ByHost)
        {
            if (!ByHost)
                QueueProtect(PageBase, WatchPageSize, WatchedProtection(State, Permission));
        }

        bool IWriteWatchBackend.HasWriteMark(ulong PageBase) => false;

        bool IWriteWatchBackend.ClearWriteMark(ulong PageBase, GuestPagePermission Permission, in WatchState State, bool WasWritten)
        {
            if (!WasWritten)
                return false;

            MemoryProtection Clean = WatchedProtection(State, Permission);
            if (Clean != GuestPagePermissions.ToProtection(Permission))
                QueueProtect(PageBase, WatchPageSize, Clean);
            return false;
        }

        bool IWriteWatchBackend.Finish(bool ClearedMarks) => FlushProtectRuns();

        /// <param name="timeout">Timeout in microseconds, or 0 for none.</param>
        /// <param name="count">Instruction count limit, or 0 for none.</param>
        public bool Emulate(ulong start, ulong end, uint timeout = 0, uint count = 0)
        {
            if (DisposedCheck())
                return false;

            UnicornProcessor Processor = CurrentProcessor;
            Processor.ArmedBudget = count;
            Processor.SliceLimit = count;
            Processor.SliceStart = System.Diagnostics.Stopwatch.GetTimestamp();
            if (RankedLock.OrderChecked)
                _runnerThread = Environment.CurrentManagedThreadId;
            // A stop from another worker can come before the run publishes its generation, so worker runs take the pool's
            // run protocol. One worker skips it, because it costs on every syscall.
            bool Protocol = _workerProcessors;
            if (Protocol)
                Processor.StopRequested = false;
            _runSeveral = _gate.RunsSeveralWorkers;
            Processor.ReleasesRunLock = _runSeveral && _gate.HoldsRunLock;
            try
            {
                EnsureRunSequence(Processor);
                _gate.EnterGuest(Processor, Processor.ReleasesRunLock);
                t_running = Processor;

                try
                {
                    t_error = Protocol && ProcessorPool.BeginRun(Processor)
                        ? UCErrors.UC_ERR_OK
                        : brov_emu_start(_uc, Processor.Id, start, end, timeout, new UIntPtr(count));
                }
                finally
                {
                    if (Protocol)
                        Processor.Running = false;
                    t_running = null;
                    _gate.LeaveGuest(Processor, Processor.ReleasesRunLock);
                }
                return t_error == UCErrors.UC_ERR_OK;
            }
            finally
            {
                if (_stepStats != null && (!_workerProcessors || Processor.Id == 0))
                    RecordSteps(false);
                UpdateInstructionRate(Processor);
                CompleteFrees();
                ReleaseRetiredHooks();
            }
        }

        private const int MinimumLimitInstructions = 4000;
        private const long RateSampleInstructions = 20_000;
        private const double RateSampleMicroseconds = 100;

        // A short slice is mostly slice cost and syscall time, so only long ones feed the rate. Pause
        // charges count against the budget, so a short slice can also read as a very high rate.
        private unsafe void UpdateInstructionRate(UnicornProcessor Processor)
        {
            int* Budget = BudgetPointer(Processor);
            if (Processor.ArmedBudget == 0 || Budget == null)
                return;

            int Remaining = *Budget;
            long Consumed = Remaining < 0 ? Processor.SliceLimit : (long)Processor.SliceLimit - Remaining;
            double Microseconds = (System.Diagnostics.Stopwatch.GetTimestamp() - Processor.SliceStart) * 1_000_000.0 /
                System.Diagnostics.Stopwatch.Frequency;
            if (Consumed < RateSampleInstructions || Microseconds < RateSampleMicroseconds)
                return;

            Processor.InstructionsPerMicrosecond = Processor.InstructionsPerMicrosecond * 0.9 + (Consumed / Microseconds) * 0.1;
        }

        // The budget only counts in a hook-free run.
        internal unsafe bool TryLimitSlice(int Microseconds)
        {
            UnicornProcessor Processor = CurrentProcessor;
            int* Budget = BudgetPointer(Processor);
            if (!NoHooks || Processor.ArmedBudget == 0 || Budget == null)
                return false;

            double Wanted = Microseconds * Processor.InstructionsPerMicrosecond;
            int Limit = Wanted >= int.MaxValue / 2 ? int.MaxValue / 2 : Math.Max(MinimumLimitInstructions, (int)Wanted);
            if (*Budget > Limit)
            {
                *Budget = Limit;
                Processor.SliceLimit = (uint)Limit;
            }
            return true;
        }

        private static readonly bool ReportDirectWindow = Environment.GetEnvironmentVariable("BROVAN_DIRECT_MEM_STATS") == "1";
        private static readonly bool NoDirectMemory = Environment.GetEnvironmentVariable("BROVAN_NO_DIRECT_MEM") != null;
        private static int _directWindowCloseReported;

        private static readonly bool ParallelBlocks = Environment.GetEnvironmentVariable("BROVAN_PARALLEL_BLOCKS") == "1";

        // TCG orders every guest access in parallel blocks on a host whose memory model is weaker than x86
        // (TCG_GUEST_DEFAULT_MO against TCG_TARGET_DEFAULT_MO).
        private static readonly bool ParallelOrdersEveryAccess =
            RuntimeInformation.ProcessArchitecture is not (Architecture.X64 or Architecture.X86);

        // Only an x86 engine makes more than one processor (brov_processor_create). Where parallel blocks order every
        // access, each thread pays for that order, so the default is one.
        public static int AutomaticProcessors(Arch Guest)
            => Guest == Arch.X86 && !ParallelOrdersEveryAccess ? BackendFactory.AllButOneProcessor() : 1;

        private const string StepStatsVariable = "BROVAN_UNICORN_SMP_STATS";
        private static readonly bool StepStatsEnabled = Environment.GetEnvironmentVariable(StepStatsVariable) == "1";
        // brov_processor_counts: the reasons an exclusive step ran, the events with several processors, the RCPC
        // accesses translated and those that took the slow path unaligned, then the lookup helper's jump table hits,
        // its block lookups and its fills that replaced a live entry.
        private const int StepReasons = 5;
        private const int ProcessorCounts = 15;
        private const ulong StepReportInterval = 256;
        private const long StepReportMs = 10000;
        private static int _stepReadRefused;
        private PeriodicStats? _stepStats;
        private long _stepsReported;

        private PeriodicStats? OpenStepStats() =>
            StepStatsEnabled ? new PeriodicStats(StepStatsVariable, "[Unicorn] Exclusive steps:", DescribeSteps) : null;

        private int CountAliasedRegions()
        {
            int Aliased = 0;
            using (_mapsLock.EnterScope())
            {
                for (int i = 0; i < _regionCount; i++)
                {
                    if (_regionItems[i]!.Aliased)
                        Aliased++;
                }
            }
            return Aliased;
        }

        private unsafe bool TryReadCounts(uint Id, ulong* Counts)
        {
            UCErrors Error = brov_processor_counts(_uc, Id, Counts, ProcessorCounts);
            if (Error == UCErrors.UC_ERR_OK)
                return true;

            if (Interlocked.Exchange(ref _stepReadRefused, 1) == 0)
                Utils.LogError($"[Unicorn] The engine refused the counts of processor {Id} ({Error}). Its counts and the binding's differ.");
            return false;
        }

        private unsafe bool TryReadSteps(ulong* Steps)
        {
            ulong* Counts = stackalloc ulong[ProcessorCounts];
            for (int i = 0; i < StepReasons; i++)
                Steps[i] = 0;
            foreach (GuestProcessor Processor in _pool.Snapshot)
            {
                if (!TryReadCounts(((UnicornProcessor)Processor).Id, Counts))
                    return false;
                for (int i = 0; i < StepReasons; i++)
                    Steps[i] += Counts[i];
            }
            return true;
        }

        private unsafe void DescribeSteps(StringBuilder Text)
        {
            ulong* Steps = stackalloc ulong[StepReasons];
            ulong* Counts = stackalloc ulong[ProcessorCounts];
            if (!TryReadSteps(Steps))
                return;

            Text.Append(" unaligned ").Append(Steps[0])
                .Append(", page ").Append(Steps[1])
                .Append(", hook ").Append(Steps[2])
                .Append(", no 64-bit host atomics ").Append(Steps[3])
                .Append(", no 128-bit host compare and swap ").Append(Steps[4]).Append(". Processors:");
            foreach (GuestProcessor Processor in _pool.Snapshot)
            {
                uint Id = ((UnicornProcessor)Processor).Id;
                if (!TryReadCounts(Id, Counts))
                    return;

                Text.Append(" processor ").Append(Id)
                    .Append(": map syncs ").Append(Counts[5])
                    .Append(", exclusive sections ").Append(Counts[6])
                    .Append(" (refused ").Append(Counts[7])
                    .Append("), pending-flush exits ").Append(Counts[8])
                    .Append(", stores into pages another mapping executes ").Append(Counts[9])
                    .Append(", RCPC accesses ").Append(Counts[10])
                    .Append(" (unaligned through the slow path ").Append(Counts[11])
                    .Append("), lookup helper: jump table hits ").Append(Counts[12])
                    .Append(", block lookups ").Append(Counts[13])
                    .Append(", fills that replaced a live entry ").Append(Counts[14]).Append(';');
            }
            Text.Append(" regions mapped twice ").Append(CountAliasedRegions()).Append('.');
        }

        internal void ReportStats()
        {
            if (IsClosed)
                return;

            if (ReportDirectWindow)
                ReportDirectWindowState(true);
            if (_stepStats != null)
                RecordSteps(true);
            if (DeferredFreeStats.Enabled)
                ReportEngineRetires();
            _mapsLock.Report();
        }

        private unsafe void ReportEngineRetires()
        {
            BrovRetireState* State = _retireState;
            if (State != null)
                Utils.LogError($"[Unicorn] Engine frees: at once {State->FreedAtOnce}, deferred {State->Deferred}, freed later {State->FreedLater}, waiting {State->Entries} ({State->Bytes} bytes), over the limit {State->OverLimit}. View copies {State->ViewCopies}, refused {State->ViewCopyRefused}.");
        }

        private unsafe void RecordSteps(bool Final)
        {
            ulong* Counts = stackalloc ulong[StepReasons];
            if (!TryReadSteps(Counts))
                return;

            ulong Total = 0;
            for (int i = 0; i < StepReasons; i++)
                Total += Counts[i];

            ulong Reported = (ulong)Interlocked.Read(ref _stepsReported);
            if (Final || Total / StepReportInterval != Reported / StepReportInterval)
            {
                Interlocked.Exchange(ref _stepsReported, (long)Total);
                _stepStats!.Report();
            }
            else
            {
                _stepStats!.ReportAfter(StepReportMs);
            }
        }

        private const uint DirectWindowStats = 9;

        private static unsafe void ReportDirectWindowState(bool Counters)
        {
            if (!UsesBackingFile)
                return;

            ulong* Counts = stackalloc ulong[(int)DirectWindowStats];
            if (brov_window_stats(Counts, DirectWindowStats, out IntPtr CloseReason) != UCErrors.UC_ERR_OK)
                return;

            if (CloseReason != IntPtr.Zero && Interlocked.Exchange(ref _directWindowCloseReported, 1) == 0)
                Utils.LogError($"[Unicorn] The direct memory window closed: {Marshal.PtrToStringAnsi(CloseReason)}. Guest memory goes through the TLB from here on.");

            if (Counters)
                Utils.LogError($"[Unicorn] Direct memory window: views {Counts[0]}, narrowed {Counts[1]}, widened {Counts[2]}, site faults {Counts[3]}, patched sites {Counts[4]}, reuse groups {Counts[5]}, reused sites {Counts[6]}, accesses not reused {Counts[7]}, faults at reused sites {Counts[8]}.");
        }

        private unsafe void CompleteFrees()
        {
            if (Volatile.Read(ref _directWindowCloseReported) == 0)
                ReportDirectWindowState(false);

            BrovRetireState* State = _retireState;
            bool Deferred = HasDeferredFrees;
            if (!Deferred && (State == null || Volatile.Read(ref State->Entries) == 0))
                return;

            bool Flushing;
            using (_mapsLock.EnterScope())
            {
                Flushing = TryFlush();
                _frees.CompletePassedIfAny();
                DrainEngineRetires();
            }

            // A run that starts while the flush waits ends at once, so this worker waits for it before its next pass.
            if (Flushing)
                _host?.RequestQuiescentWait();
            if (Deferred)
                _host?.DeferredFreesMayHavePassed();
        }

        internal bool RunsSeveralWorkers => _runSeveral;

        // While several workers run, an exit calls into Core outside the guest, so a handler that evicts, holds or waits
        // for another processor never waits for its own. The run stays open, so frees still wait for it.
        internal GuestProcessor? LeaveForExit()
        {
            if (!_runSeveral || t_running is not UnicornProcessor Processor || !ReferenceEquals(Processor.Pool, _pool))
                return null;

            _gate.LeaveGuest(Processor, Processor.ReleasesRunLock);
            return Processor;
        }

        internal void EnterAfterExit(GuestProcessor? Processor)
        {
            if (Processor is UnicornProcessor Left)
                _gate.EnterGuest(Left, Left.ReleasesRunLock);
        }

        public bool HasDeferredFrees => FlushPending || _frees.HasDeferred;

        public bool IsInsideRun => t_running is UnicornProcessor Running && ReferenceEquals(Running.Pool, _pool);

        // What waits for the caller's own run cannot complete inside it.
        public bool CompleteDeferredFrees(bool All)
        {
            if (Disposed || IsInsideRun)
                return false;

            bool Flushing;
            bool OverBudget;
            using (_mapsLock.EnterScope())
            {
                Flushing = TryFlush();
                OverBudget = _frees.CompletePassed(All);
                DrainEngineRetires();
            }

            if (OverBudget)
                ((IFreeQuiescence)this).RequestQuiescentWait();
            return Flushing || OverBudget;
        }

        public bool StopEmulation()
        {
            if (DisposedCheck())
                return false;

            _pool.Stop(CurrentProcessor);
            return true;
        }

        public IntPtr AddHook(INSTHooks Instruction, IntPtr Callback, IDisposable Owner)
            => AddEngineHook(Hooks.UC_HOOK_INSN, 1, 0, Callback, Owner, Instruction);

        private const Hooks RequiredHookTypes =
            Hooks.UC_HOOK_MEM_READ_UNMAPPED | Hooks.UC_HOOK_MEM_WRITE_UNMAPPED | Hooks.UC_HOOK_MEM_FETCH_UNMAPPED |
            Hooks.UC_HOOK_MEM_READ_PROT | Hooks.UC_HOOK_MEM_WRITE_PROT | Hooks.UC_HOOK_MEM_FETCH_PROT |
            Hooks.UC_HOOK_INSN_INVALID | Hooks.UC_HOOK_INTR;

        private static bool IsWhitelistedHookType(Hooks hook)
        {
            return (hook & RequiredHookTypes) != 0;
        }

        /// <param name="End">A value below <paramref name="Begin"/> hooks all addresses.</param>
        public IntPtr AddHookWithHandle(ulong Begin, ulong End, Hooks HookType, IntPtr Callback, IDisposable Owner)
        {
            if (NoHooks && !IsWhitelistedHookType(HookType))
            {
                Owner.Dispose();
                t_error = UCErrors.UC_ERR_HOOK;
                return IntPtr.Zero;
            }

            return AddEngineHook(HookType, Begin, End, Callback, Owner, null);
        }

        // The binding owns Owner from here on. It disposes it once the engine can no longer call the hook, or at once
        // when the add fails.
        private IntPtr AddEngineHook(Hooks HookType, ulong Begin, ulong End, IntPtr Callback, IDisposable Owner, INSTHooks? Instruction)
        {
            lock (_hooksLock)
            {
                if (IsClosed || HookType == 0)
                {
                    Owner.Dispose();
                    if (DisposedCheck())
                        return IntPtr.Zero;

                    // Engine: uc_hook_add answers success for a type it keeps in no list, and frees the hook.
                    t_error = UCErrors.UC_ERR_ARG;
                    return IntPtr.Zero;
                }

                IntPtr Hook;
                UCErrors Added = Instruction is INSTHooks Kind
                    ? uc_hook_add(_uc, out Hook, (int)Hooks.UC_HOOK_INSN, Callback, IntPtr.Zero, 1, 0, Kind)
                    : uc_hook_add(_uc, out Hook, HookType, Callback, IntPtr.Zero, Begin, End);
                if (Added == UCErrors.UC_ERR_OK && Hook == IntPtr.Zero)
                    Added = UCErrors.UC_ERR_HOOK;
                if (!Succeeded(Added))
                {
                    Owner.Dispose();
                    return IntPtr.Zero;
                }

                bool InTranslatedCode = (HookType & (Hooks.UC_HOOK_CODE | Hooks.UC_HOOK_BLOCK)) != 0;
                bool Access = Instruction == null && (HookType & AccessHookTypes) != 0;
                _hooks.Add(Hook, new HookEntry(Owner, Begin, End, InTranslatedCode, Access));

                // Blocks translated with no access hook take the inline fast path, and the next run start flushes them.
                // The other processors end their runs for that.
                if (Access && _accessHooks++ == 0)
                    _gate.ShootDownGuestTlbs();
                return Hook;
            }
        }

        // Engine: uc_hook_del answers success for a handle it does not know.
        public bool RemoveHook(IntPtr Hook)
        {
            HookEntry Entry;
            lock (_hooksLock)
            {
                if (DisposedCheck())
                    return false;

                if (!_hooks.TryGetValue(Hook, out Entry))
                {
                    t_error = UCErrors.UC_ERR_HOOK;
                    return false;
                }

                if (!Succeeded(uc_hook_del(_uc, Hook)))
                    return false;

                _hooks.Remove(Hook);
                if (Entry.Access)
                    _accessHooks--;
            }

            bool Dropped = false;
            try
            {
                // Engine: a block translated while only one code or block hook exists calls it inline with no delete
                // check, and uc_hook_del drops only the blocks that start inside the hook's range.
                Dropped = !Entry.InTranslatedCode || Entry.Begin > Entry.End
                    || InvalidateCodeRange(Entry.Begin, Entry.End - Entry.Begin + 1);
                if (!Dropped)
                    Utils.LogError($"[Unicorn] Could not drop the cached blocks of removed hook 0x{Hook:X}: {t_error}. Its thunk stays until the engine closes.");
            }
            finally
            {
                // A run in progress can still call the thunk, so it goes once those runs have ended.
                QuiescenceSnapshot Runs = ((IFreeQuiescence)this).TakeQuiescence();
                lock (_hooksLock)
                {
                    if (Dropped)
                        _retiredHooks.Add((Entry.Owner, Runs));
                    else
                        _strandedHooks.Add(Entry.Owner);
                }
            }
            return true;
        }

        public bool RemoveHooks()
        {
            IntPtr[] Handles;
            lock (_hooksLock)
            {
                if (DisposedCheck())
                    return false;

                Handles = _hooks.Keys.ToArray();
            }

            bool All = true;
            foreach (IntPtr Hook in Handles)
                All &= RemoveHook(Hook);
            return All;
        }

        private void ReleaseRetiredHooks()
        {
            if (_retiredHooks.Count == 0)
                return;

            lock (_hooksLock)
            {
                IFreeQuiescence Quiescence = this;
                for (int i = _retiredHooks.Count - 1; i >= 0; i--)
                {
                    (IDisposable Owner, QuiescenceSnapshot Runs) = _retiredHooks[i];
                    if (!Quiescence.HasPassed(Runs))
                        continue;
                    Owner.Dispose();
                    _retiredHooks.RemoveAt(i);
                }
            }
        }

        public bool FlushTlb()
        {
            const int UC_CTL_TLB_FLUSH = 11;
            const int UC_CTL_IO_WRITE = 1;

            int control = UC_CTL_TLB_FLUSH | (0 << 26) | (UC_CTL_IO_WRITE << 30);

            return Succeeded(uc_ctl0(_uc, control));
        }

        // TCG keys block invalidation on ram_addr, so two mappings of the same host pages do not
        // invalidate each other.
        public bool InvalidateCodeRange(ulong address, ulong size)
        {
            if (size == 0)
                return true;

            using (_mapsLock.EnterScope())
            {
                if (DisposedCheck())
                    return false;

                const int UC_CTL_TB_REMOVE_CACHE = 9;
                const int UC_CTL_IO_WRITE = 1;

                int control = UC_CTL_TB_REMOVE_CACHE | (2 << 26) | (UC_CTL_IO_WRITE << 30);

                return Succeeded(uc_ctl2_ulong(_uc, control, address, address + size));
            }
        }

        public bool SetTcgBufferSize(uint Size)
        {
            if (DisposedCheck())
                return false;

            const int UC_CTL_TCG_BUFFER_SIZE = 13;
            const int UC_CTL_IO_WRITE = 1;

            int Control = UC_CTL_TCG_BUFFER_SIZE | (1 << 26) | (UC_CTL_IO_WRITE << 30);

            return Succeeded(uc_ctl1_uint(_uc, Control, Size));
        }

        /// <summary>
        /// Reserves the address range for the TCG code buffer, the slot table and the uc struct.
        /// Call it before the first <see cref="Unicorn"/> instance is created. A saved code cache
        /// reloads only into this reservation.
        /// </summary>
        /// <param name="ReserveBase">Base recorded by a previous run, or 0 to let the OS choose.</param>
        /// <param name="ReserveSize">Total bytes to reserve, including the header region.</param>
        /// <param name="StrictAudit">Also flag pointers into the interior of tracked objects.</param>
        public static bool ConfigureCodeCache(ulong ReserveBase, ulong ReserveSize, bool EnableCache, bool StrictAudit = false)
        {
            BrovConfig Config = new BrovConfig
            {
                StructSize = (uint)Marshal.SizeOf<BrovConfig>(),
                Flags = (EnableCache ? BROV_CFG_ENABLE_CACHE : 0u) | (StrictAudit ? BROV_CFG_STRICT_AUDIT : 0u),
                ReserveBase = ReserveBase,
                ReserveSize = ReserveSize,
                SlotCount = 0,
                Reserved = 0,
                RetireLimit = MemoryBudget.UnicornRetireBytes,
            };

            return brov_configure(ref Config) == UCErrors.UC_ERR_OK;
        }

        public static bool GetCodeCacheReservation(out ulong ReservationBase, out ulong ReservationSize)
        {
            return brov_reservation_info(out ReservationBase, out ReservationSize) == UCErrors.UC_ERR_OK;
        }

        /// <summary>
        /// Read the reservation a saved blob needs, so it can be requested before uc_open.
        /// </summary>
        public static bool GetBlobReservation(IntPtr Blob, long Length, out ulong ReservationBase, out ulong ReservationSize)
        {
            ReservationBase = 0;
            ReservationSize = 0;

            if (Blob == IntPtr.Zero || Length <= 0)
                return false;

            return brov_blob_reservation(Blob, (UIntPtr)Length, out ReservationBase, out ReservationSize) == UCErrors.UC_ERR_OK;
        }

        /// <summary>
        /// Answers RDTSC inside the engine as (counts since <paramref name="HostStart"/> at
        /// <paramref name="QpcFrequency"/> plus <paramref name="SkewCounts"/>) times <paramref name="TscPerQpc"/>.
        /// </summary>
        public bool ConfigureTimestampCounter(long HostStart, long HostFrequency, long QpcFrequency, ulong TscPerQpc, long SkewCounts)
        {
            if (DisposedCheck())
                return false;

            return Succeeded(brov_tsc_configure(_uc, HostStart, HostFrequency, QpcFrequency, TscPerQpc, SkewCounts, 1));
        }

        /// <summary>
        /// The processor's remaining instruction budget in its running slice, or null when the engine keeps none.
        /// Negative once exhausted. Storing a smaller value shortens the slice from the next block on. Write it only
        /// from a callback of the running slice or between slices.
        /// </summary>
        private unsafe int* BudgetPointer(UnicornProcessor Processor)
        {
            if (Processor.Budget == null && _uc != IntPtr.Zero && brov_budget_ptr(_uc, Processor.Id, out IntPtr Pointer) == UCErrors.UC_ERR_OK)
                Processor.Budget = (int*)Pointer;
            return Processor.Budget;
        }

        // A block flush asked for inside a run with other processors is pending until the runs in progress have ended.
        private unsafe bool FlushPending
        {
            get
            {
                int* Pending = _flushPending;
                return Pending != null && Volatile.Read(ref *Pending) != 0;
            }
        }

        // Under _mapsLock, which serializes the tries. True while the flush waits for the runs that the try stopped.
        private bool TryFlush()
        {
            if (!FlushPending)
                return false;

            UCErrors Error = brov_flush_try(_uc, out int Pending);
            if (Error != UCErrors.UC_ERR_OK)
            {
                Utils.LogError($"[Unicorn] The engine refused a pending block flush ({Error}).");
                return true;
            }

            if (Pending != 0)
                DeferredFreeStats.FlushWaited();
            return Pending != 0;
        }

        internal bool GetCodeCacheInfo(out BrovCacheInfo Info)
        {
            Info = new BrovCacheInfo { StructSize = (uint)Marshal.SizeOf<BrovCacheInfo>() };

            if (DisposedCheck())
                return false;

            return Succeeded(brov_cc_info(_uc, ref Info));
        }

        // Between runs only. The flush completes like one that a run asked for.
        internal bool RequestBlockFlush()
        {
            if (DisposedCheck() || IsInsideRun || brov_flush_request(_uc) != UCErrors.UC_ERR_OK)
                return false;

            CompleteFrees();
            return true;
        }

        /// <summary>
        /// Run the relocation audit without saving. Reports any host pointer baked into
        /// generated code that a reload could not repoint.
        /// </summary>
        internal bool ValidateCodeCache(out BrovAuditResult Result)
        {
            Result = new BrovAuditResult { StructSize = (uint)Marshal.SizeOf<BrovAuditResult>() };

            if (DisposedCheck())
                return false;

            return Succeeded(brov_cc_validate(_uc, ref Result)) && Result.HitCount == 0;
        }

        /// <summary>
        /// Returns false when the cache cannot be saved. <see cref="GetCodeCacheReason"/> says why.
        /// </summary>
        public unsafe bool SaveCodeCacheTo(Stream Destination)
        {
            if (DisposedCheck() || Destination == null)
                return false;

            IntPtr Blob;
            UIntPtr Length;
            UCErrors Saved;
            using (_mapsLock.EnterScope())
                Saved = brov_cc_save(_uc, out Blob, out Length);
            if (!Succeeded(Saved) || Blob == IntPtr.Zero)
                return false;

            try
            {
                ulong Remaining = (ulong)Length;
                byte* Cursor = (byte*)Blob;

                while (Remaining != 0)
                {
                    int Chunk = Remaining > int.MaxValue ? int.MaxValue : (int)Remaining;
                    Destination.Write(new ReadOnlySpan<byte>(Cursor, Chunk));
                    Cursor += Chunk;
                    Remaining -= (ulong)Chunk;
                }

                return true;
            }
            finally
            {
                brov_cc_free(Blob);
            }
        }

        /// <summary>
        /// Each restored block is checked against the guest bytes it was translated from. A block
        /// whose pages are not mapped yet waits for <see cref="ResolveCodeCache"/>.
        /// </summary>
        public bool LoadCodeCache(IntPtr Blob, long Length)
        {
            if (DisposedCheck() || Blob == IntPtr.Zero || Length <= 0)
                return false;

            UCErrors Loaded;
            using (_mapsLock.EnterScope())
                Loaded = brov_cc_load(_uc, Blob, (UIntPtr)Length);
            return Succeeded(Loaded);
        }

        /// <summary>
        /// Register restored blocks whose guest pages were not mapped yet when the cache
        /// was loaded. Returns false once nothing is left to resolve.
        /// </summary>
        public bool ResolveCodeCache(out uint Resolved, out uint Remaining)
        {
            Resolved = 0;
            Remaining = 0;

            if (DisposedCheck())
                return false;

            // The engine reads guest bytes through the map, and takes its translation lock inside this one.
            UCErrors Done;
            using (_mapsLock.EnterScope())
                Done = brov_cc_resolve(_uc, out Resolved, out Remaining);
            return Succeeded(Done) && Remaining != 0;
        }

        public uint GetCodeCacheReason()
        {
            if (DisposedCheck())
                return 0;

            return brov_last_reason(_uc, out uint Reason) == UCErrors.UC_ERR_OK ? Reason : 0;
        }

        /// <summary>
        /// Host pointers to register storage inside the guest CPU state, so the common
        /// 64-bit reads and writes become a load or a store instead of a native call.
        /// </summary>
        /// <remarks>
        /// Only registers Unicorn stores verbatim get an entry, and only those it would
        /// have written with a plain store get <see cref="DirectWritable"/>. EFLAGS is
        /// absent because its condition codes are computed lazily. The program counter is
        /// read-only because writing it also raises quit_request and flushes translated
        /// blocks. Nothing is exposed in 16- or 32-bit mode, where the same storage has
        /// different truncation rules.
        /// </remarks>
        private const int DirectRegisterCount = 512;
        private const byte DirectProbed = 0x1;
        private const byte DirectReadable = 0x2;
        private const byte DirectWritable = 0x4;

        private byte ProbeDirectRegister(UnicornProcessor Processor, int Register)
        {
            IntPtr[]? Pointers = Processor.DirectRegisters;
            byte[]? State = Processor.DirectRegisterState;

            if (Pointers == null || State == null)
            {
                Interlocked.CompareExchange(ref Processor.DirectRegisters, new IntPtr[DirectRegisterCount], null);
                Interlocked.CompareExchange(ref Processor.DirectRegisterState, new byte[DirectRegisterCount], null);
                Pointers = Processor.DirectRegisters!;
                State = Processor.DirectRegisterState!;
            }

            byte Known = Volatile.Read(ref State[Register]);
            if (Known != 0)
                return Known;

            byte Result = DirectProbed;
            if (brov_reg_ptr(_uc, Processor.Id, Register, out IntPtr Pointer, out UIntPtr Bytes, out uint Flags) == UCErrors.UC_ERR_OK
                && Pointer != IntPtr.Zero && (ulong)Bytes == sizeof(ulong))
            {
                Pointers[Register] = Pointer;

                if ((Flags & BROV_REG_READABLE) != 0)
                    Result |= DirectReadable;
                if ((Flags & BROV_REG_WRITABLE) != 0)
                    Result |= DirectWritable;
            }

            Volatile.Write(ref State[Register], Result);
            return Result;
        }

        private unsafe ulong* DirectRegister(UnicornProcessor Processor, int Register, byte Access)
        {
            if ((uint)Register >= DirectRegisterCount)
                return null;

            byte[]? State = Processor.DirectRegisterState;
            byte Known = State != null ? Volatile.Read(ref State[Register]) : (byte)0;

            if (Known == 0)
                Known = ProbeDirectRegister(Processor, Register);

            return (Known & Access) != 0 ? (ulong*)Processor.DirectRegisters![Register] : null;
        }

        private bool IsClosed => Disposed || Disposing || _uc == IntPtr.Zero;

        private bool DisposedCheck()
        {
            if (IsClosed)
            {
                if (ThrowDisposed) throw new ObjectDisposedException(nameof(Unicorn));
                return true;
            }
            return false;
        }

        public bool IsRangeMapped(ulong address, ulong size)
        {
            if (size == 0)
                return true;

            if (Volatile.Read(ref _disposing) != 0 || Volatile.Read(ref _disposed) != 0)
                return false;

            ulong remaining = size;
            ulong current = address;

            while (remaining > 0)
            {
                if (!TryFindMappedRegion(current, out MappedRegion? found))
                    return false;

                ulong regionEnd = found.Address + found.Size;
                if (regionEnd <= current)
                    return false;

                ulong chunk = regionEnd - current;
                if (chunk > remaining)
                    chunk = remaining;

                current += chunk;
                remaining -= chunk;
            }

            return true;
        }

        public unsafe IntPtr GetHostPointer(ulong address, ulong size)
        {
            if (size == 0 || size > int.MaxValue) return IntPtr.Zero;
            if (!TryGetHostPointer(address, (int)size, false, out byte* ptr, out long offset)) return IntPtr.Zero;
            return (IntPtr)(ptr + offset);
        }

        private unsafe bool TryGetHostPointer(ulong address, int accessSize, bool write, out byte* ptr, out long offset)
        {
            if (RankedLock.OrderChecked)
                CheckPointerReader();

            if (!TryFindMappedRegion(address, out MappedRegion? found))
            {
                ptr = null;
                offset = 0;
                return false;
            }

            if (found.Ptr == IntPtr.Zero)
            {
                ptr = null;
                offset = 0;
                return false;
            }

            if (!IsRangeInRegion(address, (ulong)accessSize, found.Address, found.Size))
            {
                ptr = null;
                offset = 0;
                return false;
            }

            ptr = (byte*)found.Ptr;
            offset = (long)(address - found.Address);
            if (_watch.RecordsHostAccess(write)) RecordHostAccess(address, (ulong)accessSize, write);
            return true;
        }

        private bool TryFindMappedRegion(ulong address, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out MappedRegion? found)
        {
            if (Volatile.Read(ref _disposing) != 0 || Volatile.Read(ref _disposed) != 0)
            {
                found = null;
                return false;
            }

            long Sequence = _regionSequence.BeginRead();
            RegionCache? Cache = t_regionCache;
            if (Cache != null && Cache.Sequence == Sequence && Cache.OwnerId == _instanceId
                && Cache.Region is MappedRegion Cached && address - Cached.Address < Cached.Size)
            {
                found = Cached;
                return true;
            }

            while (true)
            {
                ulong[] Starts = Volatile.Read(ref _regionStarts);
                MappedRegion?[] Items = Volatile.Read(ref _regionItems);
                int Count = Math.Min(Volatile.Read(ref _regionCount), Math.Min(Starts.Length, Items.Length));
                MappedRegion? Region = SearchRegions(Starts, Items, Count, address);
                if (_regionSequence.EndRead(Sequence))
                {
                    // An odd sequence means this thread is inside its own window, and its edits do not move the count.
                    if (Region != null && (Sequence & 1) == 0)
                    {
                        Cache ??= t_regionCache = new RegionCache();
                        Cache.OwnerId = _instanceId;
                        Cache.Sequence = Sequence;
                        Cache.Region = Region;
                    }

                    found = Region;
                    return Region != null;
                }

                Sequence = _regionSequence.BeginRead();
            }
        }

        private static MappedRegion? SearchRegions(ulong[] Starts, MappedRegion?[] Items, int Count, ulong address)
        {
            int left = 0;
            int right = Count - 1;
            int candidate = -1;

            while (left <= right)
            {
                int mid = left + ((right - left) >> 1);
                if (Starts[mid] <= address)
                {
                    candidate = mid;
                    left = mid + 1;
                }
                else
                {
                    right = mid - 1;
                }
            }

            if (candidate < 0)
                return null;

            MappedRegion? Region = Items[candidate];
            return Region != null && address - Region.Address < Region.Size ? Region : null;
        }

        private static bool IsRangeInRegion(ulong address, ulong size, ulong regionBase, ulong regionSize)
        {
            if (size == 0)
                return true;

            ulong regionEnd = regionBase + regionSize;
            if (regionEnd < regionBase)
                return false;

            if (address < regionBase || address >= regionEnd)
                return false;

            ulong remaining = regionEnd - address;
            return size <= remaining;
        }

        private void InsertMappedRegion(MappedRegion Region)
        {
            int Count = _regionCount;
            int Left = 0;
            int Right = Count - 1;

            while (Left <= Right)
            {
                int Middle = Left + ((Right - Left) >> 1);
                if (_regionStarts[Middle] < Region.Address)
                    Left = Middle + 1;
                else
                    Right = Middle - 1;
            }

            EnsureRegionCapacity(Count + 1);
            OpenRegionWindow();
            try
            {
                Array.Copy(_regionStarts, Left, _regionStarts, Left + 1, Count - Left);
                Array.Copy(_regionItems, Left, _regionItems, Left + 1, Count - Left);
                _regionStarts[Left] = Region.Address;
                _regionItems[Left] = Region;
                Volatile.Write(ref _regionCount, Count + 1);
            }
            finally
            {
                _regionSequence.Close();
            }
        }

        private void RemoveMappedRegion(int Index)
        {
            OpenRegionWindow();
            try
            {
                int Count = _regionCount - 1;
                Array.Copy(_regionStarts, Index + 1, _regionStarts, Index, Count - Index);
                Array.Copy(_regionItems, Index + 1, _regionItems, Index, Count - Index);
                _regionItems[Count] = null;
                Volatile.Write(ref _regionCount, Count);
            }
            finally
            {
                _regionSequence.Close();
            }
        }

        private void ClearMappedRegions()
        {
            OpenRegionWindow();
            try
            {
                Array.Clear(_regionItems);
                Volatile.Write(ref _regionCount, 0);
            }
            finally
            {
                _regionSequence.Close();
            }
        }

        private void OpenRegionWindow()
        {
            if (RankedLock.OrderChecked && !_mapsLock.IsHeld)
                RankedLock.FailOrder("A Unicorn region index edit runs without _mapsLock.");
            if (RankedLock.OrderChecked && !_gate.RunsSeveralWorkers && AnyProcessorInside() &&
                Environment.CurrentManagedThreadId != _runnerThread)
                RankedLock.FailOrder("A Unicorn map change runs on another thread during a run.");
            _regionSequence.Open();
        }

        private bool AnyProcessorInside()
        {
            GuestProcessor[] Processors = _pool.Snapshot;
            for (int i = 0; i < Processors.Length; i++)
            {
                if ((Volatile.Read(ref Processors[i].EntrySequence) & 1) != 0)
                    return true;
            }
            return false;
        }

        // With one worker the thread that runs the engine keeps a host pointer without _mapsLock. With several, a thread
        // inside its own run, a worker the deferred frees wait for, or a holder of the run lock does. Every other thread
        // holds _mapsLock.
        private void CheckPointerReader()
        {
            if (_gate.RunsSeveralWorkers)
            {
                if (!IsInsideRun && !_mapsLock.IsHeld && !_gate.HoldsRunLock && _host?.MayReadPagesWithoutLock != true)
                    RankedLock.FailOrder("A Unicorn host pointer was taken outside its own run and without _mapsLock.");
                return;
            }

            int Runner = _runnerThread;
            if (Runner != 0 && Environment.CurrentManagedThreadId != Runner && !_mapsLock.IsHeld)
                RankedLock.FailOrder("A Unicorn host pointer was taken without _mapsLock on a thread that does not run the engine.");
        }

        // The grown arrays hold the same entries, so readers need no window for them.
        private void EnsureRegionCapacity(int Needed)
        {
            if (Needed <= _regionStarts.Length)
                return;

            int Count = _regionCount;
            int Size = Math.Max(Needed, _regionStarts.Length * 2);
            ulong[] Starts = new ulong[Size];
            MappedRegion?[] Items = new MappedRegion?[Size];
            Array.Copy(_regionStarts, Starts, Count);
            Array.Copy(_regionItems, Items, Count);
            Volatile.Write(ref _regionStarts, Starts);
            Volatile.Write(ref _regionItems, Items);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposing, 1) == 1)
                return;

            try
            {
                _pool.StopAll();

                if (_uc != IntPtr.Zero)
                {
                    using (_mapsLock.EnterScope())
                    {
                        for (int i = 0; i < _regionCount; i++)
                        {
                            MappedRegion region = _regionItems[i]!;
                            try { uc_mem_unmap(_uc, region.Address, new UIntPtr(region.Size)); } catch { }
                        }
                    }

                    using (_mapsLock.EnterScope())
                    {
                        lock (_closeLock)
                        {
                            ForgetEnginePointers();
                            try { uc_close(_uc); } catch { }
                            _uc = IntPtr.Zero;
                        }

                        ClearMappedRegions();
                        foreach (KeyValuePair<IntPtr, BackingBlock> Entry in _table)
                            FreeBlock(Entry.Key, Entry.Value);
                        _table.Clear();
                        _frees.CompletePassed(true);
                    }

                    // Engine: uc_close frees every hook, so no callback runs from here on.
                    lock (_hooksLock)
                    {
                        foreach (HookEntry Entry in _hooks.Values)
                            Entry.Owner.Dispose();
                        _hooks.Clear();
                        foreach ((IDisposable Owner, QuiescenceSnapshot _) in _retiredHooks)
                            Owner.Dispose();
                        _retiredHooks.Clear();
                        foreach (IDisposable Owner in _strandedHooks)
                            Owner.Dispose();
                        _strandedHooks.Clear();
                    }
                }

                _gate.Dispose();
                _mapsLock.Dispose();
                if (_self.IsAllocated && _uc == IntPtr.Zero)
                    _self.Free();
            }
            finally
            {
                Volatile.Write(ref _disposed, 1);
                GC.SuppressFinalize(this);
            }
        }
    }
}