using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using Microsoft.Win32.SafeHandles;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation
{
    public sealed class FexException : Exception
    {
        public FexException(string message) : base(message)
        {
        }
    }

    internal sealed unsafe class FexProcessor : GuestProcessor
    {
        public IntPtr Handle;
        // Direct access to the shim's register slots is valid only between runs.
        public ulong* Gregs;
        public ulong* Rip;
        public uint InterruptErrorCode;
        public ulong Dr6;
        public bool SingleStepRequested;
        // Retry the store alone if it can change its own translated block.
        public bool SmcStepPending;
        public int SmcRetries;
    }

    // Core's hooks run after FEX exits, as on WHP and KVM.
    public sealed unsafe class Fex : IGuestEntryBackend, IPageProtectionBinding, ICopyOnWriteBackend, IDisposable
    {
        private const ulong PageSize = 0x1000;
        private const ulong PageMask = PageSize - 1;

        private static readonly bool OrderListsDisabled = Environment.GetEnvironmentVariable("BROVAN_NO_ORDER_LISTS") == "1";
        private const int HostRead = 1;
        private const int HostWrite = 2;
        private const ulong TrapFlag = 0x100;

        // NT keeps the last 64 KB below the top of the user address space unmapped.
        public const ulong GuestLimit = (1UL << GuestMemory.WindowBits) - GuestMemory.WindowGuard;

        // Host threads can change mappings while the host's mapping lock is skipped.
        private readonly RankedLock _mapsLock = new RankedLock("FexMaps", RankedLock.BackendMapsRank);
        private readonly ProcessorPool _pool;
        private readonly GuestEntryGate _gate;
        private readonly SliceDeadlines _deadlines;
        private readonly HookTable _hooks = new();
        private readonly GuestPageMap _pageMap = new(1UL << GuestMemory.WindowBits);
        private readonly GuestPageRecords _pages;
        private readonly PageProtection _protection;
        private readonly WriteWatch _watch;
        private readonly BackingTable<BackingBlock> _backings = new();
        private readonly BackingFrees<BackingBlock> _frees;
        private readonly PageBackings<BackingBlock> _pageBackings;
        private readonly CopyOnWritePages _copies;
        private readonly FexProcessor? _only;
        private readonly ulong[] _gates = new ulong[4];
        // libbrovanmem's code map, which stays mapped for the life of the process.
        private readonly ulong* _codeMap;
        private IntPtr _context;
        // An irrevocable view stops the backend and keeps any backing it may still show.
        private volatile bool _windowLost;
        private int _disposed;
        // Stop holds this lock to keep the processor alive.
        private readonly object _closeLock = new();

        // Hooks run after a run ends, so a per-instruction or per-access hook has nowhere to run.
        public bool NoHooks => true;

        [ThreadStatic]
        private static BackendError t_error;

        public bool Disposed => Volatile.Read(ref _disposed) != 0;

        public static bool HostRunsFex => GeneralHelper.IsLinux && RuntimeInformation.ProcessArchitecture == Architecture.Arm64;

        // More than one processor enables TSO, which costs every memory access.
        public const int AutomaticProcessors = 1;

        public static bool IsAvailable(out string reason)
        {
            reason = "";
            if (!HostRunsFex)
            {
                reason = "FEX runs only on an aarch64 Linux or Android host";
                return false;
            }

            if (!NativeLibrary.TryLoad("libbrovanfex.so", typeof(Fex).Assembly, null, out IntPtr library))
            {
                reason = "libbrovanfex.so is missing";
                return false;
            }

            if (!NativeLibrary.TryGetExport(library, "brov_fex_abi_version", out _))
            {
                reason = "libbrovanfex.so has no ABI version";
                return false;
            }

            if (FexNative.brov_fex_abi_version() != FexNative.AbiVersion)
            {
                reason = $"libbrovanfex.so has ABI version {FexNative.brov_fex_abi_version()}, and Brovan needs {FexNative.AbiVersion}";
                return false;
            }

            return true;
        }

        internal const string WindowClaimedReason = "another backend in this process maps guest memory into the window";

        public Fex(Arch arch, Mode mode, int processors, bool contain, ulong guestCyclesPerSecond, bool reducedX87 = false)
        {
            if (arch != Arch.X86 || (mode != Mode.MODE_64 && mode != Mode.MODE_32))
                throw new FexException("FEX runs only an x86 or x86-64 guest");
            if (!GuestMemory.TryClaimWindow())
                throw new FexException(WindowClaimedReason);
            try
            {
                if (!IsAvailable(out string reason))
                    throw new FexException(reason);
                if (!GuestMemory.Open(MemoryBudget.GuestBackingFileBytes, MemoryBudget.WindowMappings) || GuestMemory.WindowBase == IntPtr.Zero)
                    throw new FexException($"the guest memory window is not open ({GuestMemory.CloseReason ?? "no reservation"})");
                if (!GuestMemory.TrackViews(true) || (_codeMap = (ulong*)GuestMemory.CodeMap) == null)
                    throw new FexException("the guest memory window cannot record its views");

                _protection = new PageProtection(this);
                _watch = _protection.Watch;
                _pages = new GuestPageRecords(_pageMap, GuestLimit, _watch);
                _pages.UseMirror(_protection.Mirrors);
                _pool = new ProcessorPool(this);
                _gate = new GuestEntryGate(this, _pool);
                FreeSite site = new FreeSite();
                _frees = new BackingFrees<BackingBlock>(_backings, site);
                _pageBackings = new PageBackings<BackingBlock>(_backings, _frees, site);
                _copies = new CopyOnWritePages(_pageMap, _backings, _pageBackings, _frees, this);
                _pages.UseCopies(_copies);
                _deadlines = new SliceDeadlines(_pool, processor => StopProcessor((FexProcessor)processor), "FEX slice deadlines");

                int count = Math.Clamp(processors, 1, MemoryBudget.FexProcessors);
                FexNative.Config config = new FexNative.Config
                {
                    Size = (uint)sizeof(FexNative.Config),
                    Flags = (count > 1 ? FexNative.ConfigTso : 0) | (reducedX87 ? FexNative.ConfigX87Reduced : 0),
                    WindowBase = (ulong)GuestMemory.WindowBase,
                    AddressBits = contain ? (uint)GuestMemory.WindowBits : 0,
                    ProcessorId = 0,
                    GuestTscHz = guestCyclesPerSecond,
                    GuestBits = mode == Mode.MODE_64 ? 64u : 32u,
                    OrderedLimit = MemoryBudget.OrderedPlaces,
                };
                WantsOrderedPlaces = count > 1 && !OrderListsDisabled;
                byte[] error = new byte[256];
                _context = FexNative.brov_fex_context_create(in config, error, (uint)error.Length);
                if (_context == IntPtr.Zero)
                    throw new FexException($"FEX refused its context ({Encoding.UTF8.GetString(error).TrimEnd('\0')})");

                for (int i = 0; i < count; i++)
                {
                    IntPtr handle = FexNative.brov_fex_processor_create(_context);
                    ulong* gregs = null;
                    ulong* rip = null;
                    if (handle != IntPtr.Zero && FexNative.brov_fex_gp_state(handle, &gregs, &rip) != FexNative.Ok)
                    {
                        FexNative.brov_fex_processor_destroy(handle);
                        handle = IntPtr.Zero;
                    }

                    if (handle == IntPtr.Zero)
                    {
                        if (i == 0)
                        {
                            FexNative.brov_fex_context_destroy(_context);
                            _context = IntPtr.Zero;
                            throw new FexException("FEX refused its first processor");
                        }

                        Utils.LogError($"[FEX] FEX refused processor {i}, so it runs {i}.");
                        break;
                    }

                    _pool.Add(new FexProcessor { Handle = handle, Gregs = gregs, Rip = rip });
                }

                if (_pool.Count == 1)
                    _only = (FexProcessor)_pool.Snapshot[0];
            }
            catch
            {
                if (GuestMemory.TrackViews(false))
                    GuestMemory.ReleaseWindow();
                throw;
            }
        }

        public BackendError GetLastError() => t_error;

        private bool Fail(BackendError error)
        {
            t_error = error;
            return false;
        }

        private bool DisposedCheck()
        {
            if (!Disposed)
                return false;
            t_error = BackendError.ResourceError;
            return true;
        }

        private bool WindowCheck()
        {
            if (!_windowLost && !GuestMemory.WindowOpen)
                WindowClosed();
            if (!_windowLost)
                return DisposedCheck();
            t_error = BackendError.InternalError;
            return true;
        }

        private bool LoseWindow(ulong address, ulong size)
        {
            _windowLost = true;
            Utils.LogError($"[FEX] The window view at 0x{address:X}+0x{size:X} could not be revoked, so FEX stops.");
            StopAllProcessors();
            return Fail(BackendError.InternalError);
        }

        private void WindowClosed()
        {
            _windowLost = true;
            Utils.LogError($"[FEX] The guest memory window closed ({GuestMemory.CloseReason}), so FEX stops.");
            StopAllProcessors();
        }

        private FexProcessor CurrentProcessor => _only ?? (FexProcessor)_pool.Current;

        public int ProcessorLimit => _pool.Count;

        public void UseHost(IBackendHost host)
        {
            _gate.UseHost(host);
            _pages.UseHost(host, _mapsLock);
            _frees.UseHost(host);
        }

        public void SelectWorker(int worker)
        {
            GuestProcessor[] processors = _pool.Snapshot;
            ProcessorPool.Select(processors[(uint)worker < (uint)processors.Length ? worker : 0]);
        }

        public void StopWorkerProcessor(int worker)
        {
            GuestProcessor[] processors = _pool.Snapshot;
            if ((uint)worker < (uint)processors.Length)
                _pool.Stop(processors[worker]);
        }

        public void StopAllProcessors() => _pool.StopAll();

        public bool StopEmulation()
        {
            if (DisposedCheck())
                return false;

            _pool.Stop(CurrentProcessor);
            return true;
        }

        public bool TryLimitSlice(int microseconds) => _deadlines.TryLimit(CurrentProcessor, microseconds);

        public void EvictProcessors()
        {
            if (!Disposed)
                _gate.EvictProcessors();
        }

        public ProcessorHold HoldProcessorsOutOfGuest() => Disposed ? default : _gate.HoldProcessorsOutOfGuest(_mapsLock);

        void IGuestEntryBackend.Kick(GuestProcessor processor)
        {
            if (processor.Running)
                StopProcessor((FexProcessor)processor);
        }

        // FEX reaches guest memory only through the window, whose protection every processor sees at once.
        void IGuestEntryBackend.FlushTlb(GuestProcessor processor)
        {
        }

        // The slice generation distinguishes a stop carried over from the previous run.
        private void StopProcessor(FexProcessor processor)
        {
            lock (_closeLock)
            {
                if (processor.Handle != IntPtr.Zero)
                    FexNative.brov_fex_stop(processor.Handle);
            }
        }

        public bool HasDeferredFrees => _frees.HasDeferred;

        public bool CompleteDeferredFrees(bool all)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            if (Disposed)
                return false;

            return _frees.CompletePassed(all);
        }

        private sealed class FreeSite : IBackingFreeSite<BackingBlock>, IPageBackingSite<BackingBlock>
        {
            public void PageLeft(BackingBlock block, IntPtr hostPage)
            {
            }

            // The block counts its pages, so an unmapped range is never still mapped.
            public bool IsBackingStillMapped(IntPtr start, ulong size) => false;

            public void ForgetBlock(IntPtr baseAddress, BackingBlock block)
            {
            }

            public void FreeBlock(IntPtr baseAddress, BackingBlock block)
            {
                if (block.Owner != null)
                {
                    if (block.HasSource && !GuestMemory.ReleaseAdopted(baseAddress, block.Size))
                        Utils.LogError($"[FEX] The guest memory window did not know adopted storage at 0x{(ulong)baseAddress:X}.");
                    block.Owner.Dispose();
                }
                else if (!GuestMemory.Free(baseAddress, block.Size))
                    Utils.LogError($"[FEX] The guest memory file did not take back 0x{block.Size:X} bytes at 0x{(ulong)baseAddress:X}.");
            }

            public void DiscardRun(HostDiscardRuns.Run run, BackingBlock block)
            {
                if (!GuestMemory.Discard(run.Start, run.Size))
                    HostDiscard.Release(run.Start, run.Size);
            }

            public void DiscardableAgain(BackingBlock block)
            {
            }
        }

        public ulong MaxMappableAddress => GuestLimit - 1;

        private static bool IsGuestPageRange(ulong address, ulong size)
            => size != 0 && (address & PageMask) == 0 && (size & PageMask) == 0 && address < GuestLimit && size <= GuestLimit - address;

        // A page FEX fetches code from is readable to its decoder.
        private static int HostProtection(GuestPagePermission permission)
        {
            if (permission == GuestPagePermission.None)
                return 0;
            return (permission & GuestPagePermission.Write) != 0 ? HostRead | HostWrite : HostRead;
        }

        private static bool IsExecutable(MemoryProtection protection)
            => (protection & MemoryProtection.Execute) != 0;

        private bool ApplyView(ulong address, ulong size, MemoryProtection protection)
        {
            if ((protection & MemoryProtection.Write) == 0)
                return ApplyRun(address, size, protection);

            ulong end = address + size;
            for (ulong start = address; start < end;)
            {
                ulong runEnd = _copies.RunEnd(start, end, out bool shared);
                if (!ApplyRun(start, runEnd - start, shared ? protection & ~MemoryProtection.Write : protection))
                    return false;
                start = runEnd;
            }
            return true;
        }

        // Drop translated code before revoking execute. Allow fetch only after the window is readable.
        private bool ApplyRun(ulong address, ulong size, MemoryProtection protection)
        {
            bool executable = IsExecutable(protection);
            if (!executable && FexNative.brov_fex_set_executable(_context, address, size, 0) != FexNative.Ok)
                return Fail(BackendError.InternalError);

            int status = GuestMemory.Protect(address, size, HostProtection(GuestPagePermissions.FromProtection(protection)));

            if (status == GuestMemory.Failed)
                return Fail(BackendError.InvalidArgument);
            if (status == GuestMemory.OverBudget)
                Utils.LogError("[FEX] The guest memory window holds more host mappings than the budget allows.");

            if (executable && FexNative.brov_fex_set_executable(_context, address, size, 1) != FexNative.Ok)
                return Fail(BackendError.InternalError);
            return true;
        }

        public bool MapMemory(ulong address, ulong size, MemoryProtection protection)
        {
            t_error = BackendError.None;
            using RankedLock.Scope hold = _pages.LockMappings();
            if (WindowCheck())
                return false;
            if (!IsGuestPageRange(address, size))
                return Fail(BackendError.InvalidArgument);

            ulong end = address + size;
            ulong start = address;
            while (start < end)
            {
                bool mapped = _pages.TryLookupPage(start, out _);
                ulong runEnd = start + PageSize;
                while (runEnd < end && _pages.TryLookupPage(runEnd, out _) == mapped)
                    runEnd += PageSize;

                if (!(mapped ? ProtectMapped(start, runEnd - start, protection) : MapFresh(start, runEnd - start, protection)))
                    return false;
                start = runEnd;
            }
            return true;
        }

        private bool MapFresh(ulong address, ulong size, MemoryProtection protection)
        {
            IntPtr host = GuestMemory.Alloc(size);
            if (host == IntPtr.Zero)
                return Fail(BackendError.OutOfMemory);

            if (!MapView(address, size, host, protection, out _))
            {
                if (_windowLost)
                    _backings.Add(host, new BackingBlock { Size = size, Held = true });
                else if (!GuestMemory.Free(host, size))
                    Utils.LogError($"[FEX] The guest memory file did not take back 0x{size:X} bytes at 0x{(ulong)host:X}.");
                return false;
            }

            BackingBlock block = new BackingBlock { Size = size, GuestBase = address };
            _backings.Add(host, block);
            _pageBackings.AddLive(block, (int)(size / PageSize));
            GuestPagePermission permission = GuestPagePermissions.FromProtection(protection);
            for (ulong offset = 0; offset < size; offset += PageSize)
                _pages.SetPage(address + offset, new GuestPage { HostPage = host + (nint)offset, OwnedBacking = host, Permissions = permission });
            return true;
        }

        // Drop translated code before replacing the view. A failed replacement leaves it inaccessible.
        private bool MapView(ulong address, ulong size, IntPtr host, MemoryProtection protection, out bool viewChanged)
        {
            viewChanged = false;
            if (FexNative.brov_fex_set_executable(_context, address, size, 0) != FexNative.Ok)
                return Fail(BackendError.InternalError);

            viewChanged = true;

            int status = GuestMemory.MapView(address, size, host, HostProtection(GuestPagePermissions.FromProtection(protection)));
            if (status == GuestMemory.Stuck)
                return LoseWindow(address, size);
            if (status != GuestMemory.Ok)
                return Fail(status is GuestMemory.OverBudget or GuestMemory.Full ? BackendError.OutOfMemory : BackendError.InvalidArgument);

            if (IsExecutable(protection) && FexNative.brov_fex_set_executable(_context, address, size, 1) != FexNative.Ok)
            {
                if (GuestMemory.UnmapView(address, size) != GuestMemory.Ok)
                    return LoseWindow(address, size);
                return Fail(BackendError.InternalError);
            }
            return true;
        }

        // The window can map only the guest file or an adopted backing file.
        public bool MapMemoryShared(ulong address, ulong size, MemoryProtection protection, IntPtr hostPointer)
        {
            t_error = BackendError.None;
            using RankedLock.Scope hold = _pages.LockMappings();
            if (WindowCheck())
                return false;
            if (!IsGuestPageRange(address, size) || hostPointer == IntPtr.Zero || ((ulong)hostPointer & PageMask) != 0)
                return Fail(BackendError.InvalidArgument);

            IntPtr owner = _backings.FindRange(hostPointer, size, out BackingBlock block);
            if (owner == IntPtr.Zero || (block.Owner != null && !block.HasSource))
                return Fail(BackendError.InvalidArgument);

            bool copyOnWrite = block.PrivateBase != IntPtr.Zero;
            if (copyOnWrite && !CopyOnWritePages.TryPlace(block, address, (ulong)(hostPointer - owner)))
                return Fail(BackendError.InvalidArgument);
            // Hold the replacement before releasing any references to the same backing.
            block.AliasPages += (int)(size / PageSize);
            bool mapped = MapView(address, size, hostPointer, copyOnWrite ? protection & ~MemoryProtection.Write : protection, out bool viewChanged);
            if (_windowLost)
                return false;
            if (viewChanged)
                ReleaseRange(address, size);
            if (!mapped)
            {
                block.AliasPages -= (int)(size / PageSize);
                _frees.Released(owner);
                _frees.Flush();
                return false;
            }

            GuestPagePermission permission = GuestPagePermissions.FromProtection(protection);
            for (ulong offset = 0; offset < size; offset += PageSize)
            {
                _pages.SetPage(address + offset, new GuestPage
                {
                    HostPage = hostPointer + (nint)offset,
                    OwnedBacking = owner,
                    IsAlias = true,
                    CopyOnWrite = copyOnWrite,
                    Permissions = permission,
                });
            }
            _frees.Flush();
            return true;
        }

        public IntPtr AllocateSharedStorage(ulong size)
        {
            t_error = BackendError.None;
            using RankedLock.Scope hold = _pages.LockMappings();
            if (WindowCheck())
                return IntPtr.Zero;
            if (size == 0 || (size & PageMask) != 0)
            {
                Fail(BackendError.InvalidArgument);
                return IntPtr.Zero;
            }

            IntPtr host = GuestMemory.Alloc(size);
            if (host == IntPtr.Zero)
            {
                Fail(BackendError.OutOfMemory);
                return IntPtr.Zero;
            }

            _backings.Add(host, new BackingBlock { Size = size, Held = true });
            return host;
        }

        // The window cannot map adopted storage without a backing file.
        public IntPtr AdoptSharedStorage(IntPtr hostPointer, ulong size, IDisposable owner) => Adopt(hostPointer, size, owner, null, 0);

        public IntPtr AdoptSharedStorage(IntPtr hostPointer, ulong size, IDisposable owner, SafeFileHandle file, ulong fileOffset)
            => Adopt(hostPointer, size, owner, file, fileOffset);

        public IntPtr AdoptViewableStorage(IntPtr hostPointer, ulong size, IDisposable owner, SafeFileHandle file)
            => Adopt(hostPointer, size, owner, file, 0, requireView: true);

        public IntPtr AdoptCopyOnWriteStorage(IntPtr hostPointer, ulong size, IDisposable owner, SafeFileHandle file, ulong fileOffset)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            // Takes no memory until a page is copied into it.
            IntPtr copies = AllocateSharedStorage(size);
            if (copies == IntPtr.Zero)
                return IntPtr.Zero;

            IntPtr storage = Adopt(hostPointer, size, owner, file, fileOffset, requireView: true);
            if (storage != IntPtr.Zero && _backings.TryGet(storage, out BackingBlock block))
            {
                block.PrivateBase = copies;
                return storage;
            }

            Utils.LogError($"[FEX] The window cannot share a file of 0x{size:X} bytes, so this process copies it.");
            _frees.ReleaseHold(copies);
            return IntPtr.Zero;
        }

        private IntPtr Adopt(IntPtr hostPointer, ulong size, IDisposable owner, SafeFileHandle? file, ulong fileOffset, bool requireView = false)
        {
            t_error = BackendError.None;
            using RankedLock.Scope hold = _pages.LockMappings();
            if (WindowCheck())
                return IntPtr.Zero;
            if (hostPointer == IntPtr.Zero || owner == null || size == 0 || (size & PageMask) != 0
                || ((ulong)hostPointer & PageMask) != 0 || _backings.Find(hostPointer) != IntPtr.Zero)
            {
                Fail(BackendError.InvalidArgument);
                return IntPtr.Zero;
            }

            bool viewable = file != null && !file.IsInvalid && GuestMemory.Adopt(file, fileOffset, size, hostPointer);
            if (requireView && !viewable)
            {
                Fail(BackendError.InvalidArgument);
                return IntPtr.Zero;
            }
            if (file != null && !viewable)
                Utils.LogError($"[FEX] The window cannot view adopted storage at 0x{(ulong)hostPointer:X}, so the guest gets a copy of it.");
            _backings.Add(hostPointer, new BackingBlock { Size = size, Held = true, Owner = owner, HasSource = viewable });
            return hostPointer;
        }

        public bool ViewsAdoptedFiles => true;

        public void ReleaseSharedStorage(IntPtr storage)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            if (Disposed)
                return;
            _frees.ReleaseHold(storage);
        }

        public IntPtr PinBacking(IntPtr hostPointer, ulong size)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            if (Disposed)
                return IntPtr.Zero;

            IntPtr owner = _backings.FindRange(hostPointer, size, out BackingBlock block);
            if (owner == IntPtr.Zero)
                return IntPtr.Zero;

            block.Pins++;
            return owner;
        }

        public void UnpinBacking(IntPtr pin)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            if (!Disposed)
                _frees.Unpin(pin);
        }

        public bool UnmapMemory(ulong address, ulong size)
        {
            t_error = BackendError.None;
            using RankedLock.Scope hold = _pages.LockMappings();
            if (WindowCheck())
                return false;
            if (!IsGuestPageRange(address, size))
                return Fail(BackendError.InvalidArgument);

            if (FexNative.brov_fex_set_executable(_context, address, size, 0) != FexNative.Ok)
                return Fail(BackendError.InternalError);

            if (GuestMemory.UnmapView(address, size) != GuestMemory.Ok)
                return LoseWindow(address, size);

            ReleaseRange(address, size);
            _frees.Flush();
            return true;
        }

        // The caller removed or replaced the window view of the range.
        private void ReleaseRange(ulong address, ulong size)
        {
            for (ulong offset = 0; offset < size; offset += PageSize)
            {
                ulong guest = address + offset;
                if (!_pageMap.TryGetValue(guest, out GuestPage page) || page.HostPage == IntPtr.Zero)
                    continue;

                _pages.RemovePage(guest);
                _pageBackings.ReleasePage(guest, page, false);
            }

            if (_protection.HasPages)
                _protection.Forget(address, size);
        }

        public bool SetMemoryProtection(ulong address, ulong size, MemoryProtection protection)
        {
            t_error = BackendError.None;
            using RankedLock.Scope hold = _pages.LockMappings();
            if (WindowCheck())
                return false;
            if (size == 0 || address >= GuestLimit || size > GuestLimit - address)
                return Fail(BackendError.InvalidArgument);

            return ProtectMapped(address & ~PageMask, ((address + size + PageMask) & ~PageMask) - (address & ~PageMask), protection);
        }

        // Page records retain the original permissions if a window change fails.
        private bool RestoreProtection(ulong address, ulong size)
        {
            ulong end = address + size;
            ulong start = address;
            while (start < end)
            {
                if (!_pageMap.TryGetValue(start, out GuestPage first) || first.HostPage == IntPtr.Zero)
                {
                    start += PageSize;
                    continue;
                }

                ulong runEnd = start + PageSize;
                while (runEnd < end && _pageMap.TryGetValue(runEnd, out GuestPage next) && next.HostPage != IntPtr.Zero &&
                       next.Permissions == first.Permissions)
                    runEnd += PageSize;

                if (!_protection.Protect(start, runEnd - start, GuestPagePermissions.ToProtection(first.Permissions)))
                    return false;
                start = runEnd;
            }
            return true;
        }

        private bool ProtectMapped(ulong address, ulong size, MemoryProtection protection)
        {
            // Before the page becomes writable, or another processor could translate new bytes with the old list. Without
            // execute, ApplyView drops the list the same way.
            if (WantsOrderedPlaces && (GuestPagePermissions.FromProtection(protection) & GuestPagePermission.WriteExecute) == GuestPagePermission.WriteExecute
                && FexNative.brov_fex_drop_ordered_places(_context, address, size) != FexNative.Ok)
                return Fail(BackendError.InternalError);

            ulong start = address;
            ulong end = address + size;
            while (start < end)
            {
                if (!_pages.TryLookupPage(start, out _))
                {
                    start += PageSize;
                    continue;
                }

                ulong runEnd = start + PageSize;
                while (runEnd < end && _pages.TryLookupPage(runEnd, out _))
                    runEnd += PageSize;

                if (!_protection.Protect(start, runEnd - start, protection))
                {
                    BackendError error = t_error;
                    if (!RestoreProtection(address, runEnd - address))
                        return LoseWindow(address, runEnd - address);
                    return Fail(error);
                }
                start = runEnd;
            }

            GuestPagePermission permission = GuestPagePermissions.FromProtection(protection);
            for (ulong offset = 0; offset < size; offset += PageSize)
            {
                ulong guest = address + offset;
                if (_pageMap.TryGetValue(guest, out GuestPage page) && page.HostPage != IntPtr.Zero && page.Permissions != permission)
                    _pages.ReplacePage(guest, page.WithPermissions(permission, false));
            }
            return true;
        }

        bool IPageProtectionBinding.IsRangeMapped(ulong address, ulong size) => _pages.IsRangeMapped(address, size);

        bool IPageProtectionBinding.ApplyProtection(ulong address, ulong size, MemoryProtection protection)
            => ApplyView(address, size, protection);

        void IPageProtectionBinding.ProtectionChanged()
        {
        }

        bool IPageProtectionBinding.HoldsMappingLock => _pages.HoldsMappings;

        IntPtr IPageProtectionBinding.HostPage(ulong pageBase)
            => _pages.TryLookupPage(pageBase, out GuestPage page) ? page.HostPage : IntPtr.Zero;

        ViewSwap ICopyOnWriteBackend.ShowPrivate(ulong address, ulong size, IntPtr host, GuestPagePermission permission)
        {
            int status = GuestMemory.ReplaceView(address, size, host, HostProtection(permission & ~GuestPagePermission.Write), out bool heldCode);
            if (status is GuestMemory.Failed or GuestMemory.Full)
            {
                Utils.LogError($"[FEX] The window cannot take a private copy of 0x{address:X}, size 0x{size:X} (status {status}). The write there fails.");
                return ViewSwap.Refused;
            }

            // Later code marks the new page. Code from before does not, so a write would not find it.
            if (status == GuestMemory.Stuck
                || (heldCode && FexNative.brov_fex_invalidate(_context, address, size) != FexNative.Ok)
                || (WantsOrderedPlaces && (permission & GuestPagePermission.Execute) != 0
                    && FexNative.brov_fex_drop_ordered_places(_context, address, size) != FexNative.Ok))
            {
                LoseWindow(address, size);
                return ViewSwap.Lost;
            }
            return status == GuestMemory.OverBudget ? ViewSwap.OverBudget : ViewSwap.Done;
        }

        bool ICopyOnWriteBackend.GiveWrite(ulong address, ulong size, GuestPagePermission permission)
            => _protection.Protect(address, size, GuestPagePermissions.ToProtection(permission)) || LoseWindow(address, size);

        public bool MirrorHostMemory(ulong address, ulong size, IntPtr hostPointer, MemoryProtection protection, out ulong token)
        {
            token = 0;
            t_error = BackendError.None;
            using RankedLock.Scope hold = _pages.LockMappings();
            return !WindowCheck() && _protection.Mirrors.Mirror(address, size, hostPointer, GuestPagePermissions.FromProtection(protection), out token);
        }

        public bool FlushMirror(ulong address, ulong token, bool keepWritable)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return !WindowCheck() && _protection.Mirrors.Flush(address, token, keepWritable);
        }

        public bool InvalidateMirror(ulong address, ulong token)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return !WindowCheck() && _protection.Mirrors.Invalidate(address, token);
        }

        public bool UnmirrorHostMemory(ulong address, ulong token)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return !WindowCheck() && _protection.Mirrors.Unmirror(address, token);
        }

        public bool WatchWrites(ulong address, ulong size, MemoryProtection protection)
        {
            t_error = BackendError.None;
            using RankedLock.Scope hold = _pages.LockMappings();
            return !WindowCheck() && SetWatchStatus(_watch.Watch(address, size, GuestPagePermissions.FromProtection(protection)));
        }

        public bool QueryWrites(ulong address, ulong pageCount, Span<ulong> written)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return !WindowCheck() && SetWatchStatus(_watch.Query(address, pageCount, written));
        }

        public bool ResetWrites(ulong address, ulong pageCount, ReadOnlySpan<ulong> pages)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return !WindowCheck() && SetWatchStatus(_watch.Reset(address, pageCount, pages));
        }

        private bool SetWatchStatus(WriteWatchStatus status)
        {
            if (status == WriteWatchStatus.InvalidArgument)
                t_error = BackendError.InvalidArgument;
            else if (status == WriteWatchStatus.Unmapped)
                t_error = BackendError.OutOfMemory;
            return status == WriteWatchStatus.Ok;
        }

        public bool InvalidateCodeRange(ulong address, ulong size)
            => !Disposed && size != 0 && FexNative.brov_fex_invalidate(_context, address, size) == FexNative.Ok;

        internal bool WantsOrderedPlaces { get; }

        internal bool SetOrderedPlaces(ulong imageBase, ReadOnlySpan<OrderedRange> ranges, ReadOnlySpan<uint> places)
        {
            t_error = BackendError.None;
            if (!WantsOrderedPlaces)
                return false;

            using RankedLock.Scope hold = _pages.LockMappings();
            if (WindowCheck())
                return false;

            List<OrderedRange> kept = new List<OrderedRange>(ranges.Length);
            foreach (OrderedRange range in ranges)
            {
                ulong begin = imageBase + range.Begin;
                ulong end = begin + range.Size;
                ulong run = begin;
                for (ulong page = begin & ~PageMask; page < end; page += PageSize)
                {
                    if (_pages.TryLookupPage(page, out GuestPage held)
                        && (held.Permissions & GuestPagePermission.WriteExecute) == GuestPagePermission.Execute)
                        continue;

                    if (run < page)
                        kept.Add(new OrderedRange((uint)(run - imageBase), (uint)(page - run)));
                    run = page + PageSize;
                }

                if (run < end)
                    kept.Add(new OrderedRange((uint)(run - imageBase), (uint)(end - run)));
            }

            int status;
            fixed (OrderedRange* first = System.Runtime.InteropServices.CollectionsMarshal.AsSpan(kept))
            fixed (uint* place = places)
                status = FexNative.brov_fex_set_ordered_places(_context, imageBase, first, (uint)kept.Count, place, (uint)places.Length);
            OrderStats.Note(_context, status == FexNative.Ok);
            return status == FexNative.Ok;
        }

        private static class OrderStats
        {
            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_FEX_ORDER_STATS", "FEX order lists:", Describe, 1);
            private static long s_taken;
            private static long s_refused;
            private static IntPtr s_context;

            // Under the mapping lock.
            public static void Note(IntPtr context, bool taken)
            {
                if (!Log.Enabled)
                    return;
                if (taken)
                    s_taken++;
                else
                    s_refused++;
                s_context = context;
                Log.Tick();
            }

            private static void Describe(StringBuilder sb)
            {
                ulong* counts = stackalloc ulong[FexNative.OrderedCount];
                if (FexNative.brov_fex_ordered_counts(s_context, counts) != FexNative.Ok)
                    return;
                sb.Append(" images=").Append(s_taken)
                    .Append(" overLimit=").Append(s_refused)
                    .Append(" held=").Append(counts[FexNative.OrderedHeld])
                    .Append(" droppedUnmapped=").Append(counts[FexNative.OrderedUnmapped])
                    .Append(" droppedWritable=").Append(counts[FexNative.OrderedWritable])
                    .Append(" droppedWritten=").Append(counts[FexNative.OrderedWritten]);
            }
        }

        public bool IsRangeMapped(ulong address, ulong size) => !Disposed && _pages.IsRangeMapped(address, size);

        public bool IsRangeAccessible(ulong address, ulong size, bool write) => !Disposed && _pages.IsRangeAccessible(address, size, write);

        public IntPtr GetHostPointer(ulong address, ulong size)
        {
            if (Disposed || size == 0 || size > int.MaxValue)
                return IntPtr.Zero;
            return _pages.TryGetHostPointer(address, (int)size, false, out byte* pointer, out long offset)
                ? (IntPtr)(pointer + offset)
                : IntPtr.Zero;
        }

        public bool ReadMemory(ulong address, Span<byte> value, uint length = 0)
        {
            uint count = length == 0 || length > (uint)value.Length ? (uint)value.Length : length;
            if (count == 0 || Disposed)
                return false;
            return _pages.TryReadPages(address, value.Slice(0, (int)count)) || Fail(BackendError.MemoryReadUnmapped);
        }

        public bool WriteMemory(ulong address, ReadOnlySpan<byte> value, uint length = 0)
        {
            uint count = length == 0 || length > (uint)value.Length ? (uint)value.Length : length;
            if (count == 0 || Disposed)
                return false;
            if (!_pages.TryWritePages(address, value.Slice(0, (int)count)))
                return Fail(BackendError.MemoryWriteUnmapped);
            return HostWritten(address, count);
        }

        // Host writes bypass window protections. Publish the write before reading the code map.
        private bool HostWritten(ulong address, ulong size)
        {
            Interlocked.MemoryBarrier();
            if (!HoldsCode(address, size))
                return true;

            int status;
            uint changed;
            using (_pages.LockMappings())
                status = FexNative.brov_fex_host_written(_context, address, size, out changed);
            if (status == FexNative.Failed)
            {
                WindowClosed();
                return Fail(BackendError.InternalError);
            }
            if (status != FexNative.Ok)
                return Fail(BackendError.InvalidArgument);
            if (changed != 0)
                SmcStats.HostWrite(changed);
            return true;
        }

        private bool HoldsCode(ulong address, ulong size)
        {
            ulong last = (address + size - 1) / PageSize;
            for (ulong page = address / PageSize; page <= last; page++)
            {
                if (((Volatile.Read(ref _codeMap[page / 64]) >> (int)(page % 64)) & 1) != 0)
                    return true;
            }
            return false;
        }

        public bool WriteMemory(ulong address, byte[] value, uint length = 0)
            => value != null && WriteMemory(address, (ReadOnlySpan<byte>)value, length);

        public bool WriteMemory(ulong address, byte[] value, int offset, int length)
        {
            if (value == null || offset < 0 || length <= 0 || offset > value.Length - length)
                return Fail(BackendError.InvalidArgument);
            return WriteMemory(address, new ReadOnlySpan<byte>(value, offset, length));
        }

        public bool WriteMemory(ulong address, ulong value, uint length = 0)
            => WriteMemory(address, MemoryMarshal.AsBytes(new ReadOnlySpan<ulong>(in value)), length == 0 ? sizeof(ulong) : Math.Min(length, sizeof(ulong)));

        public bool WriteMemory(ulong address, uint value, uint length = 0)
            => WriteMemory(address, MemoryMarshal.AsBytes(new ReadOnlySpan<uint>(in value)), length == 0 ? sizeof(uint) : Math.Min(length, sizeof(uint)));

        public bool WriteMemory(ulong address, int value, uint length = 0) => WriteMemory(address, (uint)value, length);

        public bool WriteMemory(ulong address, ushort value, uint length = 0)
            => WriteMemory(address, MemoryMarshal.AsBytes(new ReadOnlySpan<ushort>(in value)), length == 0 ? sizeof(ushort) : Math.Min(length, sizeof(ushort)));

        public bool WriteMemory(ulong address, string value, Encoding encoding)
            => value != null && encoding != null && WriteMemory(address, encoding.GetBytes(value));

        public bool WriteMemoryByte(ulong address, byte value, uint length = 0)
            => WriteMemory(address, new ReadOnlySpan<byte>(in value));

        public byte[] ReadMemory(ulong address, ulong length)
        {
            if (length == 0 || length > int.MaxValue)
                return Array.Empty<byte>();
            byte[] buffer = new byte[length];
            return ReadMemory(address, buffer) ? buffer : Array.Empty<byte>();
        }

        public byte[] ReadMemory(ulong address, uint length) => ReadMemory(address, (ulong)length);

        public ulong ReadMemoryULong(ulong address)
        {
            ulong value = 0;
            return ReadMemory(address, MemoryMarshal.AsBytes(new Span<ulong>(ref value))) ? value : 0;
        }

        public uint ReadMemoryUInt(ulong address)
        {
            uint value = 0;
            return ReadMemory(address, MemoryMarshal.AsBytes(new Span<uint>(ref value))) ? value : 0;
        }

        public ushort ReadMemoryUShort(ulong address)
        {
            ushort value = 0;
            return ReadMemory(address, MemoryMarshal.AsBytes(new Span<ushort>(ref value))) ? value : (ushort)0;
        }

        public string ReadMemoryString(ulong address, int length, Encoding encoding)
        {
            if (length <= 0 || encoding == null)
                return string.Empty;
            byte[] buffer = ReadMemory(address, (ulong)length);
            return SimdStringHelpers.DecodeTerminated(buffer, encoding);
        }

        private static uint ShimRegister(GpRegisterName name) => name switch
        {
            GpRegisterName.Rax => (uint)FexNative.Register.Rax,
            GpRegisterName.Rcx => (uint)FexNative.Register.Rcx,
            GpRegisterName.Rdx => (uint)FexNative.Register.Rdx,
            GpRegisterName.Rbx => (uint)FexNative.Register.Rbx,
            GpRegisterName.Rsp => (uint)FexNative.Register.Rsp,
            GpRegisterName.Rbp => (uint)FexNative.Register.Rbp,
            GpRegisterName.Rsi => (uint)FexNative.Register.Rsi,
            GpRegisterName.Rdi => (uint)FexNative.Register.Rdi,
            GpRegisterName.R8 => (uint)FexNative.Register.R8,
            GpRegisterName.R9 => (uint)FexNative.Register.R9,
            GpRegisterName.R10 => (uint)FexNative.Register.R10,
            GpRegisterName.R11 => (uint)FexNative.Register.R11,
            GpRegisterName.R12 => (uint)FexNative.Register.R12,
            GpRegisterName.R13 => (uint)FexNative.Register.R13,
            GpRegisterName.R14 => (uint)FexNative.Register.R14,
            GpRegisterName.R15 => (uint)FexNative.Register.R15,
            GpRegisterName.Rip => (uint)FexNative.Register.Rip,
            _ => (uint)FexNative.Register.Rflags,
        };

        private static bool TryShimSpecial(Registers register, out uint id)
        {
            id = register switch
            {
                Registers.UC_X86_REG_FS_BASE => (uint)FexNative.Register.FsBase,
                Registers.UC_X86_REG_GS_BASE => (uint)FexNative.Register.GsBase,
                Registers.UC_X86_REG_CS => (uint)FexNative.Register.Cs,
                Registers.UC_X86_REG_DS => (uint)FexNative.Register.Ds,
                Registers.UC_X86_REG_ES => (uint)FexNative.Register.Es,
                Registers.UC_X86_REG_FS => (uint)FexNative.Register.Fs,
                Registers.UC_X86_REG_GS => (uint)FexNative.Register.Gs,
                Registers.UC_X86_REG_SS => (uint)FexNative.Register.Ss,
                Registers.UC_X86_REG_MXCSR => (uint)FexNative.Register.Mxcsr,
                Registers.UC_X86_REG_FPCW => (uint)FexNative.Register.Fpcw,
                Registers.UC_X86_REG_FPSW => (uint)FexNative.Register.Fpsw,
                Registers.UC_X86_REG_FPTAG => (uint)FexNative.Register.Fptag,
                Registers.UC_X86_REG_DR0 => (uint)FexNative.Register.Dr0,
                Registers.UC_X86_REG_DR1 => (uint)FexNative.Register.Dr1,
                Registers.UC_X86_REG_DR2 => (uint)FexNative.Register.Dr2,
                Registers.UC_X86_REG_DR3 => (uint)FexNative.Register.Dr3,
                Registers.UC_X86_REG_DR7 => (uint)FexNative.Register.Dr7,
                _ => uint.MaxValue,
            };
            return id != uint.MaxValue;
        }

        private static bool ReadShim(FexProcessor processor, uint id, out ulong value)
        {
            ulong result = 0;
            bool ok = FexNative.brov_fex_read_registers(processor.Handle, &id, &result, 1) == FexNative.Ok;
            value = result;
            return ok;
        }

        private static bool WriteShim(FexProcessor processor, uint id, ulong value)
            => FexNative.brov_fex_write_registers(processor.Handle, &id, &value, 1) == FexNative.Ok;

        // RFLAGS is kept split by FEX, so it has no slot and goes through the shim.
        private static ulong* GpSlot(FexProcessor processor, GpRegisterName name) => name switch
        {
            GpRegisterName.Rip => processor.Rip,
            GpRegisterName.Rflags => null,
            _ => processor.Gregs + ShimRegister(name),
        };

        public bool TryReadRegister(Registers register, out ulong value)
        {
            value = 0;
            return !DisposedCheck() && TryReadRegister(CurrentProcessor, register, out value);
        }

        private bool TryReadRegister(FexProcessor processor, Registers register, out ulong value)
        {
            value = 0;
            GpRegisterAccess access = GpRegisterAccess.Classify(register);
            if (access.IsValid)
            {
                ulong* slot = GpSlot(processor, access.Name);
                ulong full;
                if (slot != null)
                    full = *slot;
                else if (!ReadShim(processor, ShimRegister(access.Name), out full))
                    return Fail(BackendError.InternalError);
                value = access.Read(full);
                return true;
            }

            if (TryShimSpecial(register, out uint id))
                return ReadShim(processor, id, out value) || Fail(BackendError.InternalError);

            switch (register)
            {
                case Registers.UC_X86_REG_DR6:
                    value = processor.Dr6;
                    return true;
                default:
                    return Fail(BackendError.InvalidArgument);
            }
        }

        public ulong ReadRegister(Registers register) => TryReadRegister(register, out ulong value) ? value : 0;
        public ulong ReadRegister(int register) => ReadRegister((Registers)register);
        public uint ReadRegister32(Registers register) => (uint)ReadRegister(register);
        public uint ReadRegister32(int register) => (uint)ReadRegister((Registers)register);
        public byte ReadRegisterByte(Registers register) => (byte)ReadRegister(register);
        public byte ReadRegisterByte(int register) => (byte)ReadRegister((Registers)register);

        public bool WriteRegister(Registers register, ulong value)
            => !DisposedCheck() && WriteRegister(CurrentProcessor, register, value);

        private bool WriteRegister(FexProcessor processor, Registers register, ulong value)
        {
            GpRegisterAccess access = GpRegisterAccess.Classify(register);
            if (access.IsValid)
            {
                bool keepsRest = access.Width < sizeof(ulong) && !access.ZeroExtend32;
                ulong* slot = GpSlot(processor, access.Name);
                if (slot != null)
                {
                    *slot = access.Write(keepsRest ? *slot : 0, value);
                    return true;
                }

                uint gp = ShimRegister(access.Name);
                ulong full = 0;
                if (keepsRest && !ReadShim(processor, gp, out full))
                    return Fail(BackendError.InternalError);
                return WriteShim(processor, gp, access.Write(full, value)) || Fail(BackendError.InternalError);
            }

            if (TryShimSpecial(register, out uint id))
                return WriteShim(processor, id, value) || Fail(BackendError.InvalidArgument);

            switch (register)
            {
                case Registers.UC_X86_REG_DR6:
                    processor.Dr6 = value;
                    return true;
                default:
                    return Fail(BackendError.InvalidArgument);
            }
        }

        public bool WriteRegister(int register, ulong value) => WriteRegister((Registers)register, value);
        public bool WriteRegister32(Registers register, uint value) => WriteRegister(register, value);
        public bool WriteRegister32(int register, uint value) => WriteRegister((Registers)register, value);

        public bool WriteRegisterByte(Registers register, byte value)
        {
            GpRegisterAccess access = GpRegisterAccess.Classify(register);
            if (!access.IsValid)
                return WriteRegister(register, value);

            Registers fullRegister = GpFull(access.Name);
            return TryReadRegister(fullRegister, out ulong full) && WriteRegister(fullRegister, access.WriteByte(full, value));
        }

        public bool WriteRegisterByte(int register, byte value) => WriteRegisterByte((Registers)register, value);

        public bool WriteRegisterByte(Registers register, byte[] value)
            => value != null && value.Length != 0 && WriteRegisterByte(register, value[0]);

        private static Registers GpFull(GpRegisterName name) => name switch
        {
            GpRegisterName.Rax => Registers.UC_X86_REG_RAX,
            GpRegisterName.Rbx => Registers.UC_X86_REG_RBX,
            GpRegisterName.Rcx => Registers.UC_X86_REG_RCX,
            GpRegisterName.Rdx => Registers.UC_X86_REG_RDX,
            GpRegisterName.Rsi => Registers.UC_X86_REG_RSI,
            GpRegisterName.Rdi => Registers.UC_X86_REG_RDI,
            GpRegisterName.Rbp => Registers.UC_X86_REG_RBP,
            GpRegisterName.Rsp => Registers.UC_X86_REG_RSP,
            GpRegisterName.Rip => Registers.UC_X86_REG_RIP,
            GpRegisterName.R8 => Registers.UC_X86_REG_R8,
            GpRegisterName.R9 => Registers.UC_X86_REG_R9,
            GpRegisterName.R10 => Registers.UC_X86_REG_R10,
            GpRegisterName.R11 => Registers.UC_X86_REG_R11,
            GpRegisterName.R12 => Registers.UC_X86_REG_R12,
            GpRegisterName.R13 => Registers.UC_X86_REG_R13,
            GpRegisterName.R14 => Registers.UC_X86_REG_R14,
            GpRegisterName.R15 => Registers.UC_X86_REG_R15,
            _ => Registers.UC_X86_REG_RFLAGS,
        };

        public bool ReadRegisterBatch(int[] registers, ulong[] values, int count)
        {
            if (!RegisterBatch.IsValid(registers, values, count) || DisposedCheck())
                return Fail(BackendError.InvalidArgument);

            FexProcessor processor = CurrentProcessor;
            for (int i = 0; i < count; i++)
            {
                if (!TryReadRegister(processor, (Registers)registers[i], out values[i]))
                    return false;
            }
            return true;
        }

        public bool WriteRegisterBatch(int[] registers, ulong[] values, int count)
        {
            if (!RegisterBatch.IsValid(registers, values, count) || DisposedCheck())
                return Fail(BackendError.InvalidArgument);

            FexProcessor processor = CurrentProcessor;
            for (int i = 0; i < count; i++)
            {
                if (!WriteRegister(processor, (Registers)registers[i], values[i]))
                    return false;
            }
            return true;
        }

        public bool TransferXmmRegisters(ulong[] values, bool write)
        {
            if (values == null || values.Length < 32 || DisposedCheck())
                return Fail(BackendError.InvalidArgument);

            int status = write
                ? FexNative.brov_fex_write_xmm(CurrentProcessor.Handle, values)
                : FexNative.brov_fex_read_xmm(CurrentProcessor.Handle, values);
            return status == FexNative.Ok || Fail(BackendError.InternalError);
        }

        // R0-R7 as 16 qwords, significand first. TOP in the status word selects ST0.
        public bool TransferX87State(ulong[] values, ref ulong statusWord, ref ulong tagWord, bool write)
        {
            if (values == null || values.Length < 16 || DisposedCheck())
                return Fail(BackendError.InvalidArgument);

            FexProcessor processor = CurrentProcessor;
            if (write)
            {
                return FexNative.brov_fex_write_x87(processor.Handle, values) == FexNative.Ok
                    && WriteShim(processor, (uint)FexNative.Register.Fpsw, statusWord)
                    && WriteShim(processor, (uint)FexNative.Register.Fptag, tagWord)
                    || Fail(BackendError.InternalError);
            }

            if (FexNative.brov_fex_read_x87(processor.Handle, values) != FexNative.Ok
                || !ReadShim(processor, (uint)FexNative.Register.Fpsw, out statusWord)
                || !ReadShim(processor, (uint)FexNative.Register.Fptag, out tagWord))
                return Fail(BackendError.InternalError);
            return true;
        }

        public CPUFlags GetCPUFlags() => (CPUFlags)ReadRegister(Registers.UC_X86_REG_RFLAGS);

        public bool SetCPUFlags(CPUFlags flags) => WriteRegister(Registers.UC_X86_REG_RFLAGS, (ulong)flags);

        public bool ConfigureCpuIdTable(ReadOnlySpan<CpuIdLeaf> leaves)
        {
            if (DisposedCheck())
                return false;

            FexNative.CpuidLeaf[] table = new FexNative.CpuidLeaf[leaves.Length];
            for (int i = 0; i < leaves.Length; i++)
            {
                CpuIdLeaf leaf = leaves[i];
                table[i] = new FexNative.CpuidLeaf
                {
                    Leaf = leaf.Leaf,
                    Subleaf = leaf.SubLeaf,
                    UsesSubleaf = leaf.UsesSubLeaf ? 1u : 0u,
                    Eax = leaf.Eax,
                    Ebx = leaf.Ebx,
                    Ecx = leaf.Ecx,
                    Edx = leaf.Edx,
                };
            }
            return FexNative.brov_fex_set_cpuid(_context, table, (uint)table.Length) == FexNative.Ok || Fail(BackendError.InvalidArgument);
        }

        public void SetUserInterruptGates(Func<uint, bool> raisableFromUserMode)
        {
            if (Disposed)
                return;

            Array.Clear(_gates);
            for (uint vector = 0; vector < 256; vector++)
            {
                if (raisableFromUserMode(vector))
                    _gates[vector / 64] |= 1UL << (int)(vector % 64);
            }
            FexNative.brov_fex_set_interrupt_gates(_context, _gates);
        }

        public bool ConfigureTimestampCounter(long hostStart, long hostFrequency, long qpcFrequency, ulong tscPerQpc, long skewCounts)
            => !Disposed && FexNative.brov_fex_set_cycle_counter(_context, hostStart, hostFrequency, qpcFrequency, tscPerQpc, skewCounts) == FexNative.Ok;

        public uint InterruptErrorCode => CurrentProcessor.InterruptErrorCode;

        public IntPtr AddMemoryHook(ulong begin, ulong end, BackendHookType hookType, MemoryHookCallback callback)
        {
            if (callback == null)
                return IntPtr.Zero;

            using RankedLock.Scope hold = _pages.LockMappings();
            IntPtr hook = _hooks.AddMemory(begin, end, hookType, callback, NoHooks, out HookAddResult result);
            if (result == HookAddResult.Refused)
                Fail(BackendError.HookError);
            return hook;
        }

        public IntPtr AddCodeHook(ulong begin, ulong end, CodeHookCallback callback)
        {
            if (HookTable.AddCode(NoHooks) == HookAddResult.Refused)
                Fail(BackendError.HookError);
            return IntPtr.Zero;
        }

        public IntPtr AddInterruptHook(InterruptHookCallback callback)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return callback == null ? IntPtr.Zero : _hooks.AddInterrupt(callback);
        }

        public IntPtr AddInstructionHook(BackendInstructionHook instruction, InstructionHookCallback callback)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return callback == null ? IntPtr.Zero : _hooks.AddInstruction(instruction, callback);
        }

        public IntPtr AddInstructionBoolHook(BackendInstructionHook instruction, InstructionBoolHookCallback callback)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return callback == null ? IntPtr.Zero : _hooks.AddInstructionBool(instruction, callback);
        }

        public bool RemoveHook(IntPtr hook)
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            return _hooks.Remove(hook, out _);
        }

        public bool RemoveHooks()
        {
            using RankedLock.Scope hold = _pages.LockMappings();
            _hooks.Clear();
            return true;
        }

        public bool Emulate(ulong start, ulong end, uint timeout = 0, uint count = 0)
        {
            if (WindowCheck())
                return false;

            FexProcessor processor = CurrentProcessor;
            *processor.Rip = start;

            processor.StopRequested = false;
            processor.SingleStepRequested = count == 1;
            long sliceGeneration = SliceDeadlines.BeginSlice(processor);
            bool bounded = count != 0;
            bool releaseRunLock = _gate.HoldsRunLock;
            bool guestTrap = false;
            bool smcStep = false;
            try
            {
                if (processor.SingleStepRequested && !ArmStep(processor, out guestTrap))
                    return Fail(BackendError.InternalError);
                if (bounded)
                    _deadlines.Arm(processor);

                while (true)
                {
                    if (processor.StopRequested || (bounded && SliceDeadlines.HasExpired(processor, sliceGeneration)))
                        break;

                    // Restore the guest's TF on exit from the store retry.
                    if (processor.SmcStepPending)
                    {
                        processor.SmcStepPending = false;
                        if (!processor.SingleStepRequested)
                        {
                            if (!ArmStep(processor, out bool ownTrap))
                                return Fail(BackendError.InternalError);
                            smcStep = !ownTrap;
                        }
                    }

                    bool stepped = smcStep;
                    bool ran = RunProcessor(processor, releaseRunLock, out FexNative.Exit exit);
                    if (smcStep)
                    {
                        smcStep = false;
                        if (!SetTrapFlag(processor, false))
                            return Fail(BackendError.InternalError);
                    }
                    if (!ran)
                        return Fail(BackendError.InternalError);
                    if (exit.Kind != FexNative.ExitAccess)
                        processor.SmcRetries = 0;
                    if (stepped && exit.Kind == FexNative.ExitException && exit.Vector == 1)
                    {
                        SmcStats.Step();
                        continue;
                    }

                    switch (exit.Kind)
                    {
                        case FexNative.ExitStopped:
                            continue;
                        case FexNative.ExitSyscall:
                            if (HandleSyscall(processor, in exit))
                                continue;
                            return Fail(BackendError.Exception);
                        case FexNative.ExitInterrupt:
                            *processor.Rip = exit.NextRip;
                            processor.InterruptErrorCode = 0;
                            if (_hooks.InvokeInterrupt(exit.Vector))
                                continue;
                            return Fail(BackendError.Exception);
                        case FexNative.ExitException:
                            if (processor.SingleStepRequested && exit.Vector == 1)
                            {
                                processor.SingleStepRequested = false;
                                // A debugger step still delivers #DB when the guest set TF.
                                if (guestTrap)
                                {
                                    if (!HandleException(processor, in exit))
                                        return false;
                                }
                                else
                                {
                                    SetTrapFlag(processor, false);
                                }
                                t_error = BackendError.None;
                                return true;
                            }
                            if (HandleException(processor, in exit))
                                continue;
                            return false;
                        case FexNative.ExitAccess:
                            if (HandleAccess(processor, in exit))
                                continue;
                            return false;
                        default:
                            return Fail(BackendError.InternalError);
                    }
                }

                t_error = BackendError.None;
                return true;
            }
            finally
            {
                SliceDeadlines.Disarm(processor);
                if (processor.SingleStepRequested)
                {
                    processor.SingleStepRequested = false;
                    if (!guestTrap)
                        SetTrapFlag(processor, false);
                }
                if (smcStep)
                    SetTrapFlag(processor, false);
                processor.SmcStepPending = false;
            }
        }

        private static bool ArmStep(FexProcessor processor, out bool guestTrap)
        {
            guestTrap = false;
            if (!ReadShim(processor, (uint)FexNative.Register.Rflags, out ulong flags))
                return false;
            guestTrap = (flags & TrapFlag) != 0;
            return guestTrap || WriteShim(processor, (uint)FexNative.Register.Rflags, flags | TrapFlag);
        }

        private static bool SetTrapFlag(FexProcessor processor, bool set)
        {
            if (!ReadShim(processor, (uint)FexNative.Register.Rflags, out ulong flags))
                return false;
            return WriteShim(processor, (uint)FexNative.Register.Rflags, set ? flags | TrapFlag : flags & ~TrapFlag);
        }

        private bool RunProcessor(FexProcessor processor, bool releaseRunLock, out FexNative.Exit exit)
        {
            exit = default;
            bool stopped = ProcessorPool.BeginRun(processor);
            try
            {
                if (stopped)
                {
                    exit.Kind = FexNative.ExitStopped;
                    return true;
                }

                _gate.EnterGuest(processor, releaseRunLock);
                try
                {
                    return FexNative.brov_fex_run(processor.Handle, out exit) == FexNative.Ok;
                }
                finally
                {
                    _gate.LeaveGuest(processor, releaseRunLock);
                }
            }
            finally
            {
                processor.Running = false;
            }
        }

        // The hook sees the pre-SYSCALL state, as on hardware backends.
        private bool HandleSyscall(FexProcessor processor, in FexNative.Exit exit)
        {
            if (_hooks.Syscall == null)
                return false;

            // FEX's syscall changes no flag, so RFLAGS already equals R11.
            processor.Gregs[(int)FexNative.Register.Rcx] = processor.Gregs[(int)FexNative.Register.R10];

            _hooks.InvokeSyscall();

            ulong rip = *processor.Rip;
            *processor.Rip = rip == exit.Rip ? exit.NextRip : rip + 2;
            return true;
        }

        private bool HandleException(FexProcessor processor, in FexNative.Exit exit)
        {
            if (exit.Vector == 6 && _hooks.InvokeInstruction(BackendInstructionHook.Invalid))
                return true;

            if (exit.Vector == 14)
            {
                if (HandleFault(exit.Address, true, false))
                    return true;
                return Fail(BackendError.MemoryFetchProtected);
            }

            processor.InterruptErrorCode = (uint)exit.ErrorCode;
            if (_hooks.InvokeInterrupt(exit.Vector))
                return true;
            return Fail(BackendError.Exception);
        }

        private bool HandleAccess(FexProcessor processor, in FexNative.Exit exit)
        {
            if (!GuestMemory.WindowOpen)
            {
                WindowClosed();
                return Fail(BackendError.InternalError);
            }

            bool write = exit.Access == FexNative.AccessWrite;
            if (write && exit.Address < GuestLimit && RetryWrite(processor, in exit))
                return true;
            if (_windowLost)
                return Fail(BackendError.InternalError);
            if (HandleFault(exit.Address, false, write))
                return true;
            return Fail(write ? BackendError.MemoryWriteProtected : BackendError.MemoryReadProtected);
        }

        private const int SmcRetryLimit = 1 << 16;

        // SmcAlready says that the guest may write the page and that no code mark is on it any more, so the store runs again.
        // Another processor can mark the page and clear it again between any two tries.
        private bool RetryWrite(FexProcessor processor, in FexNative.Exit exit)
        {
            int code;
            bool copied = false;
            using (_pages.LockMappings())
            {
                code = FexNative.brov_fex_smc(_context, exit.Address);
                // Another processor can copy the page as soon as the lock is free, and this write then looks like a guest error.
                if (code == FexNative.SmcNone)
                    copied = _copies.TryCompleteWrite(exit.Address);
            }

            if (code == FexNative.SmcFailed)
            {
                WindowClosed();
                return false;
            }
            if (code == FexNative.SmcNone)
            {
                processor.SmcRetries = 0;
                return copied;
            }

            if (code == FexNative.SmcAlready)
            {
                if (++processor.SmcRetries > SmcRetryLimit)
                {
                    SmcStats.Repeat();
                    Utils.LogError($"[FEX] A store to 0x{exit.Address:X} keeps faulting although the page is writable.");
                    return false;
                }
            }
            else
            {
                processor.SmcRetries = 0;
            }

            SmcStats.Cleared(code == FexNative.SmcCleared);
            if ((exit.Flags & FexNative.ExitMayHitBlock) != 0)
                processor.SmcStepPending = true;
            return true;
        }

        private static class SmcStats
        {
            private const int ClearedIndex = 0;
            private const int ClearedElsewhereIndex = 1;
            private const int PassedOnIndex = 2;
            private const int StepIndex = 3;
            private const int HostPagesIndex = 4;
            private const int TickIndex = 5;

            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_FEX_SMC_STATS", "FEX SMC:", Describe);
            private static readonly StatsSlots Slots = new StatsSlots(TickIndex + 1);

            public static void Cleared(bool cleared) => Count(cleared ? ClearedIndex : ClearedElsewhereIndex, 1);

            public static void Repeat() => Count(PassedOnIndex, 1);

            public static void Step() => Count(StepIndex, 1);

            public static void HostWrite(uint pages) => Count(HostPagesIndex, pages);

            private static void Count(int index, long amount)
            {
                if (!Log.Enabled)
                    return;
                long[] values = Slots.Current.Values;
                values[index] += amount;
                Log.TickSlot(ref values[TickIndex]);
            }

            private static void Describe(StringBuilder sb)
                => sb.Append(" cleared=").Append(Slots.Sum(ClearedIndex))
                    .Append(" clearedElsewhere=").Append(Slots.Sum(ClearedElsewhereIndex))
                    .Append(" passedOn=").Append(Slots.Sum(PassedOnIndex))
                    .Append(" steps=").Append(Slots.Sum(StepIndex))
                    .Append(" hostWrittenCodePages=").Append(Slots.Sum(HostPagesIndex));
        }

        private bool HandleFault(ulong address, bool fetch, bool write)
        {
            ulong page = address & ~PageMask;
            bool mapped = address < GuestLimit && _pages.TryLookupPage(page, out _);
            BackendMemoryAccessType type = fetch
                ? mapped ? BackendMemoryAccessType.FetchProtected : BackendMemoryAccessType.FetchUnmapped
                : write
                    ? mapped ? BackendMemoryAccessType.WriteProtected : BackendMemoryAccessType.WriteUnmapped
                    : mapped ? BackendMemoryAccessType.ReadProtected : BackendMemoryAccessType.ReadUnmapped;

            if (mapped && _protection.HasPages)
            {
                using RankedLock.Scope hold = _pages.LockMappings();
                if (_protection.TryCompleteAccess(address, type))
                    return true;
            }

            if (_hooks.InvokeFault(HookTable.FaultMemoryTypes, type, address, 1, 0, out bool ran))
                return true;

            // A guard page hook makes the page accessible and returns false. Run the access again.
            return ran && mapped && _pages.IsRangeAccessible(page, PageSize, write) && (!fetch || IsPageExecutable(page));
        }

        private bool IsPageExecutable(ulong page)
            => _pages.TryLookupPage(page, out GuestPage record) && (record.Permissions & GuestPagePermission.Execute) != 0;

        public void Dispose()
        {
            if (Interlocked.Exchange(ref _disposed, 1) != 0)
                return;

            _deadlines.Dispose();
            _gate.Dispose();
            lock (_closeLock)
            {
                foreach (GuestProcessor processor in _pool.Snapshot)
                {
                    FexProcessor fex = (FexProcessor)processor;
                    if (fex.Handle != IntPtr.Zero)
                        FexNative.brov_fex_processor_destroy(fex.Handle);
                    fex.Handle = IntPtr.Zero;
                }

                if (_context != IntPtr.Zero)
                    FexNative.brov_fex_context_destroy(_context);
                _context = IntPtr.Zero;
            }

            bool cleared;
            using (_pages.LockMappings())
            {
                cleared = GuestMemory.UnmapView(0, GuestLimit) == GuestMemory.Ok;
                _protection.Mirrors.DropOverlapping(0, GuestLimit, true);
                _pages.Clear();
                _frees.CompletePassed(true);
                foreach (KeyValuePair<IntPtr, BackingBlock> entry in _backings)
                {
                    if (cleared || (entry.Value.Owner != null && !entry.Value.HasSource))
                        new FreeSite().FreeBlock(entry.Key, entry.Value);
                }
                _backings.Clear();
                _hooks.Clear();
            }

            // Keep the claim and any mapped backing if teardown cannot revoke every view.
            if (cleared && GuestMemory.TrackViews(false))
                GuestMemory.ReleaseWindow();
            else if (cleared)
                Utils.LogError("[FEX] The guest memory window still records views, so it stays out of use.");
            else
                Utils.LogError("[FEX] The guest memory window could not be cleared, so it stays out of use.");
        }
    }
}
