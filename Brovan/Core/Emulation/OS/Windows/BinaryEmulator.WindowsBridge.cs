using System.Buffers;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Emulation.Guests;
using Brovan.Core.Helpers;
using Brovan.Analysis;
using static Brovan.Core.Helpers.BinaryHelpers;
using static Brovan.Core.Emulation.OS.Windows.WinSysHelper;
using SectionCharacteristics = System.Reflection.PortableExecutable.SectionCharacteristics;

namespace Brovan.Core.Emulation
{
    public partial class BinaryEmulator
    {
        internal object Win32kStateCache;

        public static readonly string ApiSetMapPath = Path.Combine(AppContext.BaseDirectory, "apisetmap.bin");

        private static readonly Lazy<byte[]> LazyApiSetMapBlob = new(() =>
        {
            try
            {
                return File.Exists(ApiSetMapPath) ? File.ReadAllBytes(ApiSetMapPath) : Array.Empty<byte>();
            }
            catch
            {
                return Array.Empty<byte>();
            }
        }, isThreadSafe: true);

        /// <summary>
        /// Resolves the path an emulated Windows image is reachable through from inside the guest.
        /// </summary>
        /// <param name="Binary">Binary being emulated.</param>
        /// <param name="Guest">Guest environment the binary runs under, when it is already known.</param>
        /// <returns>The guest path of the image, which equals the host path on a Windows host.</returns>
        private static string ResolveGuestImagePath(BinaryFile Binary, IGuestEnvironment Guest = null)
        {
            if (string.IsNullOrEmpty(Binary?.Location))
                return Binary?.Location;

            if (Binary.FileFormat != BinaryFormat.PE && Guest is not Guests.WindowsGuest)
                return Binary.Location;

            ProcessInheritance.ApplyMounts();
            return GeneralHelper.IO.MountWindowsProgramDirectory(Binary.Location, WinSysHelper.CurrentUserProfile);
        }

        internal WindowsGuest WindowsGuest => Guest as WindowsGuest;
        internal WinSysHelper WinHelper => WindowsGuest?.WinHelper;

        LogFlags IGuestMemory.GuestLogFlags => Settings.Flags;

        FrameStats IGuestMemory.Frames => Frames;

        bool IGuestMemory.ReadMemory(ulong Address, Span<byte> Destination) => ReadMemory(Address, Destination);

        IntPtr IGuestMemory.EnsureHostWindowHandle(ulong GuestHwnd, out object Hold) => WinHelper.EnsureHostWindowHandle(GuestHwnd, out Hold);

        void IGuestMemory.BeginHostPresentation(object Hold) => WinHelper.BeginHostPresentation(Hold);

        void IGuestMemory.ReleaseHostWindowHold(object Hold) => WinHelper.ReleaseHostWindowHold(Hold);

        OS.SharedHelpers.DpiAwareness IGuestMemory.GetHostWindowAwareness(object Hold)
            => Hold is OS.SharedHelpers.PresenterHold Held ? Held.Host.DpiAwareness : Win32kDpi.GetHostAwareness(Win32kDpi.GetProcessContext(this));

        IntPtr IGuestMemory.HostXcbConnection() => WinHelper.HostXcbConnection();

        bool IGuestMemory.ViewsAdoptedFiles => _emulator.ViewsAdoptedFiles;

        IntPtr IGuestMemory.AdoptViewableStorage(IntPtr HostPointer, ulong Size, IDisposable Owner, Microsoft.Win32.SafeHandles.SafeFileHandle File)
            => _emulator.AdoptViewableStorage(HostPointer, Size, Owner, File);

        void IGuestMemory.ReleaseSharedStorage(IntPtr Storage) => _emulator.ReleaseSharedStorage(Storage);

        bool IGuestMemory.TryShareGpuObject(GpuShareKind Kind, SafeHandle Host, object Source, bool NtSharing, out uint GlobalHandle, out object Hold)
        {
            GlobalHandle = 0;
            Hold = null;
            DxgkProcess Process = WinHelper.DxgkProcess;
            if (!DxgkHostShare.TryCreate(Process, Host, Source, out DxgkHostShare Share))
                return false;

            DxgkNtObject Shared;
            if (Kind == GpuShareKind.Semaphore)
            {
                if (!DxgkSharedSyncObject.TryCreateGpuShare(this, Process, Share, NtSharing, out DxgkSharedSyncObject Sync))
                    return false;

                Shared = Sync;
            }
            else
            {
                if (!DxgkSharedResource.TryCreateGpuShare(this, Process, Share, out DxgkSharedResource Resource))
                    return false;

                Resource.NtSecuritySharing = NtSharing;
                Shared = Resource;
            }

            GlobalHandle = ((IDxgkNamed)Shared).GlobalName.GlobalHandle;
            Hold = Shared;
            return true;
        }

        ulong IGuestMemory.OpenGpuShareHandle(object Hold, uint Access) => ((DxgkNtObject)Hold).OpenHandle(this,
            Hold is DxgkSharedSyncObject ? DxgkSharedSyncObject.MapAccess(Access) : DxgkSharedResource.MapAccess(Access));

        object? IGuestMemory.ReferenceGpuShare(GpuShareKind Kind, ulong GuestValue, bool NtHandle, out SafeHandle? Host, out object? Source, out uint GlobalHandle)
        {
            DxgkNtObject Shared;
            DxgkHostShare Share;
            if (Kind == GpuShareKind.Semaphore)
            {
                DxgkSharedSyncObject Sync = null;
                if (NtHandle)
                    WinHelper.ReferenceObjectByHandle(GuestValue, AccessMask.None, out Sync);
                else if (GuestValue <= uint.MaxValue)
                    DxgkGlobalShare.TryFind(WinHelper.DxgkProcess, (uint)GuestValue, out Sync);
                Shared = Sync;
                Share = Sync?.HostShare;
            }
            else
            {
                DxgkSharedResource Resource = null;
                if (NtHandle)
                    DxgkSharedAllocation.ReferenceResource(this, GuestValue, AccessMask.None, out Resource, out _);
                else if (GuestValue <= uint.MaxValue)
                    DxgkGlobalShare.TryFind(WinHelper.DxgkProcess, (uint)GuestValue, out Resource);
                Shared = Resource;
                Share = Resource?.GpuShare;
            }

            Host = null;
            Source = null;
            GlobalHandle = 0;
            if (Share == null || Shared.IsReleased)
                return null;

            Shared.Reference();
            Host = Share.Host;
            Source = Share.Source;
            GlobalHandle = ((IDxgkNamed)Shared).GlobalName?.GlobalHandle ?? 0;
            return Shared;
        }

        void IGuestMemory.ReleaseGpuShare(object Hold) => ((DxgkNtObject)Hold).Unreference(this);

        internal ulong TEB => WindowsGuest?.GetCurrentTeb(this) ?? 0;

        /// <summary>
        /// The TEB seen with x64 offsets. Same as <see cref="TEB"/> for a 64-bit guest, the extra WOW64 one for a 32-bit guest.
        /// </summary>
        internal ulong NativeTEB => WindowsGuest?.GetCurrentNativeTeb(this) ?? 0;
        
        internal ulong PEB => WindowsGuest?.PEB ?? 0;

        /// <summary>
        /// The PEB seen with x64 offsets. Same as <see cref="PEB"/> for a 64-bit guest, the extra WOW64 one for a 32-bit guest.
        /// </summary>
        internal ulong NativePEB
        {
            get
            {
                ulong Native = WindowsGuest?.NativePEB ?? 0;
                return Native != 0 ? Native : PEB;
            }
        }
        internal ulong ProcessParams => WindowsGuest?.ProcessParams ?? 0;
        internal ulong ApiSetMap => WindowsGuest?.ApiSetMap ?? 0;

        public ulong KUSER_SHARED_DATA = 0x7FFE0000;

        internal bool SuppressSyscallStatusWrite { get => Worker.SuppressStatusWrite; set => Worker.SuppressStatusWrite = value; }

        public ulong ProcessCookie = 0;

        public ulong StackSize = 0;

        private static IcedX86Disassembler Disassembler = new IcedX86Disassembler(X86DisassembleMode.Bit64, X86DisassemblerFormat.FastFormat);
        private static CodeHookCallback InstructionHook;

        private WinModule _lastAddressModule = null;
        private ulong _lastAddressModuleStart = 0;
        private ulong _lastAddressModuleEnd = 0;
        private ulong _lastSectionLookupAddress;
        private PortableBinarySection _lastSectionLookupResult;
        private WinModule _lastSectionLookupModule;
        private readonly byte[] _instructionDisasmBuffer = new byte[16];
        private readonly List<EmulatedThread> WindowsWakeCandidates = new();

        public string LastFunc = string.Empty;

        /// <summary>
        /// An indicator to start disassembling instructions. mostly used when debugging something.
        /// </summary>
        public bool StopTheReturn = false;

        internal NTSTATUS WinUnimplemented
        {
            get
            {
                if (Settings.FakeUnimplementedSyscalls)
                    return NTSTATUS.STATUS_SUCCESS;
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }
        }

        public uint GetLastWinError() => WindowsGuest?.GetLastWinError(this) ?? 0;

        public void SetLastWinError(uint LastError)
        {
            WindowsGuest?.SetLastWinError(this, LastError);
        }

        internal void SetLastWinError(EmulatedThread Thread, uint LastError) => WindowsGuest?.SetLastWinError(this, Thread, LastError);

        /// <summary>
        /// Sets a raw syscall return value.
        /// </summary>
        /// <param name="returnValue">Return value to be set.</param>
        public void SetRawSyscallReturn(ulong returnValue)
        {
            if (_binary.Architecture == BinaryArchitecture.x64)
                WriteRegister(Registers.UC_X86_REG_RAX, returnValue);
            else
                WriteRegister32(Registers.UC_X86_REG_EAX, (uint)returnValue);

            SuppressSyscallStatusWrite = true;
        }

        /// <summary>
        /// Sets a boolean syscall return value.
        /// </summary>
        /// <param name="success">Return value to be set.</param>
        public void SetBooleanSyscallReturn(bool success)
        {
            SetRawSyscallReturn(success ? 1UL : 0UL);
        }

        public void SetLastStatusValue(NTSTATUS Status)
        {
            WindowsGuest?.SetLastStatusValue(this, Status);
        }

        public void SetLastWinErrorRegister(NTSTATUS Status)
        {
            WindowsGuest?.SetLastWinErrorRegister(this, Status);
        }

        // A console input object has no wait object. It is signalled while its buffer holds a record.
        private bool IsSignaledWithoutWaitObject(IHandleObject Object) =>
            Object is WinFile File && File.ConsoleKind == ConsoleObjectKind.Input && WinHelper.ConsoleState.HasInput(this);

        private bool IsWaitEntrySignaled(in WaitEntry Entry, EmulatedThread Thread) =>
            Entry.Waitable != null ? Entry.Waitable.IsSignaledFor(this, Thread) : Entry.Object != null && IsSignaledWithoutWaitObject(Entry.Object);

        private bool TryAcquireWaitEntry(in WaitEntry Entry, EmulatedThread Thread, out NTSTATUS Status)
        {
            if (Entry.Waitable != null)
                return Entry.Waitable.TryAcquireFor(this, Thread, out Status);

            Status = NTSTATUS.STATUS_SUCCESS;
            return Entry.Object != null && IsSignaledWithoutWaitObject(Entry.Object);
        }

        internal WaitEntry ResolveWaitEntry(IHandleObject Object) => new WaitEntry { Object = Object, Waitable = WinHelper.HandleManager.WaitObjectOf(Object) };

        internal bool AreWaitObjectsSignaled(EmulatedThread Thread, WindowsThreadState State)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            for (int i = 0; i < State.WaitObjectCount; i++)
            {
                // The set is taken as a whole, so ring 0 must not take one of them after this look.
                State.WaitObjects[i].Waitable?.BringToHost();
                if (!IsWaitEntrySignaled(State.WaitObjects[i], Thread))
                    return false;
            }

            return true;
        }

        // NT: an abandoned mutant in a satisfied WaitAll set makes the whole wait STATUS_ABANDONED_WAIT_0, with no index.
        internal NTSTATUS TakeAllWaitObjects(EmulatedThread Thread, WindowsThreadState State)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            bool Abandoned = false;
            for (int i = 0; i < State.WaitObjectCount; i++)
            {
                if (IsTakenEarlier(State, i))
                    continue;

                TryAcquireWaitEntry(State.WaitObjects[i], Thread, out NTSTATUS Status);
                Abandoned |= Status == NTSTATUS.STATUS_ABANDONED_WAIT_0;
            }

            return Abandoned ? NTSTATUS.STATUS_ABANDONED_WAIT_0 : NTSTATUS.STATUS_SUCCESS;
        }

        // A message wait may name one object twice.
        private static bool IsTakenEarlier(WindowsThreadState State, int Index)
        {
            WaitableHandleObject Waitable = State.WaitObjects[Index].Waitable;
            if (Waitable == null)
                return false;

            for (int i = 0; i < Index; i++)
            {
                if (ReferenceEquals(State.WaitObjects[i].Waitable, Waitable))
                    return true;
            }

            return false;
        }

        internal bool TryTakeAnyWaitObject(EmulatedThread Thread, WindowsThreadState State, out int Index, out NTSTATUS Status, bool Mixed = false)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            for (int i = 0; i < State.WaitObjectCount; i++)
            {
                if (Mixed && State.WaitObjects[i].Waitable is RemoteProcessEndObject { EndLatched: false })
                    continue;

                if (!TryAcquireWaitEntry(State.WaitObjects[i], Thread, out NTSTATUS Acquired))
                    continue;

                Index = i;
                Status = Acquired == NTSTATUS.STATUS_ABANDONED_WAIT_0
                    ? (NTSTATUS)((uint)NTSTATUS.STATUS_ABANDONED_WAIT_0 + (uint)i)
                    : (NTSTATUS)(uint)i;
                return true;
            }

            Index = -1;
            Status = NTSTATUS.STATUS_SUCCESS;
            return false;
        }

        internal bool TryTakeWaitObjects(EmulatedThread Thread, WindowsThreadState State, bool WaitAll, out int Index, out NTSTATUS Status)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            if (!WaitAll || State.WaitObjectCount == 1)
                return TryTakeAnyWaitObject(Thread, State, out Index, out Status);

            Index = 0;
            Status = NTSTATUS.STATUS_SUCCESS;
            if (!AreWaitObjectsSignaled(Thread, State))
                return false;

            Status = TakeAllWaitObjects(Thread, State);
            return true;
        }

        internal void AddWaitObject(WindowsThreadState State, IHandleObject Object)
        {
            WaitEntry Entry = Object != null ? ResolveWaitEntry(Object) : default;
            State.AddWaitObject(Entry.Object, Entry.Waitable);
        }

        // NT: ObWaitForMultipleObjects references the handles in order, and then refuses a WaitAll set that names one
        // object twice. A completion port cannot be in a WaitAll set.
        internal NTSTATUS ResolveWaitHandles(WindowsThreadState State, ReadOnlySpan<byte> Handles, uint HandleSize, bool WaitAll)
        {
            State.ClearWaitObjects();
            for (int i = 0; i < Handles.Length; i += (int)HandleSize)
            {
                ulong Handle = HandleSize == 8
                    ? BinaryPrimitives.ReadUInt64LittleEndian(Handles.Slice(i, 8))
                    : BinaryPrimitives.ReadUInt32LittleEndian(Handles.Slice(i, 4));
                IHandleObject Object = WinHelper.HandleManager.GetObjectByHandle(Handle);
                if (Object == null || (WaitAll && Object is WinIoCompletion))
                {
                    State.ClearWaitObjects();
                    return NTSTATUS.STATUS_INVALID_HANDLE;
                }

                AddWaitObject(State, Object);
            }

            if (WaitAll && NamesObjectTwice(State))
            {
                State.ClearWaitObjects();
                return NTSTATUS.STATUS_INVALID_PARAMETER_MIX;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // A set ResolveDomain resolved runs in the scheduler domain unless one of its objects needs KernelLock.
        internal WinSyscallDomain KeepResolvedWait(WindowsThreadState State)
        {
            WinHelper.SetResolvedWait();
            return State.HasObjectCheckedUnderKernelLock() ? WinSyscallDomain.KernelLock : WinSyscallDomain.Scheduler;
        }

        private static bool NamesObjectTwice(WindowsThreadState State)
        {
            for (int i = 1; i < State.WaitObjectCount; i++)
            {
                for (int j = 0; j < i; j++)
                {
                    if (ReferenceEquals(State.WaitObjects[i].Object, State.WaitObjects[j].Object))
                        return true;
                }
            }

            return false;
        }

        internal NTSTATUS WaitForObjects(EmulatedThread Thread, WindowsThreadState State, bool WaitAll, bool Alertable, long? Timeout, uint? WakeMask = null)
        {
            int Shared = SharedObjectClient.CountShared(State);
            if (Shared != 0 && !KernelLockCovered)
                return RunWaitAgain(State);

            if (SharedObjectClient.GoesToHome(State, WaitAll, Shared))
                return SharedObjectClient.Wait(this, Thread, State, WaitAll, Alertable, Timeout, WakeMask: WakeMask);

            if (WinHelper.TryEndWaitWithUserApc(Thread, Alertable))
            {
                State.ClearWaitObjects();
                return NTSTATUS.STATUS_USER_APC;
            }

            if (Shared != 0 && WaitAll)
                return RefuseMixedSharedWait(State);

            if (!State.TryMarkWaitObjectsUsedLocally(Shared))
                return RunWaitAgain(State);

            // A ready local object wins even over an earlier shared object to avoid a round trip.
            bool Taken = Shared != 0
                ? TryTakeAnyWaitObject(Thread, State, out _, out NTSTATUS WaitStatus, Mixed: true)
                : TryTakeWaitObjects(Thread, State, WaitAll, out _, out WaitStatus);
            if (Taken)
            {
                State.ClearWaitObjects();
                return WaitStatus;
            }

            if (Shared != 0)
                return SharedObjectClient.Wait(this, Thread, State, WaitAll, Alertable, Timeout, State.WaitObjectCount - Shared, WakeMask);

            long Deadline = WinHelper.Deadline100ns(Timeout);
            if (IsDeadlineExpired(Deadline, ElapsedPerformanceCounts))
            {
                State.ClearWaitObjects();
                return NTSTATUS.STATUS_TIMEOUT;
            }

            return WinHelper.ParkUntil100ns(Thread, Deadline, Alertable, WindowsWaitKind.Objects, WaitAll);
        }

        // Runs under SchedulerLock. A wait that has its objects and did not mark them yet starts again.
        internal bool IsNamedByWait(WaitableHandleObject Object)
        {
            foreach (EmulatedThread Thread in LiveThreads)
            {
                if (WinEmulatedThread.TryGetState(Thread)?.NamesWaitObject(Object) == true)
                    return true;
            }

            return false;
        }

        // An event or a semaphore became shared, or a mutex moved to the home, after the call resolved its objects. The call starts again
        // and resolves to KernelLock.
        private NTSTATUS RunWaitAgain(WindowsThreadState State)
        {
            State.ClearWaitObjects();
            return WinHelper.TryRetrySyscallAfterSlice(0) ? NTSTATUS.STATUS_PENDING : NTSTATUS.STATUS_UNSUCCESSFUL;
        }

        // A shared object waits at its home, which decides only its own records and the ends of remote processes.
        private NTSTATUS RefuseMixedSharedWait(WindowsThreadState State)
        {
            State.ClearWaitObjects();
            if ((Settings.Flags & LogFlags.Issues) != 0)
                TriggerEventMessage("[-] A wait mixes shared objects with objects that their home cannot decide, which is not supported.", LogFlags.Issues);
            return NTSTATUS.STATUS_NOT_SUPPORTED;
        }

        internal NTSTATUS ContinueObjectWait(EmulatedThread Thread, WindowsThreadState State)
        {
            if (TryTakeWaitObjects(Thread, State, Thread.WaitAll, out _, out NTSTATUS WaitStatus))
            {
                WinHelper.ClearWaitState(Thread);
                return WaitStatus;
            }

            if (IsDeadlineExpired(Thread.WaitDeadline100ns, ElapsedPerformanceCounts))
            {
                WinHelper.ClearWaitState(Thread);
                return NTSTATUS.STATUS_TIMEOUT;
            }

            return WinHelper.ContinueParked(Thread);
        }

        internal bool HasWaiters(WaitableHandleObject Object)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            for (int i = 0; i < WakeScanList.Count; i++)
            {
                if (IsWaitingOn(WakeScanList[i], Object))
                    return true;
            }

            for (int i = 0; i < Object.FiledWaiterCount; i++)
            {
                if (IsWaitingOn(Object.FiledWaiters[i].Thread, Object))
                    return true;
            }

            return false;
        }

        internal void ListWaiters(WaitableHandleObject Object, List<EmulatedThread> Waiters)
        {
            SchedulerLock.AssertHeld(nameof(ListWaiters));
            foreach (EmulatedThread Thread in WakeScanList)
            {
                if (!IsWaitFiled(Thread) && IsWaitingOn(Thread, Object))
                    Waiters.Add(Thread);
            }

            for (int i = 0; i < Object.FiledWaiterCount; i++)
            {
                if (IsWaitingOn(Object.FiledWaiters[i].Thread, Object))
                    Waiters.Add(Object.FiledWaiters[i].Thread);
            }

            SortByArrivalDistinct(Waiters);
        }

        internal bool IsPlainObjectWait(EmulatedThread Thread) =>
            WinEmulatedThread.TryGetState(Thread) is { WaitCallNumber: not 0, WaitKind: WindowsWaitKind.Objects, WaitObjectCount: 1, WaitCompleted: false }
            && Thread.HostWorker == -1 && !Thread.WaitClaimed && Thread.WaitDeadline == -1;

        private static bool IsWaitingOn(EmulatedThread Thread, WaitableHandleObject Object) =>
            Thread.State == EmulatedThreadState.Waiting && Thread.WaitActive && WinEmulatedThread.TryGetState(Thread) is WindowsThreadState State
            && WaitsOn(State, Object);

        // A suspended thread still waits, and a claimed wait is over although its thread did not run yet.
        internal static bool HasOpenWait(EmulatedThread Thread, WaitableHandleObject Object) =>
            Thread.State is EmulatedThreadState.Waiting or EmulatedThreadState.Suspended && Thread.WaitActive && !Thread.WaitClaimed
            && WinEmulatedThread.TryGetState(Thread) is WindowsThreadState State && WaitsOn(State, Object);

        private static bool WaitsOn(WindowsThreadState State, WaitableHandleObject Object)
        {
            foreach (ref readonly WaitEntry Entry in State.ParkedObjects)
            {
                if (ReferenceEquals(Entry.Waitable, Object))
                    return true;
            }

            return false;
        }

        internal bool RefreshTimerState(WinTimer Timer)
        {
            if (Timer == null)
                return false;

            using RankedLock.Scope StateScope = Timer.EnterStateScope();
            if (!Timer.Active)
                return false;

            long Now = ElapsedPerformanceCounts;
            if (Now < Timer.Due100ns)
                return false;

            bool WasSignaled = Timer.Signaled;
            Timer.Signaled = true;
            QueueTimerApc(Timer);

            if (Timer.Period100ns > 0)
            {
                long Period = Timer.Period100ns;
                long Missed = (Now - Timer.Due100ns) % Period;
                Timer.Due100ns = AddInterval(Now, Period - Missed);
            }
            else
            {
                Timer.Active = false;
            }

            return !WasSignaled;
        }

        internal bool RefreshTimer(WinTimer Timer) => RefreshTimerState(Timer);

        // NT queues the APC with the system time of the expiry, and not again while it is still queued.
        internal void QueueTimerApc(WinTimer Timer)
        {
            if (Timer.ApcThread == null || (Timer.QueuedApc != null && WinEmulatedThread.GetState(Timer.ApcThread).PendingUserApcs.Contains(Timer.QueuedApc)))
                return;

            ulong SystemTime = unchecked((ulong)GetEmulatedSystemTimeFileTimeUtc());
            Timer.QueuedApc = new WinPendingUserApc
            {
                ApcRoutine = Timer.ApcRoutine,
                ApcArgument1 = Timer.ApcContext,
                ApcArgument2 = (uint)SystemTime,
                ApcArgument3 = SystemTime >> 32
            };
            NtQueueApcThread.Queue(this, Timer.ApcThread, Timer.QueuedApc);
        }

        // NT drops a one-shot timer's APC once it has run, which here is when the timer is idle and the APC is not queued.
        private long RefreshListedTimers(ref bool WokeThread)
        {
            List<WinTimer> Timers = WinHelper.ArmedTimers;
            long NextDue = long.MaxValue;
            for (int i = Timers.Count - 1; i >= 0; i--)
            {
                WinTimer Timer = Timers[i];
                if (RefreshTimerState(Timer))
                    WokeThread |= WakeWaitersForObject(Timer);

                // NT: a timer has no close procedure. It ends at its last reference, and a wait, a wait packet and an APC
                // each hold one. A named timer can be opened again after its last handle closed.
                if (Timer.HandlesClosed && Timer.Active && Timer.ApcThread == null && Timer.TargetedBy is not { Count: > 0 } && !HasWaiters(Timer))
                {
                    Timer.HandlesClosed = !WinHelper.HandleManager.HasHandleToObject(Timer);
                    if (Timer.HandlesClosed)
                    {
                        using RankedLock.Scope StateScope = Timer.EnterStateScope();
                        Timer.Active = false;
                    }
                }

                if (Timer.Active)
                {
                    NextDue = Math.Min(NextDue, Timer.Due100ns);
                    continue;
                }

                using (SchedulerLock.EnterScope())
                {
                    if (Timer.ApcThread != null && (Timer.QueuedApc == null || !WinEmulatedThread.GetState(Timer.ApcThread).PendingUserApcs.Contains(Timer.QueuedApc)))
                        NtTimerHelpers.ClearTimerApc(this, Timer);
                }

                if (Timer.ApcThread == null)
                {
                    Timer.Listed = false;
                    Timers[i] = Timers[^1];
                    Timers.RemoveAt(Timers.Count - 1);
                }
            }

            return NextDue;
        }

        private long EarliestWindowsTimerDue = -1;
        private long TimerDueInvalidations;

        // The walk publishes its due only when no timer changed during it, so an invalidation is never lost.
        internal void InvalidateWindowsTimerDue()
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            TimerDueInvalidations++;
            Volatile.Write(ref EarliestWindowsTimerDue, -1);
        }

        internal bool IsWindowsTimerDue => WindowsTimerDelayMs == HostWorkDelay.Due;

        internal int WindowsTimerDelayMs => Volatile.Read(ref EarliestWindowsTimerDue) is long Due and not long.MaxValue
            ? DelayMilliseconds(Due - ElapsedPerformanceCounts)
            : HostWorkDelay.Quiet;

        internal bool RefreshWindowsTimersAndWakeWaiters()
        {
            AssertKernelLockHeld(nameof(RefreshWindowsTimersAndWakeWaiters));
            bool WokeThread = false;

            if (WinHelper == null)
                return false;

            WinHelper.AfdConnects.CompleteFinished(this);

            if (WinHelper.DxgkProcess.NeedsService)
                WinHelper.DxgkProcess.Service(this);

            if (WinHelper.Composition.NeedsService)
                WinHelper.Composition.Service(this);

            if (!IsWindowsTimerDue)
                return WokeThread;

            long Invalidations = Volatile.Read(ref TimerDueInvalidations);
            long NextDue = RefreshListedTimers(ref WokeThread);
            using (SchedulerLock.EnterScope())
            {
                if (TimerDueInvalidations == Invalidations)
                {
                    if (NextDue != EarliestWindowsTimerDue && IdleWorkers != 0 && NextDue - ElapsedPerformanceCounts < TimeSpan.TicksPerMillisecond)
                        WakeSignal.KickSweep();
                    Volatile.Write(ref EarliestWindowsTimerDue, NextDue);
                }
            }

            return WokeThread;
        }

        internal bool TryGetNextWindowsTimerSleepMs(out int SleepMs, int MaxSleepMs = 10)
        {
            AssertKernelLockHeld(nameof(TryGetNextWindowsTimerSleepMs));
            SleepMs = 0;

            if (WinHelper == null)
                return false;

            long Now = ElapsedPerformanceCounts;
            long BestDelta = long.MaxValue;
            bool HasCompletionPacketWaiter = false;

            for (int i = 0; i < WakeScanList.Count; i++)
            {
                EmulatedThread Thread = WakeScanList[i];
                if (Thread.State != EmulatedThreadState.Waiting || !Thread.WaitActive)
                    continue;

                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State != null && State.WaitKind.TakesCompletions())
                {
                    HasCompletionPacketWaiter = true;
                    break;
                }
            }

            List<WinTimer> Timers = WinHelper.ArmedTimers;
            for (int i = 0; i < Timers.Count; i++)
            {
                WinTimer Timer = Timers[i];
                bool HasHandleWaiter = HasWaiters(Timer);
                bool HasWorkerFactoryTimerWaiter = HasCompletionPacketWaiter && HasWaitingPacket(Timer);
                bool BecameSignaled = RefreshTimerState(Timer);

                if ((BecameSignaled || Timer.Signaled) && HasWorkerFactoryTimerWaiter && WakeWaitersForObject(Timer))
                    return true;

                // The scan before this checked the waiters of a timer that was signaled already.
                if (BecameSignaled && HasHandleWaiter)
                    return true;

                if (!Timer.Active)
                    continue;

                long Delta = Timer.Due100ns - Now;
                if (Timer.ApcThread != null)
                    BestDelta = Math.Min(BestDelta, Math.Max(Delta, 1));
                else if ((HasHandleWaiter || HasWorkerFactoryTimerWaiter) && !Timer.Signaled && Delta > 0 && Delta < BestDelta)
                    BestDelta = Delta;
            }

            if (BestDelta == long.MaxValue)
                return false;

            SleepMs = Math.Clamp(DelayMilliseconds(BestDelta), 1, MaxSleepMs);

            return true;
        }

        internal bool WakeWaitersForObject(WaitableHandleObject Target)
        {
            bool WokeThread = false;

            if (WinHelper == null)
                return false;

            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            List<WinWaitCompletionPacket> Packets = Target.TargetedBy;
            for (int i = 0; Packets != null && i < Packets.Count; i++)
                MaterializeSignaledWaitPackets(Packets[i].Completion);

            // Port waiters are never filed.
            List<EmulatedThread> Candidates = WindowsWakeCandidates;
            Candidates.Clear();
            for (int i = 0; i < WakeScanList.Count; i++)
            {
                EmulatedThread Thread = WakeScanList[i];
                if (Thread.State != EmulatedThreadState.Waiting || !Thread.WaitActive)
                    continue;

                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State == null || State.WaitFiled)
                    continue;

                bool CanEnd = State.WaitKind.TakesCompletions()
                    ? CompletionTakenBy(Thread) is WinIoCompletion Port && (Port == Target || Port.PendingCount != 0)
                    : WaitsOn(State, Target);
                if (CanEnd)
                    Candidates.Add(Thread);
            }

            for (int i = 0; i < Target.FiledWaiterCount; i++)
            {
                EmulatedThread Thread = Target.FiledWaiters[i].Thread;
                if (IsWaitingOn(Thread, Target))
                    Candidates.Add(Thread);
            }

            if (Candidates.Count > 1)
                SortByArrivalDistinct(Candidates);

            for (int i = 0; i < Candidates.Count; i++)
            {
                EmulatedThread Thread = Candidates[i];
                if (Thread.State != EmulatedThreadState.Waiting || !Thread.WaitActive)
                    continue;

                if (!KernelLockCovered && WinEmulatedThread.TryGetState(Thread)?.IoRequest is SharedWait { Watched: not null } Wait)
                {
                    ReserveWatchedObject(Thread, Wait);
                    continue;
                }

                if (!TryWakeWaiter(Thread))
                    continue;
                WokeThread = true;
                if (MlfqLevels > 0)
                    EnqueueMlfqThread(Thread, MlfqReadyQueues, MlfqQueuedThreads, MlfqLevels, MlfqSchedulerTick, WokeThread: true);
            }

            Candidates.Clear();

            return WokeThread;
        }

        internal void MaterializeSignaledWaitPackets(WinIoCompletion Completion)
        {
            if (Completion == null)
                return;

            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            // Every waiter of the port asks, and a target cannot change without a bump, apart from a polled one.
            long Epoch = WakeSignal.Current;
            if (Completion.PacketsCheckedEpoch == Epoch)
                return;

            bool AllStamped = true;
            List<WinWaitCompletionPacket> Packets = Completion.WaitPackets;
            for (int i = 0; i < Packets.Count; i++)
            {
                WinWaitCompletionPacket Packet = Packets[i];
                if (Packet.QueuedCompletion)
                    continue;

                AllStamped &= Packet.Target.Waitable is { WakeSignal: not null, IsPolled: false };
                // A target with no wait object needs KernelLock.
                if (Packet.Target.Waitable == null && !KernelLockCovered)
                    continue;

                // Reading the session can block under KernelLock.
                if (Packet.Target.Waitable is RemoteProcessEndObject { EndLatched: false } && KernelLockCovered)
                    continue;

                if (!TryAcquireWaitEntry(Packet.Target, null, out _))
                    continue;

                QueueWaitPacket(Packet);
            }

            if (AllStamped)
                Completion.PacketsCheckedEpoch = Epoch;
        }

        private static void QueueWaitPacket(WinWaitCompletionPacket Packet)
        {
            WinIoCompletionEntry Entry = new WinIoCompletionEntry
            {
                KeyContext = Packet.KeyContext,
                ApcContext = Packet.ApcContext,
                IoStatus = Packet.IoStatus,
                IoStatusInformation = Packet.IoStatusInformation,
                Packet = Packet
            };
            Packet.Completion.Post(Entry);
            Packet.QueuedEntry = Entry;
        }

        // A registration whose home was lost completes with STATUS_INVALID_HANDLE, as a wait on a lost home does.
        internal void QueueGrantedWaitPacket(WinWaitCompletionPacket Packet, ulong Sequence, bool Lost = false)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            if (Packet.SharedSequence != Sequence || Packet.QueuedCompletion)
                return;

            if (Lost)
            {
                Packet.IoStatus = NTSTATUS.STATUS_INVALID_HANDLE;
                Packet.IoStatusInformation = 0;
            }

            QueueWaitPacket(Packet);
        }

        private bool TryReserveIoCompletionEntries(WindowsThreadState State)
        {
            State.IoCompletionReservedEntries.Clear();

            WinIoCompletion Completion = State.IoCompletion;
            if (Completion == null)
                return false;

            MaterializeSignaledWaitPackets(Completion);
            TakeIoCompletionEntries(Completion, State.IoCompletionMaxEntries, State.IoCompletionReservedEntries);
            return State.IoCompletionReservedEntries.Count > 0;
        }

        internal void TakeIoCompletionEntries(WinIoCompletion Completion, uint MaxEntries, List<WinIoCompletionEntry> Taken)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            int First = Taken.Count;
            while ((uint)Taken.Count < MaxEntries && Completion.PendingCount > 0)
            {
                WinIoCompletionEntry Entry = Completion.Take();
                Entry.Packet?.Disassociate();
                Taken.Add(Entry);
            }

            // NT requeues the worker factory release packet after the whole batch.
            for (int i = First; i < Taken.Count; i++)
                WorkerFactoryHelper.OnIoCompletionEntryDequeued(Taken[i]);
        }

        internal WinIoCompletionEntry TakeIoCompletionEntry(WinIoCompletion Completion)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            WinIoCompletionEntry Entry = Completion.Take();
            Entry.Packet?.Disassociate();
            WorkerFactoryHelper.OnIoCompletionEntryDequeued(Entry);
            return Entry;
        }

        internal void RemoveIoCompletionEntry(WinIoCompletion Completion, WinIoCompletionEntry Entry)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            if (!Completion.Remove(Entry))
                return;

            Entry.Packet?.Disassociate();
            WorkerFactoryHelper.OnIoCompletionEntryDequeued(Entry);
        }

        private bool ReserveWorkerFactoryEntries(WinWorkerFactory Factory, uint MaxPackets, List<WinIoCompletionEntry> Reserved)
        {
            if (Reserved == null)
                return false;

            Reserved.Clear();
            MaterializeSignaledWaitPackets(Factory.Completion);
            TakeIoCompletionEntries(Factory.Completion, MaxPackets == 0 ? 1u : MaxPackets, Reserved);
            return Reserved.Count > 0;
        }

        internal bool TrySatisfyThreadWait(EmulatedThread Thread) => TrySatisfyThreadWait(Thread, ElapsedPerformanceCounts);

        // A wait that can be filed stays unsatisfiable until an object signals, an alert comes or the deadline passes.
        internal bool CanSkipWaitCheck(EmulatedThread Thread, long Now)
        {
            AssertWaitLockHeld(Thread, nameof(CanSkipWaitCheck));
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null || !State.WaitCheckedFileable || State.WaitCheckedGeneration != Thread.WaitGeneration)
                return false;

            return !IsDeadlineExpired(Thread.WaitDeadline100ns, Now) && !WaitObjectSignalledSince(State, State.WaitCheckedEpoch) && !IsAlerted(State);
        }

        private static bool IsAlerted(WindowsThreadState State) => State.WaitKind == WindowsWaitKind.Alert && State.AlertByThreadIdPending;

        private static bool WaitObjectSignalledSince(WindowsThreadState State, long Epoch)
        {
            for (int i = 0; i < State.WaitObjectCount; i++)
            {
                if (Volatile.Read(ref State.WaitObjects[i].Waitable.LastSignalEpoch) > Epoch)
                    return true;
            }

            return false;
        }

        private static bool FiledObjectSignalledSince(WindowsThreadState State, long Epoch)
        {
            for (int i = 0; i < State.FiledCount; i++)
            {
                if (Volatile.Read(ref State.FiledObjects[i].LastSignalEpoch) > Epoch)
                    return true;
            }

            return false;
        }

        internal void NoteWaitCheckFailed(EmulatedThread Thread, long ScanEpoch)
        {
            AssertWaitLockHeld(Thread, nameof(NoteWaitCheckFailed));
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null)
                return;

            if (State.WaitCheckedGeneration == Thread.WaitGeneration)
            {
                State.WaitCheckedEpoch = ScanEpoch;
                return;
            }

            State.WaitCheckedGeneration = Thread.WaitGeneration;
            State.WaitCheckedFileable = false;
            State.WaitCheckedEpoch = ScanEpoch;

            if (!State.WaitKind.CanBeFiled())
                return;

            // A signal reaches a filed waiter only through an object that entered the handle table.
            for (int i = 0; i < State.WaitObjectCount; i++)
            {
                WaitableHandleObject Waitable = State.WaitObjects[i].Waitable;
                if (Waitable?.WakeSignal == null || Waitable.IsPolled)
                    return;
            }

            State.WaitCheckedFileable = true;
        }

        private struct FiledDeadline
        {
            public long Deadline;
            public long ParkWord;
            public EmulatedThread Thread;
        }

        private FiledDeadline[] FiledDeadlineHeap = Array.Empty<FiledDeadline>();
        private int FiledDeadlineCount;

        private long LastFiledWaitSweepTick;
        private const long FiledWaitSweepIntervalMs = 50;

        private static string WaitKindOf(EmulatedThread Thread) => WinEmulatedThread.TryGetState(Thread) is { } State
            ? State.IoRequest?.WaitLabel ?? State.WaitKind.ToString()
            : "by handle";

        internal static bool IsWaitFiled(EmulatedThread Thread) => WinEmulatedThread.TryGetState(Thread)?.WaitFiled == true;

        // Takes a waiting thread off the wake scan until one of its objects signals, its deadline passes or its
        // wait changes.
        internal bool TryFileWait(EmulatedThread Thread, long Now)
        {
            AssertWaitLockHeld(Thread, nameof(TryFileWait));
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null || State.WaitFiled || !IsWaitFileable(Thread, State, Now))
                return false;

            int Count = State.WaitObjectCount;
            if (State.FiledObjects.Length < Count)
            {
                State.FiledObjects = new WaitableHandleObject[Count];
                State.FiledSlots = new int[Count];
            }

            State.WaitFiled = true;
            State.FiledCount = Count;
            State.FiledGeneration = Thread.WaitGeneration;
            for (int i = 0; i < Count; i++)
            {
                WaitableHandleObject Object = State.WaitObjects[i].Waitable;
                State.FiledObjects[i] = Object;
                State.FiledSlots[i] = AddFiledWaiter(Object, Thread, i);
            }

            // Pairs with the barrier in WaitableHandleObject.Signal.
            Interlocked.MemoryBarrier();
            if (FiledObjectSignalledSince(State, State.WaitCheckedEpoch))
            {
                RemoveFiledWait(Thread, State);
                return false;
            }

            if (Thread.WaitDeadline100ns != -1)
                AddFiledDeadline(Thread, Thread.WaitDeadline100ns, 0);

            return true;
        }

        private bool IsWaitFileable(EmulatedThread Thread, WindowsThreadState State, long Now) =>
            State.WaitCheckedFileable && State.WaitCheckedGeneration == Thread.WaitGeneration
            && Thread.State == EmulatedThreadState.Waiting && Thread.WaitActive && Thread.HostWorker == -1
            && !IsDeadlineExpired(Thread.WaitDeadline100ns, Now) && !IsAlerted(State) && !Guest.HasPendingGuestWork(this, Thread);

        internal void UnfileWait(EmulatedThread Thread)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null || !State.WaitFiled)
                return;

            RemoveFiledWait(Thread, State);
            AddToWakeScan(Thread);
        }

        private void RemoveFiledWait(EmulatedThread Thread, WindowsThreadState State)
        {
            for (int i = 0; i < State.FiledCount; i++)
            {
                RemoveFiledWaiter(State.FiledObjects[i], State.FiledSlots[i]);
                State.FiledObjects[i] = null;
            }

            if (Thread.FiledDeadlineIndex >= 0)
                RemoveFiledDeadline(Thread.FiledDeadlineIndex);

            State.FiledCount = 0;
            State.WaitFiled = false;
        }

        private static int AddFiledWaiter(WaitableHandleObject Object, EmulatedThread Thread, int Slot)
        {
            int Count = Object.FiledWaiterCount;
            if (Object.FiledWaiters == null || Count == Object.FiledWaiters.Length)
                Array.Resize(ref Object.FiledWaiters, Math.Max(4, Count * 2));

            Object.FiledWaiters[Count] = new FiledWaiter { Thread = Thread, Slot = Slot };
            Volatile.Write(ref Object.FiledWaiterCount, Count + 1);
            return Count;
        }

        private static void RemoveFiledWaiter(WaitableHandleObject Object, int Index)
        {
            int Last = Object.FiledWaiterCount - 1;
            if (Index != Last)
            {
                FiledWaiter Moved = Object.FiledWaiters[Last];
                Object.FiledWaiters[Index] = Moved;
                WinEmulatedThread.TryGetState(Moved.Thread).FiledSlots[Moved.Slot] = Index;
            }

            Object.FiledWaiters[Last] = default;
            Volatile.Write(ref Object.FiledWaiterCount, Last);
        }

        internal void ForgetGuestDeadline(EmulatedThread Thread)
        {
            int Index = Thread.FiledDeadlineIndex;
            if (Index >= 0 && FiledDeadlineHeap[Index].ParkWord != 0)
                RemoveFiledDeadline(Index);
        }

        internal long GuestDeadline(EmulatedThread Thread, long Word)
        {
            int Index = Thread.FiledDeadlineIndex;
            if (Index < 0)
                return -1;
            ref FiledDeadline Entry = ref FiledDeadlineHeap[Index];
            return Entry.ParkWord != 0 && GuestThreadWord.SamePark(Entry.ParkWord, Word) ? Entry.Deadline : -1;
        }

        internal void FileGuestDeadline(EmulatedThread Thread, long Deadline, long Word)
        {
            SchedulerLock.AssertHeld(nameof(FileGuestDeadline));
            ForgetGuestDeadline(Thread);
            AddFiledDeadline(Thread, Deadline, Word);
            if (Deadline < EarliestWaitDeadline)
                PublishWaitDeadline(Deadline);
        }

        private void AddFiledDeadline(EmulatedThread Thread, long Deadline, long ParkWord)
        {
            if (FiledDeadlineCount == FiledDeadlineHeap.Length)
                Array.Resize(ref FiledDeadlineHeap, Math.Max(16, FiledDeadlineCount * 2));

            int Index = FiledDeadlineCount++;
            FiledDeadlineHeap[Index] = new FiledDeadline { Deadline = Deadline, Thread = Thread, ParkWord = ParkWord };
            Thread.FiledDeadlineIndex = Index;
            SiftFiledDeadline(Index);
        }

        private void RemoveFiledDeadline(int Index)
        {
            FiledDeadlineHeap[Index].Thread.FiledDeadlineIndex = -1;

            int Last = --FiledDeadlineCount;
            FiledDeadline Moved = FiledDeadlineHeap[Last];
            FiledDeadlineHeap[Last] = default;
            if (Index != Last)
            {
                PlaceFiledDeadline(Index, Moved);
                SiftFiledDeadline(Index);
            }
        }

        private void SiftFiledDeadline(int Index)
        {
            FiledDeadline Entry = FiledDeadlineHeap[Index];
            while (Index > 0)
            {
                int Parent = (Index - 1) >> 1;
                if (FiledDeadlineHeap[Parent].Deadline <= Entry.Deadline)
                    break;

                PlaceFiledDeadline(Index, FiledDeadlineHeap[Parent]);
                Index = Parent;
            }

            while (true)
            {
                int Child = Index * 2 + 1;
                if (Child >= FiledDeadlineCount)
                    break;

                if (Child + 1 < FiledDeadlineCount && FiledDeadlineHeap[Child + 1].Deadline < FiledDeadlineHeap[Child].Deadline)
                    Child++;

                if (Entry.Deadline <= FiledDeadlineHeap[Child].Deadline)
                    break;

                PlaceFiledDeadline(Index, FiledDeadlineHeap[Child]);
                Index = Child;
            }

            PlaceFiledDeadline(Index, Entry);
        }

        private void PlaceFiledDeadline(int Index, FiledDeadline Entry)
        {
            FiledDeadlineHeap[Index] = Entry;
            Entry.Thread.FiledDeadlineIndex = Index;
        }

        private long EarliestFiledDeadline => FiledDeadlineCount != 0 ? FiledDeadlineHeap[0].Deadline : long.MaxValue;

        private void UnfileWokenWaits(long Now)
        {
            if (WinHelper == null)
                return;

            SignalledWaitables Signalled = WinHelper.HandleManager.Signalled;
            WaitableHandleObject? Object = Signalled.IsEmpty ? null : Signalled.TakeAll();
            while (Object != null)
            {
                WaitableHandleObject Next = Object.NextSignalled;
                Object.NextSignalled = null;
                Interlocked.Exchange(ref Object.SignalQueued, 0);

                while (Object.FiledWaiterCount > 0)
                    UnfileWait(Object.FiledWaiters[Object.FiledWaiterCount - 1].Thread);

                Object = Next;
            }

            while (FiledDeadlineCount > 0 && FiledDeadlineHeap[0].Deadline <= Now)
            {
                FiledDeadline Due = FiledDeadlineHeap[0];
                if (Due.ParkWord == 0)
                    UnfileWait(Due.Thread);
                else
                {
                    RemoveFiledDeadline(0);
                    GuestThreads!.Expire(Due.Thread, Due.ParkWord, Due.Deadline);
                }
            }
        }

        // Backstop for a path that changes a filed wait without unfiling it.
        private void SweepFiledWaits(long Now)
        {
            LastFiledWaitSweepTick = Now;

            foreach (EmulatedThread Thread in Threads.Values)
            {
                if (Thread == null)
                    continue;

                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State != null && State.WaitFiled)
                {
                    if (!IsFiledWaitCurrent(Thread, State, Now))
                        UnfileWait(Thread);
                }
                else if (!Thread.InWakeScanList && Thread.State != EmulatedThreadState.Terminated)
                {
                    AddToWakeScan(Thread);
                }
            }
        }

        private bool IsFiledWaitCurrent(EmulatedThread Thread, WindowsThreadState State, long Now) =>
            State.FiledGeneration == Thread.WaitGeneration && IsWaitFileable(Thread, State, Now)
            && !FiledObjectSignalledSince(State, State.WaitCheckedEpoch);

        private void UnfileAllWaits()
        {
            foreach (EmulatedThread Thread in Threads.Values)
            {
                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State != null && State.WaitFiled)
                    RemoveFiledWait(Thread, State);
            }
        }

        internal WinIoCompletion CompletionTakenBy(EmulatedThread Thread)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null || Thread.State != EmulatedThreadState.Waiting || !Thread.WaitActive)
                return null;

            return State.WaitKind switch
            {
                WindowsWaitKind.WorkerFactory => State.WorkerFactory?.Completion,
                WindowsWaitKind.IoCompletion => State.IoCompletion,
                _ => State.TakesQueuePort ? State.QueuePort : null,
            };
        }

        // Completion and message waits are never filed, so the scan list holds every thread parked on a completion port.
        internal bool HasParkedTaker(WinIoCompletion Completion)
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            for (int i = 0; i < WakeScanList.Count; i++)
            {
                if (CompletionTakenBy(WakeScanList[i]) == Completion)
                    return true;
            }

            return false;
        }

        internal bool HasWaitPacketOn(IHandleObject Target, WinIoCompletion Completion)
        {
            if (WinHelper == null)
                return false;

            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            List<WinWaitCompletionPacket> Packets = Completion?.WaitPackets;
            for (int i = 0; Packets != null && i < Packets.Count; i++)
            {
                if (!Packets[i].QueuedCompletion && Packets[i].Target.Object == Target)
                    return true;
            }

            return false;
        }

        private static bool HasWaitingPacket(WaitableHandleObject Target)
        {
            List<WinWaitCompletionPacket> Packets = Target.TargetedBy;
            for (int i = 0; Packets != null && i < Packets.Count; i++)
            {
                if (!Packets[i].QueuedCompletion)
                    return true;
            }

            return false;
        }

        private void ReserveWatchedObject(EmulatedThread Thread, SharedWait Wait)
        {
            if (Wait.CancelRequested || Wait.Completed)
                return;

            foreach (int Local in Wait.Watched ?? Array.Empty<int>())
            {
                ref readonly WaitEntry Entry = ref Wait.Objects[Local];
                if (!KernelLockCovered && Entry.Waitable is null or WinIoCompletion or WinWorkerFactory)
                    continue;
                if (Entry.Waitable is RemoteProcessEndObject { EndLatched: false } || !TryAcquireWaitEntry(Entry, Thread, out NTSTATUS Acquired))
                    continue;

                Wait.ReserveLocal(Local, Acquired);
                SharedObjectClient.RequestCancel(Wait);
                WakeSignal.Bump();
                return;
            }

            if (Wait.WakeMask is not uint WakeMask || !KernelLockCovered)
                return;

            WinIoCompletionEntry Packet = null;
            if (Win32kHelper.HasQueuedInputEvent(this, WakeMask, Thread.ThreadId, DrainHost: false)
                || Win32kQueuePort.EndsMsgWait(this, Thread, WinEmulatedThread.GetState(Thread), WakeMask, DrainHost: false, out Packet))
            {
                Wait.ReserveMessage(Packet);
                SharedObjectClient.RequestCancel(Wait);
                WakeSignal.Bump();
            }
        }

        internal bool TrySatisfyThreadWait(EmulatedThread Thread, long Now)
        {
            if (Thread == null || !Thread.WaitActive)
                return false;
            AssertWaitLockHeld(Thread, nameof(TrySatisfyThreadWait));

            Thread.WaitTimedOut = false;
            Thread.WaitSatisfiedIndex = -1;

            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null)
                return (Thread.WaitHandles is { Count: > 0 } Handles && TrySatisfyGuestHandles(Thread, Handles)) || TimedOutBy(Thread, Now);

            switch (State.WaitKind)
            {
                case WindowsWaitKind.WorkerFactory:
                    if (State.WorkerFactory is WinWorkerFactory Factory)
                    {
                        if (Factory.Shutdown)
                            return true;

                        if (State.WorkerFactoryReservedEntries == null)
                            State.WorkerFactoryReservedEntries = new List<WinIoCompletionEntry>();

                        if (ReserveWorkerFactoryEntries(Factory, State.WorkerFactoryMaxPackets, State.WorkerFactoryReservedEntries))
                        {
                            Thread.WaitSatisfiedIndex = 0;
                            return true;
                        }
                    }

                    return TimedOutBy(Thread, Now);

                case WindowsWaitKind.IoRequest:
                    if (!State.IoRequest.Completed)
                    {
                        if (State.IoRequest is SharedWait { WatchesHere: true } Wait)
                        {
                            ReserveWatchedObject(Thread, Wait);

                            // The home ends the wait at its timeout. The deadline here is the one of the next timer message.
                            if (Wait.WakeMask is uint WakeMask)
                                Thread.WaitDeadline = Win32kHelper.GetMsgWaitDeadline(this, Thread.ThreadId, WakeMask, -1);
                            return false;
                        }

                        if (!IsDeadlineExpired(Thread.WaitDeadline100ns, Now))
                            return false;

                        State.IoRequest.Finish(NTSTATUS.STATUS_TIMEOUT);
                        State.IoRequest.Expired();
                    }

                    Thread.WaitSatisfiedIndex = 0;
                    return true;

                case WindowsWaitKind.Retry:
                case WindowsWaitKind.HostWorkRetry:
                    if (State.SyncIoCancelled)
                        return true;

                    if (State.WaitKind == WindowsWaitKind.HostWorkRetry)
                        return State.HostWork == null || State.HostWork.IsCompleted;

                    return TimedOutBy(Thread, Now);

                case WindowsWaitKind.IoCompletion:
                    if (TryReserveIoCompletionEntries(State))
                    {
                        Thread.WaitSatisfiedIndex = 0;
                        return true;
                    }

                    return TimedOutBy(Thread, Now);

                case WindowsWaitKind.Alert:
                    if (State.AlertByThreadIdPending)
                    {
                        State.AlertByThreadIdPending = false;
                        Thread.WaitSatisfiedIndex = 0;
                        return true;
                    }

                    return TimedOutBy(Thread, Now);

                case WindowsWaitKind.WaitMessage:
                    Win32kQueuePort.TakePackets(this, State);
                    if (!Win32kHelper.HasQueuedInputEvent(this, Win32kHelper.QS_ALLINPUT, Thread.ThreadId, DrainHost: false))
                        return false;

                    State.ChangeKindInScan(WindowsWaitKind.None);
                    Thread.WaitSatisfiedIndex = 1;
                    State.WaitStatus = NTSTATUS.STATUS_SUCCESS;
                    return true;

                case WindowsWaitKind.SendReply:
                    if (!Win32kHelper.IsSendReplyReady(this, Thread, State) && !TimedOutBy(Thread, Now))
                        return false;

                    State.ChangeKindInScan(WindowsWaitKind.Retry);
                    return true;

                case WindowsWaitKind.GetMessage:
                    return TrySatisfyGetMessage(Thread, State);

                case WindowsWaitKind.MessageObjects:
                    if (!TrySatisfyMessageObjects(Thread, State, Now))
                        return false;

                    if (Win32kRoutine.IsWaiting(State))
                        State.ChangeKindInScan(WindowsWaitKind.Retry);
                    return true;

                case WindowsWaitKind.Objects:
                    if (TryTakeWaitObjects(Thread, State, Thread.WaitAll, out int Index, out NTSTATUS WaitStatus))
                    {
                        Thread.WaitSatisfiedIndex = Index;
                        State.WaitStatus = WaitStatus;
                        return true;
                    }

                    return TimedOutBy(Thread, Now);

                default:
                    return TimedOutBy(Thread, Now);
            }
        }

        private bool TrySatisfyGetMessage(EmulatedThread Thread, WindowsThreadState State)
        {
            if (Win32kHelper.HasSentMessageFor(this, Thread.ThreadId))
            {
                State.ChangeKindInScan(WindowsWaitKind.Retry);
                return true;
            }

            Win32kQueuePort.TakePackets(this, State);
            if (!Win32kHelper.TryGetMessage(this, State.GetMessageHwndFilter, State.GetMessageMinMessage, State.GetMessageMaxMessage, Win32kHelper.QS_ALLREAD, false, Thread.ThreadId, out Win32kMessage Next))
                return false;

            if (Next.AsksHit || Win32kHelper.IsSentWhenRemoved(this, Next, out _) || !Win32kHelper.IsMessageWritable(this, State.GetMessageMessagePtr)
                || WinHelper.Hooks.Watches(State, WindowHooks.ReadFlags) || MouseActivation.Applies(this, Next))
            {
                State.ChangeKindInScan(WindowsWaitKind.Retry);
                return true;
            }

            if (!Win32kHelper.TryGetMessage(this, State.GetMessageHwndFilter, State.GetMessageMinMessage, State.GetMessageMaxMessage, Win32kHelper.QS_ALLREAD, true, Thread.ThreadId, out Win32kMessage Message))
                return false;

            Win32kHelper.WriteMessage(this, State.GetMessageMessagePtr, Message, State);
            State.LastQueueRead = EmulatedTickCount64;
            State.ChangeKindInScan(WindowsWaitKind.None);
            Thread.WaitSatisfiedIndex = Message.Message == Win32kHelper.WM_QUIT ? 0 : 1;
            State.WaitStatus = NTSTATUS.STATUS_SUCCESS;
            return true;
        }

        private bool TrySatisfyMessageObjects(EmulatedThread Thread, WindowsThreadState State, long Now)
        {
            if (IsDeadlineExpired(Thread.WaitDeadline100ns, Now) && !IsDeadlineExpired(DeadlineFromMilliseconds(State.MsgWaitTimeout), Now))
                Thread.WaitDeadline = Win32kHelper.GetMsgWaitDeadline(this, Thread.ThreadId, State.MsgWaitMask, State.MsgWaitTimeout);

            bool MessageReady = Win32kHelper.HasQueuedInputEvent(this, State.MsgWaitMask, Thread.ThreadId, DrainHost: false);

            if (Thread.WaitAll)
            {
                if (!AreWaitObjectsSignaled(Thread, State) || !MessageReady)
                    return TimedOutBy(Thread, Now);

                Thread.WaitSatisfiedIndex = 0;
                State.WaitStatus = TakeAllWaitObjects(Thread, State);
                return true;
            }

            if (TryTakeAnyWaitObject(Thread, State, out int Taken, out NTSTATUS TakenStatus))
            {
                Thread.WaitSatisfiedIndex = Taken;
                State.WaitStatus = TakenStatus;
                return true;
            }

            if (MessageReady || Win32kQueuePort.TryEndMsgWait(this, Thread, State, State.MsgWaitMask, DrainHost: false))
            {
                Thread.WaitSatisfiedIndex = State.WaitObjectCount;
                State.WaitStatus = NTSTATUS.STATUS_SUCCESS;
                return true;
            }

            return TimedOutBy(Thread, Now);
        }

        private bool TimedOutBy(EmulatedThread Thread, long Now)
        {
            if (!IsDeadlineExpired(Thread.WaitDeadline100ns, Now))
                return false;

            Thread.WaitTimedOut = true;
            return true;
        }

        internal bool HasPendingHostIo() => WinHelper != null &&
            (WinHelper.AfdConnects.InFlight != 0 || WinHelper.AfdRequests.HasPending || WinHelper.PendingIo.Count != 0 || HasHostWorkWait() ||
             GeneralHelper.HostConsoleInput.Active);

        // These waits are never filed.
        private bool HasHostWorkWait()
        {
            for (int i = 0; i < WakeScanList.Count; i++)
            {
                EmulatedThread Thread = WakeScanList[i];
                if (Thread.State != EmulatedThreadState.Waiting || !Thread.WaitActive)
                    continue;

                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State != null && State.WaitKind == WindowsWaitKind.HostWorkRetry)
                    return true;
            }

            return false;
        }

        internal bool HasActiveGetMessageWait()
        {
            using RankedLock.Scope SchedulerScope = SchedulerLock.EnterScope();
            for (int i = 0; i < WakeScanList.Count; i++)
            {
                EmulatedThread Thread = WakeScanList[i];
                if (Thread.State != EmulatedThreadState.Waiting || !Thread.WaitActive)
                    continue;

                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State != null && State.TakesQueuePort)
                    return true;
            }

            return false;
        }

        public ulong TranslateVirtualAddress(ulong OriginalVA, string ModuleName)
        {
            WinModule ProcessModule = WinHelper?.WinModules.FirstOrDefault(m => m.Name.Equals(ModuleName, StringComparison.OrdinalIgnoreCase));
            if (ProcessModule != null)
            {
                ulong OriginalBase = ProcessModule.OriginalBase;
                ulong MappedBase = ProcessModule.MappedBase;
                ulong ImageSize = ProcessModule.SizeOfImage;

                if (OriginalVA >= OriginalBase && OriginalVA < OriginalBase + ImageSize)
                {
                    ulong Offset = OriginalVA - OriginalBase;
                    return MappedBase + Offset;
                }
            }

            return 0;
        }

        public ulong TranslateVirtualAddress(ulong OriginalVA, WinModule Module)
        {
            return Module.MappedBase + (OriginalVA - Module.OriginalBase);
        }

        private static IMAGE_DATA_DIRECTORY GetBaseRelocationDirectory(BinaryFile Binary)
        {
            return Binary.Architecture == BinaryArchitecture.x64 ? Binary.PE.OptionalHeader64.DataDirectory[5] : Binary.PE.OptionalHeader32.DataDirectory[5];
        }

        internal static bool HasBaseRelocations(BinaryFile Binary)
        {
            IMAGE_DATA_DIRECTORY Directory = GetBaseRelocationDirectory(Binary);
            return Directory.VirtualAddress != 0 && Directory.Size != 0;
        }

        private const int RelocationHeaderSize = 8;

        internal static bool IsDynamicallyRelocatable(BinaryFile Binary)
            => (Binary.PE.DllCharacteristics & DllCharacteristics.DynamicBase) != 0 && HasBaseRelocations(Binary);

        internal static bool ContainsCode(BinaryFile Binary)
            => Binary.EntryPoint != 0
            || (Binary.Architecture == BinaryArchitecture.x64 ? Binary.PE.OptionalHeader64.SizeOfCode : Binary.PE.OptionalHeader32.SizeOfCode) != 0
            || Array.Exists(Binary.PE.Sections, Section => (Section.Characteristics & SectionCharacteristics.MemExecute) != 0);

        // NT checks the whole table first and maps an image with a damaged one as if it had none.
        private static bool IsRelocationTableSound(ReadOnlySpan<byte> Table, ulong ImageSize)
        {
            long LastPage = -1;
            while (Table.Length != 0)
            {
                if (Table.Length < RelocationHeaderSize)
                    return false;

                uint PageRva = BinaryPrimitives.ReadUInt32LittleEndian(Table);
                uint BlockSize = BinaryPrimitives.ReadUInt32LittleEndian(Table.Slice(4));
                if (Table.Length == RelocationHeaderSize && BlockSize == 0)
                    return true;

                if (BlockSize < RelocationHeaderSize || (BlockSize & 1) != 0 || BlockSize > (uint)Table.Length || PageRva <= LastPage || PageRva >= ImageSize)
                    return false;

                foreach (ushort Entry in MemoryMarshal.Cast<byte, ushort>(Table.Slice(RelocationHeaderSize, (int)BlockSize - RelocationHeaderSize)))
                {
                    int Type = Entry >> 12;
                    ulong EntryEnd = PageRva + (ulong)(Entry & 0xFFF) + (Type == 3 ? 4UL : 8UL);
                    if (Type is not (0 or 3 or 10) || (Type != 0 && EntryEnd > ImageSize))
                        return false;
                }

                LastPage = PageRva;
                Table = Table.Slice((int)BlockSize);
            }

            return true;
        }

        // Room for 32 million addresses. No real image has that many, and the table is read whole.
        private const ulong MaxRelocationTableBytes = 64 * 1024 * 1024;

        internal bool ApplyPERelocations(WinModule Module, BinaryFile Binary, ulong ImageBase = 0)
        {
            ulong PreferredBase = Binary.PE.ImageBase;
            ulong MappedBase = Module.MappedBase;
            ulong TargetBase = ImageBase != 0 ? ImageBase : MappedBase;

            long RelocationDelta = (long)(TargetBase - PreferredBase);
            if (RelocationDelta == 0)
                return true;

            // NT does not relocate IL-only images (LdrpIsILOnlyImage).
            if (Binary.PE.ILOnly)
                return true;

            if (!HasBaseRelocations(Binary))
                return true;

            var RelocationDirectory = GetBaseRelocationDirectory(Binary);
            ulong ImageSize = GetPeImageSize(Binary);
            if (RelocationDirectory.VirtualAddress > ImageSize
                || RelocationDirectory.Size > ImageSize - RelocationDirectory.VirtualAddress)
                return false;

            if (RelocationDirectory.Size > MaxRelocationTableBytes)
            {
                Utils.LogError($"[Loader] \"{Module.Name}\" has a relocation table of 0x{RelocationDirectory.Size:X} bytes, so it is not relocated.");
                return false;
            }

            ulong RelocationTableAddress = MappedBase + RelocationDirectory.VirtualAddress;
            int TableSize = (int)RelocationDirectory.Size;

            byte[] Table = ArrayPool<byte>.Shared.Rent(TableSize);
            const int PatchWindow = (int)PageSize + 8;
            byte[] PageBuffer = ArrayPool<byte>.Shared.Rent(PatchWindow);

            try
            {
                // NT reads no block from a directory that holds only a header, and moves the image.
                if (TableSize == RelocationHeaderSize)
                    TableSize = 0;
                else if (!ReadMemory(RelocationTableAddress, Table.AsSpan(0, TableSize), (uint)TableSize)
                    || !IsRelocationTableSound(Table.AsSpan(0, TableSize), ImageSize))
                    return false;

                int Cursor = 0;
                while (Cursor < TableSize)
                {
                    uint PageRva = BinaryPrimitives.ReadUInt32LittleEndian(Table.AsSpan(Cursor, 4));
                    uint BlockSize = BinaryPrimitives.ReadUInt32LittleEndian(Table.AsSpan(Cursor + 4, 4));
                    if (BlockSize == 0)
                        break;

                    int EntriesOffset = Cursor + RelocationHeaderSize;
                    int EntryBytes = (int)BlockSize - RelocationHeaderSize;
                    Cursor += (int)BlockSize;

                    ulong PageBase = MappedBase + PageRva;
                    int Available = PatchWindow;
                    if (!ReadMemory(PageBase, PageBuffer.AsSpan(0, Available), (uint)Available))
                    {
                        Available = (int)PageSize;
                        if (!ReadMemory(PageBase, PageBuffer.AsSpan(0, Available), (uint)Available))
                            continue;
                    }

                    int LowOffset = int.MaxValue;
                    int HighOffset = -1;
                    int EntryCount = EntryBytes / 2;

                    for (int Index = 0; Index < EntryCount; Index++)
                    {
                        ushort Entry = BinaryPrimitives.ReadUInt16LittleEndian(Table.AsSpan(EntriesOffset + Index * 2, 2));
                        ushort RelocationType = (ushort)(Entry >> 12);
                        int Offset = Entry & 0x0FFF;

                        if (RelocationType == 0)
                            continue;

                        int Width = RelocationType == 3 ? 4 : 8;

                        if (Offset + Width > Available)
                        {
                            ulong StraddleAddress = PageBase + (ulong)Offset;
                            if (Width == 4)
                            {
                                uint Original32 = ReadMemoryUInt(StraddleAddress);
                                _emulator.WriteMemory(StraddleAddress, unchecked((uint)((long)Original32 + RelocationDelta)));
                            }
                            else
                            {
                                ulong Original64 = ReadMemoryULong(StraddleAddress);
                                _emulator.WriteMemory(StraddleAddress, unchecked((ulong)((long)Original64 + RelocationDelta)));
                            }
                            continue;
                        }

                        Span<byte> Target = PageBuffer.AsSpan(Offset, Width);
                        if (Width == 4)
                        {
                            uint Original32 = BinaryPrimitives.ReadUInt32LittleEndian(Target);
                            BinaryPrimitives.WriteUInt32LittleEndian(Target, unchecked((uint)((long)Original32 + RelocationDelta)));
                        }
                        else
                        {
                            ulong Original64 = BinaryPrimitives.ReadUInt64LittleEndian(Target);
                            BinaryPrimitives.WriteUInt64LittleEndian(Target, unchecked((ulong)((long)Original64 + RelocationDelta)));
                        }

                        if (Offset < LowOffset) LowOffset = Offset;
                        if (Offset + Width > HighOffset) HighOffset = Offset + Width;
                    }

                    if (HighOffset > 0)
                        _emulator.WriteMemory(PageBase + (ulong)LowOffset, PageBuffer.AsSpan(LowOffset, HighOffset - LowOffset));
                }
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Table);
                ArrayPool<byte>.Shared.Return(PageBuffer);
            }

            // NT writes the relocated base into the header of an ASLR image.
            if ((Binary.PE.DllCharacteristics & DllCharacteristics.DynamicBase) != 0)
            {
                ulong OptionalHeader = MappedBase + ReadMemoryUInt(MappedBase + 0x3C) + 4 + 20;
                if (Binary.Architecture == BinaryArchitecture.x64)
                    _emulator.WriteMemory(OptionalHeader + 0x18, TargetBase);
                else
                    _emulator.WriteMemory(OptionalHeader + 0x1C, (uint)TargetBase);
            }
            return true;
        }

        public BinaryFile LoadBinary(string Path)
        {
            return HelperFunctions.TakeParsedImage(Path) ?? new BinaryFile(Path, true, HeadersOnly: true);
        }

        private static bool HasGuardProtection(SpecialProtections Protections)
        {
            return (Protections & SpecialProtections.Guard) != 0;
        }

        private static MemoryProtection GetGuardedHostProtection(MemoryProtection Protection, SpecialProtections Special)
        {
            return HasGuardProtection(Special) ? MemoryProtection.None : Protection;
        }

        private static ExceptionType MapGuardAccessType(BackendMemoryAccessType Type)
        {
            switch (Type)
            {
                case BackendMemoryAccessType.WriteUnmapped:
                case BackendMemoryAccessType.WriteProtected:
                    return ExceptionType.Write;

                case BackendMemoryAccessType.FetchUnmapped:
                case BackendMemoryAccessType.FetchProtected:
                    return ExceptionType.Execute;

                default:
                    return ExceptionType.Read;
            }
        }

        private static bool IsGuardFaultType(BackendMemoryAccessType Type)
        {
            switch (Type)
            {
                case BackendMemoryAccessType.ReadProtected:
                case BackendMemoryAccessType.WriteProtected:
                case BackendMemoryAccessType.FetchProtected:
                    return true;

                default:
                    return false;
            }
        }

        // NT: MiCheckForUserStackOverflow takes the stack from the TEB, which a switch to a fiber and the program itself change.
        internal bool IsOnCurrentStack(ulong Address, out ulong Reserve)
        {
            Reserve = 0;
            ulong Teb = CurrentThread != null ? WinEmulatedThread.TryGetState(CurrentThread)?.Teb ?? 0 : 0;
            bool Native = _binary.Architecture == BinaryArchitecture.x64;
            if (Teb == 0 || !WinHelper.TryReadPointer(Teb + (Native ? WindowsGuest.TebStackBaseOffset64 : WindowsGuest.TebStackBaseOffset32), out ulong Base)
                || !WinHelper.TryReadPointer(Teb + (Native ? WindowsGuest.TebDeallocationStackOffset64 : WindowsGuest.TebDeallocationStackOffset32), out Reserve))
                return false;

            Reserve &= ~(PageSize - 1);
            return Address >= Reserve && Address < Base;
        }

        private const uint PAGE_GUARD = 0x100;

        private const ulong NativeGuaranteedStackBytes = 0x1748;
        private const ulong Wow64GuaranteedStackBytes = 0xF78;

        // NT keeps 3 guard pages below a thread stack, and 2 below a WOW64 one.
        internal ulong StackGuardSize => (_binary.Architecture == BinaryArchitecture.x64 ? 3UL : 2UL) * PageSize;

        // The guard size and the fallback when it does not fit follow MiCheckForUserStackOverflow.
        private NTSTATUS GrowCurrentStack(ulong Reserve, ulong FaultPage)
        {
            bool Native = _binary.Architecture == BinaryArchitecture.x64;
            ulong Teb = WinEmulatedThread.GetState(CurrentThread).Teb;
            ulong Guaranteed = ReadMemoryUInt(Teb + (Native ? NativeGuaranteedStackBytes : Wow64GuaranteedStackBytes));
            ulong GuardSize = Math.Max(Guaranteed != 0 ? AlignUp(Guaranteed, PageSize) + PageSize : 0, StackGuardSize);
            ulong Floor = Reserve + PageSize;

            bool Room = FaultPage >= Floor + GuardSize;
            ulong ReleaseBase = Room ? FaultPage - GuardSize + PageSize : Floor;
            ulong ReleaseSize = Room ? GuardSize - PageSize : GuardSize;

            NTSTATUS Status = NTSTATUS.STATUS_SUCCESS;
            ulong Limit = FaultPage;
            if (!Room || !CommitMemory(FaultPage - GuardSize, GuardSize, PAGE_READWRITE | PAGE_GUARD))
            {
                if (IsRegionCommitted(ReleaseBase, ReleaseSize))
                    ProtectMemoryRange(ReleaseBase, ReleaseSize, WinHelper.ConvertWinProtectToInternal(PAGE_READWRITE), PAGE_READWRITE);
                Limit = ReleaseBase;
                Status = NTSTATUS.STATUS_STACK_OVERFLOW;
            }

            WinHelper.WritePointer(Teb + (Native ? WindowsGuest.TebStackLimitOffset64 : WindowsGuest.TebStackLimitOffset32), Limit);
            return Status;
        }

        // At the end of the reserve the page only loses its guard, so a frame can still be written there.
        internal bool TryGrowCurrentStack(ulong Address) => IsOnCurrentStack(Address, out _) && TryResolveGuardPage(Address, out _);

        internal bool TryHandleGuardPageViolation(BackendMemoryAccessType Type, ulong Address, out bool Resume)
        {
            Resume = false;

            WindowsGuest GuestEnvironment = WindowsGuest;
            if (GuestEnvironment == null || Guest == null || Guest.Os != GuestOsKind.Windows || !IsGuardFaultType(Type)
                || !TryResolveGuardPage(Address, out NTSTATUS Status))
                return false;

            if (Status == NTSTATUS.STATUS_SUCCESS)
            {
                Resume = true;
                return true;
            }

            ExceptionInformation Info = new ExceptionInformation
            {
                Address = Address,
                Type = MapGuardAccessType(Type),
                Status = Status
            };

            GuestEnvironment.QueueUserModeException(this, Status, Info);
            return true;
        }

        private bool _executeGranted;

        // MiCanGrantExecute. The region keeps its protection, so a query does not show the grant.
        internal bool TryGrantExecute(BackendMemoryAccessType Type, ulong Address, out bool Granted)
        {
            Granted = false;
            if (Type != BackendMemoryAccessType.FetchProtected || WindowsGuest == null || _binary.Architecture != BinaryArchitecture.x86
                || (WinHelper.ExecuteOptions & (WinSysHelper.ExecuteOptionDisable | WinSysHelper.ExecuteOptionEnable)) == WinSysHelper.ExecuteOptionDisable)
                return false;

            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (!TryFindMemoryRegion(Address, out MemoryRegion Region) || !IsDataRegion(Region)
                || !_emulator.SetMemoryProtection(Address & ~(PageSize - 1), PageSize, Region.Protections | MemoryProtection.Execute))
                return false;

            _executeGranted = true;
            Granted = true;
            return true;
        }

        internal void RevokeExecuteGrants()
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (!_executeGranted)
                return;

            foreach (MemoryRegion Region in _memory.AsSpan())
            {
                if (IsDataRegion(Region) && !_emulator.SetMemoryProtection(Region.BaseAddress, AlignToPageSize(Region.Size), Region.Protections))
                    Utils.LogError($"[RevokeExecuteGrants] Could not protect 0x{Region.Size:X} bytes at 0x{Region.BaseAddress:X}: {_emulator.GetLastError()}.");
            }
            _executeGranted = false;
        }

        private static bool IsDataRegion(in MemoryRegion Region)
            => Region.IsCommitted && !HasGuardProtection(Region.SpecialProtections)
                && (Region.Protections & (MemoryProtection.Read | MemoryProtection.Execute)) == MemoryProtection.Read;

        internal bool TryResolveGuardPage(ulong Address, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_GUARD_PAGE_VIOLATION;
            if (!UnguardPage(Address))
                return false;

            if (IsOnCurrentStack(Address, out ulong Reserve))
                Status = GrowCurrentStack(Reserve, Address & ~(PageSize - 1));
            return true;
        }

        private bool UnguardPage(ulong Address)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong PageBase = Address & ~(PageSize - 1);
            if (!TryFindMemoryRegion(Address, out MemoryRegion Guarded) || !HasGuardProtection(Guarded.SpecialProtections)
                || !_emulator.SetMemoryProtection(PageBase, PageSize, Guarded.Protections))
                return false;

            // NT: write watch counts the guard fault as the first access.
            Span<byte> Touched = stackalloc byte[1];
            _emulator.ReadMemory(Address, Touched);

            SpliceWinProtectionRange(PageBase, PageBase + PageSize, Guarded.Protections, Guarded.Protect & ~PAGE_GUARD, SpecialProtections.None);
            return true;
        }

        private void SpliceWinProtectionRange(ulong AlignedBase, ulong AlignedEnd, MemoryProtection Protection, uint WinProtect, SpecialProtections Special,
            bool? Committed = null)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (AlignedEnd <= AlignedBase || _memory.Count == 0)
                return;

            FindWinRegionWindow(AlignedBase, AlignedEnd, out int First, out int Last);
            if (Last == First)
                return;

            if (Last - First == 1 && TryMoveRegionBorder(First, WithProtection(ClipRegion(_memory[First], Math.Max(_memory[First].BaseAddress, AlignedBase),
                    Math.Min(GetRangeEnd(_memory[First].BaseAddress, _memory[First].Size), AlignedEnd)))))
                return;

            int SpliceStart = First;
            MemoryRegion Head = _memory[First];
            if (Head.BaseAddress < AlignedBase)
            {
                _memory.Insert(First, ClipRegion(Head, Head.BaseAddress, AlignedBase));
                First++;
                Last++;
                _memory[First] = ClipRegion(Head, AlignedBase, GetRangeEnd(Head.BaseAddress, Head.Size));
            }

            int SpliceEnd = Last;
            MemoryRegion Tail = _memory[Last - 1];
            ulong TailEnd = GetRangeEnd(Tail.BaseAddress, Tail.Size);
            if (TailEnd > AlignedEnd)
            {
                _memory[Last - 1] = ClipRegion(Tail, Tail.BaseAddress, AlignedEnd);
                _memory.Insert(Last, ClipRegion(Tail, AlignedEnd, TailEnd));
                SpliceEnd++;
            }

            for (int i = First; i < Last; i++)
                _memory[i] = WithProtection(_memory[i]);

            MergeAdjacentWinRegions(SpliceStart - 1, SpliceEnd);

            MemoryRegion WithProtection(MemoryRegion Region)
            {
                Region.RequestedSize = Region.Size;
                Region.Protections = Protection;
                Region.Protect = WinProtect;
                Region.SpecialProtections = Special;
                if (Committed is bool Commit)
                {
                    Region.IsCommitted = Commit;
                    Region.Flags = Commit ? AllocationType.Commited : AllocationType.Reserved;
                }
                return Region;
            }
        }

        private bool TryMoveRegionBorder(int Index, in MemoryRegion Changed)
        {
            MemoryRegion Region = _memory[Index];
            ulong End = GetRangeEnd(Region.BaseAddress, Region.Size);
            ulong ChangedEnd = GetRangeEnd(Changed.BaseAddress, Changed.Size);

            if (Changed.BaseAddress == Region.BaseAddress && ChangedEnd < End && Index > 0)
            {
                MemoryRegion Before = _memory[Index - 1];
                if (!RegionMerge.CanMerge(in Before, in Changed))
                    return false;

                _memory[Index - 1] = ClipRegion(Before, Before.BaseAddress, ChangedEnd);
                _memory[Index] = ClipRegion(Region, ChangedEnd, End);
                return true;
            }

            if (Changed.BaseAddress > Region.BaseAddress && ChangedEnd == End && Index + 1 < _memory.Count)
            {
                MemoryRegion After = _memory[Index + 1];
                if (!RegionMerge.CanMerge(in Changed, in After))
                    return false;

                _memory[Index] = ClipRegion(Region, Region.BaseAddress, Changed.BaseAddress);
                _memory[Index + 1] = ClipRegion(After, Changed.BaseAddress, GetRangeEnd(After.BaseAddress, After.Size));
                return true;
            }

            return false;
        }

        private static MemoryRegion ClipRegion(MemoryRegion Region, ulong Start, ulong End)
        {
            Region.BaseAddress = Start;
            Region.Size = End - Start;
            Region.RequestedSize = Region.Size;
            return Region;
        }

        // Each edit merges the window it touched, so no two neighbours outside it can be merged.
        private void MergeAdjacentWinRegions(int First, int Last)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (First < 0)
                First = 0;
            if (Last >= _memory.Count)
                Last = _memory.Count - 1;
            if (Last <= First)
                return;

            int Kept = RegionMerge.MergeWindow(_memory.AsSpan(), First, Last);
            if (Kept < Last)
                _memory.RemoveRange(Kept + 1, Last - Kept);
        }

        private void MergeWinRegionsAround(ulong Start, ulong End)
        {
            FindWinRegionWindow(Start, End, out int First, out int Last);
            MergeAdjacentWinRegions(First - 1, Last);
        }

        private void FindWinRegionWindow(ulong Start, ulong End, out int First, out int Last)
        {
            AddressSpace.AssertLocked(nameof(FindWinRegionWindow));
            First = FindFirstRegionStartingBefore(Start) + 1;
            while (First > 0 && GetRangeEnd(_memory[First - 1].BaseAddress, _memory[First - 1].Size) > Start)
                First--;

            Last = First;
            while (Last < _memory.Count && _memory[Last].BaseAddress < End)
                Last++;
        }

        internal bool ProtectMemoryRange(ulong Address, ulong Size, MemoryProtection Protection, uint WinProtect = 0,
            SpecialProtections Special = SpecialProtections.None)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (Size == 0)
                return true;

            ulong AlignedBase = Address & ~0xFFFUL;
            ulong AlignedEnd = AlignUp(GetRangeEnd(Address, Size), PageSize);
            ulong AlignedSize = AlignedEnd - AlignedBase;
            if (AlignedSize == 0)
                return true;

            if (!_emulator.SetMemoryProtection(AlignedBase, AlignedSize, GetGuardedHostProtection(Protection, Special)))
                return false;

            uint EffectiveWinProtect = WinProtect != 0 ? WinProtect : WinSysHelper.ToWinProtect(Protection);

            SpliceWinProtectionRange(AlignedBase, AlignedEnd, Protection, EffectiveWinProtect, Special);
            return true;
        }

        private bool ApplyWinProtectionRanges(List<(ulong Address, ulong Size, MemoryProtection Protection, uint WinProtect)> Ranges)
        {
            if (Ranges.Count == 0)
                return true;

            List<(ulong BaseAddress, ulong EndAddress, MemoryProtection Protection, uint WinProtect)> AlignedRanges = new List<(ulong BaseAddress, ulong EndAddress, MemoryProtection Protection, uint WinProtect)>(Ranges.Count);
            foreach (var Range in Ranges)
            {
                if (Range.Size == 0)
                    continue;

                ulong AlignedBase = Range.Address & ~0xFFFUL;
                ulong AlignedEnd = AlignUp(GetRangeEnd(Range.Address, Range.Size), PageSize);
                if (AlignedEnd <= AlignedBase)
                    continue;

                if (!_emulator.SetMemoryProtection(AlignedBase, AlignedEnd - AlignedBase, Range.Protection))
                    return false;

                uint EffectiveWinProtect = Range.WinProtect != 0 ? Range.WinProtect : WinSysHelper.ToWinProtect(Range.Protection);
                AlignedRanges.Add((AlignedBase, AlignedEnd, Range.Protection, EffectiveWinProtect));
            }

            if (AlignedRanges.Count == 0)
                return true;

            foreach (var Range in AlignedRanges)
                SpliceWinProtectionRange(Range.BaseAddress, Range.EndAddress, Range.Protection, Range.WinProtect, SpecialProtections.None);

            return true;
        }

        private const int PeImageCopyChunkSize = 1024 * 1024;

        internal static int GetPeHeaderCopySize(BinaryFile Library, ulong ImageSize)
        {
            ulong HeaderSize = Math.Min(Library.PE.SizeOfHeaders, Math.Min((ulong)Library.BinarySize, ImageSize));
            return HeaderSize > int.MaxValue ? int.MaxValue : (int)HeaderSize;
        }

        private static ulong GetPeSectionCopySize(BinaryFile Library, PortableBinarySection Section, ulong SectionSize)
        {
            ulong RawOffset = Section.RawOffset;
            if (Section.RawSize == 0 || RawOffset >= (ulong)Library.BinarySize)
                return 0;

            ulong MaxReadable = (ulong)Library.BinarySize - RawOffset;
            return Math.Min(Math.Min((ulong)Section.RawSize, MaxReadable), SectionSize);
        }

        internal readonly struct PeImageExtent
        {
            public readonly ulong Rva;
            public readonly long RawOffset;
            public readonly ulong Size;
            public readonly bool IsHeader;
            public readonly PortableBinarySection Section;

            public PeImageExtent(ulong Rva, long RawOffset, ulong Size, bool IsHeader, PortableBinarySection Section)
            {
                this.Rva = Rva;
                this.RawOffset = RawOffset;
                this.Size = Size;
                this.IsHeader = IsHeader;
                this.Section = Section;
            }

            public bool FitsIn(ulong ImageSize) => Rva <= ImageSize && Size <= ImageSize - Rva;
        }

        internal static ulong GetPeImageSize(BinaryFile Library)
            => AlignUp(Library.PE.SizeOfImage != 0 ? Library.PE.SizeOfImage : (uint)Library.BinarySize, PageSize);

        internal static List<PeImageExtent> GetPeImageExtents(BinaryFile Library, ulong ImageSize)
        {
            List<PeImageExtent> Extents = new List<PeImageExtent>(Library.PE.Sections.Length + 1);

            int HeaderSize = GetPeHeaderCopySize(Library, ImageSize);
            if (HeaderSize != 0)
                Extents.Add(new PeImageExtent(0, 0, (ulong)HeaderSize, true, default));

            foreach (PortableBinarySection Section in Library.PE.Sections)
            {
                if (Section.VirtualAddress == 0)
                    continue;

                ulong VirtualSpan = Section.VirtualSize != 0 ? Section.VirtualSize : Section.RawSize;
                if (VirtualSpan == 0 || (ulong)Section.VirtualAddress >= ImageSize)
                    continue;

                ulong SectionSize = AlignUp(VirtualSpan, PageSize);
                ulong MaxSectionSize = ImageSize - Section.VirtualAddress;
                if (SectionSize > MaxSectionSize)
                    SectionSize = MaxSectionSize;

                Extents.Add(new PeImageExtent(Section.VirtualAddress, Section.RawOffset, GetPeSectionCopySize(Library, Section, SectionSize), false, Section));
            }

            return Extents;
        }

        private static FileStream? OpenBinaryReadStream(BinaryFile Library)
        {
            if (string.IsNullOrEmpty(Library.Location))
                return null;

            try
            {
                return new FileStream(Library.Location, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, PeImageCopyChunkSize, FileOptions.SequentialScan);
            }
            catch
            {
                return null;
            }
        }

        private bool WritePeFileRange(BinaryFile Library, FileStream? Stream, ulong Destination, long RawOffset, ulong Size)
        {
            if (Size == 0)
                return true;

            if (RawOffset < 0 || RawOffset >= Library.BinarySize)
                return true;

            ulong MaxReadable = (ulong)(Library.BinarySize - RawOffset);
            ulong BytesToWrite = Math.Min(Size, MaxReadable);
            if (BytesToWrite == 0)
                return true;

            if (Stream == null)
            {
                ReadOnlySpan<byte> ImageData = Library.GetBinaryData();
                int Offset = (int)RawOffset;
                int Count = (int)Math.Min(BytesToWrite, (ulong)(ImageData.Length - Offset));
                return Count == 0 || _emulator.WriteMemory(Destination, ImageData.Slice(Offset, Count));
            }

            byte[] Buffer = ArrayPool<byte>.Shared.Rent((int)Math.Min((ulong)PeImageCopyChunkSize, BytesToWrite));
            try
            {
                Stream.Position = RawOffset;
                ulong Written = 0;

                while (Written < BytesToWrite)
                {
                    int Wanted = (int)Math.Min((ulong)Buffer.Length, BytesToWrite - Written);
                    int Read = Stream.Read(Buffer, 0, Wanted);
                    if (Read <= 0)
                        return false;

                    if (!_emulator.WriteMemory(Destination + Written, Buffer.AsSpan(0, Read)))
                        return false;

                    Written += (uint)Read;
                }

                return true;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Buffer);
            }
        }

        /// <summary>
        /// Writes PE headers and section raw data into an already mapped image without forcing a full managed image copy.
        /// </summary>
        /// <param name="Extents">Output of <see cref="GetPeImageExtents"/>.</param>
        /// <returns>False when the headers cannot be written. A section that cannot be written is left out of
        /// <paramref name="Module"/>.</returns>
        internal bool WritePeImageHeadersAndSections(BinaryFile Library, ulong BaseAddress, ulong ImageSize, WinModule Module, List<PeImageExtent> Extents)
        {
            using FileStream? Stream = OpenBinaryReadStream(Library);

            foreach (PeImageExtent Extent in Extents)
            {
                bool Ok = Extent.Size == 0 || WritePeFileRange(Library, Stream, BaseAddress + Extent.Rva, Extent.RawOffset, Extent.Size);
                if (Extent.IsHeader)
                {
                    if (!Ok)
                        return false;
                }
                else if (Ok)
                {
                    Module.Sections.TryAdd(BaseAddress + Extent.Rva, Extent.Section);
                }
            }

            return true;
        }

        // The mapping adopts View, or View is disposed.
        private bool MapPeImageFromLayoutCache(WinImageLayoutCache.View View, ulong BaseAddress, ulong ImageSize, WinModule Module, List<PeImageExtent> Extents)
        {
            IntPtr Storage = _emulator.AdoptCopyOnWriteStorage(View.Pointer, ImageSize, View, View.File, 0);
            if (Storage == IntPtr.Zero)
            {
                View.Dispose();
                return false;
            }

            bool Mapped = ClaimImage(BaseAddress, ImageSize, Storage);
            _emulator.ReleaseSharedStorage(Storage);
            if (!Mapped)
                return false;

            foreach (PeImageExtent Extent in Extents)
            {
                if (!Extent.IsHeader)
                    Module.Sections.TryAdd(BaseAddress + Extent.Rva, Extent.Section);
            }

            return true;
        }

        /// <summary>
        /// Maps a PE image by mapping only its headers and PE sections.
        /// </summary>
        /// <param name="Library">PE image to map.</param>
        /// <param name="BaseAddress">Chosen image base.</param>
        /// <param name="Module">Module metadata to populate with section locations.</param>
        /// <returns>The mapped image base, or zero on failure.</returns>
        internal ulong MapPeImageBySections(BinaryFile Library, ulong BaseAddress, WinModule Module)
        {
            ulong ImageSize = GetPeImageSize(Library);
            int HeaderSize = GetPeHeaderCopySize(Library, ImageSize);
            ulong HeaderMapSize = HeaderSize != 0 ? AlignToPageSize((ulong)HeaderSize) : 0;
            ulong MappedBase = HeaderMapSize != 0
                ? MapWinMemoryRegion(BaseAddress, HeaderMapSize, MemoryProtection.ReadWrite, SpecialProtections.None, AllocationType.Image, BaseAddress)
                : BaseAddress;
            if (MappedBase == 0)
                return 0;

            using FileStream? Stream = OpenBinaryReadStream(Library);

            if (HeaderSize != 0 && !WritePeFileRange(Library, Stream, MappedBase, 0, (ulong)HeaderSize))
                return 0;

            foreach (PortableBinarySection Section in Library.PE.Sections)
            {
                if (Section.VirtualAddress == 0)
                    continue;

                ulong VirtualSpan = Section.VirtualSize != 0 ? Section.VirtualSize : Section.RawSize;
                if (VirtualSpan == 0 || (ulong)Section.VirtualAddress >= ImageSize)
                    continue;

                ulong SectionSize = AlignToPageSize(VirtualSpan);
                ulong MaxSectionSize = ImageSize - Section.VirtualAddress;
                if (SectionSize > MaxSectionSize)
                    SectionSize = MaxSectionSize;

                ulong SectionAddress = BaseAddress + (ulong)Section.VirtualAddress;

                if (MapWinMemoryRegion(SectionAddress, SectionSize, GetMemoryProtection(Section.Characteristics), SpecialProtections.None, AllocationType.Image, BaseAddress) == 0)
                    continue;

                ulong BytesToWrite = GetPeSectionCopySize(Library, Section, SectionSize);
                bool Ok = BytesToWrite == 0 || WritePeFileRange(Library, Stream, SectionAddress, Section.RawOffset, BytesToWrite);
                if (Ok)
                    Module.Sections.TryAdd(SectionAddress, Section);
            }

            return MappedBase;
        }

        internal bool ApplyPeImageProtections(BinaryFile Library, WinModule Module, bool IsSectionMapped = false)
        {
            List<(ulong Address, ulong Size, MemoryProtection Protection, uint WinProtect)> Ranges = new List<(ulong Address, ulong Size, MemoryProtection Protection, uint WinProtect)>();

            if (!IsSectionMapped)
            {
                Ranges.Add((Module.MappedBase, Module.SizeOfImage, MemoryProtection.Read, 0));
            }
            else
            {
                ulong HeaderSize = Library.PE.SizeOfHeaders;
                if (HeaderSize > Module.SizeOfImage)
                    HeaderSize = Module.SizeOfImage;

                if (HeaderSize != 0)
                    Ranges.Add((Module.MappedBase, HeaderSize, MemoryProtection.Read, 0));
            }

            foreach (PortableBinarySection Section in Library.PE.Sections)
            {
                if (Section.VirtualAddress == 0)
                    continue;

                ulong VirtualSpan = Section.VirtualSize != 0 ? Section.VirtualSize : Section.RawSize;
                if (VirtualSpan == 0 || (ulong)Section.VirtualAddress >= Module.SizeOfImage)
                    continue;

                ulong SectionSize = AlignToPageSize(VirtualSpan);
                ulong MaxSectionSize = Module.SizeOfImage - Section.VirtualAddress;
                if (SectionSize > MaxSectionSize)
                    SectionSize = MaxSectionSize;

                Ranges.Add((Module.MappedBase + Section.VirtualAddress, SectionSize, GetMemoryProtection(Section.Characteristics), 0));
            }

            return ApplyWinProtectionRanges(Ranges);
        }

        private bool ClaimImage(ulong BaseAddress, ulong ImageSize, IntPtr Storage = default)
            => MapWinMemoryRegion(BaseAddress, ImageSize, MemoryProtection.ReadWrite, SpecialProtections.None, AllocationType.Image, BaseAddress,
                AllocationProtect: WinSysHelper.PAGE_EXECUTE_WRITECOPY, HostBacking: Storage) != 0;

        private static void DescribeImage(WinModule Module, BinaryFile Image, ulong BaseAddress, ulong ImageSize)
        {
            Module.OriginalBase = Image.PE.ImageBase;
            Module.MappedBase = BaseAddress;
            Module.SizeOfImage = ImageSize;
            Module.EntryPoint = BaseAddress + Image.EntryPoint;
            Module.Architecture = Image.Architecture;
        }

        internal WinModule MapProgramImage(BinaryFile Program)
        {
            ulong BaseAddress = Program.PE.ImageBase;
            ulong ImageSize = GetPeImageSize(Program);
            List<PeImageExtent> Extents = GetPeImageExtents(Program, ImageSize);
            WinModule Module = new WinModule();
            DescribeImage(Module, Program, BaseAddress, ImageSize);

            // Most of what runs is the program, so it stays in memory that translated code reaches directly.
            WinImageLayoutCache.View Layout = _emulator.AdoptedStorageMissesFastPath ? null : WinImageLayoutCache.TryOpen(Program, ImageSize, Extents,
                false, null, out _);
            bool Mapped = Layout != null && MapPeImageFromLayoutCache(Layout, BaseAddress, ImageSize, Module, Extents);
            if (!Mapped)
            {
                Mapped = ClaimImage(BaseAddress, ImageSize) && WritePeImageHeadersAndSections(Program, BaseAddress, ImageSize, Module, Extents);
            }

            if (!Mapped || !ApplyPeImageProtections(Program, Module))
                throw new InvalidOperationException($"The program image could not be mapped at 0x{BaseAddress:X}.");

            return Module;
        }

        // Without KernelLock the caller passes the image identity. A null CanonicalPath takes it from a table KernelLock owns.
        public WinModule LoadWinLibrary(BinaryFile Library, bool TriggerMessage, string GuestPath, bool AddToModuleList = true, ulong RequestedBase = 0,
            bool MapBySections = false, ulong ImageBase = 0, ulong ImageSectionId = 0, string? CanonicalPath = null)
        {
            if (Library.FileFormat != BinaryFormat.PE)
                throw new InvalidOperationException("Emulator tried to load a non-valid PE library.");

            ulong ImageSize = GetPeImageSize(Library);
            ulong PreferredBase = Library.PE.ImageBase;
            ulong BaseAddress = 0;
            ulong UserEnd = UserAddressEnd;

            bool IsFree(ulong Base) => Base != 0 && Base < UserEnd && ImageSize <= UserEnd - Base && !IsRegionMapped(Base, ImageSize);

            List<PeImageExtent> Extents = GetPeImageExtents(Library, ImageSize);
            ulong CopyTaken = 0;
            WinImageLayoutCache.View Layout = MapBySections ? null : WinImageLayoutCache.TryOpen(Library, ImageSize, Extents,
                _emulator.AdoptedStorageMissesFastPath, WinHelper.ImageCopyAllowance, out CopyTaken);

            WinModule Fail()
            {
                WinHelper.ImageCopyAllowance.Return(CopyTaken);
                return null;
            }

            WinModule Module = new WinModule();
            bool Fill = false;
            using (AddressSpace.Hold())
            {
                if (RequestedBase != 0)
                    BaseAddress = IsFree(RequestedBase) ? RequestedBase : 0;
                else if (IsFree(ImageBase))
                    BaseAddress = ImageBase;
                else if (IsFree(PreferredBase))
                    BaseAddress = PreferredBase;
                else
                    BaseAddress = GetSuitableBaseAddress(ImageSize, WinSysHelper.AllocationGranularity,
                        Library.Architecture == BinaryArchitecture.x64 && !IsX86Guest ? WinSysHelper.LowestImage64 : this.BaseAddress);

                if (BaseAddress == 0)
                {
                    Layout?.Dispose();
                    return Fail();
                }

                if (MapBySections)
                    BaseAddress = MapPeImageBySections(Library, BaseAddress, Module);
                else if (Layout == null || !MapPeImageFromLayoutCache(Layout, BaseAddress, ImageSize, Module, Extents))
                {
                    Fill = ClaimImage(BaseAddress, ImageSize);
                    if (!Fill)
                        BaseAddress = 0;
                }
            }

            if (BaseAddress == 0)
                return Fail();

            // The claimed range is this image's, so the fill reads the file with no address space lock held. NT shows no
            // image page before its content, and this claim shows zeros.
            if (Fill && !WritePeImageHeadersAndSections(Library, BaseAddress, ImageSize, Module, Extents))
            {
                ReleaseAllocation(BaseAddress, BaseAddress + ImageSize);
                return Fail();
            }

            if (!string.IsNullOrEmpty(Library.Location))
            {
                Module.Name = Path.GetFileName(Library.Location);
                Module.Path = Library.Location;
            }

            DescribeImage(Module, Library, BaseAddress, ImageSize);
            Module.SetExports(Library);

            Module.KeepsLinkedBase = !ApplyPERelocations(Module, Library, ImageBase);
            if (Module.KeepsLinkedBase)
                Utils.LogError($"[LoadWinLibrary] {Module.Name} has a damaged relocation table, so it keeps the addresses it was linked with.");
            if (!MapBySections && !ApplyPeImageProtections(Library, Module))
            {
                ReleaseAllocation(BaseAddress, BaseAddress + ImageSize);
                return Fail();
            }

            Module.CopyAllowanceTaken = CopyTaken;
            if (CopyTaken != 0)
                WinImageLayoutCache.NoteCopied(Library.Location, CopyTaken);
            Module.IsSectionView = !AddToModuleList;
            WinHelper.RegisterImageView(Module, ImageSectionId, CanonicalPath, GuestPath);

            if (AddToModuleList)
                WinHelper.AddModule(Module, TriggerMessage);

            Library.DisposeBinaryData();
            Library.Dispose();
            return Module;
        }

        public bool ReserveMemory(ulong BaseAddress, ulong Size, uint Protect, bool WriteWatch = false)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            Size = AlignUp(Size, PageSize);

            if (IsRegionInUse(BaseAddress, Size))
                return false;

            ConsumeFreedMemoryRange(BaseAddress, Size);

            if (WinHelper == null)
                return false;

            MemoryProtection AllocationProt = WinHelper.ConvertWinProtectToInternal(Protect);
            AddMemoryRegion(new MemoryRegion
            {
                BaseAddress = BaseAddress,
                Size = Size,
                RequestedSize = Size,
                AllocationBase = BaseAddress,
                AllocationProtect = Protect,
                Protect = Protect,
                IsReserved = true,
                IsCommitted = false,
                IsWriteWatch = WriteWatch,
                InitialProtections = AllocationProt,
                Protections = MemoryProtection.None,
                SpecialProtections = SpecialProtections.None,
                Flags = AllocationType.Reserved
            });

            return true;
        }

        private static MemoryRegion MakePlaceholderRegion(ulong BaseAddress, ulong Size)
        {
            const uint PAGE_NOACCESS = 0x01;

            return new MemoryRegion
            {
                BaseAddress = BaseAddress,
                Size = Size,
                RequestedSize = Size,
                AllocationBase = BaseAddress,
                AllocationProtect = PAGE_NOACCESS,
                Protect = PAGE_NOACCESS,
                IsReserved = true,
                IsCommitted = false,
                IsPlaceholder = true,
                InitialProtections = MemoryProtection.None,
                Protections = MemoryProtection.None,
                SpecialProtections = SpecialProtections.None,
                Flags = AllocationType.Reserved
            };
        }

        public bool ReservePlaceholder(ulong BaseAddress, ulong Size)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            Size = AlignUp(Size, PageSize);

            if (WinHelper == null || IsRegionInUse(BaseAddress, Size))
                return false;

            ConsumeFreedMemoryRange(BaseAddress, Size);
            AddMemoryRegion(MakePlaceholderRegion(BaseAddress, Size));
            return true;
        }

        public bool ReplacePlaceholder(ulong BaseAddress, ulong Size, uint Protect, bool WriteWatch)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (WinHelper == null || !TryFindMemoryRegionByBase(BaseAddress, out int Index, out MemoryRegion Region) ||
                !Region.IsPlaceholder || Region.Size != Size)
                return false;

            Region.IsPlaceholder = false;
            Region.FromPlaceholder = true;
            Region.IsWriteWatch = WriteWatch;
            Region.AllocationProtect = Protect;
            Region.Protect = Protect;
            Region.InitialProtections = WinHelper.ConvertWinProtectToInternal(Protect);
            _memory[Index] = Region;
            return true;
        }

        // The process cannot free a secured allocation or change its protection (MmSecureVirtualMemory).
        internal void SecureMemoryRegion(ulong AllocationBase) => MarkAllocation(AllocationBase, NoChange: false);

        internal void MarkNoChangeView(ulong AllocationBase) => MarkAllocation(AllocationBase, NoChange: true);

        private void MarkAllocation(ulong AllocationBase, bool NoChange)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (!TryFindMemoryRegionByBase(AllocationBase, out int Index, out MemoryRegion Region) || Region.AllocationBase != AllocationBase)
                return;

            for (; Index < _memory.Count && _memory[Index].AllocationBase == AllocationBase; Index++)
            {
                Region = _memory[Index];
                if (NoChange)
                    Region.IsNoChange = true;
                else
                    Region.IsSecured = true;
                _memory[Index] = Region;
            }
        }

        public bool SplitPlaceholder(ulong Start, ulong End, bool Release)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (!TryFindMemoryRegionIndex(Start, out int Index))
                return false;

            MemoryRegion Region = _memory[Index];
            ulong RegionEnd = GetRangeEnd(Region.BaseAddress, Region.Size);
            if (!Region.IsPlaceholder || End <= Start || End > RegionEnd)
                return false;

            RemoveMemoryRegionAt(Index);

            if (Region.BaseAddress < Start)
                AddMemoryRegion(MakePlaceholderRegion(Region.BaseAddress, Start - Region.BaseAddress));

            if (Release)
                AddFreedRegion(Start, End - Start);
            else
                AddMemoryRegion(MakePlaceholderRegion(Start, End - Start));

            if (End < RegionEnd)
                AddMemoryRegion(MakePlaceholderRegion(End, RegionEnd - End));

            return true;
        }

        public bool CoalescePlaceholders(ulong Start, ulong End)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (!TryFindMemoryRegionByBase(Start, out int First, out MemoryRegion Region) || !Region.IsPlaceholder)
                return false;

            int Last = First;
            ulong Cursor = GetRangeEnd(Region.BaseAddress, Region.Size);

            while (Cursor < End)
            {
                if (++Last >= _memory.Count)
                    return false;

                MemoryRegion Next = _memory[Last];
                if (!Next.IsPlaceholder || Next.BaseAddress != Cursor)
                    return false;

                Cursor = GetRangeEnd(Next.BaseAddress, Next.Size);
            }

            if (Cursor != End || Last == First)
                return false;

            _memory.RemoveRange(First + 1, Last - First);
            _memory[First] = MakePlaceholderRegion(Start, End - Start);
            return true;
        }

        public bool ConvertToPlaceholder(ulong Start, ulong End)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (!TryFindMemoryRegion(Start, out MemoryRegion Anchor) || !Anchor.FromPlaceholder)
                return false;

            ulong AllocationBase = Anchor.AllocationBase;
            if (!DecommitMemory(Start, End - Start))
                return false;

            using (AddressSpace.Change())
            {
                FindWinRegionWindow(Start, End, out int First, out int Last);
                if (Last == First)
                    return false;

                MemoryRegion Head = _memory[First];
                MemoryRegion Tail = _memory[Last - 1];
                ulong TailEnd = GetRangeEnd(Tail.BaseAddress, Tail.Size);

                _memory.RemoveRange(First, Last - First);

                int Insert = First;
                if (Head.BaseAddress < Start)
                {
                    Head.Size = Start - Head.BaseAddress;
                    Head.RequestedSize = Head.Size;
                    _memory.Insert(Insert++, Head);
                }

                _memory.Insert(Insert++, MakePlaceholderRegion(Start, End - Start));

                if (TailEnd > End)
                {
                    Tail.BaseAddress = End;
                    Tail.Size = TailEnd - End;
                    Tail.RequestedSize = Tail.Size;
                    _memory.Insert(Insert, Tail);
                }

                // NT: what is left above End is an allocation of its own.
                for (int i = Insert; i < _memory.Count && _memory[i].AllocationBase == AllocationBase; i++)
                {
                    MemoryRegion Above = _memory[i];
                    Above.AllocationBase = End;
                    _memory[i] = Above;
                }

                return true;
            }
        }

        public bool MapSecuredPage(ulong BaseAddress, bool HostMapped)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            const uint PAGE_READONLY = 0x02;

            if (!HostMapped && !_emulator.MapMemory(BaseAddress, PageSize, MemoryProtection.Read))
                return false;

            ConsumeFreedMemoryRange(BaseAddress, PageSize);
            AddMemoryRegion(new MemoryRegion
            {
                BaseAddress = BaseAddress,
                Size = PageSize,
                RequestedSize = PageSize,
                AllocationBase = BaseAddress,
                AllocationProtect = PAGE_READONLY,
                Protect = PAGE_READONLY,
                IsReserved = true,
                IsCommitted = true,
                IsSecured = true,
                InitialProtections = MemoryProtection.Read,
                Protections = MemoryProtection.Read,
                SpecialProtections = SpecialProtections.None,
                Flags = AllocationType.Commited
            });

            return true;
        }

        // NT: a view that takes no change still takes the protection that it has.
        internal NTSTATUS CheckSecuredRange(ulong BaseAddress, ulong Size, NTSTATUS Refusal, uint? NewProtection = null)
        {
            AddressSpace.AssertLocked(nameof(CheckSecuredRange));
            ulong End = GetRangeEnd(BaseAddress, Size);
            FindWinRegionWindow(BaseAddress, End, out int First, out int Last);

            bool NoChange = false;
            for (int i = First; i < Last; i++)
            {
                MemoryRegion Region = _memory[i];
                NoChange |= Region.IsNoChange && NewProtection != null && NewProtection != Region.Protect;
                if (!Region.IsSecured)
                    continue;

                return BaseAddress < Region.BaseAddress || End > GetRangeEnd(Region.BaseAddress, Region.Size)
                    ? NTSTATUS.STATUS_CONFLICTING_ADDRESSES
                    : Refusal;
            }

            return NoChange ? Refusal : NTSTATUS.STATUS_SUCCESS;
        }

        /// <summary>
        /// Registers a second guest mapping of host pages that another region already owns, so a section can
        /// be visible at more than one address.
        /// </summary>
        public bool MapSharedMemoryRegion(ulong BaseAddress, ulong Size, MemoryProtection Protection, IntPtr HostPointer, uint AllocationProtect, ulong AllocationBase)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong AlignedSize = AlignUp(Size, PageSize);
            if (AlignedSize == 0 || WinHelper == null)
                return false;

            if (!_emulator.MapMemoryShared(BaseAddress, AlignedSize, Protection, HostPointer))
                return false;

            using (AddressSpace.Change())
            {
                ConsumeFreedMemoryRange(BaseAddress, AlignedSize);
                CarveMemoryRange(BaseAddress, AlignedSize);

                uint WinProtect = (uint)WinHelper.ConvertInternalToWinProtect(Protection);
                AddMemoryRegion(new MemoryRegion
                {
                    BaseAddress = BaseAddress,
                    Size = AlignedSize,
                    RequestedSize = AlignedSize,
                    AllocationBase = AllocationBase != 0 ? AllocationBase : BaseAddress,
                    AllocationProtect = AllocationProtect != 0 ? AllocationProtect : WinProtect,
                    Protect = WinProtect,
                    IsReserved = true,
                    IsCommitted = true,
                    InitialProtections = Protection,
                    Protections = Protection,
                    SpecialProtections = SpecialProtections.None,
                    Flags = AllocationType.Commited
                });
                MergeWinRegionsAround(BaseAddress, BaseAddress + AlignedSize);
            }

            return true;
        }

        // A mirror requires uniform protection and a single view of its backing.
        public bool MirrorHostMemory(ulong Address, ulong Size, IntPtr HostPointer, out ulong Token)
        {
            Token = 0;
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (HostPointer == IntPtr.Zero || Size == 0 || Address + Size < Address)
                return false;

            if (!TryFindMemoryRegion(Address, out MemoryRegion Region) || !Region.IsCommitted
                || (Region.Flags & AllocationType.Image) != 0 || Region.SpecialProtections != default
                || GetRangeEnd(Address, Size) > GetRangeEnd(Region.BaseAddress, Region.Size)
                || WinHelper == null || WinHelper.IsSectionViewAddress(Address))
                return false;

            return _emulator.MirrorHostMemory(Address, Size, HostPointer, Region.Protections, out Token);
        }

        public bool FlushMirror(ulong Address, ulong Token, bool KeepWritable = false)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            bool Retain = KeepWritable && !RunsSeveralWorkers && _emulator.ProcessorLimit == 1
                && TryFindMemoryRegion(Address, out MemoryRegion Region) && !Region.IsWriteWatch;
            return _emulator.FlushMirror(Address, Token, Retain);
        }

        public bool InvalidateMirror(ulong Address, ulong Token)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            return _emulator.InvalidateMirror(Address, Token);
        }

        public bool UnmirrorHostMemory(ulong Address, ulong Token)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            return _emulator.UnmirrorHostMemory(Address, Token);
        }

        /// <summary>
        /// Puts caller-owned host pages behind a committed guest range. The region records stay as they are.
        /// </summary>
        public bool RebackRegionWithHostMemory(ulong BaseAddress, ulong Size, IntPtr HostPointer)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (HostPointer == IntPtr.Zero || Size == 0 || (BaseAddress & (PageSize - 1)) != 0
                || (Size & (PageSize - 1)) != 0 || ((ulong)HostPointer & (PageSize - 1)) != 0)
                return false;

            if (!TryFindMemoryRegion(BaseAddress, out MemoryRegion Region) || !Region.IsCommitted
                || GetRangeEnd(BaseAddress, Size) > GetRangeEnd(Region.BaseAddress, Region.Size))
                return false;

            if (!IsRegionMapped(BaseAddress, Size) || !_emulator.UnmapMemory(BaseAddress, Size))
                return false;

            if (_emulator.MapMemoryShared(BaseAddress, Size, Region.Protections, HostPointer))
                return true;

            // The range is unmapped now, so a failure has to leave ordinary pages behind.
            _emulator.MapMemory(BaseAddress, Size, Region.Protections);
            return false;
        }

        internal bool RebackRangeWithHostMemory(ulong BaseAddress, ulong Size, IntPtr HostPointer)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong End = GetRangeEnd(BaseAddress, Size);
            ulong Address = BaseAddress;

            while (Address < End)
            {
                if (!TryFindMemoryRegion(Address, out MemoryRegion Region))
                    return false;

                ulong Chunk = Math.Min(GetRangeEnd(Region.BaseAddress, Region.Size), End) - Address;
                if (Chunk == 0 || !RebackRegionWithHostMemory(Address, Chunk, HostPointer + (nint)(Address - BaseAddress)))
                    return false;

                Address += Chunk;
            }

            return true;
        }

        /// <summary>
        /// Puts ordinary pages back behind a range from <see cref="RebackRegionWithHostMemory"/>. The contents
        /// are lost. The host pages are unmapped even when no region record is left, so the caller can free them.
        /// </summary>
        public bool RestoreRegionBacking(ulong BaseAddress, ulong Size)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (Size == 0 || (BaseAddress & (PageSize - 1)) != 0 || (Size & (PageSize - 1)) != 0)
                return false;

            if (IsRegionMapped(BaseAddress, Size) && !_emulator.UnmapMemory(BaseAddress, Size))
                return false;

            return TryFindMemoryRegion(BaseAddress, out MemoryRegion Region)
                && _emulator.MapMemory(BaseAddress, Size, Region.Protections);
        }

        /// <summary>
        /// Maps [Address, Address+Size) a second time at Alias.
        /// </summary>
        public bool MapSharedMemoryRange(ulong Alias, ulong Address, ulong Size, MemoryProtection Protection, uint AllocationProtect, ulong AllocationBase = 0)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong AlignedSize = AlignUp(Size, PageSize);
            if (AlignedSize == 0 || WinHelper == null)
                return false;

            bool IsNewView = AllocationBase == 0;
            if (IsNewView)
                AllocationBase = Alias;

            for (ulong Offset = 0; Offset < AlignedSize;)
            {
                IntPtr HostPages = GetHostPointer(Address + Offset, PageSize);

                if (HostPages == IntPtr.Zero)
                {
                    ulong Gap = PageSize;
                    while (Offset + Gap < AlignedSize && GetHostPointer(Address + Offset + Gap, PageSize) == IntPtr.Zero)
                        Gap += PageSize;

                    ReserveSharedMemoryRegion(Alias + Offset, Gap, AllocationProtect, AllocationBase);
                    Offset += Gap;
                    continue;
                }

                ulong Run = PageSize;
                while (Offset + Run < AlignedSize && GetHostPointer(Address + Offset, Run + PageSize) != IntPtr.Zero)
                    Run += PageSize;

                // An alias needs owned backing pages so it can keep them alive.
                IntPtr Pin = PinBacking(HostPages, Run);
                bool Mapped = Pin != IntPtr.Zero && MapSharedMemoryRegion(Alias + Offset, Run, Protection, HostPages, AllocationProtect, AllocationBase);
                if (Pin != IntPtr.Zero)
                    UnpinBacking(Pin);

                if (!Mapped)
                {
                    if (IsNewView)
                        ReleaseAllocation(AllocationBase, Alias + AlignedSize);
                    else
                        DecommitMemory(Alias, AlignedSize);
                    return false;
                }

                Offset += Run;
            }

            return true;
        }

        // A page that the view shows already keeps the protection the guest gave it there.
        internal bool ShowSharedPages(ulong View, ulong Address, ulong Size)
        {
            AddressSpace.AssertLocked(nameof(ShowSharedPages));
            ulong End = View + Size;
            for (ulong Cursor = View; Cursor < End && TryFindMemoryRegion(Cursor, out MemoryRegion Part);)
            {
                ulong PartEnd = Math.Min(GetRangeEnd(Part.BaseAddress, Part.Size), End);
                if (!Part.IsCommitted && !MapSharedMemoryRange(Cursor, Address + (Cursor - View), PartEnd - Cursor,
                        WinHelper.ConvertWinProtectToInternal(Part.AllocationProtect), Part.AllocationProtect, Part.AllocationBase))
                    return false;

                Cursor = PartEnd;
            }

            return true;
        }

        private void ReserveSharedMemoryRegion(ulong BaseAddress, ulong Size, uint AllocationProtect, ulong AllocationBase)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            if (TryFindMemoryRegionByBase(BaseAddress, out _, out MemoryRegion Existing) && Existing.Size == Size)
                return;

            ConsumeFreedMemoryRange(BaseAddress, Size);
            CarveMemoryRange(BaseAddress, Size);

            AddMemoryRegion(new MemoryRegion
            {
                BaseAddress = BaseAddress,
                Size = Size,
                RequestedSize = Size,
                AllocationBase = AllocationBase,
                AllocationProtect = AllocationProtect,
                Protect = AllocationProtect,
                IsReserved = true,
                IsCommitted = false,
                InitialProtections = WinHelper.ConvertWinProtectToInternal(AllocationProtect),
                Protections = MemoryProtection.None,
                SpecialProtections = SpecialProtections.None,
                Flags = AllocationType.Reserved
            });
            MergeWinRegionsAround(BaseAddress, BaseAddress + Size);
        }

        private void CarveMemoryRange(ulong BaseAddress, ulong Size)
        {
            using AddressSpace.Window Changing = AddressSpace.Change();
            ulong End = GetRangeEnd(BaseAddress, Size);
            List<MemoryRegion> Overlapping = new List<MemoryRegion>();
            AddOverlappingMemoryRegions(BaseAddress, Size, Overlapping);

            for (int Index = 0; Index < Overlapping.Count; Index++)
            {
                MemoryRegion Region = Overlapping[Index];
                ulong RegionEnd = GetRangeEnd(Region.BaseAddress, Region.Size);

                RemoveMemoryRegion(Region);

                if (Region.BaseAddress < BaseAddress)
                {
                    MemoryRegion Head = Region;
                    Head.Size = BaseAddress - Region.BaseAddress;
                    Head.RequestedSize = Head.Size;
                    Head.PoisonedMemory = default;
                    AddMemoryRegion(Head);
                }

                if (RegionEnd > End)
                {
                    MemoryRegion Tail = Region;
                    Tail.BaseAddress = End;
                    Tail.Size = RegionEnd - End;
                    Tail.RequestedSize = Tail.Size;
                    Tail.PoisonedMemory = default;
                    AddMemoryRegion(Tail);
                }
            }
        }

        // Each unmap stops the other processors, so neighbouring regions go in one. A hole ends the run, because Unicorn
        // refuses a range with an unmapped page.
        private bool UnmapCommittedRuns(ulong AllocationBase, ulong Start, ulong End)
        {
            FindWinRegionWindow(Start, End, out int First, out int Last);
            ulong RunStart = 0;
            ulong RunEnd = 0;
            List<(ulong Start, ulong End)>? Kept = null;
            for (int i = First; i < Last; i++)
            {
                MemoryRegion Region = _memory[i];
                if (Region.AllocationBase != AllocationBase || (Region.IsReserved && !Region.IsCommitted))
                    continue;

                ulong PartStart = Math.Max(Region.BaseAddress, Start);
                ulong PartEnd = Math.Min(AlignUp(GetRangeEnd(Region.BaseAddress, Region.Size), PageSize), End);
                if (PartStart != RunEnd)
                {
                    if (!UnmapRun(RunStart, RunEnd))
                        (Kept ??= new()).Add((RunStart, RunEnd));
                    RunStart = PartStart;
                }
                RunEnd = PartEnd;
            }

            if (!UnmapRun(RunStart, RunEnd))
                (Kept ??= new()).Add((RunStart, RunEnd));

            if (Kept == null)
                return true;

            MarkUnmappedRuns(AllocationBase, Start, End, Kept);
            return false;
        }

        private void MarkUnmappedRuns(ulong AllocationBase, ulong Start, ulong End, List<(ulong Start, ulong End)> Kept)
        {
            FindWinRegionWindow(Start, End, out int First, out int Last);
            // Backwards, because a splice changes no index below its region but by a merge into it.
            for (int i = Last - 1; i >= First; i--)
            {
                MemoryRegion Region = _memory[i];
                ulong PartStart = Math.Max(Region.BaseAddress, Start);
                ulong PartEnd = Math.Min(AlignUp(GetRangeEnd(Region.BaseAddress, Region.Size), PageSize), End);
                if (Region.AllocationBase == AllocationBase && Region.IsCommitted && !Kept.Exists(Run => PartStart < Run.End && Run.Start < PartEnd))
                    SpliceWinProtectionRange(PartStart, PartEnd, MemoryProtection.None, Region.AllocationProtect, SpecialProtections.None, Committed: false);
            }
        }

        private bool UnmapRun(ulong Start, ulong End)
        {
            if (End <= Start || _emulator.UnmapMemory(Start, End - Start))
                return true;

            Utils.LogError($"[UnmapRun] Could not unmap 0x{Start:X}-0x{End:X}: {_emulator.GetLastError()}.");
            return false;
        }

        internal bool ReleaseAllocation(ulong AllocationBase, ulong End)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            bool Unmapped = UnmapCommittedRuns(AllocationBase, AllocationBase, End);

            using AddressSpace.Window Changing = AddressSpace.Change();
            FindWinRegionWindow(AllocationBase, End, out int First, out int Last);
            int Kept = First;
            for (int i = First; i < Last; i++)
            {
                MemoryRegion Region = _memory[i];
                if (Region.AllocationBase == AllocationBase && (Unmapped || !Region.IsCommitted))
                    AddFreedRegion(Region.BaseAddress, AlignUp(Region.Size, PageSize));
                else
                    _memory[Kept++] = Region;
            }

            if (Kept == Last)
                return false;

            _memory.RemoveRange(Kept, Last - Kept);
            return Unmapped;
        }

        public bool CommitMemory(ulong BaseAddress, ulong Size, uint Protect) => CommitMemory(BaseAddress, Size, Protect, out _);

        internal bool CommitMemory(ulong BaseAddress, ulong Size, uint Protect, out BackendError Error)
        {
            Error = BackendError.None;
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong AlignedBase = BaseAddress & ~(PageSize - 1);
            ulong AlignedEnd = AlignUp(GetRangeEnd(BaseAddress, Size), PageSize);
            Size = AlignedEnd - AlignedBase;
            BaseAddress = AlignedBase;

            if (Size == 0 || WinHelper == null)
                return false;

            if (!TryFindMemoryRegion(BaseAddress, out MemoryRegion Region) || !Region.IsReserved)
            {
                // Brovan's own mappings are backed but not reserved. A commit there only changes protection.
                if (!IsRegionMapped(BaseAddress, Size))
                    return false;

                MemoryProtection MappedProt = WinHelper.ConvertWinProtectToInternal(Protect);
                SpecialProtections MappedSpecial = (Protect & 0x100) != 0 ? SpecialProtections.Guard : SpecialProtections.None;
                if (ProtectMemoryRange(BaseAddress, Size, MappedProt, Protect, MappedSpecial))
                    return true;

                return false;
            }

            if (!TryCommitReservedRange(BaseAddress, Size, Protect, ref Error))
                return false;

            if (WinHelper.ShowCommitInOtherViews(BaseAddress, Size))
                return true;

            Error = _emulator.GetLastError();
            return false;
        }

        private bool TryCommitReservedRange(ulong BaseAddress, ulong Size, uint Protect, ref BackendError Error)
        {
            ulong End = BaseAddress + Size;
            ulong AllocationBase = 0;
            bool AnyCommitted = false;

            for (ulong Cursor = BaseAddress; Cursor < End;)
            {
                if (!TryFindMemoryRegion(Cursor, out MemoryRegion Part) || !Part.IsReserved || Part.IsPlaceholder)
                    return false;

                // TryFindMemoryRegion can hand back a region that ends at or before the address. without
                // this the walk never advances.
                if (GetRangeEnd(Part.BaseAddress, Part.Size) <= Cursor)
                    return false;

                ulong PartBase = Part.AllocationBase != 0 ? Part.AllocationBase : Part.BaseAddress;
                if (AllocationBase == 0)
                    AllocationBase = PartBase;
                else if (PartBase != AllocationBase)
                    return false;

                AnyCommitted |= Part.IsCommitted;
                Cursor = GetRangeEnd(Part.BaseAddress, Part.Size);
            }

            if (AllocationBase == 0)
                return false;

            MemoryProtection NewProt = WinHelper.ConvertWinProtectToInternal(Protect);
            SpecialProtections Special = (Protect & 0x100) != 0 ? SpecialProtections.Guard : SpecialProtections.None;
            MemoryProtection HostProtection = GetGuardedHostProtection(NewProt, Special);

            for (ulong Cursor = BaseAddress; Cursor < End;)
            {
                if (!TryFindMemoryRegion(Cursor, out MemoryRegion Part))
                    return false;

                ulong PartEnd = Math.Min(GetRangeEnd(Part.BaseAddress, Part.Size), End);
                if (!Part.IsCommitted && !MapCommittedPages(Cursor, PartEnd - Cursor, HostProtection, Part.IsWriteWatch))
                {
                    Error = _emulator.GetLastError();
                    UnmapUncommittedPages(BaseAddress, Cursor);
                    return false;
                }

                Cursor = PartEnd;
            }

            if (AnyCommitted && !_emulator.SetMemoryProtection(BaseAddress, Size, HostProtection))
            {
                Error = _emulator.GetLastError();
                UnmapUncommittedPages(BaseAddress, End);
                return false;
            }

            SpliceWinProtectionRange(BaseAddress, End, NewProt, Protect, Special, Committed: true);
            return true;
        }

        private void UnmapUncommittedPages(ulong Start, ulong End)
        {
            for (ulong Cursor = Start; Cursor < End && TryFindMemoryRegion(Cursor, out MemoryRegion Part);)
            {
                ulong PartEnd = Math.Min(GetRangeEnd(Part.BaseAddress, Part.Size), End);
                if (!Part.IsCommitted && !_emulator.UnmapMemory(Cursor, PartEnd - Cursor))
                    Utils.LogError($"[CommitMemory] Could not take back 0x{PartEnd - Cursor:X} bytes at 0x{Cursor:X}: {_emulator.GetLastError()}.");
                Cursor = PartEnd;
            }
        }

        private bool MapCommittedPages(ulong BaseAddress, ulong Size, MemoryProtection Protection, bool WriteWatch)
        {
            if (!_emulator.MapMemory(BaseAddress, Size, Protection))
            {
                Utils.LogError($"[CommitMemory] Host backing allocation failed for 0x{Size:X} bytes at 0x{BaseAddress:X}.");
                return false;
            }

            if (!WriteWatch || _emulator.WatchWrites(BaseAddress, Size, Protection))
                return true;

            Utils.LogError($"[CommitMemory] Could not watch writes to 0x{Size:X} bytes at 0x{BaseAddress:X}: {_emulator.GetLastError()}.");
            _emulator.UnmapMemory(BaseAddress, Size);
            return false;
        }

        internal const ulong WriteWatchChunkPages = 32768;

        internal bool IsWriteWatchRange(ulong Start, ulong Last)
        {
            AddressSpace.AssertLocked(nameof(IsWriteWatchRange));
            if (!TryFindMemoryRegionIndex(Start, out int Index) || !_memory[Index].IsWriteWatch)
                return false;

            ulong AllocationBase = _memory[Index].AllocationBase;
            for (; Index < _memory.Count && _memory[Index].AllocationBase == AllocationBase; Index++)
            {
                if (GetRangeEnd(_memory[Index].BaseAddress, _memory[Index].Size) > Last)
                    return true;
            }

            return false;
        }

        internal bool ResetWrittenPages(ulong Start, ulong End)
        {
            Span<ulong> Pages = stackalloc ulong[(int)(WriteWatchChunkPages / 64)];
            Pages.Fill(ulong.MaxValue);
            bool Reset = true;

            for (ulong Cursor = Start; TryGetNextWriteWatchChunk(ref Cursor, End, out ulong Chunk, out ulong Count);)
            {
                if (_emulator.ResetWrites(Chunk, Count, Pages))
                    continue;

                Utils.LogError($"[WriteWatch] Could not reset 0x{Count:X} pages at 0x{Chunk:X}: {_emulator.GetLastError()}.");
                Reset = false;
            }

            return Reset;
        }

        internal bool TryGetNextWriteWatchChunk(ref ulong Cursor, ulong End, out ulong Chunk, out ulong Pages)
        {
            while (Cursor < End && TryFindMemoryRegion(Cursor, out MemoryRegion Region))
            {
                ulong RunEnd = Math.Min(GetRangeEnd(Region.BaseAddress, Region.Size), End);
                if (Region.IsCommitted && Region.IsWriteWatch)
                {
                    Chunk = Cursor;
                    Cursor = Math.Min(RunEnd, Cursor + WriteWatchChunkPages * PageSize);
                    Pages = (Cursor - Chunk) / PageSize;
                    return true;
                }

                Cursor = RunEnd;
            }

            Chunk = 0;
            Pages = 0;
            return false;
        }

        public bool DecommitMemory(ulong BaseAddress, ulong Size)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (Size == 0)
                return false;

            // The callers keep the range inside one allocation.
            ulong Start = BaseAddress & ~0xFFFUL;
            ulong End = AlignUp(BaseAddress + Size, PageSize);
            if (!TryFindMemoryRegion(Start, out MemoryRegion Region) || !Region.IsReserved || !UnmapCommittedRuns(Region.AllocationBase, Start, End))
                return false;

            SpliceWinProtectionRange(Start, End, MemoryProtection.None, Region.AllocationProtect, SpecialProtections.None, Committed: false);
            return true;
        }

        public bool ReleaseMemory(ulong AllocationBase)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            if (!TryFindMemoryRegionByBase(AllocationBase, out int First, out MemoryRegion Head) ||
                !Head.IsReserved || Head.AllocationBase != AllocationBase)
                return false;

            int Last = First;
            while (Last + 1 < _memory.Count && _memory[Last + 1].AllocationBase == AllocationBase)
                Last++;

            return ReleaseAllocation(AllocationBase, AlignUp(GetRangeEnd(_memory[Last].BaseAddress, _memory[Last].Size), PageSize));
        }

        // NT: the part above End becomes an allocation of its own.
        public bool ReleaseMemoryRange(ulong Start, ulong End)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            FindWinRegionWindow(Start, End, out int First, out int Last);
            if (Last == First)
                return false;

            for (int i = First; i < Last; i++)
            {
                if (!_memory[i].IsReserved)
                    return false;
            }

            if (!UnmapCommittedRuns(_memory[First].AllocationBase, Start, End))
                return false;

            using (AddressSpace.Change())
            {
                MemoryRegion Head = _memory[First];
                MemoryRegion Tail = _memory[Last - 1];
                ulong AllocationBase = Head.AllocationBase;
                ulong TailEnd = GetRangeEnd(Tail.BaseAddress, Tail.Size);

                int Next = First;
                if (Head.BaseAddress < Start)
                {
                    Head.Size = Start - Head.BaseAddress;
                    Head.RequestedSize = Head.Size;
                    Head.PoisonedMemory = default;
                    _memory[Next++] = Head;
                }

                if (TailEnd > End)
                {
                    Tail.BaseAddress = End;
                    Tail.Size = TailEnd - End;
                    Tail.RequestedSize = Tail.Size;
                    Tail.AllocationBase = End;
                    if (Next < Last)
                        _memory[Next++] = Tail;
                    else
                        _memory.Insert(Next++, Tail);
                }

                if (Next < Last)
                    _memory.RemoveRange(Next, Last - Next);

                for (int i = Next; i < _memory.Count && _memory[i].AllocationBase == AllocationBase; i++)
                {
                    MemoryRegion Above = _memory[i];
                    Above.AllocationBase = End;
                    _memory[i] = Above;
                }

                AddFreedRegion(Start, End - Start);
            }
            return true;
        }

        public ulong MapWinMemoryRegion(ulong Address, ulong Size, MemoryProtection Protection, SpecialProtections Special, AllocationType Flags, ulong AllocationBase = 0, uint AllocationProtect = 0, uint Protect = 0, IntPtr HostBacking = default)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong AlignedSize = AlignToPageSize(Size);
            if (Address != 0)
            {
                ulong AlignedAddress = Address & ~0xFFFUL;
                if (IsRegionMapped(AlignedAddress, AlignedSize))
                {
                    Utils.LogError($"[MapWinMemoryRegion] Already mapped memory at {AlignedAddress:X} with size {Size:X} was trying to be mapped again.");
                    return 0;
                }

                MemoryProtection HostProtection = GetGuardedHostProtection(Protection, Special);
                bool Mapped = HostBacking != IntPtr.Zero
                    ? _emulator.MapMemoryShared(AlignedAddress, AlignedSize, HostProtection, HostBacking)
                    : _emulator.MapMemory(AlignedAddress, AlignedSize, HostProtection);
                if (Mapped)
                {
                    ConsumeFreedMemoryRange(AlignedAddress, AlignedSize);

                    uint WinProtect = Protect != 0 ? Protect : WinSysHelper.ToWinProtect(Protection);
                    uint WinAllocationProtect = AllocationProtect != 0 ? AllocationProtect
                        : (Flags & AllocationType.Image) != 0 ? WinSysHelper.PAGE_EXECUTE_WRITECOPY : WinProtect;

                    MemoryRegion Region = new MemoryRegion
                    {
                        BaseAddress = AlignedAddress,
                        Size = Size,
                        RequestedSize = Size,
                        AllocationBase = AllocationBase != 0 ? AllocationBase : AlignedAddress,
                        AllocationProtect = WinAllocationProtect,
                        Protect = WinProtect,
                        IsReserved = true,
                        IsCommitted = true,
                        InitialProtections = Protection,
                        Protections = Protection,
                        SpecialProtections = Special,
                        Flags = Flags
                    };

                    if (Size < AlignedSize)
                        Region.PoisonedMemory = (AlignedAddress + Size, AlignedAddress + AlignedSize);

                    AddMemoryRegion(Region);
                    MergeWinRegionsAround(AlignedAddress, AlignedAddress + AlignedSize);
                    return AlignedAddress;
                }

                return 0;
            }

            if (HostBacking != IntPtr.Zero)
                return 0;

            return MapWinUniqueAddress(Size, Protection, Special, Flags);
        }

        public ulong MapWinUniqueAddress(ulong Size, MemoryProtection Protection, SpecialProtections Special, AllocationType Flags)
        {
            using RankedLock.Scope AddressHold = AddressSpace.Hold();
            ulong AlignedSize = AlignToPageSize(Size);
            if (!TryMapAnywhere(AlignedSize, GetGuardedHostProtection(Protection, Special), out ulong CurrentAddress))
                return 0;

            ConsumeFreedMemoryRange(CurrentAddress, AlignedSize);

            uint WinProtect = WinSysHelper.ToWinProtect(Protection);

            MemoryRegion Region = new MemoryRegion
            {
                BaseAddress = CurrentAddress,
                Size = Size,
                RequestedSize = Size,
                AllocationBase = CurrentAddress,
                AllocationProtect = WinProtect,
                Protect = WinProtect,
                IsReserved = true,
                IsCommitted = true,
                InitialProtections = Protection,
                Protections = Protection,
                SpecialProtections = Special,
                Flags = Flags
            };

            if (Size < AlignedSize)
                Region.PoisonedMemory = (CurrentAddress + Size, CurrentAddress + AlignedSize);

            AddMemoryRegion(Region);
            return CurrentAddress;
        }

        private const ulong MaxExportNameOffset = 0x40;

        private static string ResolveFunctionName(ulong Address, WinModule Module)
        {
            if (Module.Exports == null || Module.Exports.Count == 0)
                return null;

            ulong Rva = Address - Module.MappedBase + Module.OriginalBase;
            ulong BestMatch = 0;
            string BestName = null;

            foreach (var Exp in Module.Exports)
            {
                ulong ExpVa = Exp.Key;
                if (ExpVa <= Rva && ExpVa >= BestMatch)
                {
                    BestMatch = ExpVa;
                    BestName = Exp.Value;
                }
            }

            if (BestName == null)
                return null;

            // Private functions sit between exports, so a far nearest export names some other function.
            ulong Offset = Rva - BestMatch;
            if (Offset > MaxExportNameOffset)
                return null;

            return Offset == 0 ? BestName : $"{BestName}+0x{Offset:X}";
        }

        private static bool InsideWinModule(ulong Address, WinModule Module)
        {
            return Address >= Module.MappedBase && Address < Module.MappedBase + Module.SizeOfImage;
        }

        internal string DescribeAddress(ulong Address)
        {
            WinModule Module = FindModuleByAddress(Address, WinHelper);
            if (Module == null)
                return $"0x{Address:X}";

            string Function = ResolveFunctionName(Address, Module);
            return Function != null
                ? $"{Module.Name}!{Function} (0x{Address:X})"
                : $"{Module.Name}+0x{Address - Module.MappedBase:X} (0x{Address:X})";
        }

        internal void TraceCallStack(string Prefix, int MaxFrames = 16)
        {
            CpuContext Live = new();
            if (!ReadGprBatch(Live))
                return;

            List<StackFrameRecord> Frames = new(MaxFrames);
            PeStackUnwinder.Walk(this, CurrentThread, Live, MaxFrames, Frames);
            foreach (StackFrameRecord Frame in Frames)
                TriggerEventMessage($"{Prefix}     [sp 0x{Frame.Sp:X}] {DescribeAddress(Frame.Ip)}{(Frame.Unwound ? "" : " ?")}", LogFlags.Issues);
        }

        private WinModule FindModuleByAddress(ulong Address, WinSysHelper Helper)
        {
            if (_lastAddressModule != null && Address >= _lastAddressModuleStart && Address < _lastAddressModuleEnd)
                return _lastAddressModule;

            WinModule Module = FindModuleContaining(Helper, Address);
            if (Module != null)
            {
                _lastAddressModule = Module;
                _lastAddressModuleStart = Module.MappedBase;
                _lastAddressModuleEnd = Module.MappedBase + Module.SizeOfImage;
            }

            return Module;
        }

        internal static WinModule FindModuleContaining(WinSysHelper Helper, ulong Address)
        {
            if (Helper == null)
                return null;

            List<WinModule> Modules = Helper.WinModules;
            for (int i = 0; i < Modules.Count; i++)
            {
                if (InsideWinModule(Address, Modules[i]))
                    return Modules[i];
            }

            return null;
        }

        private bool TryGetSectionByAddress(WinModule module, ulong address, out PortableBinarySection section)
        {
            if (address == _lastSectionLookupAddress && ReferenceEquals(module, _lastSectionLookupModule))
            {
                section = _lastSectionLookupResult;
                return true;
            }
            if (TryFindSection(module, address, out section))
            {
                _lastSectionLookupAddress = address;
                _lastSectionLookupResult = section;
                _lastSectionLookupModule = module;
                return true;
            }
            return false;
        }

        internal static bool TryFindSection(WinModule Module, ulong Address, out PortableBinarySection Section)
        {
            foreach (PortableBinarySection Candidate in Module.Sections.Values)
            {
                ulong Start = Module.MappedBase + Candidate.VirtualAddress;
                if (Address >= Start && Address < Start + Math.Max(Candidate.VirtualSize, Candidate.RawSize))
                {
                    Section = Candidate;
                    return true;
                }
            }

            Section = default;
            return false;
        }

        private void InstructionHandler(ulong Address, uint Size)
        {
            CountInstruction();

            bool CftEnabled = this.Debug || (Settings.Flags & LogFlags.General) != 0;
            if (!CftEnabled)
                return;

            EmulatedThread Thread = CurrentThread;
            WinSysHelper Helper = WinHelper;
            if (Thread == null || Helper == null || Helper.WinModules.Count == 0)
                return;

            ulong PreviousRip = Thread.LastRIP;
            WinModule MainModule = Helper.WinModules[0];
            if (this.Debug || InsideWinModule(PreviousRip, MainModule))
            {
                if (this.Debug || InsideWinModule(Address, MainModule))
                {
                    if (TryGetSectionByAddress(MainModule, PreviousRip, out PortableBinarySection PrevSection) &&
                        TryGetSectionByAddress(MainModule, Address, out PortableBinarySection CurrSection) &&
                        IsExecutableSection(PrevSection) &&
                        IsExecutableSection(CurrSection) &&
                        !string.Equals(PrevSection.SectionName, CurrSection.SectionName, StringComparison.OrdinalIgnoreCase))
                    {
                        if ((Settings.Flags & LogFlags.General) != 0)
                            TriggerEventMessage($"[/] [CFT] {MainModule.Name} executable section change: {PrevSection.SectionName} (0x{PreviousRip:X}) -> {CurrSection.SectionName} (0x{Address:X})", LogFlags.General);
                        Thread.LastRIP = Address;
                        return;
                    }
                }
                else if (FindModuleContaining(Helper, Address) == null)
                {
                    if ((Settings.Flags & LogFlags.General) != 0)
                        TriggerEventMessage($"[/] [CFT] {MainModule.Name} (0x{PreviousRip:X}) -> 0x{Address:X} (NO MODULE)", LogFlags.General);
                    Thread.LastRIP = Address;
                    return;
                }

                WinModule CurrentModule = FindModuleByAddress(Address, Helper);
                if (CurrentModule != null)
                {
                    ulong LookupVA = (Address - CurrentModule.MappedBase) + CurrentModule.OriginalBase;
                    if (CurrentModule.Exports.TryGetValue(LookupVA, out string Func) && LastFunc != Func)
                    {
                        LastFunc = Func;
                        WinModule PreviousModule = PreviousRip != 0 ? FindModuleByAddress(PreviousRip, Helper) : null;
                        if ((Settings.Flags & LogFlags.General) != 0)
                            TriggerEventMessage($"[!] [ENTRY] {CurrentModule.Name}!{Func} @ 0x{Address:X} from {PreviousModule?.Name} @ 0x{PreviousRip:X}", LogFlags.General);
                    }
                }
            }

            Thread.LastRIP = Address;
            if (!StopTheReturn)
                return;

            int InstructionSize = Size > (uint)_instructionDisasmBuffer.Length ? _instructionDisasmBuffer.Length : (int)Size;
            if (InstructionSize == 0)
                return;

            if (!ReadMemory(Address, _instructionDisasmBuffer.AsSpan(0, InstructionSize), (uint)InstructionSize))
                return;

            if (InstructionSize < _instructionDisasmBuffer.Length)
                Array.Clear(_instructionDisasmBuffer, InstructionSize, _instructionDisasmBuffer.Length - InstructionSize);

            string disasm = Disassembler.DisassembleToStringEmu(_instructionDisasmBuffer, Address, _binary, 1, false);
            if (Size == 2 && _instructionDisasmBuffer[0] == 0x48 && _instructionDisasmBuffer[1] == 0xCF)
            {
                ulong RSP = _emulator.ReadRegister(Registers.UC_X86_REG_RSP);
                ulong NewRIP = ReadMemoryULong(RSP + 0x0);
                ulong NewRFlags = ReadMemoryULong(RSP + 0x10);
                ulong NewRSP = ReadMemoryULong(RSP + 0x18);
                _emulator.WriteRegister(IPRegister, NewRIP);
                // An iretq in ring 3 cannot change IOPL or IF.
                _emulator.WriteRegister(Registers.UC_X86_REG_EFLAGS, UserModeFlags.Clamp(NewRFlags));
                _emulator.WriteRegister(Registers.UC_X86_REG_RSP, NewRSP);
            }

            WinModule Module = FindModuleByAddress(Address, Helper);
            string FunctionInfo = Module != null ? ResolveFunctionName(Address, Module) : null;

            if (Module != null && FunctionInfo != null)
                Console.WriteLine($"(MODULE: {Module.Name} | FUNC: {FunctionInfo}) 0x{Address:X}: {disasm}");
            else if (Module != null)
                Console.WriteLine($"(MODULE: {Module.Name}) 0x{Address:X}: {disasm}");
            else
                Console.WriteLine($"0x{Address:X}: {disasm}");
        }

        internal void EnsureInstructionHook()
        {
            if (InstructionHook == null)
                InstructionHook = InstructionHandler;
            _emulator.AddCodeHook(1, 0, InstructionHook);
        }

        internal static byte[] GetApiSetMapBlob()
        {
            return LazyApiSetMapBlob.Value;
        }

        private const uint ApiSetSchemaVersion = 6;
        private const int ApiSetHeaderBytes = 28;
        private const int ApiSetEntryBytes = 24;
        private const int ApiSetHashBytes = 8;
        private const int ApiSetValueBytes = 20;

        // Follows ApiSetResolveToHost in ntdll. An empty Host means the contract has no host.
        internal static bool TryResolveApiSetHost(string Name, string Importer, out string Host)
        {
            Host = null;

            if (!Name.StartsWith("api-", StringComparison.OrdinalIgnoreCase) && !Name.StartsWith("ext-", StringComparison.OrdinalIgnoreCase))
                return false;

            ReadOnlySpan<char> Contract = Name.AsSpan(0, Name.LastIndexOf('-'));
            ReadOnlySpan<byte> Map = GetApiSetMapBlob();
            if (!TryFindApiSetEntry(Map, Contract, out ReadOnlySpan<byte> Entry))
                return false;

            uint ValueOffset = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(16));
            uint ValueCount = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(20));
            if (ValueOffset > Map.Length || ValueCount > (Map.Length - ValueOffset) / ApiSetValueBytes)
                return false;

            ReadOnlySpan<char> HostName = default;
            for (uint Value = 0; Value < ValueCount; Value++)
            {
                ReadOnlySpan<byte> ValueEntry = Map.Slice((int)(ValueOffset + Value * ApiSetValueBytes), ApiSetValueBytes);
                if (Value != 0 && (Importer == null || !TryReadApiSetString(Map, BinaryPrimitives.ReadUInt32LittleEndian(ValueEntry.Slice(4)),
                        BinaryPrimitives.ReadUInt32LittleEndian(ValueEntry.Slice(8)), out ReadOnlySpan<char> ValueImporter)
                    || !ValueImporter.Equals(Importer, StringComparison.OrdinalIgnoreCase)))
                    continue;

                if (!TryReadApiSetString(Map, BinaryPrimitives.ReadUInt32LittleEndian(ValueEntry.Slice(12)),
                        BinaryPrimitives.ReadUInt32LittleEndian(ValueEntry.Slice(16)), out HostName))
                    return false;
            }

            Host = HostName.ToString();
            return true;
        }

        private static bool TryFindApiSetEntry(ReadOnlySpan<byte> Map, ReadOnlySpan<char> Contract, out ReadOnlySpan<byte> Entry)
        {
            Entry = default;
            if (Map.Length < ApiSetHeaderBytes || BinaryPrimitives.ReadUInt32LittleEndian(Map) != ApiSetSchemaVersion)
                return false;

            uint Count = BinaryPrimitives.ReadUInt32LittleEndian(Map.Slice(12));
            uint EntryOffset = BinaryPrimitives.ReadUInt32LittleEndian(Map.Slice(16));
            uint HashOffset = BinaryPrimitives.ReadUInt32LittleEndian(Map.Slice(20));
            uint HashFactor = BinaryPrimitives.ReadUInt32LittleEndian(Map.Slice(24));
            if (EntryOffset > Map.Length || HashOffset > Map.Length
                || Count > (Map.Length - EntryOffset) / ApiSetEntryBytes || Count > (Map.Length - HashOffset) / ApiSetHashBytes)
                return false;

            uint Hash = 0;
            foreach (char Character in Contract)
                Hash = Hash * HashFactor + char.ToLowerInvariant(Character);

            int Low = 0;
            int High = (int)Count - 1;
            while (Low <= High)
            {
                int Middle = Low + (High - Low) / 2;
                ReadOnlySpan<byte> HashEntry = Map.Slice((int)HashOffset + Middle * ApiSetHashBytes);
                uint EntryHash = BinaryPrimitives.ReadUInt32LittleEndian(HashEntry);
                if (EntryHash < Hash)
                {
                    Low = Middle + 1;
                    continue;
                }

                if (EntryHash > Hash)
                {
                    High = Middle - 1;
                    continue;
                }

                uint Index = BinaryPrimitives.ReadUInt32LittleEndian(HashEntry.Slice(4));
                if (Index >= Count)
                    return false;

                Entry = Map.Slice((int)(EntryOffset + Index * ApiSetEntryBytes), ApiSetEntryBytes);
                return TryReadApiSetString(Map, BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(4)), BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(12)), out ReadOnlySpan<char> Name)
                    && Contract.Equals(Name, StringComparison.OrdinalIgnoreCase);
            }

            return false;
        }

        private static bool TryReadApiSetString(ReadOnlySpan<byte> Map, uint Offset, uint Length, out ReadOnlySpan<char> Value)
        {
            Value = default;
            if (Offset > Map.Length || Length > Map.Length - Offset || (Length & 1) != 0)
                return false;

            Value = MemoryMarshal.Cast<byte, char>(Map.Slice((int)Offset, (int)Length));
            return true;
        }
    }

    internal static class RegionMerge
    {
        public static bool CanMerge(in MemoryRegion Left, in MemoryRegion Right)
        {
            return BinaryEmulator.GetRangeEnd(Left.BaseAddress, Left.Size) == Right.BaseAddress &&
                   Left.AllocationBase == Right.AllocationBase &&
                   Left.AllocationProtect == Right.AllocationProtect &&
                   Left.Protect == Right.Protect &&
                   Left.IsReserved == Right.IsReserved &&
                   Left.IsCommitted == Right.IsCommitted &&
                   Left.IsSecured == Right.IsSecured &&
                   Left.IsNoChange == Right.IsNoChange &&
                   Left.IsWriteWatch == Right.IsWriteWatch &&
                   Left.IsPlaceholder == Right.IsPlaceholder &&
                   Left.FromPlaceholder == Right.FromPlaceholder &&
                   Left.Protections == Right.Protections &&
                   Left.InitialProtections == Right.InitialProtections &&
                   Left.SpecialProtections == Right.SpecialProtections &&
                   Left.Flags == Right.Flags;
        }

        /// <summary>
        /// Collapses adjacent regions carrying identical attributes inside <paramref name="First"/>..
        /// <paramref name="Last"/> and returns the index of the last entry that survived. Slots between
        /// the returned index and <paramref name="Last"/> are stale and belong to the caller to drop.
        /// </summary>
        public static int MergeWindow(Span<MemoryRegion> Regions, int First, int Last)
        {
            int Write = First;
            for (int Read = First + 1; Read <= Last; Read++)
            {
                ref MemoryRegion Current = ref Regions[Write];
                ref readonly MemoryRegion Next = ref Regions[Read];

                if (CanMerge(in Current, in Next))
                {
                    Current.Size += Next.Size;
                    Current.RequestedSize = Current.Size;
                    continue;
                }

                Write++;
                if (Write != Read)
                    Regions[Write] = Next;
            }

            return Write;
        }
    }
}
