using System;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection.PortableExecutable;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Emulation.OS.Windows;
using Brovan.Core.Emulation.OS.Windows.Session;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Helpers;
using Brovan.Core.Helpers.WindowsImage;
using static Brovan.Core.Emulation.OS.Windows.WinSysHelper;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.Guests
{
    public enum WindowsBlobLaunchMode
    {
        Ntdll = 1,
        Direct = 2
    }

    internal sealed class WindowsGuest : IGuestEnvironment
    {
        public GuestOsKind Os => GuestOsKind.Windows;

        public bool SupportsConcurrentSyscalls => true;

        // The control-flow trace of the instruction hook walks the module list, and the KUSER hook without host
        // pointers writes through the backend under KernelLock.
        public bool InRunCallbacksAllowWorkers(BinaryEmulator Instance)
            => !Instance.Debug && (Instance.Settings.Flags & LogFlags.General) == 0
               && WinHelper?.KuserSharedData?.HasHostPointers != false;

        public ulong StackSize { get; private set; }
        private ulong StackCommit;
        private bool RandomizeThreadStacks = true;

        private ulong StackOffsetSlots(int Range) => RandomizeThreadStacks ? (ulong)Random.Shared.Next(Range) : 0;

        public ulong PEB { get; internal set; }

        // The 64-bit PEB a WOW64 process also owns. SysWOW64 modules reach it through the TEB and read it with x64 offsets.
        public ulong NativePEB { get; internal set; }
        public ulong ProcessParams { get; internal set; }
        public ulong ApiSetMap { get; internal set; }
        public ulong ProcessActivationContext { get; internal set; }
        public AppxProcessIdentity PackageIdentity { get; private set; }
        public ulong WowSyscallGate { get; internal set; }
        public ulong GuestGdt { get; internal set; }

        private const uint GdtCodeIndex = 4;
        private const uint GdtDataIndex = 5;
        private const uint GdtFsIndex = 10;
        private const ulong GdtCodeSelector = GdtCodeIndex << 3;
        private const ulong GdtDataSelector = GdtDataIndex << 3;
        private const ulong GdtFsSelector = GdtFsIndex << 3;
        private const uint GdtSize = 0x1000;
        internal const ulong NtUserCodeSelector = 0x33;
        internal const ulong NtUserCodeSelector32 = 0x23;
        internal const ulong NtUserDataSelector = 0x2B;
        internal const ulong NtUserTebSelector32 = 0x53;
        private const byte GdtCodeAccess = 0x9B;
        private const byte GdtDataAccess = 0x93;
        private const byte GdtGranularityDefault = 0xC;
        private const byte GdtGranularityLongMode = 0xA;

        // NT: PEB BitField.
        private const byte PebIsPackagedProcess = 0x10;
        private const byte PebIsAppContainer = 0x20;

        // NT uses 30 days, and ntdll waits on critical sections with no timeout when this is over an hour.
        private const ulong CriticalSectionTimeout = unchecked((ulong)(-2592000L * 10000000));
        private const ulong ProcessParametersPackageDependencyData64 = 0x400;

        private const uint Wow64InfoOffset = 0x490;
        private const uint Wow64TlsWow64InfoOffset = 0xE10 + 10 * 4;
        private const uint TebWowTebOffset32 = 0xFDC;
        private const uint TebWowTebOffset64 = 0x180C;

        private const uint TebStaticUnicodeMaximumLength64 = 0x125A;
        private const uint TebStaticUnicodeBufferPointer64 = 0x1260;
        private const uint TebStaticUnicodeBuffer64 = 0x1268;
        private const uint TebStaticUnicodeMaximumLength32 = 0xBFA;
        private const uint TebStaticUnicodeBufferPointer32 = 0xBFC;
        private const uint TebStaticUnicodeBuffer32 = 0xC00;
        private const ushort StaticUnicodeBufferBytes = 0x20A;
        private const uint NativeTebWow64InfoSlotOffset = 0x1480 + 10 * 8;
        private const uint PageSize = 0x1000;
        public ulong LdrInitializeThunk { get; internal set; }
        public ulong RtlUserThreadStart { get; internal set; }
        public WinSysHelper WinHelper { get; internal set; }

        private readonly BlobData _blob;
        private readonly WindowsBlobLaunchMode _blobLaunchMode;
        private SyscallDispatchTable<WinSyscallEntry> WinSyscallTable = SyscallDispatchTable<WinSyscallEntry>.Empty;
        private WinModule _ntdllModule;
        private int _hostJobsEnded;
        private bool _hostJobsDrained;
        private const int HostJobDrainMilliseconds = 10000;
        private const int ProcessStartEndMilliseconds = 10000;
        private const int BorrowedFrameEndMilliseconds = 5000;
        private const int TrayEndMilliseconds = 1000;

        // The pass comes within one idle slice and then waits for others, so twice their bounds covers all of it.
        private const int ExitRequestMilliseconds = 2 * (SharedObjectClient.EndMilliseconds + RemoteCalls.EndMilliseconds);

        // The exit that a thread off the scheduler pass asked for, until the pass or that thread publishes it.
        private uint _requestedExit;
        private int _exitRequested;
        private readonly ManualResetEventSlim _ranDown = new ManualResetEventSlim(false);

        private bool UsesDirectBlobStartup => IsBlob && _blobLaunchMode == WindowsBlobLaunchMode.Direct;

        /// <summary>
        /// Indicates whether the Windows guest should treat the input as a raw blob instead of a PE image.
        /// </summary>
        internal bool IsBlob { get; }

        internal ulong BlobMappedBase => _blob?.MappedBase ?? 0;

        private const ulong TebSameTebFlagsOffset64 = 0x17EE;
        private const ulong TebSameTebFlagsOffset32 = 0xFCA;

        internal const ulong TebStackBaseOffset64 = 0x08;
        internal const ulong TebStackLimitOffset64 = 0x10;
        internal const ulong TebDeallocationStackOffset64 = 0x1478;
        internal const ulong TebStackBaseOffset32 = 0x04;
        internal const ulong TebStackLimitOffset32 = 0x08;
        internal const ulong TebDeallocationStackOffset32 = 0xE0C;
        private const ushort TEB_SAME_TEB_FLAG_SKIP_THREAD_ATTACH = 0x0008;
        private const ushort TEB_SAME_TEB_FLAG_INITIAL_THREAD = 0x0400;
        private const ushort TEB_SAME_TEB_FLAG_LOADER_WORKER = 0x2000;
        private const ushort TEB_SAME_TEB_FLAG_SKIP_LOADER_INIT = 0x4000;
        internal const uint THREAD_CREATE_FLAGS_CREATE_SUSPENDED = 0x1;
        internal const uint THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH = 0x2;
        internal const uint THREAD_CREATE_FLAGS_HIDE_FROM_DEBUGGER = 0x4;
        internal const uint THREAD_CREATE_FLAGS_LOADER_WORKER = 0x10;
        internal const uint THREAD_CREATE_FLAGS_SKIP_LOADER_INIT = 0x20;

        /// <summary>
        /// Creates a Windows guest for a PE image or, when blob data is supplied, a raw Windows blob.
        /// </summary>
        /// <param name="Blob">Optional raw blob mapping information.</param>
        /// <param name="BlobLaunchMode">Startup path to use for raw blobs.</param>
        public WindowsGuest(BlobData Blob = null!, WindowsBlobLaunchMode BlobLaunchMode = WindowsBlobLaunchMode.Ntdll)
        {
            _blob = Blob;
            _blobLaunchMode = BlobLaunchMode;
            IsBlob = Blob != null;
        }

        public ulong GetCurrentTeb(BinaryEmulator Instance)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Instance.CurrentThread);
            if (State == null)
                return 0;

            return State.Teb;
        }

        /// <summary>
        /// Returns the TEB the running thread is seen through with x64 offsets.
        /// </summary>
        /// <param name="Instance">The emulator instance.</param>
        /// <returns>The native TEB, or the only TEB for a 64-bit guest.</returns>
        public ulong GetCurrentNativeTeb(BinaryEmulator Instance)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Instance.CurrentThread);
            if (State == null)
                return 0;

            return State.NativeTeb != 0 ? State.NativeTeb : State.Teb;
        }

        public void Initialize(BinaryEmulator Instance, BinaryFile Binary)
        {
            if (!Instance.IsArchX86Guest)
                throw new Exception("Windows guest supports only x86/x64.");

            if (Binary.FileFormat != BinaryFormat.PE)
            {
                if (!IsBlob)
                    return;

                InitializeBlob(Instance, Binary);
                return;
            }

            StackSize = Binary.Architecture == BinaryArchitecture.x64 ? Binary.PE.OptionalHeader64.SizeOfStackReserve : Binary.PE.OptionalHeader32.SizeOfStackReserve;
            StackCommit = Binary.Architecture == BinaryArchitecture.x64 ? Binary.PE.OptionalHeader64.SizeOfStackCommit : Binary.PE.OptionalHeader32.SizeOfStackCommit;

            // NT sets StackRandomizationDisabled unless the image is ASLR-relocated or IL-only (PspApplyMitigationOptions).
            RandomizeThreadStacks = Binary.PE.ILOnly || BinaryEmulator.IsDynamicallyRelocatable(Binary);
            WinModule Module = Instance.MapProgramImage(Binary);

            if (!string.IsNullOrEmpty(Binary.Location) && File.Exists(Binary.Location))
            {
                Module.Name = GeneralHelper.IO.GetWindowsFileName(Instance.GuestImagePath);
                Module.Path = Instance.GuestImagePath;
            }

            PrepareWinEnvironment(Instance, Module);
        }

        /// <summary>
        /// Maps a raw Windows blob and prepares it as the main module for the Windows guest.
        /// </summary>
        /// <param name="Instance">The emulator instance.</param>
        /// <param name="Binary">The raw blob binary wrapper.</param>
        private void InitializeBlob(BinaryEmulator Instance, BinaryFile Binary)
        {
            ReadOnlySpan<byte> Data = Binary.GetBinaryData();
            ulong BlobSize = Instance.AlignToPageSize((ulong)Math.Max(Data.Length, 1));
            ulong RequestedBase = _blob?.LoadAddress ?? 0;
            ulong MappedBase;

            if (RequestedBase == 0 || Instance.IsRegionMapped(RequestedBase, BlobSize))
                MappedBase = Instance.MapWinUniqueAddress(BlobSize, MemoryProtection.All, SpecialProtections.None, AllocationType.Image);
            else
                MappedBase = Instance.MapWinMemoryRegion(RequestedBase, BlobSize, MemoryProtection.All, SpecialProtections.None, AllocationType.Image, RequestedBase);

            if (MappedBase == 0)
                throw new InvalidOperationException("Failed to map the Windows blob image.");

            if (Data.Length != 0)
                Instance._emulator.WriteMemory(MappedBase, Data);

            if (_blob != null)
                _blob.MappedBase = MappedBase;

            StackSize = (_blob?.StackSize).GetValueOrDefault();
            if (StackSize == 0)
                StackSize = Binary.Architecture == BinaryArchitecture.x64 ? 0x200000UL : 0x100000UL;

            ulong GuestEntry = MappedBase;
            if (_blob != null && _blob.EntryAddress != 0)
            {
                ulong EntryAddress = _blob.EntryAddress;
                if (_blob.LoadAddress != 0 && EntryAddress >= _blob.LoadAddress && EntryAddress < _blob.LoadAddress + BlobSize)
                    GuestEntry = MappedBase + (EntryAddress - _blob.LoadAddress);
                else
                    GuestEntry = EntryAddress;
            }

            if (MappedBase != 0 && GuestEntry >= MappedBase && GuestEntry - MappedBase <= uint.MaxValue)
                Binary.EntryPoint = (uint)(GuestEntry - MappedBase);

            WinModule Module = new WinModule
            {
                Architecture = Binary.Architecture,
                MappedBase = MappedBase,
                OriginalBase = RequestedBase != 0 ? RequestedBase : MappedBase,
                SizeOfImage = BlobSize,
                EntryPoint = GuestEntry,
                Name = !string.IsNullOrWhiteSpace(Instance.GuestImagePath) ? GeneralHelper.IO.GetWindowsFileName(Instance.GuestImagePath) : "blob.bin",
                Path = Instance.GuestImagePath
            };

            PrepareWinEnvironment(Instance, Module);
        }

        public void Start(BinaryEmulator Instance)
        {
            if (WinHelper == null)
                return;

            if (WinHelper.WinModules.Count != 0 && Instance.Threads.TryGetValue((uint)CreateInitialThread(Instance), out EmulatedThread Thread)
                && Thread != null)
            {
                Instance.LoadContext(Thread);
                Instance.RunMlfqScheduler();
            }

            WinHelper.KernelFiles?.Dispose();
            WinSysHelper.ReportProcessLocks();
        }

        public void Shutdown(BinaryEmulator Instance)
        {
            if (WinHelper == null)
                return;

            WinHelper.KernelObjects?.Cells.Close();
            WinHelper.KernelObjects = null;
            WinHelper.HandleManager.DropKernelSlots();
            EndBorrowedFrames(Instance);
            OS.Windows.Win32k.Win32kDxgk.EndDisplayProbe();
            WinHelper.EndNetworkProbe();
            using (Instance.KernelLock.EnterScope())
                WinHelper.EndDirectoryWatches();
            WinHelper.Composition.Compositor.End();
            CloseGpuShares(Instance);

            using (Instance.SchedulerLock.EnterScope())
            {
                foreach (EmulatedThread Thread in Instance.Threads.Values)
                    WinEmulatedThread.TryGetState(Thread)?.DropIoEvent();
            }

            // A job still running may read the registry and the RPCSS table, so they stay until the process ends.
            bool JobsEnded = EndHostJobs(Instance);
            CloseSectionFiles(Instance);
            if (!JobsEnded)
            {
                Instance.HostReadersDone = Instance.HostReadersDone == null
                    ? WinHelper.HostJobs.Retired
                    : Task.WhenAll(Instance.HostReadersDone, WinHelper.HostJobs.Retired);
                return;
            }

            using (Instance.KernelLock.EnterScope())
            {
                foreach (EmulatedThread Thread in Instance.Threads.Values)
                    WinEmulatedThread.TryGetState(Thread)?.DropHostWork();
                OS.Windows.RPC.Ports.AudioSrvPortHandler.StopStreams(Instance);
                WinHelper.AfdRequests.ReleaseAll(Instance);
                AlpcMessaging.ReleaseRemote(Instance);
                RemoteWindowSend.Release();
                RemoteCalls.Release(Instance);
                WinHelper.RemoteThreads.Close();
                SharedObjectHome.Close();
                RpcssSessionTable.Close();
                WinHelper.UnloadAppHives();
                WinHelper.KernelFiles?.Dispose();
                WinHelper.Composition.ReleaseAll(Instance);
                WinHelper.DxgkProcess.ReleaseAll(Instance);
                WinHelper.RegManager.Dispose();
            }

            GuestSession.CloseCells();
        }

        public bool StaysEnded => true;

        public string DescribeGuest(BinaryEmulator Instance)
        {
            if (Instance.WinHelper == null || !Instance.WinHelper.TryGetSystemFileVersion("ntdll.dll", out ushort Build, out ushort Revision))
                return "Windows, build unknown";

            return "Windows 10.0." + Build + "." + Revision + (GeneralHelper.IsWindows ? " (host)" : " (imported)");
        }

        public GuestEndDescription DescribeEnd(BinaryEmulator Instance, uint Status)
        {
            // Below the warning severity an exit code is a number the program chose, not an NTSTATUS.
            if (Status is not 0 and < 0x80000000)
                return new GuestEndDescription(null, "The program ended with code " + Status, null);

            NTSTATUS Code = (NTSTATUS)Status;
            string Name = Enum.IsDefined(Code) ? Code.ToString() : null;
            string Phrase = Code switch
            {
                NTSTATUS.STATUS_SUCCESS => "The program closed",
                NTSTATUS.STATUS_ACCESS_VIOLATION => "The program crashed (access violation)",
                NTSTATUS.STATUS_STACK_OVERFLOW => "The program crashed (stack overflow)",
                NTSTATUS.STATUS_ILLEGAL_INSTRUCTION => "The program crashed (illegal instruction)",
                NTSTATUS.STATUS_PRIVILEGED_INSTRUCTION => "The program crashed (privileged instruction)",
                NTSTATUS.STATUS_INTEGER_DIVIDE_BY_ZERO => "The program crashed (divide by zero)",
                NTSTATUS.STATUS_HEAP_CORRUPTION => "The program crashed (heap corruption)",
                NTSTATUS.STATUS_STACK_BUFFER_OVERRUN => "The program stopped itself after a fatal error",
                NTSTATUS.STATUS_DLL_NOT_FOUND => "A DLL the program needs is missing",
                NTSTATUS.STATUS_ENTRYPOINT_NOT_FOUND or NTSTATUS.STATUS_ORDINAL_NOT_FOUND => "A DLL lacks a function the program needs",
                NTSTATUS.STATUS_DLL_INIT_FAILED => "A DLL the program needs failed to start",
                NTSTATUS.STATUS_INVALID_IMAGE_FORMAT => "A program file is damaged or built for another system",
                NTSTATUS.STATUS_NO_MEMORY => "The program ran out of memory",
                NTSTATUS.STATUS_CONTROL_C_EXIT => "The program was interrupted",
                _ => null,
            };

            string Module = null;
            string Details = null;
            WinSysHelper Helper = Instance.WinHelper;
            GuestFault Fault = Helper?.FindFault(Status);
            if (Fault != null)
            {
                Module = Instance.DescribeAddress(Fault.FaultAddress);
                Details = Fault.Describe(Instance);
            }

            return new GuestEndDescription(Name, Phrase, Module, Details);
        }

        // Exit codes of paths that did not publish one are not recorded, so only the RPCSS region is given up here.
        public void OnGuestEnded(BinaryEmulator Instance)
        {
            if (WinHelper == null)
                return;

            // A child that still starts opens the mappings of the sections it inherits.
            GuestProcessLauncher.EndStarts(Instance, ProcessStartEndMilliseconds);
            EndFileMappings(Instance);
            RpcssSessionTable.End();
            EndHostJobs(Instance);
            CloseSectionFiles(Instance);
            CloseGpuShares(Instance);
            using (Instance.KernelLock.EnterScope())
                RunDown(Instance);
            if (!OS.SharedHelpers.HostTray.WaitUntilEmpty(TrayEndMilliseconds))
                Utils.LogError("[-] The host still shows an icon of this program, because its shell does not answer.");
            SharedObjectHome.HandOverAndRetireMailbox(Instance);
            Direct3DRuntimeChoice.OnGuestEnded();
        }

        // A frame can name a swapchain buffer's rows, which backend dispose frees, so a draw of one ends first.
        private void EndBorrowedFrames(BinaryEmulator Instance)
        {
            if (WinHelper.GuiManager is not { } Gui)
                return;

            OS.Windows.Win32k.FrameRows.Count(OS.Windows.Win32k.FrameRows.Event.GuestEndWait);
            if (Gui.EndBorrowedFrames(BorrowedFrameEndMilliseconds))
            {
                using (Instance.KernelLock.EnterScope())
                    WinHelper.ForeignFrames.Close();
                return;
            }

            OS.Windows.Win32k.FrameRows.Count(OS.Windows.Win32k.FrameRows.Event.GuestEndTimeout);
            Instance.HostReadersDone = Gui.BorrowedReadsEnded;
            Utils.LogError("[-] A window frame was still drawing guest memory at guest end, so the backend stays until that draw ends.");
        }

        private void CloseSectionFiles(BinaryEmulator Instance)
        {
            using (Instance.KernelLock.EnterScope())
                WinHelper.CloseSectionFiles();
        }

        private void CloseGpuShares(BinaryEmulator Instance)
        {
            using (Instance.KernelLock.EnterScope())
                WinHelper.DxgkProcess.CloseHostGpuShares();
        }

        // Admission ends, every answer still owed is abandoned and every served context runs down while its cleanup
        // can still start, then the jobs drain off KernelLock.
        private bool EndHostJobs(BinaryEmulator Instance)
        {
            if (Interlocked.Exchange(ref _hostJobsEnded, 1) != 0)
                return _hostJobsDrained;

            using (Instance.KernelLock.EnterScope())
            {
                WinHelper.HostJobs.Close();
                AlpcMessaging.EndServedClients(Instance);
                OS.Windows.RPC.Ports.RpcssLaunch.ForgetAll();
                WinHelper.HostJobs.Seal();
            }

            _hostJobsDrained = WinHelper.HostJobs.Drain(HostJobDrainMilliseconds);
            if (!_hostJobsDrained)
                Utils.LogError("[-] A host job did not end at guest end. Its result is given up when it ends.");
            return _hostJobsDrained;
        }

        public void OnThreadTerminated(BinaryEmulator Instance, EmulatedThread Thread)
        {
            Instance.WinHelper?.ReleaseThreadResources(Thread);
        }

        public void OnThreadEnded(BinaryEmulator Instance, EmulatedThread Thread)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null)
                return;

            if (Thread.WaitActive || State.WaitKind != WindowsWaitKind.None)
                Instance.WinHelper?.ClearWaitState(Thread);
            State.DropIoEvent();
            State.EndObject?.SignalEnded();
            SharedObjectClient.QueueThreadEnd(Thread, State);
            WinHelper?.RemoteThreads.End(Thread, WinHelper.RemoteThreads.TicketOf(Thread), unchecked((uint)Thread.ExitCode));
        }

        public void OnDebuggerRegistersWritten(BinaryEmulator Instance, EmulatedThread Thread) =>
            WinEmulatedThread.TryGetState(Thread)?.DropIoEvent();

        public void OnThreadContextLoaded(BinaryEmulator Instance, EmulatedThread Thread)
        {
            if (Thread == null)
                return;

            ulong Teb = WinEmulatedThread.GetState(Thread).Teb;
            if (Teb == 0)
                return;

            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                Instance._emulator.WriteRegister(Registers.UC_X86_REG_GS_BASE, Teb);

                if (GuestGdt != 0)
                {
                    Instance._emulator.WriteRegister(Registers.UC_X86_REG_CS, GdtCodeSelector);
                    Instance._emulator.WriteRegister(Registers.UC_X86_REG_SS, GdtDataSelector);
                }
            }
            else
            {
                if (GuestGdt != 0)
                {
                    Instance._emulator.WriteRegister(Registers.UC_X86_REG_CS, GdtCodeSelector);
                    Instance._emulator.WriteRegister(Registers.UC_X86_REG_SS, GdtDataSelector);
                    Instance._emulator.WriteRegister(Registers.UC_X86_REG_DS, GdtDataSelector);
                    Instance._emulator.WriteRegister(Registers.UC_X86_REG_ES, GdtDataSelector);
                    Instance._emulator.WriteRegister(Registers.UC_X86_REG_FS, GdtFsSelector);
                }
                Instance._emulator.WriteRegister(Registers.UC_X86_REG_FS_BASE, Teb);
            }
        }

        public bool TryGetSegmentBase(EmulatedThread Thread, out ulong Base)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            Base = State?.Teb ?? 0;
            return Base != 0 && !State!.LoaderThunkPending;
        }

        public bool NeedsLiveRegisters(EmulatedThread Thread) => HasWorkBeforeRun(WinEmulatedThread.GetState(Thread));

        // The answer to a connect reaches its port when the thread that connected starts to wait.
        public bool WaitsInHost(EmulatedThread Thread) => WinEmulatedThread.GetState(Thread).AwaitedConnectReplies != 0;

        // Ring 0 finds the thread only while its word holds the alert.
        public unsafe void OnPlaceOpened(BinaryEmulator Instance, EmulatedThread Thread)
        {
            WinEmulatedThread.GetState(Thread).KeepAlertIn(Thread.GuestWord);
            WinHelper.KernelAlerts?.NotePlace(Thread, Thread.Place);
        }

        public unsafe void OnPlaceClosing(BinaryEmulator Instance, EmulatedThread Thread)
        {
            WinHelper.KernelAlerts?.NotePlace(Thread, 0);
            WinEmulatedThread.GetState(Thread).KeepAlertIn(null);
        }

        public int ReportedProcessors => (int)(WinHelper?.ProcessorCount ?? 1);

        public string DescribeGuestKernel() => WinHelper?.KernelObjects is KernelObjects Objects ? $"objects {Objects.Describe()}" : null;

        public void OnParkedThreadTaken(BinaryEmulator Instance, EmulatedThread Thread, GuestWaitClient Client, ulong Argument, long Deadline, bool Expired)
        {
            if (Client == GuestWaitClient.Alerts)
                WinHelper.KernelAlerts.TakeParked(Thread, Argument, Deadline, Expired);
            else if (Client == GuestWaitClient.Objects)
                WinHelper.KernelObjects!.TakeParked(Thread, Argument, Deadline, Expired);
            else if (Client == GuestWaitClient.Delay)
                KernelDelays.TakeParked(Instance.GuestThreads!, Thread, Argument, Deadline, Expired);
        }

        private static bool HasWorkBeforeRun(WindowsThreadState State) => State.LoaderThunkPending || State.DispatchException
            || (State.PendingUserApcs != null && State.PendingUserApcs.Count != 0);

        public bool HasPendingGuestWork(BinaryEmulator Instance, EmulatedThread Thread)
        {
            Instance.SchedulerLock.AssertHeld(nameof(HasPendingGuestWork));
            if (Thread == null)
                return false;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.DispatchException)
                return true;

            return WinHelper != null && WinHelper.CanDispatchUserApc(Thread);
        }

        public bool PollHostWork(BinaryEmulator Instance)
        {
            if (WinHelper == null)
                return false;

            // A home abandons for its own ended threads before it serves what other members sent.
            if (SharedObjectClient.IsDue)
                SharedObjectClient.Pump(Instance);

            SessionPump.Run(Instance);

            if (WinHelper.HostJobs.HasFinished)
                WinHelper.HostJobs.Advance(Instance);

            if (SharedObjectHome.ExpireDue)
                SharedObjectHome.Expire();

            if (SharedObjectHome.SweepDue)
                SharedObjectHome.SweepEnded();

            if (WinHelper.RemoteThreads.IsDue)
                WinHelper.RemoteThreads.Service();

            if (WinHelper.ForeignWindows.HasUnsent)
                WinHelper.ForeignWindows.SendUnsent(Instance);

            if (WinHelper.ForeignFrames.IsDue)
                WinHelper.ForeignFrames.Service();

            if (Placement.DelayMs == HostWorkDelay.Due)
                Placement.Service(Instance);

            if (RemoteWindowSend.IsDue)
                RemoteWindowSend.Service(Instance);

            if (RemoteCalls.HasPending)
                RemoteCalls.Service(Instance);

            if (OS.Windows.RPC.Ports.ScmRun.IsDue(WinHelper))
                OS.Windows.RPC.Ports.ScmRun.Advance(Instance);

            if (AlpcMessaging.HasExpiredAnswers)
                AlpcMessaging.AbandonExpiredAnswers(Instance);

            if (WinHelper.Consoles is { DelayMs: HostWorkDelay.Due } Consoles)
                Consoles.Service(Instance);

            if (WinHelper.PendingIo.Count != 0)
                WinHelper.PendingIo.Poll(Instance);

            if (WinHelper.AfdRequests.HasWork)
                WinHelper.AfdRequests.Service(Instance);

            bool WorkersStarted = !WinHelper.WorkerFactoryArrivals.IsEmpty && WorkerFactoryHelper.ServiceArrivals(Instance, WinHelper.WorkerFactoryArrivals);

            // A thread that polls drains host input in its own syscall, where raw input and activation name that thread.
            if (Win32kHelper.IsHostInputAwaited(Instance))
                Win32kHelper.DrainHostEvents(Instance);

            bool ConnectsFinished = WinHelper.AfdConnects.HasFinished;
            return Instance.RefreshWindowsTimersAndWakeWaiters() || ConnectsFinished || WorkersStarted;
        }

        private readonly BackgroundPlacement Placement = new BackgroundPlacement();

        private enum HostWork
        {
            Doorbell,
            HostJobs,
            RemoteCalls,
            ForeignWindows,
            ForeignFrames,
            RemoteWindowSends,
            RemoteThreads,
            RemoteProcesses,
            AlpcAnswers,
            SharedObjectHome,
            SharedObjectClient,
            Services,
            Consoles,
            PendingIo,
            WorkerFactories,
            Sockets,
            SocketConnects,
            Dxgk,
            Composition,
            WindowsTimers,
            HostInput,
            BackgroundPlacement,
        }

        private static readonly string[] _hostWorkNames = Enum.GetNames<HostWork>();

        public string[] HostWorkNames => _hostWorkNames;

        private int HostWorkDelayOf(BinaryEmulator Instance, HostWork Client)
        {
            switch (Client)
            {
                case HostWork.Doorbell:
                    return SessionPump.DelayMs;
                case HostWork.HostJobs:
                    return DueIf(WinHelper.HostJobs.HasFinished);
                case HostWork.RemoteCalls:
                    return RemoteCalls.DelayMs(Instance.WakeSignal);
                case HostWork.ForeignWindows:
                    return DueIf(WinHelper.ForeignWindows.HasUnsent);
                case HostWork.ForeignFrames:
                    return WinHelper.ForeignFrames.DelayMs(Instance.WakeSignal);
                case HostWork.RemoteWindowSends:
                    return RemoteWindowSend.DelayMs;
                case HostWork.RemoteThreads:
                    return DueIf(WinHelper.RemoteThreads.IsDue);
                case HostWork.RemoteProcesses:
                    return RemoteGuestProcess.DelayMs;
                case HostWork.AlpcAnswers:
                    return DueIf(AlpcMessaging.HasExpiredAnswers);
                case HostWork.SharedObjectHome:
                    return SharedObjectHome.DelayMs;
                case HostWork.SharedObjectClient:
                    return SharedObjectClient.DelayMs;
                case HostWork.Services:
                    return OS.Windows.RPC.Ports.ScmRun.DelayMs(WinHelper);
                case HostWork.Consoles:
                    return WinHelper.Consoles?.DelayMs ?? HostWorkDelay.Quiet;
                case HostWork.PendingIo:
                    return WinHelper.PendingIo.DelayMs;
                case HostWork.WorkerFactories:
                    return DueIf(!WinHelper.WorkerFactoryArrivals.IsEmpty);
                case HostWork.Sockets:
                    return WinHelper.AfdRequests.DelayMs(Instance);
                case HostWork.SocketConnects:
                    return DueIf(WinHelper.AfdConnects.HasFinished);
                case HostWork.Dxgk:
                    return WinHelper.DxgkProcess.DelayMs(Instance.WakeSignal);
                case HostWork.Composition:
                    return WinHelper.Composition.DelayMs(Instance.WakeSignal);
                case HostWork.WindowsTimers:
                    return Instance.WindowsTimerDelayMs;
                case HostWork.HostInput:
                    return Win32kHelper.HostInputDelayMs(Instance);
                case HostWork.BackgroundPlacement:
                    return Placement.DelayMs;
                default:
                    return HostWorkDelay.Due;
            }
        }

        private static int DueIf(bool IsDue) => IsDue ? HostWorkDelay.Due : HostWorkDelay.Quiet;

        public int HostWorkDelayMs(BinaryEmulator Instance, Span<int> PerClient = default)
        {
            if (WinHelper == null)
                return HostWorkDelay.Due;

            int Delay = HostWorkDelay.Quiet;
            for (int Client = 0; Client < _hostWorkNames.Length; Client++)
            {
                int Left = HostWorkDelayOf(Instance, (HostWork)Client);
                if (!PerClient.IsEmpty)
                    PerClient[Client] = Left;
                else if (Left == HostWorkDelay.Due)
                    return Left;

                Delay = Math.Min(Delay, Left);
            }

            return Delay;
        }

        public bool AwaitsHostWork(BinaryEmulator Instance)
            => WinHelper != null && (Instance.HasActiveGetMessageWait() || Instance.HasPendingHostIo() || AlpcMessaging.HasRemoteWork || AlpcMessaging.HasDeferredAnswers
                || RemoteCalls.HasPending || RemoteWindowSend.HasWaiting || WinHelper.HostJobs.HasOutstanding || OS.Windows.RPC.Ports.ScmRun.Waits(WinHelper)
                || SharedObjectClient.HasWaits || SharedObjectHome.IsHome || RemoteGuestProcess.AnyLive || WinHelper.Consoles is { AwaitsHostWork: true }
                || WinHelper.Composition.Compositor.AwaitsHostWork || WinHelper.ForeignFrames.AwaitsHostWork);

        public void OnTerminationRequested(BinaryEmulator Instance)
        {
            if (WinHelper == null)
                return;

            RunDown(Instance);
            NtTerminateJobObject.CloseJobsOfExitingProcess(Instance);
            WinHelper.HideDesktopWindow();
            Instance.MarkGuestEnded();
        }

        public void RefreshGuestClock(BinaryEmulator Instance) => WinHelper?.KuserSharedData?.RefreshIfUnhooked();

        public uint SyscallGateVector => 0x2E;

        public bool PassesArgumentsToGuestKernel(BinaryEmulator Instance) => !Instance.IsX86Guest || !UsesDirectBlobStartup;

        public bool TryHandleSyscallGate(BinaryEmulator Instance, uint Vector)
        {
            if (Instance.IsX86Guest)
                return TryHandleSyscall(Instance);

            HandleInt2ESyscall(Instance);
            return true;
        }

        public bool WaitNeedsKernelLock(BinaryEmulator Instance, EmulatedThread Thread)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            return State == null || State.WaitNeedsKernelLock;
        }

        // A check without KernelLock skips a packet that targets an object with no wait object.
        public bool WaitPrefersKernelLock(BinaryEmulator Instance, EmulatedThread Thread)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null)
                return false;

            WinIoCompletion Port = State.WaitKind switch
            {
                WindowsWaitKind.IoCompletion => State.IoCompletion,
                WindowsWaitKind.WorkerFactory => State.WorkerFactory?.Completion,
                _ => null,
            };
            return Port != null && Volatile.Read(ref Port.UnwaitableTargetPackets) != 0;
        }

        public void OnThreadWaitSatisfied(BinaryEmulator Instance, EmulatedThread Thread)
        {
            if (Thread == null)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            switch (State.WaitKind)
            {
                case WindowsWaitKind.WorkerFactory:
                    CompleteWorkerFactoryWait(Instance, Thread, State);
                    return;

                case WindowsWaitKind.IoCompletion:
                    CompleteIoCompletionWait(Instance, Thread, State);
                    return;

                case WindowsWaitKind.IoRequest:
                    CompleteIoRequestWait(Instance, Thread, State);
                    return;

                case WindowsWaitKind.Retry:
                case WindowsWaitKind.HostWorkRetry:
                    CompleteSyscallRetry(Instance, Thread, State);
                    return;
            }

            NTSTATUS WaitStatus = State.WaitStatus;
            if (WaitStatus == NTSTATUS.STATUS_PENDING)
                WaitStatus = NTSTATUS.STATUS_SUCCESS;

            if (Thread.WaitTimedOut)
                WaitStatus = State.WaitKind.EndsWithTimeoutStatus() ? NTSTATUS.STATUS_TIMEOUT : NTSTATUS.STATUS_SUCCESS;
            else if (State.WaitKind == WindowsWaitKind.Alert)
                WaitStatus = NTSTATUS.STATUS_ALERTED;
            else if (Thread.WaitSatisfiedIndex >= 0 && WaitStatus == NTSTATUS.STATUS_SUCCESS)
                WaitStatus = (NTSTATUS)(uint)Thread.WaitSatisfiedIndex;

            ReturnFromWait(Instance, Thread, State, WaitStatus);

            WinSysHelper.EndWaitSet(Thread, State);
            State.WaitCompleted = false;
            State.WaitStatus = WaitStatus;
        }

        /// <summary>
        /// Restores the syscall number that a completed wait would otherwise overwrite with its status.
        /// </summary>
        private void CompleteSyscallRetry(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State)
        {
            if (Thread.Context == null)
                Thread.Context = new CpuContext();

            bool Cancelled = State.SyncIoCancelled;
            Thread.Context.RIP = Cancelled ? State.WaitResumeRIP + 2 : State.WaitResumeRIP;
            Thread.Context.RAX = Cancelled ? (ulong)(uint)NTSTATUS.STATUS_CANCELLED : State.RetrySyscallNumber;

            // Only a cancelled call returns. Otherwise the syscall runs again and needs its arguments.
            bool ExitRegisters = Cancelled && Instance.IsX64Guest;
            if (ExitRegisters)
                SetSyscallExitContext(Thread.Context);

            if (Cancelled)
            {
                State.PipeWaitHandle = 0;
                State.PipeWaitDeadline = -1;
                State.DropIoEvent();
            }

            // A rerun after host work or sync I/O continues the same request.
            if (Cancelled || (State.SyncIo == null && State.WaitKind != WindowsWaitKind.HostWorkRetry))
            {
                State.ResetSyncIo();
            }
            else
            {
                State.SyncIoBetweenRetries = true;
                State.SyncIoRip = State.WaitResumeRIP;
                State.SyncIoSyscall = State.RetrySyscallNumber;
            }

            WinSysHelper.EndWaitSet(Thread, State);
            State.WaitCompleted = false;
            State.WaitStatus = NTSTATUS.STATUS_SUCCESS;

            if (Instance.CurrentThread == Thread)
                WriteWaitReturn(Instance, Thread.Context, ExitRegisters);
        }

        // The request already wrote the IO_STATUS_BLOCK.
        private static void CompleteIoRequestWait(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State)
        {
            NTSTATUS Status = State.IoRequest.Status;
            bool ApcEnded = Status == NTSTATUS.STATUS_USER_APC && State.IoRequest is SharedWait;

            ReturnFromWait(Instance, Thread, State, Status);

            WinSysHelper.EndWaitSet(Thread, State);
            State.WaitCompleted = false;
            State.WaitStatus = Status;

            // A shared wait the home cancelled for an APC returns STATUS_USER_APC, and the APC runs next.
            if (ApcEnded)
                State.ApcAlertable = true;
        }

        private void CompleteIoCompletionWait(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State)
        {
            NTSTATUS WaitStatus = NTSTATUS.STATUS_TIMEOUT;
            List<WinIoCompletionEntry> Entries = State.IoCompletionReservedEntries;

            if (State.IoCompletionInformationPtr != 0)
            {
                if (!OS.Windows.NtRemoveIoCompletionEx.WriteEntries(Instance, State.IoCompletionInformationPtr, State.IoCompletionEntriesRemovedPtr, Entries))
                    WaitStatus = NTSTATUS.STATUS_ACCESS_VIOLATION;
                else if (Entries.Count > 0)
                    WaitStatus = NTSTATUS.STATUS_SUCCESS;
            }
            else if (Entries.Count > 0 && WinHelper != null)
            {
                WinIoCompletionEntry Entry = Entries[0];
                WinHelper.WritePointer(State.IoCompletionKeyContextPtr, Entry.KeyContext);
                WinHelper.WritePointer(State.IoCompletionApcContextPtr, Entry.ApcContext);
                WinHelper.WriteIoStatusBlock(Instance, State.IoCompletionIoStatusBlockPtr, Entry.IoStatus, Entry.IoStatusInformation);
                WaitStatus = NTSTATUS.STATUS_SUCCESS;
            }

            ReturnFromWait(Instance, Thread, State, WaitStatus);

            WinSysHelper.EndWaitSet(Thread, State);
            State.WaitCompleted = false;
            State.WaitStatus = WaitStatus;
        }

        private void CompleteWorkerFactoryWait(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State)
        {
            NTSTATUS WaitStatus = NTSTATUS.STATUS_SUCCESS;
            WinWorkerFactory Factory = State.WorkerFactory;
            bool HasEntries = State.WorkerFactoryReservedEntries != null && State.WorkerFactoryReservedEntries.Count > 0;

            // ntdll expects at least one packet on success.
            if (!HasEntries && (Factory == null || Factory.Shutdown))
            {
                WaitStatus = NTSTATUS.STATUS_ABANDONED;
            }
            else if (!HasEntries)
            {
                WaitStatus = NTSTATUS.STATUS_TIMEOUT;
                if (State.WorkerFactoryPacketsReturned != 0)
                {
                    if (Instance._binary.Architecture == BinaryArchitecture.x64)
                        Instance._emulator.WriteMemory(State.WorkerFactoryPacketsReturned, 0u, 4);
                    else
                        Instance._emulator.WriteMemory(State.WorkerFactoryPacketsReturned, 0u);
                }
            }
            else
            {
                uint Removed = 0;
                foreach (WinIoCompletionEntry Entry in State.WorkerFactoryReservedEntries)
                {
                    if (!OS.Windows.NtWaitForWorkViaWorkerFactory.WritePacket(Instance, State.WorkerFactoryMiniPackets, Removed, Entry))
                        WaitStatus = NTSTATUS.STATUS_ACCESS_VIOLATION;
                    Removed++;
                }

                if (State.WorkerFactoryPacketsReturned != 0)
                {
                    if (Instance._binary.Architecture == BinaryArchitecture.x64)
                        Instance._emulator.WriteMemory(State.WorkerFactoryPacketsReturned, Removed, 4);
                    else
                        Instance._emulator.WriteMemory(State.WorkerFactoryPacketsReturned, Removed);
                }
            }

            ReturnFromWait(Instance, Thread, State, WaitStatus);

            WinSysHelper.EndWaitSet(Thread, State);
            State.WaitCompleted = false;
            State.WaitStatus = WaitStatus;
        }

        public bool ExecuteThreadSlice(BinaryEmulator Instance, EmulatedThread Thread, uint QuantumInstructions, out bool State)
        {
            State = false;
            if (Thread == null)
                return false;

            // The work before and after the run reads and writes guest memory, so it holds KernelLock; the run does not.
            WindowsThreadState ThreadState = WinEmulatedThread.GetState(Thread);
            // An APC queued after this check runs at the start of the next slice.
            bool DispatchException = false;
            if (!Instance.StartedFromSaveArea && HasWorkBeforeRun(ThreadState))
            {
                using RankedLock.Scope KernelScope = Instance.EnterKernelLockScope();
                if (ThreadState.LoaderThunkPending)
                    EnterLoaderThunk(Instance, Thread, ThreadState);

                if (WinHelper != null && WinHelper.CanDispatchUserApc(Thread))
                    WinHelper.DispatchNextUserApc(Thread);

                DispatchException = ThreadState.DispatchException;
                if (DispatchException)
                {
                    if (ThreadState.ExceptionInformation == null)
                        ThreadState.ExceptionInformation = new ExceptionInformation();

                    WinHelper?.InvokeException(ThreadState.ExceptionInformation.Status, ThreadState.ExceptionInformation);

                    ThreadState.DispatchException = false;
                    if (Thread.State == EmulatedThreadState.Terminated)
                        return true;
                }
            }

            if (DispatchException)
            {
                ThreadState.ReleaseHeldContext();
                State = Instance._emulator.Emulate(Instance.ReadRegister(Instance.IPRegister), 0, 0, QuantumInstructions);
                Thread = Instance.CurrentThread;
            }
            else
            {
                ThreadState.ReleaseHeldContext();
                State = Instance._emulator.Emulate(Thread.Context.RIP, 0, 0, QuantumInstructions);
                Thread = Instance.CurrentThread;
                if (Thread == null)
                {
                    State = true;
                    return true;
                }

                ThreadState = WinEmulatedThread.GetState(Thread);
                if (!State && Instance._emulator.GetLastError() == BackendError.Exception)
                {
                    ulong EFlags = Instance.ReadRegister(Registers.UC_X86_REG_EFLAGS);
                    if ((EFlags & (ulong)CPUFlags.TF) != 0 && !ThreadState.DispatchException)
                    {
                        using (Instance.EnterKernelLockScope())
                            QueueUserModeException(Instance, NTSTATUS.STATUS_SINGLE_STEP, CurrentEFlags: EFlags);
                        State = true;
                    }
                }

                if (Instance.CurrentThread != null && WinEmulatedThread.GetState(Instance.CurrentThread).DispatchException)
                    State = true;
            }

            if (Thread?.State == EmulatedThreadState.Waiting && WinHelper != null && WinHelper.HasPendingConnectReplies)
            {
                using RankedLock.Scope KernelScope = Instance.EnterKernelLockScope();
                if (WinHelper.PendingConnectReplies.Count != 0)
                    AlpcMessaging.DeliverConnectRepliesTo(Instance, Thread);
            }
            return true;
        }

        private static ulong[] ReadWindowsSyscallArguments(BinaryEmulator Instance, int Count)
        {
            if (Count <= 0)
                return Array.Empty<ulong>();

            ulong[] Args = new ulong[Count];
            try
            {
                if (Instance._binary.Architecture == BinaryArchitecture.x64)
                {
                    ulong RSP = Instance.ReadRegister(Registers.UC_X86_REG_RSP);
                    for (int i = 0; i < Count; i++)
                    {
                        if (i == 0) Args[i] = Instance.ReadRegister(Registers.UC_X86_REG_R10);
                        else if (i == 1) Args[i] = Instance.ReadRegister(Registers.UC_X86_REG_RDX);
                        else if (i == 2) Args[i] = Instance.ReadRegister(Registers.UC_X86_REG_R8);
                        else if (i == 3) Args[i] = Instance.ReadRegister(Registers.UC_X86_REG_R9);
                        else Args[i] = Instance.ReadMemoryULong(RSP + 0x28 + (ulong)((i - 4) * 8));
                    }
                }
                else
                {
                    uint ESP = Instance.ReadRegister32(Registers.UC_X86_REG_ESP);
                    uint ArgBase = ESP + (Instance.WinHelper != null && Instance.WinHelper.X86GateArgs ? 8u : 4u);
                    for (int i = 0; i < Count; i++)
                        Args[i] = Instance.ReadMemoryUInt(ArgBase + (uint)(4 * i));
                }
            }
            catch
            {
            }

            return Args;
        }

        private const uint Win32kServiceBase = 0x1000;

        internal bool TryGetSyscallNumber(string Name, out uint Number)
        {
            foreach (WinSyscallEntry Entry in WinSyscallTable.Entries)
            {
                if (Entry.Name == Name)
                {
                    Number = Entry.Number;
                    return true;
                }
            }

            Number = 0;
            return false;
        }

        private static void ResumeIoEvent(BinaryEmulator Instance, WindowsThreadState State, uint Syscall, ulong Rip, ref bool Begun)
        {
            WinSysHelper Helper = Instance.WinHelper;
            if (!State.TryTakeIoEvent(Rip, Syscall, Helper.ReadStackPointer(), out WinEvent Event, out ulong Handle))
                return;

            if (!Begun)
            {
                Helper.BeginSyscall();
                Begun = true;
            }

            Helper.ResumeIoEvent(Event, Handle);
        }

        // Any other syscall means the thread left the I/O.
        private bool TryEndCancelledRetry(BinaryEmulator Instance, uint Syscall, ulong Rip, ref bool Begun)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Instance.CurrentThread);
            if (State == null)
                return false;

            if (State.KeepsIoEvent)
                ResumeIoEvent(Instance, State, Syscall, Rip, ref Begun);

            bool SameCall = State.SyncIoBetweenRetries && State.SyncIoRip == Rip && State.SyncIoSyscall == Syscall;
            bool Cancelled = SameCall && State.SyncIoCancelled;
            State.SyncIoRerun = SameCall && !Cancelled;
            if (!State.SyncIoBetweenRetries)
            {
                // A run again that failed before its handler took the host work left it here.
                if (State.HostWork != null)
                    State.DropHostWork();
                return false;
            }

            if (!State.SyncIoRerun)
                State.DropHostWork();

            State.ResetSyncIo();
            if (!Cancelled)
                return false;

            Instance.WinHelper.ClearPipeWait();
            SetLastWinErrorRegister(Instance, NTSTATUS.STATUS_CANCELLED);
            SetSyscallExitRegisters(Instance, Rip, Instance.CurrentThread?.State == EmulatedThreadState.Waiting);
            return true;
        }

        // NT returns from every x64 system call with rcx, rdx and r8 to r11 set as KiSystemServiceExit sets them.
        // A waiting thread keeps its arguments for the retry, and a handler that moved RIP set its own context.
        // Returns the flags it read, or null when it set nothing.
        private ulong? SetSyscallExitRegisters(BinaryEmulator Instance, ulong SyscallRip, bool Waiting)
        {
            if (!Instance.IsX64Guest || Waiting || Instance.ReadRegister(Instance.IPRegister) != SyscallRip)
                return null;

            return Instance._emulator.SetSyscallReturnRegisters(SyscallRip + 2);
        }

        private static void SetSyscallExitContext(CpuContext Context)
        {
            Context.RCX = Context.RIP;
            Context.R11 = Context.RFLAGS;
            Context.RDX = 0;
            Context.R8 = Context.RSP;
            Context.R9 = 0;
            Context.R10 = 0;
        }

        private static void ReturnFromWait(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State, NTSTATUS Status)
        {
            CpuContext Context = Thread.Context ??= new CpuContext();
            Context.RAX = (ulong)(uint)Status;

            bool ExitRegisters = false;
            if (State.WaitReturnRIP != 0 || State.WaitResumeRIP != 0)
            {
                Context.RIP = State.WaitReturnRIP != 0 ? State.WaitReturnRIP : State.WaitResumeRIP + 2;
                ExitRegisters = Instance.IsX64Guest;
                if (ExitRegisters)
                    SetSyscallExitContext(Context);
            }

            if (Instance.CurrentThread == Thread)
                WriteWaitReturn(Instance, Context, ExitRegisters);
        }

        private static readonly int[] WaitReturnRegisters =
        {
            (int)Registers.UC_X86_REG_RIP, (int)Registers.UC_X86_REG_RAX, (int)Registers.UC_X86_REG_RCX, (int)Registers.UC_X86_REG_R11,
            (int)Registers.UC_X86_REG_RDX, (int)Registers.UC_X86_REG_R8, (int)Registers.UC_X86_REG_R9, (int)Registers.UC_X86_REG_R10,
        };

        private static readonly int[] WaitReturnRegisters32 = { (int)Registers.UC_X86_REG_EIP, (int)Registers.UC_X86_REG_EAX };

        internal static void WriteWaitReturn(BinaryEmulator Instance, CpuContext Context, bool ExitRegisters)
        {
            ulong[] Values = Instance.RegisterScratch;
            Values[0] = Context.RIP;
            Values[1] = Context.RAX;
            if (Instance.IsX86Guest)
            {
                Instance._emulator.WriteRegisterBatch(WaitReturnRegisters32, Values, WaitReturnRegisters32.Length);
                return;
            }

            Values[2] = Context.RCX;
            Values[3] = Context.R11;
            Values[4] = Context.RDX;
            Values[5] = Context.R8;
            Values[6] = Context.R9;
            Values[7] = Context.R10;
            Instance._emulator.WriteRegisterBatch(WaitReturnRegisters, Values, ExitRegisters ? WaitReturnRegisters.Length : 2);
        }

        public bool TryHandleSyscall(BinaryEmulator Instance)
        {
            uint Syscall = Instance._binary.Architecture == BinaryArchitecture.x64
                ? (uint)Instance.ReadRegister(Registers.UC_X86_REG_RAX)
                : Instance.ReadRegister32(Registers.UC_X86_REG_EAX);
            WinSyscallEntry Entry = WinSyscallTable.Lookup(Syscall);
            WinSyscallDomain Domain = Entry.Domain;
            bool Begun = false;
            if (Domain == WinSyscallDomain.Resolved)
                Domain = ResolveDomain(Instance, Entry, ref Begun);

            // A scheduler-domain or self-locking call that falls back runs its handler under KernelLock alone.
            bool WithoutKernelLock = (Domain == WinSyscallDomain.Scheduler || Domain == WinSyscallDomain.Self)
                && !Instance.KernelLockCovered && !NeedsKernelLockAroundCall(Instance);

            using RankedLock.Scope KernelScope = WithoutKernelLock ? default : Instance.EnterKernelLockScope();
            if (!WithoutKernelLock)
                WinHelper?.LdrTracker?.SyncFromSyscall();

            try
            {
                SyscallAbi Abi = Instance._binary.Architecture == BinaryArchitecture.x64 ? SyscallAbi.X64 : SyscallAbi.X86;
                ulong Rip = Instance.WinHelper != null ? Instance.WinHelper.GetSyscallRip() : Instance.ReadRegister(Instance.IPRegister);
                bool CaptureSyscallHistory = Instance.Syscalls?.TraceEnabled == true;
                ulong[] HistoryArgs = CaptureSyscallHistory ? ReadWindowsSyscallArguments(Instance, 6) : Array.Empty<ulong>();

                string HandlerName = Entry.Name;
                bool IsImplemented = Entry.Handler != null;

                if (TryEndCancelledRetry(Instance, Syscall, Rip, ref Begun))
                {
                    Instance.Settings.SyscallNotificationCallback?.Invoke(Instance.ReadRegister(Instance.IPRegister), Syscall, HandlerName, (ulong)(uint)NTSTATUS.STATUS_CANCELLED);
                    if (CaptureSyscallHistory)
                        Instance.Syscalls.RecordSyscall(GuestOsKind.Windows, Abi, Syscall, HandlerName, HistoryArgs, (ulong)(uint)NTSTATUS.STATUS_CANCELLED, Rip, IsImplemented);

                    return true;
                }

                SyscallRule Rule = null;
                if (Instance.Syscalls.HasRules)
                    Instance.Syscalls.TryMatchRule(Syscall, HandlerName, out Rule);

                if (Rule != null && TryRunSyscallRule(Instance, Rule, Syscall, HandlerName, Abi, Rip, CaptureSyscallHistory, HistoryArgs, IsImplemented))
                    return true;

                NTSTATUS Status;
                bool Waiting;
                if (IsImplemented)
                {
                    if (Syscall >= Win32kServiceBase)
                        Instance.WinHelper.FlushGdiBatch();

                    RankedLock? HeldLock = !WithoutKernelLock ? Instance.KernelLock
                        : Domain == WinSyscallDomain.Scheduler ? Instance.SchedulerLock : null;
                    bool CountHold = HeldLock?.CountsHolds == true;
                    long HeldBefore = CountHold ? HeldLock!.HeldTicks() : 0;
                    using (WithoutKernelLock && HeldLock != null ? HeldLock.EnterScope() : default)
                    {
                        if (!Begun)
                            Instance.WinHelper.BeginSyscall();
                        try
                        {
                            Status = Entry.Handler.Handle(Instance);
                        }
                        finally
                        {
                            Instance.WinHelper.EndSyscall();
                            if (CountHold)
                                HeldLock!.NoteCall(Syscall, HandlerName, HeldBefore);
                        }

                        Waiting = Instance.CurrentThread?.State == EmulatedThreadState.Waiting;
                    }

                    if (Instance.Settings.SyscallNotificationCallback != null)
                    {
                        Instance.Settings.SyscallNotificationCallback.Invoke(Instance.ReadRegister(Instance.IPRegister), Syscall, HandlerName, (ulong)(uint)Status);
                    }
                    else
                    {
                        if ((Instance.Settings.Flags & LogFlags.General) != 0)
                            LogSyscallExecuted(Instance, HandlerName, Syscall, Status);
                    }

                    if (CaptureSyscallHistory)
                        Instance.Syscalls.RecordSyscall(GuestOsKind.Windows, Abi, Syscall, HandlerName, HistoryArgs, (ulong)(uint)Status, Rip, true);
                }
                else
                {
                    Waiting = false;
                    Status = Instance.WinUnimplemented;
                    if (Instance.Settings.SyscallNotificationCallback != null)
                    {
                        Instance.Settings.SyscallNotificationCallback.Invoke(Instance.ReadRegister(Instance.IPRegister), Syscall, null, (ulong)(uint)Status);
                    }
                    else
                    {
                        if ((Instance.Settings.Flags & LogFlags.General) != 0)
                            LogSyscallNotImplemented(Instance, Syscall, Status);
                    }

                    if (CaptureSyscallHistory)
                        Instance.Syscalls.RecordSyscall(GuestOsKind.Windows, Abi, Syscall, HandlerName, HistoryArgs, (ulong)(uint)Status, Rip, false);
                }

                bool SuppressStatusWrite = Instance.SuppressSyscallStatusWrite || (Instance.IsX86Guest && Instance.ReadRegister(Instance.IPRegister) == Rip);
                Instance.SuppressSyscallStatusWrite = false;

                if (!SuppressStatusWrite)
                    SetLastWinErrorRegister(Instance, Status);

                ulong? ExitFlags = SetSyscallExitRegisters(Instance, Rip, Waiting);
                if (!Waiting)
                    RaiseSysretSingleStep(Instance, Rip, Entry.Handler, ExitFlags);
                return true;
            }
            catch (Exception ex)
            {
                EndFailedSyscall(Instance, ex);
                return true;
            }
            finally
            {
                if (Begun)
                    Instance.WinHelper.EndSyscall();
            }
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private bool TryRunSyscallRule(BinaryEmulator Instance, SyscallRule Rule, uint Syscall, string HandlerName, SyscallAbi Abi, ulong Rip,
            bool CaptureSyscallHistory, ulong[] HistoryArgs, bool IsImplemented)
        {
            int MaxArgs = Rule.ArgsCount;
            ulong[] Args = Array.Empty<ulong>();
            if (MaxArgs > 0)
            {
                if (CaptureSyscallHistory && MaxArgs <= HistoryArgs.Length)
                {
                    Args = new ulong[MaxArgs];
                    Array.Copy(HistoryArgs, Args, MaxArgs);
                }
                else
                {
                    Args = ReadWindowsSyscallArguments(Instance, MaxArgs);
                }
            }

            SyscallContext Ctx = Instance.Syscalls.HandleSyscall(Syscall, HandlerName, Args, Rule);
            if (!Ctx.Handled)
                return false;

            if (!Instance.SuppressSyscallStatusWrite)
            {
                SetLastWinErrorRegister(Instance, (NTSTATUS)Ctx.ReturnValue);
                Instance.SuppressSyscallStatusWrite = false;
            }

            if (CaptureSyscallHistory)
                Instance.Syscalls.RecordSyscall(GuestOsKind.Windows, Abi, Syscall, HandlerName, Ctx.Args, Ctx.ReturnValue, Rip, IsImplemented, true);
            if ((Instance.Settings.Flags & LogFlags.General) != 0)
                Instance.TriggerEventMessage($"[SYSCALL MANAGER] Syscall 0x{Syscall:X} handled, returned 0x{Ctx.ReturnValue:X}.", LogFlags.General);
            return true;
        }

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void LogSyscallExecuted(BinaryEmulator Instance, string HandlerName, uint Syscall, NTSTATUS Status)
            => Instance.TriggerEventMessage($"[+] Syscall {HandlerName} (0x{Syscall:X}) executed, returned {Status}.", LogFlags.General);

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static void LogSyscallNotImplemented(BinaryEmulator Instance, uint Syscall, NTSTATUS Status)
            => Instance.TriggerEventMessage($"[!] Syscall 0x{Syscall:X} not implemented. returned {Status}.", LogFlags.General);

        [MethodImpl(MethodImplOptions.NoInlining)]
        private void EndFailedSyscall(BinaryEmulator Instance, Exception ex)
        {
            Utils.LogError($"[-] [TryHandleWinSyscall] ERROR: {ex.Message}\nStackTrace:\n\n{ex.StackTrace}");
            if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[-] Error while handling a Windows Syscall: {ex.Message}", LogFlags.Issues);

            // Leaving the return register untouched reads as STATUS_SUCCESS to the caller
            Instance.SuppressSyscallStatusWrite = false;
            SetLastWinErrorRegister(Instance, NTSTATUS.STATUS_UNSUCCESSFUL);
        }

        // NT returns from a system call with sysretq, which traps on TF before the next instruction runs.
        private void RaiseSysretSingleStep(BinaryEmulator Instance, ulong SyscallRip, IWinSyscall Handler, ulong? ExitFlags)
        {
            if (Instance.IsX86Guest)
                return;

            ulong EFlags = ExitFlags ?? Instance.ReadRegister(Registers.UC_X86_REG_EFLAGS);
            if ((EFlags & (ulong)CPUFlags.TF) == 0)
                return;

            using RankedLock.Scope KernelScope = Instance.EnterKernelLockScope();
            EmulatedThread Thread = Instance.CurrentThread;
            if (Thread == null || Thread.State is not (EmulatedThreadState.Running or EmulatedThreadState.Ready) || Thread.WaitActive
                || Thread.SwitchingContext || WinEmulatedThread.GetState(Thread).DispatchException)
                return;

            if (Instance.ReadRegister(Instance.IPRegister) != SyscallRip && Handler is not NtSetContextThread)
                return;

            Span<byte> Code = stackalloc byte[2];
            if (!Instance.ReadMemory(SyscallRip, Code) || !((Code[0] == 0x0F && Code[1] == 0x05) || (Code[0] == 0xCD && Code[1] == 0x2E)))
                return;

            QueueUserModeException(Instance, NTSTATUS.STATUS_SINGLE_STEP, CurrentEFlags: EFlags);
        }

        public void HandlePrivilegedInstruction(BinaryEmulator Instance)
        {
            QueueUserModeException(Instance, NTSTATUS.STATUS_PRIVILEGED_INSTRUCTION);
        }

        public void HandleInvalidInstruction(BinaryEmulator Instance)
        {
            QueueUserModeException(Instance, NTSTATUS.STATUS_ILLEGAL_INSTRUCTION);
        }

        private static ExceptionType MapMemoryTypeToExceptionType(BackendMemoryAccessType Type)
        {
            switch (Type)
            {
                case BackendMemoryAccessType.ReadUnmapped:
                case BackendMemoryAccessType.ReadProtected:
                    return ExceptionType.Read;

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

        public bool HandleInvalidMemory(BinaryEmulator Instance, BackendMemoryAccessType Type, ulong Address, uint Size, ulong Value)
        {
            if (Instance._binary == null || (!IsBlob && Instance._binary.FileFormat != BinaryFormat.PE))
                return false;

            ExceptionType ExType = MapMemoryTypeToExceptionType(Type);
            ExceptionInformation ExInfo = new ExceptionInformation
            {
                Address = Address,
                Type = ExType,
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION
            };

            QueueUserModeException(Instance, NTSTATUS.STATUS_ACCESS_VIOLATION, ExInfo);
            return false;
        }

        // A fetch at 0 is an access violation in NT, except on the direct blob thread, whose start routine
        // returns to 0.
        public bool EndsThreadOnNullFetch(uint ThreadId) => UsesDirectBlobStartup && ThreadId == WinHelper.InitialThreadId;

        // NT opens int 3, into, fast fail, assertion, debug service and the system call gate to ring 3 (KiInterruptInitTable).
        public bool RaisableFromUserMode(uint Vector) => Vector is 3 or 4 or 0x29 or 0x2C or 0x2D or 0x2E;

        public bool TryHandleInterrupt(BinaryEmulator Instance, uint InterruptNumber)
        {
            switch (InterruptNumber)
            {
                case 0:
                    QueueUserModeException(Instance, ClassifyDivideError(Instance));
                    return true;
                case 1:
                    QueueUserModeException(Instance, NTSTATUS.STATUS_SINGLE_STEP);
                    return true;
                case 3:
                    Instance.WriteRegister(Instance.IPRegister, Instance.ReadRegister(Instance.IPRegister) - 1);
                    QueueUserModeException(Instance, NTSTATUS.STATUS_BREAKPOINT);
                    return true;
                case 4:
                    // NT moves the exception address back one byte, not the context RIP (KiOverflowTrap).
                    QueueUserModeException(Instance, NTSTATUS.STATUS_INTEGER_OVERFLOW,
                        new ExceptionInformation { ExceptionAddress = Instance.ReadRegister(Instance.IPRegister) - 1 });
                    return true;
                case 5:
                    QueueUserModeException(Instance, NTSTATUS.STATUS_ARRAY_BOUNDS_EXCEEDED);
                    return true;
                case 12:
                    QueueUserModeException(Instance, NTSTATUS.STATUS_ACCESS_VIOLATION, new ExceptionInformation
                    {
                        CustomParameters = new ulong[] { (Instance._emulator.InterruptErrorCode | 3) & 0xFFFF, 0 }
                    });
                    return true;
                case 13:
                    HandleGeneralProtectionFault(Instance);
                    return true;
                case 16:
                    return QueueX87Exception(Instance);
                case 19:
                    return QueueSimdException(Instance);
                case 0x29:
                    if ((Instance.Settings.Flags & LogFlags.General) != 0)
                    {
                        // __fastfail carries its reason in the first integer argument register.
                        ulong FailCode = Instance.ReadRegister(Instance.IsX86Guest
                            ? (int)Registers.UC_X86_REG_ECX
                            : (int)Registers.UC_X86_REG_RCX);
                        Instance.TriggerEventMessage($"[!] The Emulated Program asked to Fast-Fail at 0x{Instance.ReadRegister(Instance.IPRegister):X} with code {FailCode}.", LogFlags.General);
                    }
                    NtTerminateProcess.TerminateCurrentProcess(Instance, (uint)NTSTATUS.STATUS_STACK_BUFFER_OVERRUN);
                    return true;
                case 0x2C:
                    Instance.WriteRegister(Instance.IPRegister, Instance.ReadRegister(Instance.IPRegister) - IntInstructionLength);
                    QueueUserModeException(Instance, NTSTATUS.STATUS_ASSERTION_FAILURE);
                    return true;
                case 0x2D:
                    RaiseDebugService(Instance);
                    return true;
                default:
                    return false;
            }
        }

        // With no debugger attached, NT handles these x64 services itself and resumes after the int 3 that follows (KdpStub).
        private void RaiseDebugService(BinaryEmulator Instance)
        {
            ulong Rip = Instance.ReadRegister(Instance.IPRegister);
            ulong Service = Instance.IsX86Guest
                ? Instance.ReadRegister32(Registers.UC_X86_REG_EAX)
                : Instance.ReadRegister(Registers.UC_X86_REG_RAX);

            if (!Instance.IsX86Guest && Service is 1 or 3 or 4 or 5)
            {
                Instance.WriteRegister(Instance.IPRegister, Rip + 1);
                return;
            }

            QueueUserModeException(Instance, NTSTATUS.STATUS_BREAKPOINT, new ExceptionInformation
            {
                CustomParameters = new ulong[] { Service },
                ExceptionAddress = Rip + 1
            });
        }

        // On Split only, with no lock held. A resolve that throws leaves the call to KernelLock.
        private static WinSyscallDomain ResolveDomain(BinaryEmulator Instance, WinSyscallEntry Entry, ref bool Begun)
        {
            if (Instance.KernelLockCovered || Instance.WinHelper == null)
                return WinSyscallDomain.KernelLock;

            Instance.WinHelper.BeginSyscall();
            Begun = true;
            WinSyscallDomain Domain;
            try
            {
                Domain = Entry.Handler.ResolveDomain(Instance);
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[TryHandleWinSyscall] {Entry.Name} could not resolve its domain and runs under KernelLock: {Ex.Message}");
                Instance.WinHelper.EndSyscall();
                Begun = false;
                Domain = WinSyscallDomain.KernelLock;
            }

            if (Domain == WinSyscallDomain.Scheduler || Domain == WinSyscallDomain.Self)
                return Domain;

            SyscallDomainStats.FellBack(SyscallDomainStats.Reason.ObjectNeedsKernelLock);
            return WinSyscallDomain.KernelLock;
        }

        private bool NeedsKernelLockAroundCall(BinaryEmulator Instance)
        {
            if (WinHelper == null)
                return true;
            if (WinHelper.LdrTracker?.NeedsSyncFromSyscall() == true)
                return SyscallDomainStats.FellBack(SyscallDomainStats.Reason.LoaderSync);
            if (WinEmulatedThread.TryGetState(Instance.CurrentThread)?.SyncIoBetweenRetries == true)
                return SyscallDomainStats.FellBack(SyscallDomainStats.Reason.SyncIoRetry);
            if (WinHelper.HasPendingConnectReplies)
                return SyscallDomainStats.FellBack(SyscallDomainStats.Reason.ConnectReplies);

            SyscallDomainStats.Served();
            return false;
        }

        internal static class SyscallDomainStats
        {
            internal enum Reason
            {
                LoaderSync,
                SyncIoRetry,
                ConnectReplies,
                ObjectNeedsKernelLock,

                // Taken inside a call that runs without it.
                ImageUnmap,
                SectionRelease,
                Namespace,
                HandleChanged,
                StreamReopen,
            }

            // Why a request on a file object needs KernelLock: a breakdown of ObjectNeedsKernelLock.
            internal enum FileReason
            {
                Kind,
                KernelView,
                Check,
                Change,
            }

            private static readonly PeriodicStats Log = new PeriodicStats("BROVAN_SYSCALL_DOMAIN_STATS", "Syscalls off KernelLock:", Describe);
            private static readonly int Reasons = Enum.GetValues<Reason>().Length;
            private static readonly int FileReasons = Enum.GetValues<FileReason>().Length;
            private static readonly int ServedIndex = Reasons + FileReasons;
            private static readonly int TickIndex = ServedIndex + 1;
            private static readonly StatsSlots Slots = new StatsSlots(TickIndex + 1);

            internal static void Served()
            {
                if (!Log.Enabled)
                    return;

                long[] S = Slots.Current.Values;
                S[ServedIndex]++;
                Log.TickSlot(ref S[TickIndex]);
            }

            internal static bool FellBack(Reason Why)
            {
                if (Log.Enabled)
                {
                    long[] S = Slots.Current.Values;
                    S[(int)Why]++;
                    Log.TickSlot(ref S[TickIndex]);
                }
                return true;
            }

            // False, so a resolve can return it.
            internal static bool FileFellBack(FileReason Why)
            {
                if (Log.Enabled)
                {
                    long[] S = Slots.Current.Values;
                    S[Reasons + (int)Why]++;
                    Log.TickSlot(ref S[TickIndex]);
                }
                return false;
            }

            private static void Describe(StringBuilder sb)
            {
                sb.Append(" served=").Append(Slots.Sum(ServedIndex));
                for (int i = 0; i < Reasons; i++)
                    sb.Append(' ').Append((Reason)i).Append('=').Append(Slots.Sum(i));
                sb.Append(" (file requests:");
                for (int i = 0; i < FileReasons; i++)
                    sb.Append(' ').Append((FileReason)i).Append('=').Append(Slots.Sum(Reasons + i));
                sb.Append(')');
            }
        }

        // NT sends int 2E down the same path as syscall, so the handler sees RIP on the instruction.
        private void HandleInt2ESyscall(BinaryEmulator Instance)
        {
            ulong Return = Instance.ReadRegister(Registers.UC_X86_REG_RIP);
            ulong Gate = Return - IntInstructionLength;
            Instance.WriteRegister(Registers.UC_X86_REG_RIP, Gate);

            TryHandleSyscall(Instance);

            ulong Rip = Instance.ReadRegister(Registers.UC_X86_REG_RIP);
            if (Rip != Gate)
            {
                Instance.WriteRegister(Registers.UC_X86_REG_RIP, Rip + IntInstructionLength);
                return;
            }

            Instance.WriteRegister(Registers.UC_X86_REG_RIP, Return);
            Instance.WriteRegister(Registers.UC_X86_REG_RCX, Return);
            Instance.WriteRegister(Registers.UC_X86_REG_R11, Instance.ReadRegister(Registers.UC_X86_REG_RFLAGS));
        }

        private bool QueueX87Exception(BinaryEmulator Instance)
        {
            Instance.ReadFpControl(out ulong Control, out ulong Status, out _);
            uint Pending = (uint)Status & ~((uint)Control & 0x3F);
            return QueueFloatingPointException(Instance, Pending, ExceptionInformation.SingleZeroParameter);
        }

        // WOW64 gives 32-bit code these same statuses, not the multiple-traps ones the kernel raises.
        private bool QueueSimdException(BinaryEmulator Instance)
        {
            uint Mxcsr = (uint)Instance.ReadRegister(Registers.UC_X86_REG_MXCSR);
            return QueueFloatingPointException(Instance, Mxcsr & ~(Mxcsr >> 7) & 0x3F, new ulong[] { 0, Mxcsr });
        }

        private bool QueueFloatingPointException(BinaryEmulator Instance, uint Pending, ulong[] Parameters)
        {
            NTSTATUS Status;
            if ((Pending & 0x1) != 0)
                Status = (Pending & 0x40) != 0 ? NTSTATUS.STATUS_FLOAT_STACK_CHECK : NTSTATUS.STATUS_FLOAT_INVALID_OPERATION;
            else if ((Pending & 0x4) != 0)
                Status = NTSTATUS.STATUS_FLOAT_DIVIDE_BY_ZERO;
            else if ((Pending & 0x2) != 0)
                Status = NTSTATUS.STATUS_FLOAT_INVALID_OPERATION;
            else if ((Pending & 0x8) != 0)
                Status = NTSTATUS.STATUS_FLOAT_OVERFLOW;
            else if ((Pending & 0x10) != 0)
                Status = NTSTATUS.STATUS_FLOAT_UNDERFLOW;
            else if ((Pending & 0x20) != 0)
                Status = NTSTATUS.STATUS_FLOAT_INEXACT_RESULT;
            else
                return false;

            QueueUserModeException(Instance, Status, new ExceptionInformation { CustomParameters = Parameters });
            return true;
        }

        private readonly record struct PrivilegedOpcode(bool TwoByte, byte First, int Count = 1, int Reg = -1, bool? RegisterForm = null, int Rm = -1);

        // The KiOpOneByteTable and KiOpTwoByteTable rows that NT sends to KiOp_Priv.
        private static readonly PrivilegedOpcode[] PrivilegedOpcodes =
        {
            new(TwoByte: false, First: 0xFA),
            new(TwoByte: false, First: 0xFB),
            new(TwoByte: false, First: 0xE4, Count: 4),
            new(TwoByte: false, First: 0xEC, Count: 4),
            new(TwoByte: false, First: 0x6C, Count: 4),
            new(TwoByte: false, First: 0xF4),
            new(TwoByte: true, First: 0x00, Reg: 2),
            new(TwoByte: true, First: 0x00, Reg: 3),
            new(TwoByte: true, First: 0x01, Reg: 2, RegisterForm: false),
            new(TwoByte: true, First: 0x01, Reg: 3, RegisterForm: false),
            new(TwoByte: true, First: 0x01, Reg: 6),
            new(TwoByte: true, First: 0x01, Reg: 7, RegisterForm: false),
            new(TwoByte: true, First: 0x01, Reg: 7, RegisterForm: true, Rm: 0),
            new(TwoByte: true, First: 0x06),
            new(TwoByte: true, First: 0x07),
            new(TwoByte: true, First: 0x08),
            new(TwoByte: true, First: 0x09),
            new(TwoByte: true, First: 0x20, Count: 4),
            new(TwoByte: true, First: 0x30, Count: 4),
            new(TwoByte: true, First: 0x35),
        };

        // One bit per prefix, in the order 26, 2E, 36, 3E, 64, 65, 66, 67, F0, F2, F3 and REX.
        private const uint SegmentPrefixes = 0x3F;
        private const uint OperandSizePrefix = 1u << 6;
        private const uint RepeatPrefixes = (1u << 9) | (1u << 10);
        private const uint RexPrefix = 1u << 11;

        // NT accepts a REX byte anywhere among the prefixes (KiOpPrefixTable).
        private static bool TryDecodePrefixes(BinaryEmulator Instance, ReadOnlySpan<byte> Code, out int Index, out uint Prefixes, out byte Rex)
        {
            Index = 0;
            Prefixes = 0;
            Rex = 0;
            while (Index < Code.Length)
            {
                byte Byte = Code[Index];
                uint Prefix = Byte switch
                {
                    0x26 => 1u << 0, 0x2E => 1u << 1, 0x36 => 1u << 2, 0x3E => 1u << 3, 0x64 => 1u << 4, 0x65 => 1u << 5,
                    0x66 => 1u << 6, 0x67 => 1u << 7, 0xF0 => 1u << 8, 0xF2 => 1u << 9, 0xF3 => 1u << 10,
                    _ => !Instance.IsX86Guest && (Byte & 0xF0) == 0x40 ? RexPrefix : 0,
                };
                if (Prefix == 0)
                    break;

                uint Conflicts = (Prefix & SegmentPrefixes) != 0 ? SegmentPrefixes : (Prefix & RepeatPrefixes) != 0 ? RepeatPrefixes : Prefix;
                if ((Prefixes & Conflicts) != 0)
                    return false;
                Prefixes |= Prefix;
                if (Prefix == RexPrefix)
                    Rex = Byte;
                Index++;
            }

            return Index < Code.Length;
        }

        private static readonly Registers[] SegmentOverrideRegisters =
        {
            Registers.UC_X86_REG_ES, Registers.UC_X86_REG_CS, Registers.UC_X86_REG_SS, Registers.UC_X86_REG_DS,
        };

        // NT reports a divide error with a nonzero divisor as an integer overflow (KiOp_Div).
        private static NTSTATUS ClassifyDivideError(BinaryEmulator Instance)
        {
            ulong Rip = Instance.ReadRegister(Instance.IPRegister);
            Span<byte> Code = stackalloc byte[BinaryEmulator.MaxInstructionLength];
            int Length = Instance.ReadInstructionBytes(Rip, Code);
            if (!TryDecodePrefixes(Instance, Code.Slice(0, Length), out int Index, out uint Prefixes, out byte Rex)
                || Index + 1 >= Length || Code[Index] is not (0xF6 or 0xF7))
                return NTSTATUS.STATUS_INTEGER_DIVIDE_BY_ZERO;

            int Size = Code[Index] == 0xF6 ? 1 : (Prefixes & OperandSizePrefix) != 0 ? 2 : (Rex & 8) != 0 ? 8 : 4;
            byte ModRm = Code[Index + 1];
            ulong Divisor;
            if (ModRm >> 6 == 3)
            {
                // NT reads a byte register from the low byte of its context slot, so AH reads as SPL.
                Divisor = Instance.ReadGeneralRegister((ModRm & 7) | ((Rex & 1) << 3));
            }
            else
            {
                if (!TryGetOperandAddress(Instance, Code.Slice(0, Length), Index + 2, ModRm, Prefixes, Rex, Rip, out ulong Address, out _)
                    || !NtWow64GetNativeSystemInformation.IsUserRange(Address, (ulong)Size))
                    return NTSTATUS.STATUS_INTEGER_DIVIDE_BY_ZERO;

                Span<byte> Operand = stackalloc byte[sizeof(ulong)];
                if (!Instance.ReadMemory(Address, Operand.Slice(0, Size)))
                    return NTSTATUS.STATUS_INTEGER_DIVIDE_BY_ZERO;
                Divisor = BinaryPrimitives.ReadUInt64LittleEndian(Operand);
            }

            Divisor &= BinaryEmulator.LowBytesMask(Size);
            return Divisor != 0 ? NTSTATUS.STATUS_INTEGER_OVERFLOW : NTSTATUS.STATUS_INTEGER_DIVIDE_BY_ZERO;
        }

        // NT does not truncate the address to the address size (KiOpRetrieveRegMemAddress).
        private static bool TryGetOperandAddress(BinaryEmulator Instance, ReadOnlySpan<byte> Code, int Index, byte ModRm,
            uint Prefixes, byte Rex, ulong Rip, out ulong Address, out int End)
        {
            Address = 0;
            End = Index;
            int Mod = ModRm >> 6;
            int Rm = ModRm & 7;
            ulong Base = 0;
            ulong Scaled = 0;
            bool RipRelative = false;

            if (Rm == 4)
            {
                if (Index >= Code.Length)
                    return false;
                byte Sib = Code[Index++];
                if ((Sib & 7) != 5 || Mod != 0)
                    Base = Instance.ReadGeneralRegister((Sib & 7) | ((Rex & 1) << 3));
                int ScaledIndex = ((Sib >> 3) & 7) | ((Rex & 2) << 2);
                if (ScaledIndex != 4)
                    Scaled = Instance.ReadGeneralRegister(ScaledIndex) << (Sib >> 6);
            }
            else if (Mod == 0 && Rm == 5)
            {
                RipRelative = !Instance.IsX86Guest;
            }
            else
            {
                Base = Instance.ReadGeneralRegister(Rm | ((Rex & 1) << 3));
            }

            long Displacement = 0;
            if ((Mod == 0 && Rm == 5) || Mod == 2)
            {
                if (Index + sizeof(int) > Code.Length)
                    return false;
                Displacement = BinaryPrimitives.ReadInt32LittleEndian(Code.Slice(Index));
                Index += sizeof(int);
            }
            else if (Mod == 1)
            {
                if (Index >= Code.Length)
                    return false;
                Displacement = (sbyte)Code[Index++];
            }

            End = Index;
            if (RipRelative)
                Base = Rip + (ulong)Index;
            Address = Base + Scaled + (ulong)Displacement;

            if ((Prefixes & SegmentPrefixes) == 0)
                return true;

            int Segment = System.Numerics.BitOperations.TrailingZeroCount(Prefixes & SegmentPrefixes);
            if (Segment == 4)
                Address += Instance.ReadRegister(Registers.UC_X86_REG_FS_BASE);
            else if (Segment == 5)
                Address += Instance.ReadRegister(Registers.UC_X86_REG_GS_BASE);
            else if (Instance.IsX86Guest && (ulong)(ushort)Instance.ReadRegister(SegmentOverrideRegisters[Segment]) is not (NtUserCodeSelector32 or NtUserDataSelector or NtUserCodeSelector))
                return false;
            return true;
        }

        // The tables NT reports for sidt and sgdt under UMIP (KiOpIdtr, KiOpGdtr).
        private const ushort UmipIdtLimit = 0x0FFF;
        private const ulong UmipIdtBase = 0xFFFFF80000001000;
        private const ushort UmipGdtLimit = 0x007F;
        private const ulong UmipGdtBase = 0xFFFFF8534B590000;
        private const ulong UmipTaskRegister = 0x40;

        private const ulong UmipMachineStatusWord = 0x80050033;

        private void HandleGeneralProtectionFault(BinaryEmulator Instance)
        {
            ulong Rip = Instance.ReadRegister(Instance.IPRegister);
            Span<byte> Code = stackalloc byte[BinaryEmulator.MaxInstructionLength];
            Code = Code.Slice(0, Instance.ReadInstructionBytes(Rip, Code));
            if (TryDecodePrefixes(Instance, Code, out int Index, out uint Prefixes, out byte Rex))
            {
                if (Instance._emulator.UmipEnabled && TryEmulateDescriptorStore(Instance, Rip, Code, Index, Prefixes, Rex))
                    return;

                if (IsPrivilegedInstruction(Code, Index))
                {
                    HandlePrivilegedInstruction(Instance);
                    return;
                }
            }

            QueueUserModeException(Instance, NTSTATUS.STATUS_ACCESS_VIOLATION,
                new ExceptionInformation { Type = ExceptionType.Read, Address = ulong.MaxValue });
        }

        private bool TryEmulateDescriptorStore(BinaryEmulator Instance, ulong Rip, ReadOnlySpan<byte> Code, int Index, uint Prefixes, byte Rex)
        {
            if (Index + 2 >= Code.Length || Code[Index] != 0x0F)
                return false;

            byte Opcode = Code[Index + 1];
            byte ModRm = Code[Index + 2];
            int Reg = (ModRm >> 3) & 7;
            bool Register = ModRm >> 6 == 3;
            bool Table = Opcode == 0x01 && (Reg is 0 or 1) && !Register;
            bool Selector = (Opcode == 0x00 && (Reg is 0 or 1)) || (Opcode == 0x01 && Reg == 4);
            if (!Table && !Selector)
                return false;

            ulong Address = 0;
            int End = Index + 3;
            if (!Register && !TryGetOperandAddress(Instance, Code, Index + 3, ModRm, Prefixes, Rex, Rip, out Address, out End))
            {
                RaiseStoreFault(Instance, ulong.MaxValue);
                return true;
            }

            if (Table)
            {
                Span<byte> Descriptor = stackalloc byte[10];
                BinaryPrimitives.WriteUInt16LittleEndian(Descriptor, Reg == 1 ? UmipIdtLimit : UmipGdtLimit);
                BinaryPrimitives.WriteUInt64LittleEndian(Descriptor.Slice(2), Reg == 1 ? UmipIdtBase : UmipGdtBase);
                int Size = Instance.IsX86Guest ? 6 : 10;
                if (!TryStoreToUser(Instance, Address, Descriptor.Slice(0, Size), Size))
                {
                    RaiseStoreFault(Instance, Address);
                    return true;
                }
            }
            else
            {
                ulong Value = Opcode == 0x01 ? UmipMachineStatusWord : Reg == 1 ? UmipTaskRegister : 0;
                int OperandSize = (Prefixes & OperandSizePrefix) != 0 ? 2 : Instance.IsX86Guest ? 4 : 8;
                if (Register)
                {
                    Instance.WriteGeneralRegister((ModRm & 7) | ((Rex & 1) << 3), Value, OperandSize);
                }
                else
                {
                    Span<byte> Word = stackalloc byte[sizeof(ushort)];
                    BinaryPrimitives.WriteUInt16LittleEndian(Word, (ushort)Value);
                    if (!TryStoreToUser(Instance, Address, Word, OperandSize))
                    {
                        RaiseStoreFault(Instance, Address);
                        return true;
                    }
                }
            }

            Instance.WriteRegister(Instance.IPRegister, Rip + (ulong)End);
            return true;
        }

        // NT checks the full operand size against the user range, then may store fewer bytes.
        private static bool TryStoreToUser(BinaryEmulator Instance, ulong Address, ReadOnlySpan<byte> Data, int CheckedSize)
            => NtWow64GetNativeSystemInformation.IsUserRange(Address, (ulong)CheckedSize) && Instance.IsAccessible(Address, (ulong)Data.Length, true) && Instance.WriteMemory(Address, Data);

        internal void RaiseStoreFault(BinaryEmulator Instance, ulong Address)
        {
            QueueUserModeException(Instance, NTSTATUS.STATUS_ACCESS_VIOLATION,
                new ExceptionInformation { Type = ExceptionType.Write, Address = Address });
        }

        private static bool IsPrivilegedInstruction(ReadOnlySpan<byte> Code, int Index)
        {
            bool TwoByte = false;
            byte Opcode = Code[Index++];
            if (Opcode == 0x0F)
            {
                if (Index >= Code.Length)
                    return false;
                TwoByte = true;
                Opcode = Code[Index++];
            }

            foreach (PrivilegedOpcode Row in PrivilegedOpcodes)
            {
                if (Row.TwoByte != TwoByte || Opcode < Row.First || Opcode >= Row.First + Row.Count)
                    continue;

                if (Row.Reg < 0 && Row.RegisterForm == null && Row.Rm < 0)
                    return true;
                if (Index >= Code.Length)
                    return false;

                byte ModRm = Code[Index];
                if (Row.Reg >= 0 && ((ModRm >> 3) & 7) != Row.Reg)
                    continue;
                if (Row.Rm >= 0 && (ModRm & 7) != Row.Rm)
                    continue;
                if (Row.RegisterForm is bool RegisterForm && (ModRm >> 6 == 3) != RegisterForm)
                    continue;
                return true;
            }

            return false;
        }

        public ulong CreateInitialThread(BinaryEmulator Instance)
        {
            if (WinHelper == null || WinHelper.WinModules.Count == 0)
                return 0;

            ulong EntryPoint = WinHelper.WinModules[0].EntryPoint;
            EmulatedThread Thread = UsesDirectBlobStartup
                ? CreateDirectEmulatedThread(Instance, EntryPoint, "InitialBlobStart", 0, null, 8, 0, true)
                : CreateEmulatedThread(Instance, EntryPoint, "InitialThreadStart", 0, null, 8, 0, true);

            return Thread?.ThreadId ?? 0;
        }

        public void QueueUserModeException(BinaryEmulator Instance, NTSTATUS Status, ExceptionInformation Info = null!, ulong? CurrentEFlags = null)
        {
            if (Instance._binary == null || (!IsBlob && Instance._binary.FileFormat != BinaryFormat.PE))
                return;

            if (Status == NTSTATUS.STATUS_SINGLE_STEP)
            {
                ulong EFlags = CurrentEFlags ?? Instance.ReadRegister(Registers.UC_X86_REG_EFLAGS);

                if ((EFlags & (ulong)CPUFlags.TF) != 0)
                {
                    Instance.WriteRegister(Registers.UC_X86_REG_EFLAGS, EFlags & ~(ulong)CPUFlags.TF);
                    ulong Dr6 = Instance.ReadRegister(Registers.UC_X86_REG_DR6);
                    if ((Dr6 & (DebugStatus.BreakpointHits | DebugStatus.SingleStep)) == 0)
                        Instance.WriteRegister(Registers.UC_X86_REG_DR6, Dr6 | DebugStatus.SingleStep);
                }
            }

            uint ThreadId = (uint)Instance.CurrentThreadId;
            if (!Instance.Threads.TryGetValue(ThreadId, out EmulatedThread Thread) || Thread == null)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);

            ExceptionInformation ExceptionInfo = Info ?? new ExceptionInformation();
            ExceptionInfo.Status = Status;

            if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
                Instance.TriggerEventMessage($"[-] Dispatching exception 0x{(uint)Status:X8} to thread {ThreadId} at 0x{Instance.ReadRegister(Instance.IPRegister):X} (fault address 0x{ExceptionInfo.Address:X}).", LogFlags.Issues);

            Thread.State = EmulatedThreadState.Exception;
            State.DispatchException = true;
            State.ExceptionInformation = ExceptionInfo;
            Instance._emulator.StopEmulation();
        }

        public void SetLastWinError(BinaryEmulator Instance, uint LastError) => SetLastWinError(Instance, Instance.CurrentThread, LastError);

        internal void SetLastWinError(BinaryEmulator Instance, EmulatedThread Thread, uint LastError)
        {
            ulong Teb = WinEmulatedThread.TryGetState(Thread)?.Teb ?? 0;
            if (Teb == 0)
                return;

            if (Instance._binary.Architecture == BinaryArchitecture.x64)
                Instance._emulator.WriteMemory(Teb + 0x68, LastError);
            else
                Instance._emulator.WriteMemory(Teb + 0x34, LastError);
        }

        public uint GetLastWinError(BinaryEmulator Instance)
        {
            ulong Teb = GetCurrentTeb(Instance);
            return Teb == 0 ? 0 : Instance.ReadMemoryUInt(Teb + (Instance._binary.Architecture == BinaryArchitecture.x64 ? 0x68u : 0x34u));
        }

        public void SetLastStatusValue(BinaryEmulator Instance, NTSTATUS Status)
        {
            ulong Teb = GetCurrentTeb(Instance);
            if (Teb == 0)
                return;

            if (Instance._binary.Architecture == BinaryArchitecture.x64)
                Instance._emulator.WriteMemory(Teb + 0x1250, (uint)Status);
            else
                Instance._emulator.WriteMemory(Teb + 0xBF4, (uint)Status);
        }

        public void SetLastWinErrorRegister(BinaryEmulator Instance, NTSTATUS Status)
        {
            if (Instance._binary.Architecture == BinaryArchitecture.x64)
                Instance.WriteRegister(Registers.UC_X86_REG_RAX, (ulong)Status);
            else
                Instance.WriteRegister32(Registers.UC_X86_REG_EAX, (uint)Status);
        }

        // NT fills the PEB heap segment sizes from the system defaults, not from the image header (MmCreatePeb).
        private const ulong HeapSegmentReserve = 0x100000;
        private const ulong HeapSegmentCommit = 0x2000;

        private const ulong DefaultStackCommit = 0x4000;

        // NT commits the requested size, or the image's, with the guard pages below it (RtlCreateUserStack).
        private ulong AllocateGuardedThreadStack(BinaryEmulator Instance, ulong StackSize, ulong StackCommitOverride, out ulong StackLimit)
        {
            using RankedLock.Scope AddressHold = Instance.AddressSpace.Hold();
            const uint PAGE_READWRITE = 0x04;
            const uint PAGE_GUARD = 0x100;

            StackLimit = 0;

            ulong GuardSize = Instance.StackGuardSize;
            ulong Commit = StackCommitOverride != 0 ? StackCommitOverride : StackCommit;
            ulong CommitSize = Instance.AlignToPageSize(Commit != 0 ? Commit : DefaultStackCommit);
            ulong Reserve = Instance.AlignToPageSize(StackSize);

            // Deliberately not allocate. its finder starts at 4 GB for x64 guests,
            // which puts the stack nowhere near the rest of the address space Brovan hands out.
            if (Instance.WinHelper != null && Reserve >= GuardSize + CommitSize &&
                Instance.TryFindFreeBaseAddress(Reserve, AllocationGranularity, Instance.BaseAddress, Instance.MaxAddress, out ulong Base) &&
                Instance.ReserveMemory(Base, Reserve, PAGE_READWRITE))
            {
                ulong CommitBase = Base + Reserve - CommitSize;
                if (Instance.CommitMemory(CommitBase, CommitSize, PAGE_READWRITE) &&
                    Instance.CommitMemory(CommitBase - GuardSize, GuardSize, PAGE_READWRITE | PAGE_GUARD))
                {
                    StackLimit = CommitBase;
                    return Base;
                }

                Instance.ReleaseMemory(Base);
            }

            return Instance.AllocateThreadStack(StackSize);
        }

        private static ulong EffectiveStackLimit(EmulatedThread Thread)
        {
            return Thread.StackLimit != 0 ? Thread.StackLimit : Thread.StackAddress;
        }

        public ulong AllocateAndInitializeTEB(BinaryEmulator Instance, EmulatedThread Thread, uint CreateFlags = 0, bool InitialThread = false)
        {
            ushort SameTebFlags = BuildSameTebFlags(CreateFlags, InitialThread);
            if (Instance._binary.Architecture != BinaryArchitecture.x64)
                return AllocateAndInitializeWow64TEB(Instance, Thread, SameTebFlags);

            ulong Teb = Instance.MapUniqueAddress(0x2000, MemoryProtection.ReadWrite);
            Instance._emulator.WriteMemoryByte(Teb, 0, 0x2000);
            Instance._emulator.WriteMemory(Teb, ulong.MaxValue, 8);
            Instance._emulator.WriteMemory(Teb + TebStackBaseOffset64, Thread.StackAddress + Thread.StackSize);
            Instance._emulator.WriteMemory(Teb + TebStackLimitOffset64, EffectiveStackLimit(Thread));
            Instance._emulator.WriteMemory(Teb + TebDeallocationStackOffset64, Thread.StackAddress, 8);
            Instance._emulator.WriteMemory(Teb + 0x18, 0UL, 8);
            Instance._emulator.WriteMemory(Teb + 0x20, 0UL, 8);
            Instance._emulator.WriteMemory(Teb + 0x28, 0UL, 8);
            Instance._emulator.WriteMemory(Teb + 0x30, Teb, 8);
            Instance._emulator.WriteMemory(Teb + 0x40, WinHelper.PID, 8);
            Instance._emulator.WriteMemory(Teb + 0x48, Thread.ThreadId);
            Instance._emulator.WriteMemory(Teb + 0x60, PEB, 8);
            Instance._emulator.WriteMemory(Teb + 0x68, (uint)0u);
            Instance._emulator.WriteMemory(Teb + 0x108, (uint)0x0409u);
            Instance._emulator.WriteMemory(Teb + 0x1760, (uint)0u);
            Instance._emulator.WriteMemory(Teb + 0x179C, (uint)0u);
            Instance._emulator.WriteMemory(Teb + 0x17A0, (ulong)0ul);
            Instance._emulator.WriteMemory(Teb + TebSameTebFlagsOffset64, SameTebFlags, 2);
            Instance._emulator.WriteMemory(Teb + 0x180C, (uint)0u);
            WriteStaticUnicodeString64(Instance, Teb);

            return Teb;
        }

        private static void WriteStaticUnicodeString64(BinaryEmulator Instance, ulong Teb)
        {
            Instance._emulator.WriteMemory(Teb + TebStaticUnicodeMaximumLength64, StaticUnicodeBufferBytes, 2);
            Instance._emulator.WriteMemory(Teb + TebStaticUnicodeBufferPointer64, Teb + TebStaticUnicodeBuffer64, 8);
        }

        private static ushort BuildSameTebFlags(uint CreateFlags, bool InitialThread)
        {
            ushort SameTebFlags = 0;
            if (InitialThread)
                SameTebFlags |= TEB_SAME_TEB_FLAG_INITIAL_THREAD;
            if ((CreateFlags & THREAD_CREATE_FLAGS_SKIP_THREAD_ATTACH) != 0)
                SameTebFlags |= TEB_SAME_TEB_FLAG_SKIP_THREAD_ATTACH;
            if ((CreateFlags & THREAD_CREATE_FLAGS_LOADER_WORKER) != 0)
                SameTebFlags |= TEB_SAME_TEB_FLAG_LOADER_WORKER;
            if ((CreateFlags & THREAD_CREATE_FLAGS_SKIP_LOADER_INIT) != 0)
                SameTebFlags |= TEB_SAME_TEB_FLAG_SKIP_LOADER_INIT;

            return SameTebFlags;
        }

        /// <summary>
        /// Allocates the pair of TEBs a WOW64 thread owns and fills both views of it.
        /// </summary>
        /// <param name="Instance">The emulator instance.</param>
        /// <param name="Thread">The thread the TEBs belong to.</param>
        /// <returns>Address of the 32-bit TEB.</returns>
        private ulong AllocateAndInitializeWow64TEB(BinaryEmulator Instance, EmulatedThread Thread, ushort SameTebFlags)
        {
            // The native TEB sits one WowTebOffset below the 32-bit one, the way a WOW64 process lays them out.
            const ulong TebSize = 0x2000;

            ulong NativeTeb = Instance.MapUniqueAddress(TebSize * 2, MemoryProtection.ReadWrite);
            if (NativeTeb == 0)
                return 0;

            ulong Teb = NativeTeb + TebSize;
            Instance._emulator.WriteMemoryByte(NativeTeb, 0, (int)(TebSize * 2));

            ulong StackBase = Thread.StackAddress + Thread.StackSize;
            ulong StackLimit = EffectiveStackLimit(Thread);

            Instance._emulator.WriteMemory(Teb + 0x0, 0xFFFFFFFFu);
            Instance._emulator.WriteMemory(Teb + TebStackBaseOffset32, (uint)StackBase);
            Instance._emulator.WriteMemory(Teb + TebStackLimitOffset32, (uint)StackLimit);
            Instance._emulator.WriteMemory(Teb + TebDeallocationStackOffset32, (uint)Thread.StackAddress);
            Instance._emulator.WriteMemory(Teb + 0x18, (uint)Teb);
            Instance._emulator.WriteMemory(Teb + 0x20, WinHelper.PID);
            Instance._emulator.WriteMemory(Teb + 0x24, Thread.ThreadId);
            Instance._emulator.WriteMemory(Teb + 0x30, (uint)PEB);
            Instance._emulator.WriteMemory(Teb + 0x34, 0u);
            Instance._emulator.WriteMemory(Teb + TebSameTebFlagsOffset32, SameTebFlags, 2);
            Instance._emulator.WriteMemory(Teb + TebWowTebOffset32, unchecked((uint)-(long)TebSize), 4);
            Instance._emulator.WriteMemory(Teb + TebStaticUnicodeMaximumLength32, StaticUnicodeBufferBytes, 2);
            Instance._emulator.WriteMemory(Teb + TebStaticUnicodeBufferPointer32, (uint)(Teb + TebStaticUnicodeBuffer32), 4);
            if (WowSyscallGate != 0)
                Instance._emulator.WriteMemory(Teb + 0xC0, (uint)WowSyscallGate);

            Instance._emulator.WriteMemory(Teb + Wow64InfoOffset, PageSize, 4);
            Instance._emulator.WriteMemory(Teb + Wow64InfoOffset + 0x04, 1u);
            Instance._emulator.WriteMemory(Teb + Wow64InfoOffset + 0x08, 0u);
            Instance._emulator.WriteMemory(Teb + Wow64InfoOffset + 0x0C, 0u);

            Instance._emulator.WriteMemory(Teb + Wow64InfoOffset + 0x20, (ushort)0x8664, 2);
            Instance._emulator.WriteMemory(Teb + Wow64InfoOffset + 0x22, (ushort)0x014C, 2);

            Instance._emulator.WriteMemory(NativeTeb + TebStackBaseOffset64, StackBase, 8);
            Instance._emulator.WriteMemory(NativeTeb + TebStackLimitOffset64, StackLimit, 8);
            Instance._emulator.WriteMemory(NativeTeb + 0x30, NativeTeb, 8);
            Instance._emulator.WriteMemory(NativeTeb + 0x40, (ulong)WinHelper.PID, 8);
            Instance._emulator.WriteMemory(NativeTeb + 0x48, (ulong)Thread.ThreadId, 8);
            Instance._emulator.WriteMemory(NativeTeb + 0x60, NativePEB, 8);
            Instance._emulator.WriteMemory(NativeTeb + TebDeallocationStackOffset64, Thread.StackAddress, 8);
            Instance._emulator.WriteMemory(NativeTeb + TebSameTebFlagsOffset64, SameTebFlags, 2);
            Instance._emulator.WriteMemory(NativeTeb + TebWowTebOffset64, (uint)TebSize, 4);
            WriteStaticUnicodeString64(Instance, NativeTeb);

            // The WOW64 TLS slots live in the native TEB. The 32-bit ones belong to the program.
            Instance._emulator.WriteMemory(NativeTeb + NativeTebWow64InfoSlotOffset, Teb + Wow64InfoOffset, 8);

            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State != null)
                State.NativeTeb = NativeTeb;

            return Teb;
        }

        public void ResolveLdrInitializeThunk(BinaryEmulator Instance)
        {
            if (LdrInitializeThunk != 0)
                return;

            if (_ntdllModule == null)
                throw new Exception("ntdll.dll is not loaded.");

            LdrInitializeThunk = Instance.TranslateVirtualAddress(_ntdllModule.ExportsByName["LdrInitializeThunk"], "ntdll.dll");
        }

        public void ResolveRtlUserThreadStart(BinaryEmulator Instance)
        {
            if (RtlUserThreadStart != 0)
                return;

            if (_ntdllModule == null)
                throw new Exception("ntdll.dll is not loaded.");

            RtlUserThreadStart = Instance.TranslateVirtualAddress(_ntdllModule.ExportsByName["RtlUserThreadStart"], "ntdll.dll");
        }

        /// <summary>
        /// Creates a Windows thread that starts directly at the requested address without entering ntdll's user-thread startup path.
        /// </summary>
        /// <param name="Instance">The emulator instance.</param>
        /// <param name="StartAddress">Guest address to execute first.</param>
        /// <param name="Name">Optional thread name.</param>
        /// <param name="Parameter">Optional thread parameter.</param>
        /// <param name="StackSizeOverride">Optional stack size override.</param>
        /// <param name="BasePriority">Base scheduler priority.</param>
        /// <param name="CreateFlags">Thread creation flags used for TEB state.</param>
        /// <param name="InitialThread">Whether this is the initial process thread.</param>
        /// <returns>The created emulated thread.</returns>
        internal EmulatedThread CreateDirectEmulatedThread(BinaryEmulator Instance, ulong StartAddress, string Name, ulong Parameter, ulong? StackSizeOverride, int BasePriority, uint CreateFlags, bool InitialThread)
        {
            ulong ThreadStackSize = StackSizeOverride ?? StackSize;
            EmulatedThread Thread = new EmulatedThread
            {
                Context = new CpuContext(),
                ThreadId = NewThreadId(Instance, InitialThread),
                Name = Name,
                State = EmulatedThreadState.Ready,
                BasePriority = BasePriority,
                DynamicBoost = 0,
                QueueLevel = 0,
                LastReadyTick = 0,
                LastRunTick = 0,
                StartAddress = StartAddress,
                Parameter = Parameter,

                // NT: a thread starts with the affinity of its process (KeStartThread).
                AffinityMask = Instance.WinHelper?.ProcessAffinityMask ?? ulong.MaxValue,
                StackSize = ThreadStackSize,
                StackAddress = AllocateGuardedThreadStack(Instance, ThreadStackSize, 0, out ulong ThreadStackLimit),
                StackLimit = ThreadStackLimit,
                GuestState = NewThreadState(Instance)
            };

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            Thread.Name ??= $"Thread_{Thread.ThreadId}";

            State.Teb = AllocateAndInitializeTEB(Instance, Thread, CreateFlags, InitialThread);

            ulong InitialStack = (Thread.StackAddress + Thread.StackSize) & ~0xFUL;
            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                InitialStack -= 8;
                Instance._emulator.WriteMemory(InitialStack, 0UL, 8);
                InitialStack -= 0x20;
                Thread.Context.RCX = Parameter;
            }
            else
            {
                InitialStack -= 4;
                Instance._emulator.WriteMemory(InitialStack, (uint)Parameter);
                InitialStack -= 4;
                Instance._emulator.WriteMemory(InitialStack, 0u);
            }

            Thread.Context.RIP = StartAddress;
            Thread.Context.RSP = InitialStack;
            Thread.Context.RFLAGS = 0x202;
            ApplyInitialSegments(Instance, Thread.Context);

            Instance.InsertThread(Thread);
            if (Instance.CurrentThreadId == -1)
                Instance.CurrentThreadId = (int)Thread.ThreadId;

            return Thread;
        }

        // WOW64 reads a new thread's EFLAGS from its CPU area, not the trap frame.
        private static WindowsThreadState NewThreadState(BinaryEmulator Instance)
            => new WindowsThreadState { CreateTime = Instance.GetEmulatedSystemTimeFileTimeUtc(), EFlagsFromContext = Instance.IsX64Guest };

        private uint NewThreadId(BinaryEmulator Instance, bool InitialThread)
        {
            uint Reserved = WinHelper.InitialThreadId;
            if (InitialThread && Reserved != 0 && !Instance.Threads.ContainsKey(Reserved))
                return Reserved;

            return WinHelper.GenerateRandomPID();
        }

        public EmulatedThread CreateEmulatedThread(BinaryEmulator Instance, ulong StartAddress, string Name = null!, ulong Parameter = 0, ulong? StackSizeOverride = null, int BasePriority = 8)
        {
            return CreateEmulatedThread(Instance, StartAddress, Name, Parameter, StackSizeOverride, BasePriority, 0, false);
        }

        internal EmulatedThread CreateEmulatedThread(BinaryEmulator Instance, ulong StartAddress, string Name, ulong Parameter, ulong? StackSizeOverride, int BasePriority, uint CreateFlags, bool InitialThread, ulong StackCommitOverride = 0)
        {
            // NT: PspInsertThread refuses a new thread once the process is terminating.
            if (!InitialThread && Instance.WinHelper?.OwnProcess?.Exiting == true)
                return null;

            ResolveLdrInitializeThunk(Instance);
            ResolveRtlUserThreadStart(Instance);

            // NT: PspInsertThread readies the thread last, after its suspend.
            bool StartsSuspended = (CreateFlags & THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
            ulong ThreadStackSize = StackSizeOverride ?? StackSize;
            EmulatedThread Thread = new EmulatedThread
            {
                Context = new CpuContext(),
                ThreadId = NewThreadId(Instance, InitialThread),
                Name = Name,
                State = StartsSuspended ? EmulatedThreadState.Suspended : EmulatedThreadState.Ready,
                SuspendCount = StartsSuspended ? 1 : 0,
                BasePriority = BasePriority,
                DynamicBoost = 0,
                QueueLevel = 0,
                LastReadyTick = 0,
                LastRunTick = 0,
                StartAddress = StartAddress,
                Parameter = Parameter,

                // NT: a thread starts with the affinity of its process (KeStartThread).
                AffinityMask = Instance.WinHelper?.ProcessAffinityMask ?? ulong.MaxValue,
                StackSize = ThreadStackSize,
                StackAddress = AllocateGuardedThreadStack(Instance, ThreadStackSize, StackCommitOverride, out ulong ThreadStackLimit),
                StackLimit = ThreadStackLimit,
                GuestState = NewThreadState(Instance)
            };

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            Thread.Name ??= $"Thread_{Thread.ThreadId}";

            State.Teb = AllocateAndInitializeTEB(Instance, Thread, CreateFlags, InitialThread);
            State.LoaderThunkPending = true;

            Thread.Context.RIP = RtlUserThreadStart;
            Thread.Context.RFLAGS = 0x202;
            ApplyInitialSegments(Instance, Thread.Context);

            // NT starts a thread up to 0x7F0 bytes below its stack base, 0x7FC on a WOW64 stack (PspSetupUserStack).
            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                ulong InitialRSP = ((Thread.StackAddress + Thread.StackSize) & ~0xFUL) - 16UL * StackOffsetSlots(0x80);
                InitialRSP -= 8;
                Instance._emulator.WriteMemory(InitialRSP, 0UL, 8);
                InitialRSP -= 0x20;

                Thread.Context.RSP = InitialRSP;
                Thread.Context.RCX = StartAddress;
                Thread.Context.RDX = Parameter;
            }
            else
            {
                ulong ContextEsp = ((Thread.StackAddress + Thread.StackSize) & ~0xFUL) - 0x10 - 4UL * StackOffsetSlots(0x200);
                Instance._emulator.WriteMemory(ContextEsp, 0u);

                Thread.Context.RSP = ContextEsp;
                Thread.Context.RAX = StartAddress;
                Thread.Context.RBX = Parameter;
            }

            Instance.InsertThread(Thread);
            if (Instance.CurrentThreadId == -1)
                Instance.CurrentThreadId = (int)Thread.ThreadId;

            return Thread;
        }

        // The length RtlGetExtendedContextLength2 gives for CONTEXT_FULL | CONTEXT_DEBUG_REGISTERS.
        private const ulong LoaderThunkContextLength = WindowsThreadContext64.ContextExOffset + WindowsThreadContext64.ContextExSize + 15;

        private void EnterLoaderThunk(BinaryEmulator Instance, EmulatedThread Thread, WindowsThreadState State)
        {
            State.LoaderThunkPending = false;
            bool X64 = Instance.IsX64Guest;
            CpuContext ThreadContext = Thread.Context;
            ulong UserSp = ThreadContext.RSP;

            ulong Length, Context, Sp, FrameBase;
            uint Flags;
            if (X64)
            {
                Length = LoaderThunkContextLength;
                Context = (UserSp - Length) & ~0xFUL;
                Sp = Context - 0x28;
                FrameBase = Context;
                Flags = WindowsThreadContext64.CONTEXT_AMD64 | WindowsThreadContext64.CONTEXT_CONTROL | WindowsThreadContext64.CONTEXT_INTEGER
                    | WindowsThreadContext64.CONTEXT_FLOATING_POINT | WindowsThreadContext64.CONTEXT_DEBUG_REGISTERS;
            }
            else
            {
                Length = WindowsThreadContext64.MinimumContextSize32;
                Context = (UserSp - Length) & ~3UL;
                Sp = Context - 0x10;
                FrameBase = Sp;
                Flags = WindowsThreadContext64.CONTEXT_I386 | WindowsThreadContext64.CONTEXT_CONTROL | WindowsThreadContext64.CONTEXT_INTEGER
                    | WindowsThreadContext64.CONTEXT_SEGMENTS | WindowsThreadContext64.CONTEXT_DEBUG_REGISTERS;
            }

            ulong FaultAddress = FrameBase;
            if (Context > UserSp || WinHelper?.TryMapUserFrame(FrameBase, Context + Length - FrameBase, out FaultAddress) != true)
            {
                RaiseStoreFault(Instance, FaultAddress);
                return;
            }

            WindowsThreadContext64.WriteContext(Instance, Thread, Context, Flags, ContextSource.SavedContext);
            ulong NtdllBase = _ntdllModule?.MappedBase ?? 0;
            if (X64)
            {
                ThreadContext.RCX = Context;
                ThreadContext.RDX = NtdllBase;
            }
            else
            {
                Instance._emulator.WriteMemory(Sp + 4, (ulong)(uint)Context | (ulong)(uint)NtdllBase << 32, 8);
            }

            ThreadContext.RSP = Sp;
            ThreadContext.RIP = LdrInitializeThunk;
            Instance.WriteGprBatch(ThreadContext);
        }


        private const string GuestVariablePrefix = "BROVAN_GUEST_";

        public byte[] BuildEnvironment(BinaryEmulator Instance, out ulong size)
        {
            byte[] Inherited = Instance.WinHelper?.InheritedEnvironment;
            if (Inherited != null)
            {
                size = (ulong)Inherited.Length;
                return Inherited;
            }

            size = 0;

            string Username = WinSysHelper.CurrentUserName;
            string UserProfile = WinSysHelper.CurrentUserProfile;
            string PcName = OS.Windows.RPC.Ports.LsaLookupPortHandler.ReadComputerName(Instance);
            Dictionary<string, string> Env = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
            {
                { "PROCESSOR_ARCHITECTURE", Instance._binary.Architecture == BinaryArchitecture.x64 ? "AMD64" : "x86" },
                { "OS", "Windows_NT" },
                { "NUMBER_OF_PROCESSORS", Environment.ProcessorCount.ToString() },
                { "TEMP", @$"{UserProfile}\AppData\Local\Temp" },
                { "TMP",  @$"{UserProfile}\AppData\Local\Temp" },
                { "APPDATA", @$"{UserProfile}\AppData\Roaming" },
                { "LOCALAPPDATA", @$"{UserProfile}\AppData\Local" },
                { "HOMEPATH", @$"\Users\{Username}" },
                { "HOMEDRIVE", "C:" },
                { "OneDrive", @$"{UserProfile}\OneDrive" },
                { "SESSIONNAME", "Console" },
                { "COMPUTERNAME", PcName },
                { "USERNAME", Username },
                { "USERPROFILE", UserProfile },
                { "USERDOMAIN", PcName },
                { "USERDOMAIN_ROAMINGPROFILE", PcName },
                { "LOGONSERVER", @$"\\{PcName}" },
                { "PROCESSOR_IDENTIFIER", "Intel64 Family 6 Model 186 Stepping 2, GenuineIntel" },
                { "PROCESSOR_LEVEL", "6" },
                { "COMSPEC", @$"{WindowsVersionInfo.SystemRoot}\system32\cmd.exe" }
            };
            AddMachineEnvironment(Env);
            AddRegistryEnvironment(Instance, Env);

            if (Instance.WinHelper != null && Instance.WinHelper.Steam != null && Instance.WinHelper.Steam.Enabled)
            {
                Env["SteamAppId"] = Instance.WinHelper.Steam.AppId.ToString();
                Env["SteamGameId"] = Instance.WinHelper.Steam.AppId.ToString();
            }

            if (Instance._binary.Architecture != BinaryArchitecture.x64)
            {
                // WOW64 shows the 32-bit view in ProcessorArchitecture/ProgramFiles and the native one alongside it
                Env["PROCESSOR_ARCHITEW6432"] = "AMD64";
                Env["CommonProgramFiles"] = @"C:\Program Files (x86)\Common Files";
                Env["ProgramFiles"] = @"C:\Program Files (x86)";
            }

            // pass DXVK environment variables if available to the guest for debugging
            foreach (DictionaryEntry HostVariable in Environment.GetEnvironmentVariables())
            {
                string Name = HostVariable.Key as string;
                if (string.IsNullOrEmpty(Name))
                    continue;

                if (Name.Length > GuestVariablePrefix.Length && Name.StartsWith(GuestVariablePrefix, StringComparison.OrdinalIgnoreCase))
                {
                    Env[Name.Substring(GuestVariablePrefix.Length)] = HostVariable.Value as string ?? string.Empty;
                    continue;
                }

                if (!Name.StartsWith("DXVK_", StringComparison.OrdinalIgnoreCase) && !Name.StartsWith("VKD3D_", StringComparison.OrdinalIgnoreCase) && !Name.StartsWith("VK_", StringComparison.OrdinalIgnoreCase) && !Name.StartsWith("SDL_", StringComparison.OrdinalIgnoreCase) && !Name.StartsWith("MONO_", StringComparison.OrdinalIgnoreCase) && !Name.StartsWith("DOTNET_", StringComparison.OrdinalIgnoreCase) && !Name.StartsWith("COMPlus_", StringComparison.OrdinalIgnoreCase))
                    continue;

                Env[Name] = HostVariable.Value as string ?? string.Empty;
            }

            if (Instance.WinHelper?.ServiceAttempt is ServiceAttempt Service)
                UseServiceEnvironment(Instance, Env, Service);

            StringBuilder Builder = new StringBuilder(1024);
            foreach (var kv in Env)
            {
                Builder.Append(kv.Key).Append('=').Append(kv.Value).Append('\0');
            }
            Builder.Append('\0');

            byte[] EnvBytes = Encoding.Unicode.GetBytes(Builder.ToString());
            size = (ulong)EnvBytes.Length;
            return EnvBytes;
        }

        private static readonly string[] InteractiveLogonVariables = { "HOMEDRIVE", "HOMEPATH", "LOGONSERVER", "OneDrive", "SESSIONNAME", "USERDOMAIN_ROAMINGPROFILE" };

        // NT: LocalSystem services get the system profile and machine account, plus the service key's Environment.
        private static void UseServiceEnvironment(BinaryEmulator Instance, Dictionary<string, string> Env, ServiceAttempt Service)
        {
            string Profile = $@"{WindowsVersionInfo.SystemRoot}\system32\config\systemprofile";
            string Temp = $@"{WindowsVersionInfo.SystemRoot}\TEMP";
            foreach (string Name in InteractiveLogonVariables)
                Env.Remove(Name);

            Env["USERNAME"] = OS.Windows.RPC.Ports.LsaLookupPortHandler.ReadComputerName(Instance) + "$";
            Env["USERPROFILE"] = Profile;
            Env["APPDATA"] = $@"{Profile}\AppData\Roaming";
            Env["LOCALAPPDATA"] = $@"{Profile}\AppData\Local";
            Env["TEMP"] = Temp;
            Env["TMP"] = Temp;

            foreach (string Pair in Service.Environment)
            {
                int Separator = Pair.IndexOf('=', 1);
                if (Separator > 0)
                    Env[Pair.Substring(0, Separator)] = Pair.Substring(Separator + 1);
            }
        }

        // NT: CreateEnvironmentBlock. A value of the user wins, and the Path of the user follows that of the machine.
        private static void AddRegistryEnvironment(BinaryEmulator Instance, Dictionary<string, string> Env)
        {
            foreach ((string Name, string Text) in ReadEnvironmentKey(Instance, @"\Registry\Machine\SYSTEM\CurrentControlSet\Control\Session Manager\Environment", Env))
                Env.TryAdd(Name, Text);

            Env.TryAdd("PATHEXT", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC");
            Env.TryAdd("Path", @$"{WindowsVersionInfo.SystemRoot}\system32;{WindowsVersionInfo.SystemRoot};{WindowsVersionInfo.SystemRoot}\System32\Wbem;{WindowsVersionInfo.SystemRoot}\System32\WindowsPowerShell\v1.0\;{WindowsVersionInfo.SystemRoot}\System32\OpenSSH\");

            if (Instance.WinHelper.ServiceAttempt != null)
                return;

            foreach ((string Name, string Text) in ReadEnvironmentKey(Instance, @$"\Registry\User\{Instance.WinHelper.CurrentUserSid}\Environment", Env))
            {
                if (Name.Equals("Path", StringComparison.OrdinalIgnoreCase))
                    Env[Name] = Env[Name].TrimEnd(';') + ';' + Text.TrimEnd(';');
                else
                    Env[Name] = Text;
            }
        }

        private static List<(string Name, string Text)> ReadEnvironmentKey(BinaryEmulator Instance, string Key, Dictionary<string, string> Env)
        {
            List<(string Name, string Text)> Variables = new List<(string Name, string Text)>();
            foreach (ValueNode Value in Instance.WinHelper.ReadRegistryValues(Key))
            {
                if (string.IsNullOrEmpty(Value.Name) || Value.Type is not (WinSysHelper.RegSz or WinSysHelper.RegExpandSz))
                    continue;

                string Text = WinSysHelper.DecodeRegistryString(Value.Data);
                Variables.Add((Value.Name, Value.Type == WinSysHelper.RegExpandSz ? ExpandVariables(Text, Env) : Text));
            }

            return Variables;
        }

        internal static string ExpandVariables(string Text, Dictionary<string, string> Env)
        {
            StringBuilder Expanded = new StringBuilder(Text.Length + 16);
            int Position = 0;
            while (Position < Text.Length)
            {
                int Start = Text.IndexOf('%', Position);
                int End = Start < 0 ? -1 : Text.IndexOf('%', Start + 1);
                if (End < 0)
                    break;

                Expanded.Append(Text, Position, Start - Position);
                if (!Env.TryGetValue(Text.Substring(Start + 1, End - Start - 1), out string Value))
                {
                    Expanded.Append(Text, Start, End - Start);
                    Position = End;
                    continue;
                }

                Expanded.Append(Value);
                Position = End + 1;
            }

            Expanded.Append(Text, Position, Text.Length - Position);
            return Expanded.ToString();
        }

        internal static void AddMachineEnvironment(Dictionary<string, string> Env)
        {
            Env["SYSTEMDRIVE"] = "C:";
            Env["ALLUSERSPROFILE"] = @"C:\ProgramData";
            Env["PUBLIC"] = @"C:\Users\Public";
            Env["ProgramData"] = @"C:\ProgramData";
            Env["SYSTEMROOT"] = WindowsVersionInfo.SystemRoot;
            Env["CommonProgramFiles"] = @"C:\Program Files\Common Files";
            Env["CommonProgramFiles(x86)"] = @"C:\Program Files (x86)\Common Files";
            Env["CommonProgramW6432"] = @"C:\Program Files\Common Files";
            Env["ProgramFiles"] = @"C:\Program Files";
            Env["ProgramFiles(x86)"] = @"C:\Program Files (x86)";
            Env["ProgramW6432"] = @"C:\Program Files";
            Env["WINDIR"] = WindowsVersionInfo.SystemRoot;
        }

        /// <summary>
        /// Ensures direct Windows blob startup has usable console standard handles before synthetic process parameters are written.
        /// </summary>
        private void EnsureDirectBlobStandardHandles()
        {
            // The start of kernelbase that would connect does not run here.
            WinHelper.ConsoleHandle = WinHelper.HandleManager.AddHandle(WinSysHelper.CreateConsoleObject(ConsoleObjectKind.Connect), NtCreateFile.ConsoleAccess);
            WinHelper.AddConsoleStandardHandles();
        }

        private static void JoinGuestSession(BinaryEmulator Instance, WinModule MainModule)
        {
            string ImageName = MainModule?.Name;
            if (string.IsNullOrEmpty(ImageName))
                ImageName = GeneralHelper.IO.GetWindowsFileName(Instance.GuestImagePath ?? string.Empty);

            WinProcess Own = Instance.WinHelper.OwnProcess;
            GuestSession.Join(
                new MemberProcess(Own.PID, 0, Own.PPID, Own.CreationTime, (uint)Instance._binary.Architecture, ImageName, Own.Path),
                Instance.WinHelper.Background,
                ExitCode =>
                {
                    Instance.TriggerEventMessage($"[!] Another process in the session asked this one to stop with exit code 0x{ExitCode:X}.", LogFlags.Important);
                    RequestExit(Instance, ExitCode);
                });
        }

        // Returns the exit code that stays, which the host process reports too.
        private static uint PublishExit(uint ExitCode)
        {
            // The RPCSS region is given up first, so a later member of the slot can take it.
            RpcssSessionTable.End();
            uint Kept = GuestSession.PublishExit(ExitCode);
            Direct3DRuntimeChoice.NoteExit(Kept);
            return Kept;
        }

        /// <summary>
        /// Publishes the exit of this process under KernelLock, after its files and its packets at the home are gone.
        /// </summary>
        /// <returns>The exit code that stays, which the host process reports too.</returns>
        internal static uint PublishExit(BinaryEmulator Instance, uint ExitCode)
        {
            GuestSession.MarkExitStarted();
            Instance.WindowsGuest?.RunDown(Instance);
            Instance.WinHelper?.RemoteThreads.EndAll(ExitCode);
            return Instance.WindowsGuest?.PublishExitAfterUnmap(ExitCode) ?? PublishExit(ExitCode);
        }

        private uint? _exitAfterUnmap;
        private bool _unmapped;

        // NT signals a process after its address space is gone, so whoever waited for it can cut a file that it had mapped.
        private uint PublishExitAfterUnmap(uint ExitCode)
        {
            if (_unmapped || WinHelper?.HoldsFileMappings != true)
                return PublishExit(ExitCode);

            _exitAfterUnmap ??= ExitCode;
            return _exitAfterUnmap.Value;
        }

        private void EndFileMappings(BinaryEmulator Instance)
        {
            using (Instance.KernelLock.EnterScope())
                WinHelper.EndFileMappings();

            _unmapped = true;
            if (_exitAfterUnmap is not uint ExitCode)
                return;

            _exitAfterUnmap = null;
            Utils.SetGuestExitCode(PublishExit(ExitCode));
        }

        /// <summary>
        /// Ends this process from a thread that is not on the scheduler pass. The pass runs the process down and publishes the
        /// exit, and a pass that does not come in time leaves the exit to this thread.
        /// </summary>
        internal static void RequestExit(BinaryEmulator Instance, uint ExitCode)
        {
            if (Instance.WindowsGuest is WindowsGuest Guest)
            {
                BeginExit(Instance, ExitCode);
                Guest._ranDown.Wait(ExitRequestMilliseconds);
                if (Interlocked.Exchange(ref Guest._exitRequested, 0) == 0)
                    return;
            }

            Utils.SetGuestExitCode(PublishExit(ExitCode));
            Instance.RequestTermination();
        }

        internal static void BeginExit(BinaryEmulator Instance, uint ExitCode)
        {
            WindowsGuest Guest = Instance.WindowsGuest;
            Guest._requestedExit = ExitCode;
            Volatile.Write(ref Guest._exitRequested, 1);
            Instance.RequestTermination();
        }

        // Under KernelLock. An exit that another thread asked for is published here, after the rest.
        private void RunDown(BinaryEmulator Instance)
        {
            if (WinHelper != null)
            {
                // No request of another process starts something here from now on.
                WinHelper.OwnProcess.Exiting = true;
                GuestProcessLauncher.CancelUnfinished(Instance);
                RemoteCalls.RunDown(Instance);
            }

            WinHelper?.RunDownFiles();
            WinHelper?.Consoles?.RunDown(Instance);
            WinHelper?.ForeignWindows.Release();
            WinHelper?.ForeignFrames.Release();
            WinHelper?.CloseUserHandles();
            WinHelper?.Clipboard?.EndProcess();
            OS.SharedHelpers.HostTray.RemoveAll();
            SharedObjectClient.EndPackets(Instance);
            if (Interlocked.Exchange(ref _exitRequested, 0) != 0)
            {
                WinHelper?.RemoteThreads.EndAll(_requestedExit);
                Utils.SetGuestExitCode(PublishExitAfterUnmap(_requestedExit));
            }

            _ranDown.Set();
        }

        // The host starts the root process without package claims, so only the root builds a package token.
        private AppxProcessIdentity CreatePackageIdentity(BinaryEmulator Instance)
        {
            WinProcess Own = WinHelper.OwnProcess;
            if (Own?.PrimaryToken == null)
                return null;

            bool Root = !ProcessInheritance.IsLaunched;
            WinToken PackageToken = null;

            // NT never starts a packaged application elevated, so its root takes the limited half.
            AppxProcessIdentity Identity = Root
                ? AppxPackageModel.TryCreate(Instance, WinHelper, Instance.GuestImagePath, WinToken.CreatePrimary(WinToken.LimitedHalf, Own.PID), out PackageToken)
                : AppxPackageModel.TryCreateFromToken(Instance, WinHelper, Own.PrimaryToken);
            if (Identity == null)
                return null;

            if (Instance._binary.Architecture != BinaryArchitecture.x64)
            {
                Utils.LogError($"[-] AppX: package identity for x86 images is not implemented, {Identity.Package.FullName} runs without it.");
                return null;
            }

            if (Root)
                Own.PrimaryToken = PackageToken;

            if (Identity.IsAppContainer)
                WinHelper.CreateAppContainerNamedObjects(NtQueryInformationToken.FormatSid(Identity.AppContainerSid));

            AppxPackageModel.PublishRegistration(Instance, WinHelper, Identity);
            return Identity;
        }

        private static string ResolveStartupDirectory(BinaryEmulator Instance, string ImagePath)
        {
            string Directory = GeneralHelper.IO.ToGuestWindowsPath(Instance.WorkingDirectory);
            if (string.IsNullOrWhiteSpace(Directory))
                Directory = GeneralHelper.IO.GetWindowsDirectoryName(ImagePath);

            if (string.IsNullOrWhiteSpace(Directory))
                Directory = "C:\\";

            return Directory.EndsWith("\\", StringComparison.Ordinal) ? Directory : Directory + "\\";
        }

        public void PrepareWinEnvironment(BinaryEmulator Instance, WinModule MainModule)
        {
            Instance.EnsureInstructionHook();

            bool IsPeImage = Instance._binary.FileFormat == BinaryFormat.PE;
            if (IsPeImage)
                Instance.ApplyPERelocations(MainModule, Instance._binary);

            WinHelper = new WinSysHelper(Instance);
            WinHelper.X86GateArgs = !UsesDirectBlobStartup;
            if (UsesDirectBlobStartup)
                EnsureDirectBlobStandardHandles();

            WinSyscallTable = HelperFunctions.BuildWinSyscallTable(Instance._binary.Architecture);
            KernelHandleSlots? Slots = WinHelper.HandleManager.CreateKernelSlots();
            WinHelper.KernelFiles = KernelFileTable.TryCreate(Instance, Slots);
            WinHelper.KernelFileReads = KernelFileReads.TryCreate(Instance, this, WinHelper.KernelFiles);
            WinHelper.KernelFileInformation = KernelFileInformation.TryCreate(Instance, this, WinHelper.KernelFiles);
            WinHelper.KernelFileVolumeInformation = KernelFileVolumeInformation.TryCreate(Instance, this, WinHelper.KernelFiles);
            KernelProcessorNumber.Register(Instance, this);
            Instance.CreateGuestThreads();
            WinHelper.KernelAlerts = KernelAlerts.TryCreate(Instance, this);
            WinHelper.KernelObjects = KernelObjects.TryCreate(Instance, this, Slots);
            KernelDelays.Register(Instance, this);
            JoinGuestSession(Instance, MainModule);

            if (IsPeImage)
            {
                PackageIdentity = CreatePackageIdentity(Instance);
                Direct3DRuntimeChoice.Begin(Instance, PackageIdentity != null);
            }

            const ulong PebSpace = 0x2000;
            bool Wow64 = Instance._binary.Architecture != BinaryArchitecture.x64;
            PEB = Instance.MapUniqueAddress(PebSpace + (Wow64 ? NativeParametersBelow : 0), MemoryProtection.ReadWrite) + (Wow64 ? NativeParametersBelow : 0);
            if (Wow64)
                NativePEB = PEB - NativePebBelow;
            ProcessActivationContext = WinSxS.BuildProcessActivationContext(Instance, MainModule);
            byte[] ApiSetMapBlob = BinaryEmulator.GetApiSetMapBlob();
            if (ApiSetMapBlob.Length != 0)
            {
                ApiSetMap = Instance.MapUniqueAddress((ulong)ApiSetMapBlob.Length, MemoryProtection.Read);
                Instance._emulator.WriteMemory(ApiSetMap, ApiSetMapBlob);
            }

            InstallGdt(Instance);

            if (Instance._binary.Architecture == BinaryArchitecture.x64)
            {
                Instance._emulator.WriteMemory(PEB + 0x0, (byte)0, 1);
                Instance._emulator.WriteMemory(PEB + 0x1, (byte)0, 1);
                Instance._emulator.WriteMemory(PEB + 0x2, (byte)0, 1);
                if (PackageIdentity != null)
                    Instance._emulator.WriteMemory(PEB + 0x3, (byte)(PebIsPackagedProcess | (PackageIdentity.IsAppContainer ? PebIsAppContainer : 0)), 1);
                Instance._emulator.WriteMemory(PEB + 0x8, 0xFFFFFFFFFFFFFFFFUL, 8);
                Instance._emulator.WriteMemory(PEB + 0x10, MainModule.MappedBase, 8);
                Instance._emulator.WriteMemory(PEB + 0x18, 0UL, 8);
                Instance._emulator.WriteMemory(PEB + 0x30, 0UL, 8);
                Instance._emulator.WriteMemory(PEB + 0x68, ApiSetMap, 8);
                Instance._emulator.WriteMemory(PEB + 0xB8, WinHelper.ProcessorCount, 4);
                Instance._emulator.WriteMemory(PEB + 0xBC, 0, 4);
                Instance._emulator.WriteMemory(PEB + 0xC0, CriticalSectionTimeout, 8);
                Instance._emulator.WriteMemory(PEB + 0xD8, 0x10000UL, 8);
                Instance._emulator.WriteMemory(PEB + 0xE0, 0x1000UL, 8);
                Instance._emulator.WriteMemory(PEB + 0x118, WindowsVersionInfo.MajorVersion, 4);
                Instance._emulator.WriteMemory(PEB + 0x11C, WindowsVersionInfo.MinorVersion, 4);
                Instance._emulator.WriteMemory(PEB + 0x120, WindowsVersionInfo.BuildNumberShort, 2);
                Instance._emulator.WriteMemory(PEB + 0x122, (ushort)0, 2);
                Instance._emulator.WriteMemory(PEB + 0x124, WindowsVersionInfo.PlatformIdWin32Nt, 4);
                Instance._emulator.WriteMemory(PEB + 0x2C0, WinToken.InteractiveSessionId, 4);
                Instance._emulator.WriteMemory(PEB + WinSxS.PebActivationContextData64, ProcessActivationContext, 8);

                if (IsPeImage || UsesDirectBlobStartup)
                {
                    Instance._emulator.WriteMemory(PEB + 0xC8, HeapSegmentReserve);
                    Instance._emulator.WriteMemory(PEB + 0xD0, HeapSegmentCommit);

                    string ImagePath = IsPeImage
                        ? Instance.GuestImagePath
                        : (!string.IsNullOrWhiteSpace(Instance.GuestImagePath) ? Instance.GuestImagePath : (!string.IsNullOrWhiteSpace(MainModule.Path) ? MainModule.Path : (!string.IsNullOrWhiteSpace(MainModule.Name) ? MainModule.Name : "blob.bin")));
                    string CurrentDir = ResolveStartupDirectory(Instance, ImagePath);
                    string DesktopInfo = "Winsta0\\Default";
                    StartupParameters Startup = WinHelper.InheritedStartup;
                    byte[] WindowTitle = Startup?.WindowTitle ?? Encoding.Unicode.GetBytes(ImagePath);
                    string CommandLine = GeneralHelper.QuoteCommandLineArg(ImagePath);
                    if (!string.IsNullOrWhiteSpace(Instance.RawProgramArguments))
                        CommandLine += $" {Instance.RawProgramArguments}";

                    static byte[] Wz(string s) => Encoding.Unicode.GetBytes(s + "\0");

                    byte[] EnvBlock = BuildEnvironment(Instance, out ulong envSize);
                    byte[] DllPath = PackageIdentity?.LoaderSearchPath is string PackagePath ? Encoding.Unicode.GetBytes(PackagePath) : Startup?.DllPath ?? Array.Empty<byte>();
                    ulong HeaderSize = 0x450;
                    ulong TotalSize = HeaderSize + (ulong)Wz(CurrentDir).Length + (ulong)Wz(ImagePath).Length + (ulong)Wz(CommandLine).Length + (ulong)Wz(DesktopInfo).Length + envSize
                        + StringSpace(DllPath) + StringSpace(WindowTitle) + StringSpace(Startup?.ShellInfo) + StringSpace(Startup?.RuntimeData);
                    TotalSize = BinaryEmulator.AlignUp(TotalSize, 0x10);

                    ProcessParams = Instance.MapUniqueAddress(TotalSize, MemoryProtection.ReadWrite);
                    Instance._emulator.WriteMemory(ProcessParams, new byte[HeaderSize]);
                    Instance._emulator.WriteMemory(PEB + 0x20, ProcessParams, 8);
                    Instance._emulator.WriteMemory(ProcessParams + 0x410, new byte[0x38]);
                    ulong Cursor = ProcessParams + HeaderSize;

                    void WriteInlineUnicodeString(ulong StructOffset, string Value, ushort ForcedMax = 0) =>
                        WriteInlineString(StructOffset, Encoding.Unicode.GetBytes(Value), ForcedMax);

                    void WriteInlineString(ulong StructOffset, byte[] Data, ushort ForcedMax = 0)
                    {
                        Instance._emulator.WriteMemory(Cursor, Data);
                        ushort Len = (ushort)Data.Length;
                        ushort Max = ForcedMax != 0 ? ForcedMax : (ushort)Math.Min(Data.Length + 2, ushort.MaxValue - 1);
                        Instance._emulator.WriteMemory(ProcessParams + StructOffset + 0x0, Len, 2);
                        Instance._emulator.WriteMemory(ProcessParams + StructOffset + 0x2, Max, 2);
                        Instance._emulator.WriteMemory(ProcessParams + StructOffset + 0x8, Cursor, 8);
                        Cursor += (ulong)Data.Length + 2;
                        Cursor = BinaryEmulator.AlignUp(Cursor, 2);
                    }

                    Instance._emulator.WriteMemory(ProcessParams + 0x8, 0x6001u, 4);
                    WriteInlineUnicodeString(0x38, CurrentDir, ForcedMax: 1024);
                    bool ConsoleApp = UsesDirectBlobStartup || Instance._binary.IsConsoleImage;
                    if (ConsoleApp)
                    {
                        ulong Handle = WinHelper.ConsoleHandle?.Handle ?? unchecked((ulong)StartupParameters.DetachedConsole);
                        Instance._emulator.WriteMemory(ProcessParams + StartupParameters.ConsoleHandleOffset, Handle, 8);
                    }
                    Instance._emulator.WriteMemory(ProcessParams + StartupParameters.ConsoleFlags64, Startup?.ConsoleFlags ?? 0, 4);

                    if (ConsoleApp || WinHelper.InheritedStandardHandles)
                    {
                        Instance._emulator.WriteMemory(ProcessParams + 0x20, WinHelper.STD_IN?.Handle ?? 0, 8);
                        Instance._emulator.WriteMemory(ProcessParams + 0x28, WinHelper.STD_OUT?.Handle ?? 0, 8);
                        Instance._emulator.WriteMemory(ProcessParams + 0x30, WinHelper.STD_ERR?.Handle ?? 0, 8);
                    }
                    if (DllPath.Length != 0)
                        WriteInlineString(StartupParameters.DllPath64, DllPath);
                    WriteInlineUnicodeString(0x60, ImagePath);
                    WriteInlineUnicodeString(0x70, CommandLine);
                    ulong EnvPtr = Cursor;
                    Instance._emulator.WriteMemory(EnvPtr, EnvBlock);
                    Instance._emulator.WriteMemory(ProcessParams + 0x80, EnvPtr, 8);
                    Instance._emulator.WriteMemory(ProcessParams + 0x3F0, envSize, 8);
                    Instance._emulator.WriteMemory(ProcessParams + 0x3F8, 0UL, 8);
                    if (PackageIdentity != null)
                    {
                        ulong DependencyData = WinHelper.MapUnnamedSectionView(PackageIdentity.DependencyMiniRepository, MemoryProtection.Read);
                        if (DependencyData == 0)
                            Utils.LogError("[-] AppX: the dependency mini repository could not be mapped.");
                        Instance._emulator.WriteMemory(ProcessParams + ProcessParametersPackageDependencyData64, DependencyData, 8);
                    }
                    Cursor += envSize;
                    Cursor = BinaryEmulator.AlignUp(Cursor, 2);
                    WriteInlineString(StartupParameters.WindowTitle64, WindowTitle);
                    WriteInlineUnicodeString(0xC0, DesktopInfo);
                    if (Startup != null)
                    {
                        WriteInlineString(StartupParameters.ShellInfo64, Startup.ShellInfo);
                        WriteInlineString(StartupParameters.RuntimeData64, Startup.RuntimeData);
                        Instance._emulator.WriteMemory(ProcessParams + StartupParameters.Window64, Startup.Window);
                    }
                    Instance._emulator.WriteMemory(ProcessParams + StartupParameters.ProcessGroupId64, Startup?.ProcessGroupId ?? 0, 4);
                    Instance._emulator.WriteMemory(ProcessParams + 0x40C, 4u, 4);
                    uint Used = (uint)(Cursor - ProcessParams);
                    uint Length = Used < (uint)HeaderSize ? (uint)HeaderSize : Used;
                    Instance._emulator.WriteMemory(ProcessParams + 0x0, (uint)TotalSize, 4);
                    Instance._emulator.WriteMemory(ProcessParams + 0x4, Length, 4);
                }
            }
            else
            {
                Instance._emulator.WriteMemory(PEB + 0x0, (byte)0, 1);
                Instance._emulator.WriteMemory(PEB + 0x1, (byte)0, 1);
                Instance._emulator.WriteMemory(PEB + 0x2, (byte)0, 1);
                Instance._emulator.WriteMemory(PEB + 0x8, (uint)MainModule.MappedBase);
                Instance._emulator.WriteMemory(PEB + 0x0C, 0u);
                Instance._emulator.WriteMemory(PEB + 0x10, 0u);
                Instance._emulator.WriteMemory(PEB + 0x38, (uint)ApiSetMap);
                Instance._emulator.WriteMemory(PEB + 0xA4, WindowsVersionInfo.MajorVersion, 4);
                Instance._emulator.WriteMemory(PEB + 0xA8, WindowsVersionInfo.MinorVersion, 4);
                Instance._emulator.WriteMemory(PEB + 0xAC, WindowsVersionInfo.BuildNumberShort, 2);
                Instance._emulator.WriteMemory(PEB + 0xAE, (ushort)0, 2);
                Instance._emulator.WriteMemory(PEB + 0xB0, WindowsVersionInfo.PlatformIdWin32Nt, 4);
                Instance._emulator.WriteMemory(PEB + 0x1D4, WinToken.InteractiveSessionId, 4);
                Instance._emulator.WriteMemory(PEB + WinSxS.PebActivationContextData32, (uint)ProcessActivationContext);

                Instance._emulator.WriteMemory(PEB + 0x64, WinHelper.ProcessorCount);
                Instance._emulator.WriteMemory(PEB + 0x68, 0u);
                Instance._emulator.WriteMemory(PEB + 0x70, CriticalSectionTimeout, 8);

                if (IsPeImage)
                {
                    ProcessParams = BuildProcessParameters32(Instance, MainModule);
                    Instance._emulator.WriteMemory(PEB + 0x10, (uint)ProcessParams);
                    WriteNativeParameters(Instance);

                    Instance._emulator.WriteMemory(PEB + 0x78, (uint)HeapSegmentReserve);
                    Instance._emulator.WriteMemory(PEB + 0x7C, (uint)HeapSegmentCommit);
                    Instance._emulator.WriteMemory(PEB + 0x80, 0x10000u);
                    Instance._emulator.WriteMemory(PEB + 0x84, 0x1000u);
                    Instance._emulator.WriteMemory(PEB + 0x88, 0u);
                    Instance._emulator.WriteMemory(PEB + 0x8C, 16u);
                }

                InitializeNativePeb(Instance, MainModule);
            }

            WinHelper.AddModule(MainModule, true);
            WinHelper.RegisterImageView(MainModule, 0, null, Instance.GuestImagePath ?? string.Empty);
            LoadNtdll(Instance);
            if (IsPeImage && Instance._binary.Architecture != BinaryArchitecture.x64)
            {
                InstallWow64SyscallGate(Instance);
                InstallWow64SystemDllInitBlock(Instance);
                OS.Windows.NtMapViewOfSection.EnsureWindowsSharedSection(Instance);
            }
            if (UsesDirectBlobStartup)
                InstallSyntheticLdrData(Instance);
            WinHelper.LdrTracker = new PebLdrTracker(Instance, WinHelper);
            WinHelper.LdrTracker.Install();

            if (WinHelper.ServiceAttempt != null && !OS.Windows.RPC.Ports.ScmRun.HandOff(Instance))
                throw new InvalidOperationException($"The start of service {WinHelper.ServiceAttempt.Name} that this process was made for has ended.");

            OS.Windows.SharedLaunch.BindInherited(Instance);
            OS.Windows.ProcessHandleLaunch.BindInherited(Instance);

            bool Published = false;
            try
            {
                Published = GuestSession.PublishStartup(PEB, ProcessParams, WinHelper.InitialThreadId);
            }
            finally
            {
                if (!Published && WinHelper.ServiceAttempt != null)
                    OS.Windows.RPC.Ports.ScmRun.UndoHandOff(Instance);
            }

            if (!Published && WinHelper.ServiceAttempt != null)
                throw new InvalidOperationException($"The startup of service {WinHelper.ServiceAttempt.Name} could not be published.");

            // Its creator waits for the startup, so the process ends here and the wait ends with it.
            if (!Published && ProcessInheritance.IsLaunched)
                throw new InvalidOperationException("The startup of this process could not be published, so its creator cannot find it.");
        }

        // NT: the PEB of a WOW64 process is the page after its 64-bit PEB. A creator writes fields into both PEBs and into both
        // parameter blocks, so it gets all four addresses.
        internal const ulong NativePebBelow = 0x1000;
        internal const ulong NativeParametersBelow = 0x2000;

        private void InitializeNativePeb(BinaryEmulator Instance, WinModule MainModule)
        {
            Instance._emulator.WriteMemory(NativePEB + 0x10, MainModule.MappedBase, 8);
            Instance._emulator.WriteMemory(NativePEB + 0x20, PEB - NativeParametersBelow, 8);
            Instance._emulator.WriteMemory(NativePEB + 0x68, ApiSetMap, 8);
            Instance._emulator.WriteMemory(NativePEB + 0xB8, WinSysHelper.HostProcessorCount(64), 4);
            Instance._emulator.WriteMemory(NativePEB + 0xC0, CriticalSectionTimeout, 8);
            Instance._emulator.WriteMemory(NativePEB + 0x118, WindowsVersionInfo.MajorVersion, 4);
            Instance._emulator.WriteMemory(NativePEB + 0x11C, WindowsVersionInfo.MinorVersion, 4);
            Instance._emulator.WriteMemory(NativePEB + 0x120, WindowsVersionInfo.BuildNumberShort, 2);
            Instance._emulator.WriteMemory(NativePEB + 0x122, (ushort)0, 2);
            Instance._emulator.WriteMemory(NativePEB + 0x124, WindowsVersionInfo.PlatformIdWin32Nt, 4);
            Instance._emulator.WriteMemory(NativePEB + 0x2C0, WinToken.InteractiveSessionId, 4);
            Instance._emulator.WriteMemory(NativePEB + WinSxS.PebActivationContextData64, ProcessActivationContext, 8);
        }

        // RTL_USER_PROCESS_PARAMETERS, the offsets of the 32-bit and the 64-bit layout.
        private static readonly (int Narrow, int Wide)[] ParameterStrings =
        {
            (0x24, 0x38), (0x30, 0x50), (0x38, 0x60), (0x40, 0x70), (0x70, 0xB0), (0x78, 0xC0), (0x80, 0xD0), (0x88, 0xE0),
        };

        private static readonly (int Narrow, int Wide)[] ParameterHandles =
        {
            (0x10, 0x10), (0x18, 0x20), (0x1C, 0x28), (0x20, 0x30), (0x2C, 0x48),
        };

        // The flags, the console flags, the fields from StartingX to ShowWindowFlags, and the process group.
        private static readonly (int Narrow, int Wide, int Count)[] ParameterWords =
        {
            (0x08, 0x08, 2), (0x14, 0x18, 1), (0x4C, 0x88, 9), (0x29C, 0x408, 1),
        };

        private void WriteNativeParameters(BinaryEmulator Instance)
        {
            const int WideSize = 0x410;
            byte[] Narrow = new byte[Instance.ReadMemoryUInt(ProcessParams)];
            if (Narrow.Length == 0 || !Instance._emulator.ReadMemory(ProcessParams, Narrow))
                return;

            // The 32-bit loader frees its block once it has a copy, so the 64-bit block has texts of its own.
            ulong Texts = Instance.MapUniqueAddress((ulong)Narrow.Length, MemoryProtection.ReadWrite);
            if (Texts == 0 || !Instance._emulator.WriteMemory(Texts, Narrow))
                return;

            uint Word(int Offset) => BinaryPrimitives.ReadUInt32LittleEndian(Narrow.AsSpan(Offset));
            ulong Moved(int Offset) => Word(Offset) == 0 ? 0 : Texts + (Word(Offset) - ProcessParams);

            byte[] Wide = new byte[WideSize];
            BinaryPrimitives.WriteUInt32LittleEndian(Wide, (uint)NativePebBelow);
            BinaryPrimitives.WriteUInt32LittleEndian(Wide.AsSpan(4), (uint)NativePebBelow);

            foreach ((int From, int To) in ParameterStrings)
            {
                Narrow.AsSpan(From, 4).CopyTo(Wide.AsSpan(To));
                BinaryPrimitives.WriteUInt64LittleEndian(Wide.AsSpan(To + 8), Moved(From + 4));
            }

            // WOW64 sign extends a handle, so a pseudo handle stays one.
            foreach ((int From, int To) in ParameterHandles)
                BinaryPrimitives.WriteInt64LittleEndian(Wide.AsSpan(To), (int)Word(From));

            foreach ((int From, int To, int Count) in ParameterWords)
                Narrow.AsSpan(From, Count * 4).CopyTo(Wide.AsSpan(To));

            BinaryPrimitives.WriteUInt64LittleEndian(Wide.AsSpan(0x80), Moved(0x48));
            BinaryPrimitives.WriteUInt64LittleEndian(Wide.AsSpan(0x3F0), Word(0x290));
            Instance._emulator.WriteMemory(PEB - NativeParametersBelow, Wide);
        }

        // The string, its terminator and the padding.
        private static ulong StringSpace(byte[] Data) => (ulong)(Data?.Length ?? 0) + 4;

        private ulong BuildProcessParameters32(BinaryEmulator Instance, WinModule MainModule)
        {
            string ImagePath = Instance.GuestImagePath;
            if (string.IsNullOrWhiteSpace(ImagePath))
                ImagePath = !string.IsNullOrWhiteSpace(MainModule.Path) ? MainModule.Path : (!string.IsNullOrWhiteSpace(MainModule.Name) ? MainModule.Name : "app.exe");
            string CurrentDir = ResolveStartupDirectory(Instance, ImagePath);
            string DesktopInfo = "Winsta0\\Default";
            StartupParameters Startup = WinHelper.InheritedStartup;
            byte[] WindowTitle = Startup?.WindowTitle ?? Encoding.Unicode.GetBytes(ImagePath);
            byte[] DllPath = Startup?.DllPath ?? Array.Empty<byte>();
            string CommandLine = GeneralHelper.QuoteCommandLineArg(ImagePath);
            if (!string.IsNullOrWhiteSpace(Instance.RawProgramArguments))
                CommandLine += $" {Instance.RawProgramArguments}";

            static byte[] Wz(string s) => Encoding.Unicode.GetBytes(s + "\0");

            byte[] EnvBlock = BuildEnvironment(Instance, out ulong EnvSize);
            ulong HeaderSize = 0x300;
            ulong TotalSize = HeaderSize + (ulong)Wz(CurrentDir).Length + (ulong)Wz(ImagePath).Length + (ulong)Wz(CommandLine).Length + (ulong)Wz(DesktopInfo).Length + EnvSize
                + StringSpace(DllPath) + StringSpace(WindowTitle) + StringSpace(Startup?.ShellInfo) + StringSpace(Startup?.RuntimeData);
            TotalSize = BinaryEmulator.AlignUp(TotalSize, 0x10);

            ulong Params = Instance.MapUniqueAddress(TotalSize, MemoryProtection.ReadWrite);
            Instance._emulator.WriteMemory(Params, new byte[HeaderSize]);
            ulong Cursor = Params + HeaderSize;

            void WriteInlineUnicodeString(ulong StructOffset, string Value, ushort ForcedMax = 0) =>
                WriteInlineString(StructOffset, Encoding.Unicode.GetBytes(Value), ForcedMax);

            void WriteInlineString(ulong StructOffset, byte[] Data, ushort ForcedMax = 0)
            {
                Instance._emulator.WriteMemory(Cursor, Data);
                ushort Len = (ushort)Data.Length;
                ushort Max = ForcedMax != 0 ? ForcedMax : (ushort)Math.Min(Data.Length + 2, ushort.MaxValue - 1);
                Instance._emulator.WriteMemory(Params + StructOffset + 0x0, Len, 2);
                Instance._emulator.WriteMemory(Params + StructOffset + 0x2, Max, 2);
                Instance._emulator.WriteMemory(Params + StructOffset + 0x4, (uint)Cursor);
                Cursor += (ulong)Data.Length + 2;
                Cursor = BinaryEmulator.AlignUp(Cursor, 2);
            }

            Instance._emulator.WriteMemory(Params + 0x08, 0x6001u, 4);
            WriteInlineUnicodeString(0x24, CurrentDir, ForcedMax: 1024);
            bool ConsoleApp = Instance._binary.IsConsoleImage;
            if (ConsoleApp)
                Instance._emulator.WriteMemory(Params + StartupParameters.ConsoleHandleOffset, (uint)(WinHelper.ConsoleHandle?.Handle ?? unchecked((ulong)StartupParameters.DetachedConsole)));
            Instance._emulator.WriteMemory(Params + StartupParameters.ConsoleFlags32, Startup?.ConsoleFlags ?? 0);
            Instance._emulator.WriteMemory(Params + StartupParameters.ProcessGroupId32, Startup?.ProcessGroupId ?? 0);

            if (ConsoleApp || WinHelper.InheritedStandardHandles)
            {
                Instance._emulator.WriteMemory(Params + 0x18, (uint)(WinHelper.STD_IN?.Handle ?? 0));
                Instance._emulator.WriteMemory(Params + 0x1C, (uint)(WinHelper.STD_OUT?.Handle ?? 0));
                Instance._emulator.WriteMemory(Params + 0x20, (uint)(WinHelper.STD_ERR?.Handle ?? 0));
            }
            if (DllPath.Length != 0)
                WriteInlineString(StartupParameters.DllPath32, DllPath);
            WriteInlineUnicodeString(0x38, ImagePath);
            WriteInlineUnicodeString(0x40, CommandLine);
            ulong EnvPtr = Cursor;
            Instance._emulator.WriteMemory(EnvPtr, EnvBlock);
            Instance._emulator.WriteMemory(Params + 0x48, (uint)EnvPtr);
            Instance._emulator.WriteMemory(Params + 0x290, (uint)EnvSize);
            Cursor += EnvSize;
            Cursor = BinaryEmulator.AlignUp(Cursor, 2);
            WriteInlineString(StartupParameters.WindowTitle32, WindowTitle);
            WriteInlineUnicodeString(0x78, DesktopInfo);
            if (Startup != null)
            {
                WriteInlineString(StartupParameters.ShellInfo32, Startup.ShellInfo);
                WriteInlineString(StartupParameters.RuntimeData32, Startup.RuntimeData);
                Instance._emulator.WriteMemory(Params + StartupParameters.Window32, Startup.Window);
            }

            uint Used = (uint)(Cursor - Params);
            uint Length = Used < (uint)HeaderSize ? (uint)HeaderSize : Used;
            Instance._emulator.WriteMemory(Params + 0x00, (uint)TotalSize, 4);
            Instance._emulator.WriteMemory(Params + 0x04, Length, 4);
            return Params;
        }

        /// <summary>
        /// Installs a minimal PEB loader list for direct raw-blob starts where ntdll's loader entry path is intentionally skipped.
        /// </summary>
        /// <param name="Instance">The emulator instance.</param>
        private void InstallSyntheticLdrData(BinaryEmulator Instance)
        {
            if (WinHelper == null || WinHelper.WinModules.Count == 0)
                return;

            if (Instance._binary.Architecture == BinaryArchitecture.x64)
                InstallSyntheticLdrData64(Instance);
            else
                InstallSyntheticLdrData32(Instance);
        }

        private void InstallSyntheticLdrData64(BinaryEmulator Instance)
        {
            const uint LdrSize = 0x58;
            const uint EntrySize = 0x120;
            ulong LdrData = Instance.MapUniqueAddress(LdrSize, MemoryProtection.ReadWrite);
            if (LdrData == 0)
                return;

            Instance._emulator.WriteMemoryByte(LdrData, 0, LdrSize);
            Instance._emulator.WriteMemory(LdrData + 0x0, (uint)LdrSize);
            Instance._emulator.WriteMemory(LdrData + 0x4, (byte)1, 1);

            List<ulong> Entries = new List<ulong>();
            foreach (WinModule Module in WinHelper.WinModules)
            {
                if (Module == null || Module.MappedBase == 0 || Module.SizeOfImage == 0)
                    continue;

                ulong Entry = Instance.MapUniqueAddress(EntrySize, MemoryProtection.ReadWrite);
                if (Entry == 0)
                    continue;

                Instance._emulator.WriteMemoryByte(Entry, 0, EntrySize);
                Instance._emulator.WriteMemory(Entry + 0x30, Module.MappedBase, 8);
                Instance._emulator.WriteMemory(Entry + 0x38, Module.EntryPoint, 8);
                Instance._emulator.WriteMemory(Entry + 0x40, (uint)Math.Min(Module.SizeOfImage, uint.MaxValue), 4);
                WriteUnicodeString64(Instance, Entry + 0x48, !string.IsNullOrWhiteSpace(Module.Path) ? Module.Path : GetModuleName(Module));
                WriteUnicodeString64(Instance, Entry + 0x58, GetModuleName(Module));
                Instance._emulator.WriteMemory(Entry + 0x68, 0x000022CCu, 4);
                Entries.Add(Entry);
            }

            LinkLdrList64(Instance, LdrData + 0x10, Entries, 0x00);
            LinkLdrList64(Instance, LdrData + 0x20, Entries, 0x10);
            LinkLdrList64(Instance, LdrData + 0x30, Entries, 0x20);
            Instance._emulator.WriteMemory(PEB + 0x18, LdrData, 8);
        }

        private void InstallSyntheticLdrData32(BinaryEmulator Instance)
        {
            const uint LdrSize = 0x30;
            const uint EntrySize = 0x80;
            ulong LdrData = Instance.MapUniqueAddress(LdrSize, MemoryProtection.ReadWrite);
            if (LdrData == 0)
                return;

            Instance._emulator.WriteMemoryByte(LdrData, 0, LdrSize);
            Instance._emulator.WriteMemory(LdrData + 0x0, (uint)LdrSize);
            Instance._emulator.WriteMemory(LdrData + 0x4, (byte)1, 1);

            List<ulong> Entries = new List<ulong>();
            foreach (WinModule Module in WinHelper.WinModules)
            {
                if (Module == null || Module.MappedBase == 0 || Module.SizeOfImage == 0)
                    continue;

                ulong Entry = Instance.MapUniqueAddress(EntrySize, MemoryProtection.ReadWrite);
                if (Entry == 0)
                    continue;

                Instance._emulator.WriteMemoryByte(Entry, 0, EntrySize);
                Instance._emulator.WriteMemory(Entry + 0x18, (uint)Module.MappedBase);
                Instance._emulator.WriteMemory(Entry + 0x1C, (uint)Module.EntryPoint);
                Instance._emulator.WriteMemory(Entry + 0x20, (uint)Math.Min(Module.SizeOfImage, uint.MaxValue));
                WriteUnicodeString32(Instance, Entry + 0x24, !string.IsNullOrWhiteSpace(Module.Path) ? Module.Path : GetModuleName(Module));
                WriteUnicodeString32(Instance, Entry + 0x2C, GetModuleName(Module));
                Instance._emulator.WriteMemory(Entry + 0x34, 0x000022CCu);
                Entries.Add(Entry);
            }

            LinkLdrList32(Instance, LdrData + 0x0C, Entries, 0x00);
            LinkLdrList32(Instance, LdrData + 0x14, Entries, 0x08);
            LinkLdrList32(Instance, LdrData + 0x1C, Entries, 0x10);
            Instance._emulator.WriteMemory(PEB + 0x0C, (uint)LdrData);
        }

        private void InstallWow64SyscallGate(BinaryEmulator Instance)
        {
            if (WowSyscallGate != 0)
                return;

            ulong Gate = Instance.MapUniqueAddress(0x10, MemoryProtection.ReadExecute);
            if (Gate == 0)
                return;

            Instance._emulator.WriteMemory(Gate, new byte[] { 0xCD, 0x2E, 0xC3 });
            WowSyscallGate = Gate;

            if (_ntdllModule?.ExportsByName != null && _ntdllModule.ExportsByName.TryGetValue("Wow64Transition", out ulong TransitionVa))
            {
                ulong Transition = Instance.TranslateVirtualAddress(TransitionVa, "ntdll.dll");
                if (Transition != 0)
                    Instance._emulator.WriteMemory(Transition, (uint)Gate);
            }
        }

        /// <summary>
        /// Fills the segment selectors a freshly created thread starts with.
        /// </summary>
        /// <remarks>
        /// Reading them off the CPU would capture whatever the syscall trap left behind, which is not a
        /// user-mode selector on every backend.
        /// </remarks>
        private void ApplyInitialSegments(BinaryEmulator Instance, CpuContext Context)
        {
            bool Is64 = Instance._binary.Architecture == BinaryArchitecture.x64;

            if (GuestGdt != 0)
            {
                Context.CS = GdtCodeSelector;
                Context.SS = GdtDataSelector;
                Context.DS = GdtDataSelector;
                Context.ES = GdtDataSelector;
                Context.GS = GdtDataSelector;
                Context.FS = Is64 ? GdtDataSelector : GdtFsSelector;
                return;
            }

            Context.CS = Is64 ? NtUserCodeSelector : NtUserCodeSelector32;
            Context.SS = NtUserDataSelector;
            Context.DS = NtUserDataSelector;
            Context.ES = NtUserDataSelector;
            Context.GS = NtUserDataSelector;
            Context.FS = Is64 ? NtUserDataSelector : NtUserTebSelector32;
        }

        private void InstallGdt(BinaryEmulator Instance)
        {
            if (GuestGdt != 0)
                return;

            bool LongMode = Instance._binary.Architecture == BinaryArchitecture.x64;
            byte CodeGranularity = LongMode ? GdtGranularityLongMode : GdtGranularityDefault;
            int Processors = Math.Max(1, Instance._emulator.ProcessorLimit);
            ulong Gdt = Instance.MapUniqueAddress(GdtSize * (ulong)Processors, MemoryProtection.ReadWrite);
            if (Gdt == 0)
                return;

            for (int i = 0; i < Processors; i++)
            {
                ulong Copy = Gdt + (ulong)i * GdtSize;
                Instance._emulator.WriteMemory(Copy + GdtCodeIndex * 8, SegmentDescriptor.Make(0, 0xFFFFF, GdtCodeAccess, CodeGranularity), 8);
                Instance._emulator.WriteMemory(Copy + GdtDataIndex * 8, SegmentDescriptor.Make(0, 0xFFFFF, GdtDataAccess, GdtGranularityDefault), 8);
                Instance._emulator.WriteMemory(Copy + GdtFsIndex * 8, SegmentDescriptor.Make(0, 0xFFF, GdtDataAccess, 0x4), 8);

                if (Instance._emulator.WriteGdtr(i, Copy, GdtSize - 1))
                    continue;

                // The processors before this one already point into the copies, so only a refusal at the first one
                // leaves the guest without a GDT.
                if (i == 0)
                {
                    Instance.UnmapMemoryRegion(Gdt);
                    return;
                }

                Utils.LogError($"[WindowsGuest] Processor {i} refused its GDT ({Instance._emulator.GetLastError()}).");
                break;
            }

            GuestGdt = Gdt;
        }

        private void InstallWow64SystemDllInitBlock(BinaryEmulator Instance)
        {
            if (_ntdllModule?.ExportsByName == null)
                return;

            if (!_ntdllModule.ExportsByName.TryGetValue("LdrSystemDllInitBlock", out ulong BlockVa))
                return;

            ulong Block = Instance.TranslateVirtualAddress(BlockVa, _ntdllModule);
            if (Block == 0)
                return;

            ulong Export(string Name)
            {
                return _ntdllModule.ExportsByName.TryGetValue(Name, out ulong Va)
                    ? Instance.TranslateVirtualAddress(Va, _ntdllModule)
                    : 0UL;
            }

            const int BlockSize = 0x128;
            Instance._emulator.WriteMemory(Block, new byte[BlockSize]);
            Instance._emulator.WriteMemory(Block + 0x00, (uint)BlockSize, 4);
            Instance._emulator.WriteMemory(Block + 0x08, _ntdllModule.MappedBase - _ntdllModule.OriginalBase, 8);
            Instance._emulator.WriteMemory(Block + 0x10, 0UL, 8);

            ulong Shared = Block + 0x18;
            Instance._emulator.WriteMemory(Shared + 0 * 8, Export("LdrInitializeThunk"), 8);
            Instance._emulator.WriteMemory(Shared + 1 * 8, Export("KiUserExceptionDispatcher"), 8);
            Instance._emulator.WriteMemory(Shared + 2 * 8, Export("KiUserApcDispatcher"), 8);
            Instance._emulator.WriteMemory(Shared + 3 * 8, Export("KiUserCallbackDispatcher"), 8);
            Instance._emulator.WriteMemory(Shared + 4 * 8, Export("RtlUserThreadStart"), 8);
            Instance._emulator.WriteMemory(Shared + 5 * 8, Export("RtlpQueryProcessDebugInformationRemote"), 8);
            Instance._emulator.WriteMemory(Shared + 6 * 8, _ntdllModule.MappedBase, 8);
            Instance._emulator.WriteMemory(Shared + 7 * 8, Block, 8);
            Instance._emulator.WriteMemory(Shared + 8 * 8, Export("RtlpFreezeTimeBias"), 8);

            Instance._emulator.WriteMemory(Block + 0x98, 0x11111111u, 4);
            Instance._emulator.WriteMemory(Block + 0x9C, 0x22222022u, 4);
            Instance._emulator.WriteMemory(Block + 0xA0, 0x20002000UL, 8);
            Instance._emulator.WriteMemory(Block + 0xA8, 0x00000002UL, 8);
        }

        private static string GetModuleName(WinModule Module)
        {
            if (!string.IsNullOrWhiteSpace(Module.Name))
                return Module.Name;

            if (!string.IsNullOrWhiteSpace(Module.Path))
                return Path.GetFileName(Module.Path);

            return "module.bin";
        }

        private void LinkLdrList64(BinaryEmulator Instance, ulong Head, List<ulong> Entries, ulong LinkOffset)
        {
            if (Entries.Count == 0)
            {
                Instance._emulator.WriteMemory(Head + 0x0, Head, 8);
                Instance._emulator.WriteMemory(Head + 0x8, Head, 8);
                return;
            }

            for (int i = 0; i < Entries.Count; i++)
            {
                ulong Current = Entries[i] + LinkOffset;
                ulong Next = i + 1 < Entries.Count ? Entries[i + 1] + LinkOffset : Head;
                ulong Previous = i == 0 ? Head : Entries[i - 1] + LinkOffset;
                Instance._emulator.WriteMemory(Current + 0x0, Next, 8);
                Instance._emulator.WriteMemory(Current + 0x8, Previous, 8);
            }

            Instance._emulator.WriteMemory(Head + 0x0, Entries[0] + LinkOffset, 8);
            Instance._emulator.WriteMemory(Head + 0x8, Entries[^1] + LinkOffset, 8);
        }

        private void LinkLdrList32(BinaryEmulator Instance, ulong Head, List<ulong> Entries, ulong LinkOffset)
        {
            if (Entries.Count == 0)
            {
                Instance._emulator.WriteMemory(Head + 0x0, (uint)Head);
                Instance._emulator.WriteMemory(Head + 0x4, (uint)Head);
                return;
            }

            for (int i = 0; i < Entries.Count; i++)
            {
                ulong Current = Entries[i] + LinkOffset;
                ulong Next = i + 1 < Entries.Count ? Entries[i + 1] + LinkOffset : Head;
                ulong Previous = i == 0 ? Head : Entries[i - 1] + LinkOffset;
                Instance._emulator.WriteMemory(Current + 0x0, (uint)Next);
                Instance._emulator.WriteMemory(Current + 0x4, (uint)Previous);
            }

            Instance._emulator.WriteMemory(Head + 0x0, (uint)(Entries[0] + LinkOffset));
            Instance._emulator.WriteMemory(Head + 0x4, (uint)(Entries[^1] + LinkOffset));
        }

        private void WriteUnicodeString64(BinaryEmulator Instance, ulong Address, string Value)
        {
            byte[] Data = Encoding.Unicode.GetBytes((Value ?? string.Empty) + "\0");
            ulong Buffer = Instance.MapUniqueAddress(Instance.AlignToPageSize((ulong)Math.Max(Data.Length, 2)), MemoryProtection.ReadWrite);
            if (Buffer == 0)
                return;

            Instance._emulator.WriteMemory(Buffer, Data);
            Instance._emulator.WriteMemory(Address + 0x0, (ushort)Math.Max(0, Data.Length - 2), 2);
            Instance._emulator.WriteMemory(Address + 0x2, (ushort)Data.Length, 2);
            Instance._emulator.WriteMemory(Address + 0x8, Buffer, 8);
        }

        private void WriteUnicodeString32(BinaryEmulator Instance, ulong Address, string Value)
        {
            byte[] Data = Encoding.Unicode.GetBytes((Value ?? string.Empty) + "\0");
            ulong Buffer = Instance.MapUniqueAddress(Instance.AlignToPageSize((ulong)Math.Max(Data.Length, 2)), MemoryProtection.ReadWrite);
            if (Buffer == 0)
                return;

            Instance._emulator.WriteMemory(Buffer, Data);
            Instance._emulator.WriteMemory(Address + 0x0, (ushort)Math.Max(0, Data.Length - 2), 2);
            Instance._emulator.WriteMemory(Address + 0x2, (ushort)Data.Length, 2);
            Instance._emulator.WriteMemory(Address + 0x4, (uint)Buffer);
        }

        private void LoadNtdll(BinaryEmulator Instance)
        {
            try
            {
                if (Instance._binary.Location == null && !UsesDirectBlobStartup)
                    return;

                string NtdllPath = Instance._binary.Architecture == BinaryArchitecture.x64
                    ? GeneralHelper.GetWindowsLibPath("ntdll.dll")
                    : GeneralHelper.GetWindowsLibPath("ntdll.dll", true, BinaryArchitecture.x86);

                if (!File.Exists(NtdllPath))
                {
                    string CurrentPathNtdll = Path.Combine(AppContext.BaseDirectory, "ntdll.dll");
                    if (File.Exists(CurrentPathNtdll))
                        NtdllPath = CurrentPathNtdll;
                }

                if (!File.Exists(NtdllPath))
                {
                    Instance.TriggerEventMessage("[-] ntdll.dll was not found for emulation.", LogFlags.Issues);
                    Utils.LogError("Couldn't find ntdll.dll for the windows guest environment.");
                    return;
                }

                string GuestPath = (Instance._binary.Architecture == BinaryArchitecture.x64 ? OS.Windows.KnownDlls.NativeDirectory : OS.Windows.KnownDlls.Wow64Directory)
                    + "\\ntdll.dll";
                using (BinaryFile Library = Instance.LoadBinary(NtdllPath))
                {
                    _ntdllModule = Instance.LoadWinLibrary(Library, true, GuestPath, MapBySections: false);
                }
            }
            catch (Exception ex)
            {
                Utils.LogError($"Error while handling ntdll.dll loading for emulation: {ex.Message}");
            }
        }
    }
}
