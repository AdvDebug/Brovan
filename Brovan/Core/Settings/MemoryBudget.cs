namespace Brovan.Core.Settings
{
    public enum MemoryProfile
    {
        Off,
        Minimal,
        Medium,
        High,
        Aggressive,
    }

    /// <summary>
    /// Sizes every cache, pool and retained buffer the emulator keeps, and the memory the guest is
    /// told the machine has. The Off column is what Brovan uses when nothing asks it to save memory.
    /// </summary>
    public static class MemoryBudget
    {
        private static MemoryProfile Current;

        public static MemoryProfile Profile
        {
            get => Current;
            set
            {
                Current = value;
                Resolve();
            }
        }

        public static ulong CodeBufferBytes { get; private set; }

        public static long CodeCacheDirectoryBytes { get; private set; }

        public static long ImageCacheDirectoryBytes { get; private set; }

        public static long StoreManifestDirectoryBytes { get; private set; }

        public static long StoreLocalChunkBytes { get; private set; }

        public static long SteamPicsReplyBytes { get; private set; }

        public static long SteamManifestBytes { get; private set; }

        public static long DiagnosticLogBytes { get; private set; }
        public static long DiagnosticLogFileBytes { get; private set; }

        // Image bytes one guest process may copy instead of mapping from the layout cache, where the backend reaches its
        // own memory faster than adopted storage.
        public static ulong ImageCopyBytes { get; private set; }

        public static ulong PendingFreeBytes { get; private set; }

        public static uint PooledIoBytes { get; private set; }

        // What one open directory gathers between two requests for its changes.
        public static int DirectoryChangeBytes { get; private set; }

        public static int SharedBufferBytes { get; private set; }

        public static int SharedBufferTrimAfter { get; private set; }

        public static int RegistryPathCacheEntries { get; private set; }

        public static int HostDirectoryIndexNames { get; private set; }

        public static int SandboxPathCacheEntries { get; private set; }

        public static int ConsoleInputRecords { get; private set; }

        // Each keeps up to 32 KB of input here.
        public static int ConsoleWaitingRequests { get; private set; }

        public static int HostGamepads { get; private set; }

        public static int FrameHistory { get; private set; }

        public static int TerminalScrollbackLines { get; private set; }

        public static int HostStreamInputBytes { get; private set; }

        // One page each.
        public static int GuestThreadPlaces { get; private set; }

        // 64 bytes each.
        public static int KernelWaitCells { get; private set; }

        public static int KernelReadFiles { get; private set; }

        public static long KernelReadViewBytes { get; private set; }

        // KernelReadFiles bounds the cells that hold a read view.
        public static int KernelFileCells { get; private set; }

        public static int VulkanWaitThreads { get; private set; }

        // Pending shared waits plus results not yet acknowledged, per member, in the shared-object home.
        public static int SharedObjectWaitsPerSlot { get; private set; }

        // Host threads for parked Vulkan calls. A queued or running call holds a 1 MB arena.
        public static int VulkanHostCallThreads { get; private set; }

        public static int VulkanHostCallQueue { get; private set; }

        public static long VulkanReplayBytes { get; private set; }

        // Host calls the guest does not wait for, each holding a 1 MB arena while it is queued and while it runs.
        public static int VulkanDetachedHostCalls { get; private set; }

        public static int VulkanRetiredReleases { get; private set; }

        public static long VulkanHeldDescriptors { get; private set; }

        public static long VulkanRetainedBytes { get; private set; }

        public static long VulkanUpscaleBytes { get; private set; }

        public static long VulkanShaderTableBytes { get; private set; }

        // Each leaf covers 1 GiB of guest addresses and costs 128 KiB when used.
        public static int VulkanAddressLeaves { get; private set; }

        // Guest ranges that mirror host memory, per guest process.
        public static int PageMirrorRanges { get; private set; }

        // Snapshots of mirrored pages the guest wrote since their last flush.
        public static long PageMirrorTwinBytes { get; private set; }

        // Vulkan allocations of one BrovVulk state that the guest's pages show directly, each an adopted host file.
        public static int WindowViewableAllocations { get; private set; }

        // One file of driver pipeline data per program and GPU, and the directory that holds them.
        public static long PipelineCacheFileBytes { get; private set; }
        public static long PipelineCacheDirectoryBytes { get; private set; }

        public static int CoreMessagingRegistrations { get; private set; }

        // Connections, endpoints and references of one CoreMessaging server the host runs.
        public static int HostMessagingObjects { get; private set; }

        // Interfaces one COM apartment the host runs has exported at a time.
        public static int HostObjects { get; private set; }

        // Class objects one guest process has registered with RPCSS at a time.
        public static int RpcssRegistrations { get; private set; }

        public static int RunningObjectBytes { get; private set; }

        public static int SessionProcesses { get; private set; }

        // The pixels of one pattern brush, which the host keeps with 32 bits each.
        public static int BrushPatternBytes { get; private set; }

        // The frame lists of the animated cursors of a process and the images of its cursors for the host.
        public static int CursorBytes { get; private set; }

        // The points of all GDI paths of a process, which the host keeps with 9 bytes each.
        public static int GdiPathPoints { get; private set; }

        // Replies with handles that the clients of one ALPC handler port keep at a time.
        public static int AlpcHandleBlobs { get; private set; }

        // Bytes of data views in the ALPC messages of one process that no receiver has taken yet. A view that is larger
        // cannot be sent.
        public static long AlpcQueuedViewBytes { get; private set; }

        // Host jobs of one emulator (HostJobs): admitted ordinary jobs, reserved cleanup slots, and the bytes they keep.
        public static int HostJobs { get; private set; }
        public static int HostJobCleanup { get; private set; }
        public static long HostJobBytes { get; private set; }

        // Manager and service handles that one client of the service control manager holds at a time.
        public static int ScmClientContexts { get; private set; }

        public static int ScmWaiters { get; private set; }

        // Rows of the service database that every process of one SYSTEM hive shares. A table another build created is
        // read with its own sizes, up to the Max values.
        public static int ScmServiceRecords { get; private set; }
        public static int ScmServiceReferences { get; private set; }
        public const int MaxScmServiceRecords = 4096;
        public const int MaxScmServiceReferences = 16384;

        public static int DxgkHandles { get; private set; }

        // USER handle table entries of one process. NT's default quota (USERProcessHandleQuota) is 10000.
        public static int UserHandles { get; private set; }

        // Guest pages with a window object of another process, one page for each. The oldest is used again.
        public static int ForeignWindowObjects { get; private set; }

        // Clipboard data of one window station, on disk in the session folder. Below 2 GB, so a span reaches all of it.
        public static uint ClipboardBytes { get; private set; }

        // Menu item blocks one process keeps mapped after a menu moved off them, for reuse.
        public static int UserMenuSpareBlocks { get; private set; }

        public static int DxgkQueuedPackets { get; private set; }

        // Presents of one swapchain that the GUI thread has not drawn yet.
        public static int DxgkPendingPresents { get; private set; }

        // Presents of one process whose frames name their buffer's rows. Each holds that buffer until the frame is drawn.
        public static int DxgkBorrowedPresents { get; private set; }

        // Sub-rect bytes that the queued presents of one process hold.
        public static ulong DxgkSubRectBytes { get; private set; }

        // Fence references held by D3DKMT waits and queued signals, and the fence count of one call.
        public static int DxgkFenceReferences { get; private set; }

        // GPU memory shares of one process, each holding one host handle or fd.
        public static int HostGpuShares { get; private set; }

        // DirectComposition channels of one process, the batch page of one channel, and all batch pages of one process.
        public static int CompositionChannels { get; private set; }

        public static uint CompositionBatchBytes { get; private set; }

        public static ulong CompositionBatchTotalBytes { get; private set; }

        // DirectComposition resources of one process: live resources, resource table slots and committed tree resources.
        public static int CompositionResources { get; private set; }

        // DirectComposition changes of one process that the next commits apply.
        public static int CompositionPendingChanges { get; private set; }

        // Composition tokens of one process, the surface updates they hold together, and the bytes of the surface copies.
        public static int CompositionTokens { get; private set; }

        public static int CompositionTokenUpdates { get; private set; }

        public static ulong CompositorSurfaceBytes { get; private set; }

        // Host message boxes that wait to be shown.
        public static int HostMessageBoxes { get; private set; }

        // Icons of one process in the notification area.
        public static int TrayIcons { get; private set; }

        // Stored answers about Steam apps. The same in every profile, because an answer outlives the run that stored it.
        public static int SteamApprovals => 256;

        // Learned Direct3D picks. The same in every profile, because a record outlives the run that stored it.
        public static int Direct3DPicks => 256;

        // One DXVK or VKD3D release, unpacked. The same in every profile, because a smaller one would refuse a release.
        public static int RuntimeSetBytes => 128 << 20;

        // Images of a program's own folder read at start to find what it imports.
        public static int ImportWalkImages => 64;

        // Host addresses that one guest network adapter reports.
        public static int GuestNetworkAddresses { get; private set; }

        // Endpoints of the other processes in one TCP or UDP table.
        public static int SessionEndpoints { get; private set; }

        // Application hives one process holds loaded.
        public static int AppHives { get; private set; }

        // Free cells one writable hive keeps for reuse.
        public static int HiveFreeCells { get; private set; }

        public static int InstalledProducts { get; private set; }

        public static int InstalledHiveChecks { get; private set; }

        public static int StartMenuLinks { get; private set; }

        public static int SideBySideManifestBytes { get; private set; }

        public static int ActivationContextAssemblies { get; private set; }

        public static int ActivationContextBytes { get; private set; }

        // Live WHP backing windows of one process. Each reserves 16 MiB of host addresses.
        public static int BackingWindows { get; private set; }

        // Largest file section that copies its file when it is created. A larger one reads each part when a view first maps it.
        public static ulong FileSectionCopyBytes { get; private set; }

        // File sections of one process that keep their file open to read it later. Each holds one host handle or descriptor.
        public static int LazySectionFiles { get; private set; }

        // Most unused records the watched and mirrored page table keeps once fewer than a quarter of them are in use.
        public static int WatchedPageSpareRecords { get; private set; }

        // Backing blocks that only parked pages keep alive.
        public static int ParkedBlocks { get; private set; }

        // Host addresses of the Unicorn guest backing file. A block that does not fit gets its own host memory.
        public static ulong GuestBackingFileBytes { get; private set; }

        // Host mappings of the whole process past which the Unicorn direct memory window closes, kept well under the
        // host's per-process limit (65530 by default on Linux), which the managed runtime shares.
        public static uint WindowMappings { get; private set; }

        // Direct memory sites whose faults are counted, and window pages narrowed for translated code, of one process.
        public static uint WindowSites { get; private set; }
        public static uint WindowNarrowedPages { get; private set; }

        // Processors of one Unicorn engine. Each holds a CPU object, a 256 KiB jump table that fills on demand and its TLB.
        public static int UnicornProcessors { get; private set; }

        // Processors of one FEX context. Each holds its thread state, a 4 MB call-ret stack and its lookup caches.
        public static int FexProcessors { get; private set; }

        // Ranges and places of the order lists one FEX context holds, at about 64 bytes each.
        public static uint OrderedPlaces { get; private set; }

        // Blocks the Unicorn block table holds before it chains buckets. It stops resizing once a second processor exists.
        public static uint UnicornBlockEntries { get; private set; }

        // Engine objects the Unicorn retire list holds for runs in progress, apart from PendingFreeBytes of guest
        // backing. Past it the engine ends those runs.
        public static ulong UnicornRetireBytes { get; private set; }

        // Host windows of one process. Windows has no limit, because a recreated window loses its activation state.
        public static int HostTopLevels { get; private set; }

        // Child windows of one process whose swapchain presents through a host window of its own.
        public static int ChildSurfaces { get; private set; }

        // Host-side pixels of the top-level windows of one process.
        public static ulong BackingStoreBytes { get; private set; }

        public static ulong ScaledStoreBytes { get; private set; }

        // The frames that one process has in session memory, for the windows that another process shows.
        public static ulong ForeignFrameBytes { get; private set; }

        // What messages of other processes hold in this one together, and the most that one of them carries.
        public static ulong SentMessageBytes { get; private set; }

        // A full HD frame has 8 MB.
        public static long QueuedBlitBytes { get; private set; }

        public static long ScratchSurfaceBytes { get; private set; }

        // ALPC connections of a process to ports of other processes in the session, and the bytes of each direction.
        public static int AlpcRemoteConnections { get; private set; }
        public static int AlpcChannelRingBytes { get; private set; }

        // Frames of one connection that wait in host memory for room in its ring.
        public static long AlpcWaitingBytes { get; private set; }

        // The guest Vulkan ICD sizes its descriptor pool raise budget from this figure.
        public static ulong GuestPhysicalBytes { get; private set; }

        // NT memory reports count in 4 KiB pages.
        public static uint GuestPhysicalPages { get; private set; }

        // Fonts at the scale of a DC. A host process can have 10000 GDI objects.
        public static int FontRealizations { get; private set; }

        static MemoryBudget() => Resolve();

        // These are read on syscall paths, so the ladder is walked once per profile change rather than
        // once per read.
        private static void Resolve()
        {
            CodeBufferBytes = Megabytes(Pick(Off: 2048, Minimal: 1024, Medium: 512, High: 256, Aggressive: 128));
            CodeCacheDirectoryBytes = (long)Megabytes(Pick(Off: 512, Minimal: 384, Medium: 256, High: 128, Aggressive: 96));
            ImageCacheDirectoryBytes = (long)Megabytes(Pick(Off: 2048, Minimal: 1536, Medium: 1024, High: 768, Aggressive: 512));
            StoreManifestDirectoryBytes = (long)Megabytes(Pick(Off: 128, Minimal: 96, Medium: 64, High: 48, Aggressive: 32));
            StoreLocalChunkBytes = (long)Megabytes(Pick(Off: 256, Minimal: 192, Medium: 128, High: 96, Aggressive: 64));
            SteamPicsReplyBytes = (long)Megabytes(Pick(Off: 32, Minimal: 32, Medium: 24, High: 16, Aggressive: 16));
            SteamManifestBytes = (long)Megabytes(Pick(Off: 256, Minimal: 192, Medium: 128, High: 96, Aggressive: 64));
            DiagnosticLogBytes = (long)Megabytes(Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 8));
            DiagnosticLogFileBytes = (long)Megabytes(Pick(Off: 4, Minimal: 4, Medium: 2, High: 2, Aggressive: 1));
            ImageCopyBytes = Megabytes(Pick(Off: 512, Minimal: 384, Medium: 256, High: 0, Aggressive: 0));
            PendingFreeBytes = Megabytes(Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 8));
            PooledIoBytes = (uint)Megabytes(Pick(Off: 64, Minimal: 32, Medium: 16, High: 8, Aggressive: 4));
            DirectoryChangeBytes = (int)Kilobytes(Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 256, Aggressive: 64));
            SharedBufferBytes = (int)Kilobytes(Pick(Off: 256, Minimal: 192, Medium: 128, High: 64, Aggressive: 32));
            SharedBufferTrimAfter = (int)Pick(Off: 256, Minimal: 192, Medium: 128, High: 64, Aggressive: 32);
            FontRealizations = (int)Pick(Off: 256, Minimal: 192, Medium: 128, High: 64, Aggressive: 32);
            RegistryPathCacheEntries = (int)Pick(Off: 8192, Minimal: 6144, Medium: 4096, High: 2048, Aggressive: 1024);
            HostDirectoryIndexNames = (int)Pick(Off: 32768, Minimal: 24576, Medium: 16384, High: 8192, Aggressive: 4096);
            SandboxPathCacheEntries = (int)Pick(Off: 32768, Minimal: 24576, Medium: 16384, High: 8192, Aggressive: 4096);
            ConsoleInputRecords = (int)Pick(Off: 262144, Minimal: 131072, Medium: 65536, High: 32768, Aggressive: 16384);
            ConsoleWaitingRequests = (int)Pick(Off: 1024, Minimal: 768, Medium: 512, High: 256, Aggressive: 128);
            HostGamepads = (int)Pick(Off: 16, Minimal: 16, Medium: 8, High: 8, Aggressive: 4);
            FrameHistory = (int)Pick(Off: 256, Minimal: 256, Medium: 256, High: 128, Aggressive: 128);
            TerminalScrollbackLines = (int)Pick(Off: 2000, Minimal: 1500, Medium: 1000, High: 500, Aggressive: 200);
            HostStreamInputBytes = (int)Kilobytes(Pick(Off: 64, Minimal: 64, Medium: 32, High: 16, Aggressive: 8));
            GuestThreadPlaces = (int)Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 256, Aggressive: 128);
            KernelWaitCells = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            KernelReadFiles = (int)Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 8);
            KernelReadViewBytes = (long)Megabytes(Pick(Off: 256, Minimal: 192, Medium: 128, High: 64, Aggressive: 32));
            KernelFileCells = (int)Pick(Off: 512, Minimal: 384, Medium: 256, High: 128, Aggressive: 64);
            VulkanWaitThreads = (int)Pick(Off: 8, Minimal: 8, Medium: 6, High: 4, Aggressive: 2);
            SharedObjectWaitsPerSlot = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            VulkanHostCallThreads = (int)Pick(Off: 4, Minimal: 4, Medium: 3, High: 2, Aggressive: 1);
            VulkanHostCallQueue = (int)Pick(Off: 16, Minimal: 16, Medium: 8, High: 4, Aggressive: 2);
            VulkanReplayBytes = (long)Megabytes(Pick(Off: 32, Minimal: 24, Medium: 16, High: 8, Aggressive: 4));
            VulkanDetachedHostCalls = (int)Pick(Off: 32, Minimal: 24, Medium: 16, High: 12, Aggressive: 8);
            VulkanRetiredReleases = (int)Pick(Off: 65536, Minimal: 32768, Medium: 16384, High: 8192, Aggressive: 4096);
            VulkanHeldDescriptors = (long)Pick(Off: 4194304, Minimal: 4194304, Medium: 2097152, High: 1048576, Aggressive: 524288);
            VulkanRetainedBytes = (long)Megabytes(Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 8));
            VulkanUpscaleBytes = (long)Megabytes(Pick(Off: 256, Minimal: 192, Medium: 128, High: 96, Aggressive: 64));
            VulkanShaderTableBytes = (long)Megabytes(Pick(Off: 256, Minimal: 192, Medium: 128, High: 64, Aggressive: 32));
            VulkanAddressLeaves = (int)Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 256, Aggressive: 128);
            PageMirrorRanges = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            PageMirrorTwinBytes = (long)Megabytes(Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 8));
            WindowViewableAllocations = (int)Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 512, Aggressive: 256);
            PipelineCacheFileBytes = (long)Megabytes(Pick(Off: 128, Minimal: 96, Medium: 64, High: 48, Aggressive: 32));
            PipelineCacheDirectoryBytes = (long)Megabytes(Pick(Off: 1024, Minimal: 768, Medium: 512, High: 256, Aggressive: 128));
            CoreMessagingRegistrations = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            HostMessagingObjects = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            HostObjects = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            RpcssRegistrations = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            RunningObjectBytes = (int)Megabytes(Pick(Off: 16, Minimal: 16, Medium: 8, High: 4, Aggressive: 2));
            SessionProcesses = (int)Pick(Off: 64, Minimal: 48, Medium: 32, High: 24, Aggressive: 16);
            BrushPatternBytes = (int)Megabytes(Pick(Off: 32, Minimal: 32, Medium: 16, High: 8, Aggressive: 4));
            CursorBytes = (int)Megabytes(Pick(Off: 32, Minimal: 32, Medium: 16, High: 8, Aggressive: 4));
            GdiPathPoints = (int)Pick(Off: 1 << 20, Minimal: 1 << 20, Medium: 1 << 19, High: 1 << 18, Aggressive: 1 << 17);
            AlpcQueuedViewBytes = (long)Megabytes(Pick(Off: 64, Minimal: 64, Medium: 32, High: 16, Aggressive: 8));
            AlpcHandleBlobs = (int)Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 256, Aggressive: 128);
            ScmClientContexts = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            ScmWaiters = (int)Pick(Off: 256, Minimal: 256, Medium: 128, High: 64, Aggressive: 32);
            HostJobs = (int)Pick(Off: 256, Minimal: 256, Medium: 128, High: 128, Aggressive: 64);
            HostJobCleanup = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 2048, Aggressive: 1024);
            HostJobBytes = (long)Megabytes(Pick(Off: 16, Minimal: 16, Medium: 8, High: 8, Aggressive: 4));
            ScmServiceRecords = (int)Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 512, Aggressive: 256);
            ScmServiceReferences = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 2048, Aggressive: 1024);
            DxgkHandles = (int)Pick(Off: 65536, Minimal: 49152, Medium: 32768, High: 16384, Aggressive: 8192);
            UserHandles = (int)Pick(Off: 10000, Minimal: 10000, Medium: 8192, High: 4096, Aggressive: 2048);
            ForeignWindowObjects = (int)Pick(Off: 4096, Minimal: 4096, Medium: 2048, High: 1024, Aggressive: 512);
            ClipboardBytes = (uint)Megabytes(Pick(Off: 1024, Minimal: 512, Medium: 256, High: 128, Aggressive: 64));
            UserMenuSpareBlocks = (int)Pick(Off: 64, Minimal: 64, Medium: 32, High: 16, Aggressive: 8);
            DxgkQueuedPackets = (int)Pick(Off: 16384, Minimal: 12288, Medium: 8192, High: 4096, Aggressive: 2048);
            DxgkPendingPresents = (int)Pick(Off: 64, Minimal: 64, Medium: 48, High: 32, Aggressive: 16);
            DxgkBorrowedPresents = (int)Pick(Off: 64, Minimal: 64, Medium: 48, High: 32, Aggressive: 16);
            DxgkSubRectBytes = Megabytes(Pick(Off: 16, Minimal: 12, Medium: 8, High: 4, Aggressive: 2));
            DxgkFenceReferences = (int)Pick(Off: 8192, Minimal: 6144, Medium: 4096, High: 3072, Aggressive: 2048);
            HostGpuShares = (int)Pick(Off: 4096, Minimal: 3072, Medium: 2048, High: 1024, Aggressive: 512);
            CompositionChannels = (int)Pick(Off: 1024, Minimal: 768, Medium: 512, High: 256, Aggressive: 128);
            CompositionBatchBytes = (uint)Kilobytes(Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 256, Aggressive: 128));
            CompositionBatchTotalBytes = Megabytes(Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 8));
            CompositionResources = (int)Pick(Off: 1048576, Minimal: 786432, Medium: 524288, High: 262144, Aggressive: 131072);
            CompositionPendingChanges = (int)Pick(Off: 262144, Minimal: 196608, Medium: 131072, High: 65536, Aggressive: 32768);
            CompositionTokens = (int)Pick(Off: 4096, Minimal: 3072, Medium: 2048, High: 1024, Aggressive: 512);
            CompositionTokenUpdates = (int)Pick(Off: 65536, Minimal: 49152, Medium: 32768, High: 16384, Aggressive: 8192);
            CompositorSurfaceBytes = Megabytes(Pick(Off: 512, Minimal: 384, Medium: 256, High: 128, Aggressive: 64));
            AppHives = (int)Pick(Off: 256, Minimal: 192, Medium: 128, High: 96, Aggressive: 64);
            HiveFreeCells = (int)Pick(Off: 65536, Minimal: 49152, Medium: 32768, High: 16384, Aggressive: 8192);
            InstalledProducts = (int)Pick(Off: 1024, Minimal: 768, Medium: 512, High: 384, Aggressive: 256);
            InstalledHiveChecks = (int)Pick(Off: 65536, Minimal: 49152, Medium: 32768, High: 24576, Aggressive: 16384);
            StartMenuLinks = (int)Pick(Off: 2048, Minimal: 1536, Medium: 1024, High: 768, Aggressive: 512);
            HostMessageBoxes = (int)Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 8);
            TrayIcons = (int)Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 16);
            GuestNetworkAddresses = (int)Pick(Off: 64, Minimal: 48, Medium: 32, High: 24, Aggressive: 16);
            SessionEndpoints = (int)Pick(Off: 65536, Minimal: 49152, Medium: 32768, High: 16384, Aggressive: 8192);
            SideBySideManifestBytes = (int)Kilobytes(Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 256, Aggressive: 256));
            ActivationContextAssemblies = (int)Pick(Off: 64, Minimal: 64, Medium: 48, High: 32, Aggressive: 16);
            ActivationContextBytes = (int)Kilobytes(Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 256, Aggressive: 128));
            BackingWindows = (int)Pick(Off: 524288, Minimal: 262144, Medium: 131072, High: 65536, Aggressive: 32768);
            FileSectionCopyBytes = Megabytes(Pick(Off: 4, Minimal: 4, Medium: 2, High: 1, Aggressive: 1));
            LazySectionFiles = (int)Pick(Off: 64, Minimal: 64, Medium: 64, High: 64, Aggressive: 64);
            WatchedPageSpareRecords = (int)Pick(Off: int.MaxValue, Minimal: int.MaxValue, Medium: int.MaxValue, High: int.MaxValue, Aggressive: 0);
            ParkedBlocks = (int)Pick(Off: 64, Minimal: 48, Medium: 32, High: 16, Aggressive: 8);
            GuestBackingFileBytes = Megabytes(Pick(Off: 65536, Minimal: 65536, Medium: 32768, High: 32768, Aggressive: 16384));
            WindowMappings = (uint)Pick(Off: 32768, Minimal: 32768, Medium: 24576, High: 16384, Aggressive: 16384);
            WindowSites = (uint)Pick(Off: 16384, Minimal: 16384, Medium: 8192, High: 4096, Aggressive: 4096);
            WindowNarrowedPages = (uint)Pick(Off: 65536, Minimal: 65536, Medium: 32768, High: 16384, Aggressive: 16384);
            UnicornProcessors = (int)Pick(Off: 64, Minimal: 32, Medium: 16, High: 8, Aggressive: 4);
            OrderedPlaces = (uint)Pick(Off: 262144, Minimal: 196608, Medium: 131072, High: 98304, Aggressive: 65536);
            FexProcessors = (int)Pick(Off: 64, Minimal: 32, Medium: 16, High: 8, Aggressive: 4);
            UnicornBlockEntries = (uint)(CodeBufferBytes / 2048);
            UnicornRetireBytes = PendingFreeBytes / 4;
            HostTopLevels = GeneralHelper.IsWindows ? int.MaxValue : (int)Pick(Off: 4096, Minimal: 2048, Medium: 512, High: 256, Aggressive: 128);
            ChildSurfaces = (int)Pick(Off: 256, Minimal: 128, Medium: 64, High: 32, Aggressive: 16);
            BackingStoreBytes = Megabytes(Pick(Off: 1024, Minimal: 512, Medium: 256, High: 128, Aggressive: 64));
            ScaledStoreBytes = Megabytes(Pick(Off: 2048, Minimal: 1024, Medium: 384, High: 192, Aggressive: 96));
            ForeignFrameBytes = Megabytes(Pick(Off: 512, Minimal: 384, Medium: 256, High: 128, Aggressive: 64));
            SentMessageBytes = Megabytes(Pick(Off: 256, Minimal: 192, Medium: 128, High: 64, Aggressive: 32));
            QueuedBlitBytes = (long)Megabytes(Pick(Off: 24, Minimal: 24, Medium: 16, High: 8, Aggressive: 8));
            ScratchSurfaceBytes = (long)Megabytes(Pick(Off: 4, Minimal: 4, Medium: 2, High: 1, Aggressive: 1));
            AlpcRemoteConnections = (int)Pick(Off: 1024, Minimal: 768, Medium: 512, High: 256, Aggressive: 128);
            AlpcChannelRingBytes = (int)Kilobytes(Pick(Off: 1024, Minimal: 1024, Medium: 512, High: 256, Aggressive: 256));
            AlpcWaitingBytes = (long)Megabytes(Pick(Off: 4, Minimal: 4, Medium: 2, High: 1, Aggressive: 1));
            ulong PhysicalMegabytes = Pick(Off: 8192, Minimal: 6144, Medium: 4096, High: 3072, Aggressive: 2048);

            GuestPhysicalBytes = Megabytes(PhysicalMegabytes);
            GuestPhysicalPages = (uint)(PhysicalMegabytes * 256);
        }

        private static ulong Megabytes(ulong Value) => Value * 1024 * 1024;

        private static ulong Kilobytes(ulong Value) => Value * 1024;

        private static ulong Pick(ulong Off, ulong Minimal, ulong Medium, ulong High, ulong Aggressive)
        {
            return Current switch
            {
                MemoryProfile.Minimal => Minimal,
                MemoryProfile.Medium => Medium,
                MemoryProfile.High => High,
                MemoryProfile.Aggressive => Aggressive,
                _ => Off,
            };
        }
    }
}
