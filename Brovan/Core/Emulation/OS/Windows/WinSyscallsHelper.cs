using static Brovan.Core.Helpers.BinaryHelpers;
using System.Reflection.PortableExecutable;
using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using Brovan.Core.Helpers.WindowsImage;
using System.Text;
using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics.CodeAnalysis;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Emulation.OS.Windows.Win32k;
using Brovan.Core.Emulation.Guests;
using System.IO;
using System.Numerics;

namespace Brovan.Core.Emulation.OS.Windows
{
    public class WinSysHelper
    {
        private static readonly Lazy<IReadOnlyDictionary<string, IWinDevice>> DeviceRegistry = new Lazy<IReadOnlyDictionary<string, IWinDevice>>(BuildDeviceRegistry);

        public WindowsSharedBuffer Shared => Call.Shared;

        internal SteamAppContext Steam;

        private Random RandomGen = new Random();
        private HashSet<uint> PIDs = new HashSet<uint>();
        private IDisplayConnection DesktopDisplay;
        private IWindow DesktopWindow;
        private string DesktopWindowTitle;

        private static IReadOnlyDictionary<string, IWinDevice> BuildDeviceRegistry()
        {
            Dictionary<string, IWinDevice> Devices = new Dictionary<string, IWinDevice>(StringComparer.OrdinalIgnoreCase);

            foreach (IWinDevice Device in WinDeviceRegistry.CreateAll())
            {
                string DeviceName = NormalizeDevicePath(Device.DeviceName);
                if (string.IsNullOrEmpty(DeviceName))
                    continue;

                Devices[DeviceName] = Device;
            }

            return Devices;
        }

        private static string NormalizeDevicePath(string Path)
        {
            return NormalizeDevicePath(Path, null);
        }

        internal static string NormalizePipePath(string Path) => NormalizeDevicePath(Path, null);

        private const string DosDevicesPrefix = "\\DosDevices\\";
        private const string GlobalDosDevicesPath = "\\GLOBAL??";
        private const string GlobalNamedObjectsPath = "\\BaseNamedObjects";

        private static readonly (string Name, string Target)[] GlobalDosDeviceLinks =
        {
            ("PhysicalDrive0", WindowsStorageDeviceSupport.PhysicalDiskDeviceName),
            ("PIPE", GuestNamedPipe.DeviceName),
            ("MAILSLOT", "\\Device\\MailSlot"),
            ("UNC", "\\Device\\Mup"),
            ("NUL", "\\Device\\Null"),
            ("CON", "\\Device\\ConDrv\\Console"),
            ("CONIN$", "\\Device\\ConDrv\\CurrentIn"),
            ("CONOUT$", "\\Device\\ConDrv\\CurrentOut"),
            ("MountPointManager", "\\Device\\MountPointManager"),
            ("Nsi", "\\Device\\Nsi"),
            ("WMIDataDevice", "\\Device\\WMIDataDevice"),
            ("BrovVulk", "\\Device\\BrovVulk"),
            ("BrovSteam", "\\Device\\BrovSteam"),
            ("GLOBALROOT", string.Empty),
            ("Global", GlobalDosDevicesPath),
        };

        private static string NormalizeDevicePath(string Path, string VolumeGuid)
        {
            if (string.IsNullOrEmpty(Path))
                return string.Empty;

            string Normalized = Path.Trim().TrimEnd('\0').Replace('/', '\\');

            if (Normalized.StartsWith("\\??\\", StringComparison.OrdinalIgnoreCase))
                Normalized = Normalized.Substring(4);
            else if (Normalized.StartsWith(DosDevicesPrefix, StringComparison.OrdinalIgnoreCase))
                Normalized = Normalized.Substring(DosDevicesPrefix.Length);

            while (Normalized.Length > "\\Device\\".Length && Normalized.EndsWith("\\", StringComparison.Ordinal))
                Normalized = Normalized.Substring(0, Normalized.Length - 1);

            if (Normalized.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase) ||
                Normalized.StartsWith("\\\\.\\", StringComparison.OrdinalIgnoreCase))
            {
                Normalized = Normalized.Substring(4);
            }

            if (Normalized.Equals("pipe", StringComparison.OrdinalIgnoreCase) ||
                Normalized.StartsWith("pipe\\", StringComparison.OrdinalIgnoreCase))
            {
                Normalized = GuestNamedPipe.DeviceName + Normalized.Substring("pipe".Length).TrimEnd('\\');
            }
            else if (Normalized.Equals("BrovVulk", StringComparison.OrdinalIgnoreCase))
                Normalized = "\\Device\\BrovVulk";
            else if (Normalized.Equals("BrovSteam", StringComparison.OrdinalIgnoreCase))
                Normalized = "\\Device\\BrovSteam";
            else if (Normalized.Equals("MountPointManager", StringComparison.OrdinalIgnoreCase))
                Normalized = "\\Device\\MountPointManager";
            else if (Normalized.Equals("Nsi", StringComparison.OrdinalIgnoreCase))
                Normalized = "\\Device\\Nsi";
            else if (Normalized.Equals("NUL", StringComparison.OrdinalIgnoreCase) ||
                Normalized.Equals("NUL:", StringComparison.OrdinalIgnoreCase) ||
                Normalized.Equals("NULL", StringComparison.OrdinalIgnoreCase))
            {
                Normalized = "\\Device\\Null";
            }
            else if (Normalized.Equals("WMIDataDevice", StringComparison.OrdinalIgnoreCase))
                Normalized = "\\Device\\WMIDataDevice";
            else if (Normalized.Equals("PhysicalDrive0", StringComparison.OrdinalIgnoreCase))
                Normalized = WindowsStorageDeviceSupport.PhysicalDiskDeviceName;
            else if (!IsDriveRootDirectory(Normalized) && WindowsStorageDeviceSupport.IsVolumeDevicePath(Normalized, VolumeGuid))
                Normalized = WindowsStorageDeviceSupport.NormalizeStoragePath(Normalized, VolumeGuid);

            return Normalized;
        }

        // What the open of a link or a directory answers for a name below \Device. NT gives the rest of the path to the device, so a
        // name below a device is of the device too.
        internal static bool TryGetDeviceNameStatus(string FullName, out NTSTATUS Status)
        {
            const string Devices = "\\Device\\";
            Status = NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
            if (FullName == null || !FullName.StartsWith(Devices, StringComparison.OrdinalIgnoreCase))
                return false;

            int End = FullName.IndexOf('\\', Devices.Length);
            string First = End < 0 ? FullName : FullName.Substring(0, End);
            bool IsDevice = WindowsStorageDeviceSupport.IsVolumeName(First) || Array.Exists(GlobalDosDeviceLinks, Link => TryStripObjectRoot(Link.Target, First, out _));
            foreach (string Name in DeviceRegistry.Value.Keys)
                IsDevice |= TryStripObjectRoot(Name, First, out _);

            if (IsDevice)
                Status = NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
            return true;
        }

        // NT names the volume device "C:" and the root of its filesystem "C:\". Only the backslash separates them.
        private static bool IsDriveRootDirectory(string Path)
        {
            return Path.Length == 3 && char.IsLetter(Path[0]) && Path[1] == ':' && Path[2] == '\\';
        }

        /// <summary>Opens without the device's access check, for a handle whose rights were granted before.</summary>
        /// <returns>True if the path matched a registered device.</returns>
        public bool TryCreateDevice(string Path, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler, out NTSTATUS Status)
        {
            uint Access = 0;
            return TryCreateDevice(Path, EaBuffer, ref Access, false, out InternalPath, out Handler, out _, out Status, out _, out _);
        }

        /// <param name="Access">The desired access in, the granted access out.</param>
        /// <param name="Pipe">The pipe endpoint when the path named one, null for every other device.</param>
        /// <param name="Refused">The device's access check failed. NT then leaves the IO_STATUS_BLOCK unwritten.</param>
        internal bool TryCreateDevice(string Path, byte[] EaBuffer, ref uint Access, out string InternalPath, out WinDeviceDelegate Handler, out GuestNamedPipe Pipe,
            out NTSTATUS Status, out ulong Information, out bool Refused)
        {
            return TryCreateDevice(Path, EaBuffer, ref Access, true, out InternalPath, out Handler, out Pipe, out Status, out Information, out Refused);
        }

        private bool TryCreateDevice(string Path, byte[] EaBuffer, ref uint Access, bool CheckAccess, out string InternalPath, out WinDeviceDelegate Handler,
            out GuestNamedPipe Pipe, out NTSTATUS Status, out ulong Information, out bool Refused)
        {
            InternalPath = null;
            Handler = null;
            Pipe = null;
            Status = NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
            Information = NtCreateFile.FILE_OPENED_INFORMATION;
            Refused = false;

            string DevicePath = TranslatePipeAlias(NormalizeDevicePath(Path, SyntheticVolumeGuid));
            if (!DeviceRegistry.Value.TryGetValue(WindowsStorageDeviceSupport.IsVolumeName(DevicePath) ? WindowsStorageDeviceSupport.VolumeDeviceName : DevicePath, out IWinDevice Device))
            {
                // These names are per object, so the registry cannot hold them.
                if (GuestNamedPipe.IsPipePath(DevicePath))
                {
                    if (!DeviceRegistry.Value.TryGetValue(GuestNamedPipe.DeviceName, out Device))
                        return false;
                }
                else
                {
                    if (!DeviceNodes.CanBeInterfaceLink(DevicePath))
                        return false;

                    DeviceNodes.SyncSources(Emulator);
                    if (!DeviceNodes.TryFindInterface(DevicePath, out DeviceInterface Interface) || !Interface.Enabled
                        || !DeviceRegistry.Value.TryGetValue(Interface.DeviceName, out Device))
                        return false;
                }
            }

            if (CheckAccess && Device.SecurityDescriptor is byte[] Descriptor)
            {
                Status = CheckDeviceAccess(Descriptor, ref Access);
                Refused = Status != NTSTATUS.STATUS_SUCCESS;
                if (Refused)
                    return true;
            }

            Status = Device is NamedPipeDevice PipeDevice
                ? PipeDevice.CreatePipe(Emulator, DevicePath, out InternalPath, out Handler, out Pipe)
                : Device.Create(Emulator, DevicePath, EaBuffer ?? Array.Empty<byte>(), out InternalPath, out Handler, out Information);

            if (Status == NTSTATUS.STATUS_SUCCESS && (string.IsNullOrEmpty(InternalPath) || Handler == null))
                Status = NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;

            return true;
        }

        // NT checks the device object with the generic mapping of the File type (IopParseDevice).
        private NTSTATUS CheckDeviceAccess(byte[] Descriptor, ref uint Access)
        {
            WinToken Token = NtQueryInformationToken.EffectiveToken(Emulator);
            if (Token == null)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            GENERIC_MAPPING Mapping = NtCreateFile.FileGenericMapping;
            uint Desired = NtAccessCheck.ApplyGenericMapping(Access, Mapping);
            NTSTATUS Status = NtAccessCheck.CheckHost(Descriptor, Token, ReadOnlySpan<byte>.Empty, Desired, Mapping, out uint Granted);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Access = Granted;

            return Status;
        }

        public bool IsCurrentProcessHandle(ulong ProcessHandle, AccessMask RequiredAccess)
        {
            if (HandleManager.IsCurrentProcessPseudoHandle(ProcessHandle) || ProcessHandle == uint.MaxValue)
                return true;

            WinProcess Process = GetProcessByHandle(ProcessHandle, AccessMask.GiveTemp);
            if (!IsOwnProcess(Process))
                return false;

            AccessMask Granted = HandleManager.GetPermissionsByHandle(ProcessHandle);
            return Granted == AccessMask.GiveTemp ||
                   (Granted & AccessMask.GenericAll) != 0 ||
                   (Granted & AccessMask.ProcessAllAccess) == AccessMask.ProcessAllAccess ||
                   (Granted & RequiredAccess) == RequiredAccess;
        }

        internal const ulong IntInstructionLength = 2;

        internal const ulong AllocationGranularity = 0x10000;
        // NT relocates no DLL of a 64-bit process below 4 GB, and the system DLLs are at one address in all processes.
        internal const ulong LowestImage64 = 0x100000000;
        internal const ulong LowestPrivate64 = 0x200000000;

        public ulong GetSyscallRip()
        {
            ulong Ip = Emulator.ReadRegister(Emulator.IPRegister);

            return Emulator.IsX86Guest ? Ip - IntInstructionLength : Ip;
        }

        /// <returns>False when the timeout cannot be read. A null timeout is an infinite wait.</returns>
        public bool TryReadTimeout(ulong TimeoutPtr, out long? Timeout)
        {
            Timeout = null;
            if (TimeoutPtr == 0)
                return true;

            if (!TryReadUInt64(TimeoutPtr, out ulong Value))
                return false;

            Timeout = unchecked((long)Value);
            return true;
        }

        internal long Deadline100ns(long? Timeout) => Deadline100ns(Timeout, ClockInterval100ns);

        internal long Deadline100ns(long? Timeout, uint ClockInterval)
        {
            if (Timeout is not long Value)
                return -1;
            if (Value >= 0)
                return Emulator.AbsoluteDeadline100ns(Value);

            long Now = Emulator.ElapsedPerformanceCounts;
            // NT ends every wait at a clock interrupt, and programs repeat the short ones as fast as they end.
            return Value > -(long)ClockInterval ? NextClockInterrupt(Now - Value, ClockInterval)
                : Value == long.MinValue ? long.MaxValue : BinaryEmulator.AddInterval(Now, -Value);
        }

        internal static long NextClockInterrupt(long Due, long Interval) => (Due + Interval - 1) / Interval * Interval;

        internal const uint LongestClockInterval = (uint)TimeSpan.TicksPerMillisecond;

        internal uint ClockInterval100ns { get; private set; } = LongestClockInterval;

        internal void RequestClockInterval(uint Requested) => ClockInterval100ns = Math.Min(Requested, LongestClockInterval);

        internal long TimeoutToMilliseconds(long Timeout)
        {
            if (Timeout == 0)
                return 0;

            if (Timeout < 0)
                return RelativeTimeToMilliseconds(Timeout);

            long NowFileTime = Emulator.GetEmulatedSystemTimeFileTimeUtc();
            return Timeout <= NowFileTime ? 0 : IntervalToMilliseconds(Timeout - NowFileTime);
        }

        // Rounds up, so that a wait never ends early.
        internal static long IntervalToMilliseconds(long Interval100Ns)
        {
            if (Interval100Ns <= 0)
                return 0;

            long Ms = Interval100Ns / 10000;
            return Interval100Ns % 10000 != 0 ? Ms + 1 : Ms;
        }

        internal static long RelativeTimeToMilliseconds(long Relative100Ns)
            => IntervalToMilliseconds(Relative100Ns == long.MinValue ? long.MaxValue : -Relative100Ns);

        public uint ReadSyscallNumber()
        {
            return Emulator._binary.Architecture == BinaryArchitecture.x64
                ? (uint)Emulator.ReadRegister(Registers.UC_X86_REG_RAX)
                : Emulator.ReadRegister32(Registers.UC_X86_REG_EAX);
        }

        /// <summary>
        /// Parks the thread for one slice and resumes it on the syscall instruction, so the syscall runs
        /// again. Sleeping here instead would stop every other thread of the process.
        /// </summary>
        public bool TryRetrySyscallAfterSlice(int SliceMilliseconds, WinPendingIo? SyncIo = null)
        {
            return TryParkForSyscallRetry(Emulator.EmulatedTickCount64 + SliceMilliseconds, null, SyncIo);
        }

        // Whatever completes HostWork must bump WakeSignal after it.
        public bool TryRetrySyscallWhenDone(Task HostWork, WinPendingIo? SyncIo = null)
        {
            return TryParkForSyscallRetry(-1, HostWork, SyncIo);
        }

        internal NTSTATUS RunParked(Func<NTSTATUS> HostWork)
        {
            Task<NTSTATUS> Work = Task.Factory.StartNew(HostWork, CancellationToken.None, TaskCreationOptions.LongRunning, TaskScheduler.Default);
            Work.ContinueWith(static (_, State) => ((WakeSignal)State!).Bump(), Emulator.WakeSignal, TaskContinuationOptions.ExecuteSynchronously);
            return TryRetrySyscallWhenDone(Work) ? NTSTATUS.STATUS_PENDING : Work.Result;
        }

        // Call it before any output, because a parked call starts again from the top.
        internal bool TryGetNetwork(out GuestNetworkSnapshot Snapshot, out NTSTATUS Parked)
        {
            Parked = NTSTATUS.STATUS_SUCCESS;
            NetworkInterfaces ??= new GuestNetworkInterfaces(Emulator.Settings.GetNetworkPolicy(),
                Emulator.GetEmulatedSystemTimeFileTimeUtc() - Emulator.EmulatedTickCount64 * 10000, () => Emulator.WakeSignal.Bump());
            Snapshot = NetworkInterfaces.TryGetSnapshot(out Task Pending);
            if (Snapshot != null)
                return true;

            if (TryRetrySyscallWhenDone(Pending))
            {
                Parked = NTSTATUS.STATUS_PENDING;
                return false;
            }

            Snapshot = NetworkInterfaces.WithoutHostAddresses();
            return true;
        }

        internal void EndNetworkProbe() => NetworkInterfaces?.End();

        internal T TakeRetriedHostWork<T>() where T : Task
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Emulator.CurrentThread);
            if (State?.HostWork is not T Work)
                return null;

            if (!State.SyncIoRerun)
            {
                State.DropHostWork();
                return null;
            }

            State.HostWork = null;
            return Work;
        }

        internal static void EndBrovVulkParks()
        {
            if (!DeviceRegistry.IsValueCreated)
                return;

            foreach (IWinDevice Device in DeviceRegistry.Value.Values)
            {
                if (Device is BrovVulkDevice Vulkan)
                    Vulkan.GenState.Parks.EndCalls();
            }
        }

        // The emulator's final report does not walk what belongs to the whole host process: BrovVulk's device lock and park
        // stats, and the file object locks.
        internal static void ReportProcessLocks()
        {
            WinFile.ReportObjectLocks();
            if (!DeviceRegistry.IsValueCreated)
                return;

            foreach (IWinDevice Device in DeviceRegistry.Value.Values)
            {
                if (Device is BrovVulkDevice Vulkan)
                    Vulkan.Report();
            }
        }

        private static bool ReleaseBrovVulk()
        {
            if (!DeviceRegistry.IsValueCreated)
                return true;

            bool Released = true;
            foreach (IWinDevice Device in DeviceRegistry.Value.Values)
            {
                if (Device is BrovVulkDevice Vulkan)
                    Released &= Vulkan.ReleaseHostMemory();
            }

            return Released;
        }

        internal void ReportDisplayStats()
        {
            (DesktopDisplay as GuiThreadManager)?.ReportStats();
            Win32k.FrameRows.Report();
            SectionFill.Stats.Report();
        }

        // Under KernelLock, after a rename. A data section follows its file to the new name, as an open file does.
        internal void MoveSectionPaths(string SourcePath, string TargetPath, bool DirectoryRename)
        {
            string Prefix = DirectoryRename ? (SourcePath.EndsWith("\\", StringComparison.Ordinal) ? SourcePath : SourcePath + "\\") : null;
            string NewPrefix = DirectoryRename ? (TargetPath.EndsWith("\\", StringComparison.Ordinal) ? TargetPath : TargetPath + "\\") : null;
            foreach (WinSection Section in WinSections)
            {
                if (Section == null || Section.IsImage || Section.FileUnlinked || string.IsNullOrEmpty(Section.Path) || !MatchesGuestPath(Section.Path, SourcePath, Prefix))
                    continue;

                Section.Path = string.Equals(Section.Path, SourcePath, StringComparison.OrdinalIgnoreCase)
                    ? TargetPath
                    : NewPrefix + Section.Path.Substring(Prefix.Length);
            }
        }

        // Under KernelLock, after a delete or a rename over the path.
        internal void UnlinkSectionPaths(string Path, bool IncludeChildren)
        {
            string Prefix = IncludeChildren ? (Path.EndsWith("\\", StringComparison.Ordinal) ? Path : Path + "\\") : null;
            foreach (WinSection Section in WinSections)
            {
                if (Section != null && !Section.IsImage && MatchesGuestPath(Section.Path, Path, Prefix))
                    Section.FileUnlinked = true;
            }
        }

        // Under KernelLock, at guest end.
        internal void CloseSectionFiles()
        {
            foreach (WinSection Section in WinSections)
                Section?.Fill?.CloseFile();
        }

        // Under KernelLock.
        internal bool HoldsFileMappings => WinSections.Exists(static Section => Section?.File != null) || EndingFiles.Exists(static Ending => !Ending.File.IsDisposed);

        // Under KernelLock, once no thread of the guest runs any more.
        internal void EndFileMappings()
        {
            foreach (WinSection Section in WinSections.ToArray())
            {
                if (Section?.File == null)
                    continue;

                while (Section.Views is { Count: > 0 } Views && UnmapViewOfSection(Views[^1].Base))
                {
                }

                using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
                ReleaseSectionStorage(Section);
            }

            Emulator._emulator.CompleteDeferredFrees(false);
        }

        // NT: no cut of a file while a data section of it exists, wherever the cut is (MmCanFileBeTruncated). Under KernelLock,
        // before any output. STATUS_PENDING when the call runs again, because the host still maps a section that has ended.
        internal NTSTATUS CheckFileCut(string Path)
        {
            foreach (WinSection Section in WinSections)
            {
                if (Section != null && !Section.Released && !Section.IsImage && !Section.FileUnlinked && MatchesGuestPath(Section.Path, Path, null))
                    return NTSTATUS.STATUS_USER_MAPPED_FILE;
            }

            EndingFiles.RemoveAll(static Ending => Ending.File.IsDisposed);
            long Oldest = Environment.TickCount64 - EndingFileMilliseconds;
            return EndingFiles.Exists(Ending => Ending.Since > Oldest && MatchesGuestPath(Ending.Path, Path, null)) && TryRetrySyscallAfterSlice(1)
                ? NTSTATUS.STATUS_PENDING
                : NTSTATUS.STATUS_SUCCESS;
        }

        // Released sections whose host mapping the backend still holds for a reader. Under KernelLock.
        private readonly List<(HostFileMapping File, string Path, long Since)> EndingFiles = new();

        // A pinned mapping can stay for as long as a device uses it, and then the host refuses the cut.
        private const int EndingFileMilliseconds = 1000;

        /// <param name="Otherwise">The answer for an error that has no status of its own here.</param>
        internal static NTSTATUS StatusOfHostFile(Exception Error, NTSTATUS Otherwise) => Error.HResult switch
        {
            GeneralHelper.IO.DiskFullResult => NTSTATUS.STATUS_DISK_FULL,
            GeneralHelper.IO.UserMappedFileResult => NTSTATUS.STATUS_USER_MAPPED_FILE,
            _ => Otherwise,
        };

        // Owns File, also when the backend refuses it.
        internal IntPtr AdoptFileMapping(HostFileMapping File, ulong StorageSize)
        {
            IntPtr Storage = Emulator._emulator.ViewsAdoptedFiles
                ? Emulator._emulator.AdoptViewableStorage(File.Pointer, StorageSize, File, File.File)
                : Emulator._emulator.AdoptSharedStorage(File.Pointer, StorageSize, File);
            if (Storage != IntPtr.Zero)
            {
                File.Keep();
                return Storage;
            }

            Utils.LogError($"[HostFileMapping] The backend takes no file mapping of 0x{StorageSize:X} bytes: {Emulator._emulator.GetLastError()}.");
            File.Dispose();
            return IntPtr.Zero;
        }

        internal static bool IsCopyOnWrite(uint Protection) => (Protection & (PAGE_WRITECOPY | PAGE_EXECUTE_WRITECOPY)) != 0;

        // Such a backend shows only a whole file or its own memory, so a private page is a copy that no longer follows the file.
        private bool CopiesPrivatePages => Emulator._emulator.ViewsAdoptedFiles;

        // Host pages for one view of a file, each shared with the file until its first write. Under the address space lock.
        internal unsafe IntPtr CreatePrivateStorage(WinSection Section, ulong Offset, ulong Size, bool WholeView)
        {
            if (CopiesPrivatePages)
            {
                IntPtr Copy = Emulator._emulator.AllocateSharedStorage(Size);
                if (Copy != IntPtr.Zero && WholeView)
                    Buffer.MemoryCopy((byte*)Section.Storage + Offset, (void*)Copy, Size, Size);
                return Copy;
            }

            WinImageLayoutCache.View? View = Section.File.TryCreatePrivateView(Offset, Math.Min(Size, Section.Size - Offset));
            if (View == null)
                return IntPtr.Zero;

            IntPtr Storage = Emulator._emulator.AdoptSharedStorage(View.Pointer, Size, View);
            if (Storage == IntPtr.Zero)
                View.Dispose();
            return Storage;
        }

        // NT: a page of a data view takes only what the view was mapped for. PAGE_WRITECOPY makes a page private at its first write,
        // and a page that was not written is shared again when it becomes writable. Under KernelLock when MovesViewPages says so, and
        // under the address space lock.
        internal NTSTATUS PrepareViewPages(ulong Address, ulong Size, uint Protection, uint ViewProtection)
        {
            if (!TryFindSectionView(Address, out WinSection Section, out WinSectionView View))
                return NTSTATUS.STATUS_SUCCESS;

            NTSTATUS Status = NtMapViewOfSection.CheckDataViewProtection(ViewProtection, Protection);
            if (Status != NTSTATUS.STATUS_SUCCESS || !MovesViewPages(Section, View, Protection))
                return Status;

            bool MakesPrivate = IsCopyOnWrite(Protection);
            if (View.PrivateStorage == IntPtr.Zero)
            {
                View.PrivateStorage = CreatePrivateStorage(Section, View.Offset, View.Size, WholeView: false);
                if (View.PrivateStorage == IntPtr.Zero)
                    return NTSTATUS.STATUS_COMMITMENT_LIMIT;
                Section.SetPrivateStorage(View.Base, View.PrivateStorage);
            }

            return MoveViewPages(Section, View, Address, Math.Min(Address + Size, View.Base + View.Size), MakesPrivate)
                ? NTSTATUS.STATUS_SUCCESS
                : NTSTATUS.STATUS_COMMITMENT_LIMIT;
        }

        private static bool MovesViewPages(WinSection Section, in WinSectionView View, uint Protection)
            => Section.File != null && (IsCopyOnWrite(Protection) || (View.PrivateStorage != IntPtr.Zero && (Protection & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0));

        // Host code that writes through a host pointer of a page holds KernelLock, so pages move only under it.
        internal bool MovesViewPages(ulong Address, uint Protection)
            => (Protection & (PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) != 0
               && TryFindSectionView(Address, out WinSection Section, out WinSectionView View) && MovesViewPages(Section, View, Protection);

        private unsafe bool MoveViewPages(WinSection Section, in WinSectionView View, ulong Start, ulong End, bool ToPrivate)
        {
            const ulong PageSize = 0x1000;
            using ProcessorHold Hold = Emulator._emulator.HoldProcessorsOutOfGuest();
            IntPtr Shared = Section.Storage + (nint)View.Offset;
            IntPtr Private = View.PrivateStorage;
            ulong RunStart = Start;
            for (ulong Page = Start; ; Page += PageSize)
            {
                nint Offset = (nint)(Page - View.Base);
                bool Moves = Page < End && (Emulator.GetHostPointer(Page, PageSize) == Private + Offset) != ToPrivate
                    && (ToPrivate || new ReadOnlySpan<byte>((void*)(Shared + Offset), (int)PageSize).SequenceEqual(new ReadOnlySpan<byte>((void*)(Private + Offset), (int)PageSize)));
                if (Moves)
                    continue;

                if (Page != RunStart)
                {
                    nint RunOffset = (nint)(RunStart - View.Base);
                    ulong RunSize = Page - RunStart;
                    if (ToPrivate && CopiesPrivatePages)
                        Buffer.MemoryCopy((void*)(Shared + RunOffset), (void*)(Private + RunOffset), RunSize, RunSize);

                    if (!Emulator.RebackRangeWithHostMemory(RunStart, RunSize, (ToPrivate ? Private : Shared) + RunOffset))
                    {
                        Utils.LogError($"[Section] The pages at 0x{RunStart:X} lost their section storage: {Emulator._emulator.GetLastError()}.");
                        return false;
                    }
                }

                if (Page >= End)
                    return true;
                RunStart = Page + PageSize;
            }
        }

        // While the driver may still present to a host window, the display that owns it stays.
        internal void ReleaseHostResources()
        {
            if (!ReleaseBrovVulk())
                return;

            IDisplayConnection Display = DesktopDisplay;
            DesktopDisplay = null;
            DesktopWindow = null;
            Display?.Dispose();
        }

        // I/O that NtCancelSynchronousIoFile finds, and cancels unless it is NotCancellable.
        internal WinPendingIo SynchronousIo(WinFile File, WinEvent? Event, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, bool NotCancellable = false)
            => new WinPendingIo(File, Emulator.CurrentThreadId, Event, ApcRoutine, ApcContext, IoStatusBlock, NotCancellable);

        private bool TryParkForSyscallRetry(long Deadline, Task HostWork, WinPendingIo? SyncIo)
        {
            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            EmulatedThread Thread = Emulator.CurrentThread;
            if (Thread == null)
                return false;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            ulong SyscallRip = GetSyscallRip();

            State.RetrySyscallNumber = ReadSyscallNumber();
            if (HostWork != null)
            {
                if (!ReferenceEquals(State.HostWork, HostWork))
                    State.DropHostWork();
                State.HostWork = HostWork;
            }
            State.ResetSyncIo();
            State.SyncIo = SyncIo;
            CallState Current = Call;
            if (Current.IoEventTaken || State.KeepsIoEvent)
            {
                State.RetrySyscallStack = ReadStackPointer();
                State.KeepIoEvent(Current.IoEventTaken, Current.IoEvent, Current.IoEventHandle, SyscallRip, State.RetrySyscallNumber, State.RetrySyscallStack);
            }

            Thread.WaitActive = true;
            StartWaitSet(Thread, State, HostWork != null ? WindowsWaitKind.HostWorkRetry : WindowsWaitKind.Retry);
            Thread.WaitAll = false;
            Thread.WaitDeadline = Deadline;
            State.WaitCompleted = false;
            State.WaitStatus = NTSTATUS.STATUS_PENDING;
            State.WaitResumeRIP = SyscallRip;
            State.WaitReturnRIP = SyscallRip;
            State.WaitAlertable = false;
            State.ApcAlertable = false;

            Thread.State = EmulatedThreadState.Waiting;
            Emulator._emulator.WriteRegister(Emulator.IPRegister, SyscallRip);
            Emulator._emulator.StopEmulation();
            return true;
        }

        private const int LongestPipeWaitSlice = 16;

        internal bool InPipeWait(ulong FileHandle)
            => Emulator.CurrentThread is EmulatedThread Thread && WinEmulatedThread.TryGetState(Thread)?.PipeWaitHandle == FileHandle;

        /// <summary>
        /// The deadline spans every park, so it is kept per thread and handle rather than per call.
        /// </summary>
        public bool TryContinuePipeWait(ulong FileHandle, long TimeoutMilliseconds, int SliceMilliseconds, WinPendingIo? SyncIo = null)
        {
            EmulatedThread Thread = Emulator.CurrentThread;
            if (Thread == null)
                return false;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);

            if (State.PipeWaitHandle != FileHandle)
            {
                State.PipeWaitHandle = FileHandle;
                State.PipeWaitDeadline = Emulator.CreateEmulatedDeadlineMilliseconds(TimeoutMilliseconds);
                State.PipeWaitSlice = SliceMilliseconds;
            }
            else if (Emulator.IsEmulatedDeadlineExpired(State.PipeWaitDeadline))
            {
                ClearPipeWait();
                return false;
            }
            else
            {
                State.PipeWaitSlice = Math.Max(SliceMilliseconds, Math.Min(State.PipeWaitSlice * 2, LongestPipeWaitSlice));
            }

            if (TryRetrySyscallAfterSlice(State.PipeWaitSlice, SyncIo))
                return true;

            ClearPipeWait();
            return false;
        }

        /// <summary>
        /// Runs a launch again after a slice while its admission misses the session lock. The first miss spans every park,
        /// so it is kept per thread and launch. The syscall clears it at every exit that is not this park (ClearBusyLaunch).
        /// </summary>
        /// <returns>False once the lock has been missed for as long as a caller that waits gives it.</returns>
        internal bool TryRetryBusyLaunch(ulong ProcessParameters, int SliceMilliseconds)
        {
            EmulatedThread Thread = Emulator.CurrentThread;
            if (Thread == null)
                return false;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            long Now = Environment.TickCount64;
            if (State.BusyLaunchParameters != ProcessParameters)
            {
                State.BusyLaunchParameters = ProcessParameters;
                State.BusyLaunchSince = Now;
            }
            else if (Now - State.BusyLaunchSince >= GuestSession.LockTimeoutMilliseconds)
            {
                return false;
            }

            return TryRetrySyscallAfterSlice(SliceMilliseconds);
        }

        internal void ClearBusyLaunch()
        {
            EmulatedThread Thread = Emulator.CurrentThread;
            WindowsThreadState State = Thread == null ? null : WinEmulatedThread.TryGetState(Thread);
            if (State != null)
                State.BusyLaunchParameters = 0;
        }

        public void ClearPipeWait()
        {
            EmulatedThread Thread = Emulator.CurrentThread;
            WindowsThreadState State = Thread == null ? null : WinEmulatedThread.TryGetState(Thread);
            if (State == null)
                return;

            State.PipeWaitHandle = 0;
            State.PipeWaitDeadline = -1;
        }

        // A request that is not complete by the deadline ends with STATUS_TIMEOUT, except a SharedWait, which the home ends.
        internal void ParkForIoRequest(ParkedIoRequest Request, long Deadline100ns = -1)
        {
            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            EmulatedThread Thread = Emulator.CurrentThread;
            if (Thread == null)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            Thread.WaitActive = true;
            StartWaitSet(Thread, State, WindowsWaitKind.IoRequest);
            Thread.WaitAll = false;
            Thread.WaitDeadline100ns = Deadline100ns;
            State.WaitCompleted = false;
            State.WaitStatus = NTSTATUS.STATUS_PENDING;
            State.WaitResumeRIP = GetSyscallRip();
            State.WaitReturnRIP = State.WaitResumeRIP + 2;
            State.WaitAlertable = false;
            State.ApcAlertable = false;
            State.IoRequest = Request;
            Request.Thread = Thread;

            Thread.State = EmulatedThreadState.Waiting;
            Emulator._emulator.WriteRegister(Emulator.IPRegister, State.WaitResumeRIP);
            Emulator._emulator.StopEmulation();
        }

        /// <summary>
        /// The check and the park are one step under SchedulerLock, so an APC queued before the step is found here and an APC
        /// queued after it finds the parked request.
        /// </summary>
        /// <returns>False when a queued user APC ended the wait. The thread did not park.</returns>
        internal bool TryParkForIoRequest(ParkedIoRequest Request, bool Alertable, long Deadline100ns = -1)
        {
            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            if (TryEndWaitWithUserApc(Emulator.CurrentThread, Alertable))
                return false;

            ParkForIoRequest(Request, Deadline100ns);
            return true;
        }

        // A wait on objects keeps the entries its handler resolved.
        private static void StartWaitSet(EmulatedThread Thread, WindowsThreadState State, WindowsWaitKind Kind)
        {
            Thread.NewWaitGeneration();
            State.StartWait(Kind);
        }

        internal static void EndWaitSet(EmulatedThread Thread, WindowsThreadState State)
        {
            Thread.NewWaitGeneration();
            Thread.WaitTimedOut = false;
            Thread.WaitSatisfiedIndex = -1;
            State.EndWait();
        }

        internal NTSTATUS ParkUntil(EmulatedThread Thread, long Deadline, bool Alertable, WindowsWaitKind Kind, bool WaitAll = false)
            => ParkUntil100ns(Thread, BinaryEmulator.DeadlineFromMilliseconds(Deadline), Alertable, Kind, WaitAll);

        internal NTSTATUS ParkUntil100ns(EmulatedThread Thread, long Deadline, bool Alertable, WindowsWaitKind Kind, bool WaitAll = false)
        {
            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            BeginWait(Thread, WinEmulatedThread.GetState(Thread), Deadline, Alertable, Kind, WaitAll, GetSyscallRip());
            return ContinueParked(Thread);
        }

        // syscall and int 2E have the same length.
        internal const uint SyscallLength = 2;

        internal static void BeginWait(EmulatedThread Thread, WindowsThreadState State, long Deadline, bool Alertable, WindowsWaitKind Kind, bool WaitAll,
            ulong SyscallRip)
        {
            StartWaitSet(Thread, State, Kind);
            Thread.WaitArrival = Thread.Owner.NextWaitArrival();
            Thread.WaitActive = true;
            Thread.WaitAll = WaitAll;
            Thread.WaitDeadline100ns = Deadline;
            State.WaitCompleted = false;
            State.WaitStatus = NTSTATUS.STATUS_PENDING;
            State.WaitResumeRIP = SyscallRip;
            State.WaitReturnRIP = SyscallRip + SyscallLength;
            State.WaitAlertable = Alertable;
            State.ApcAlertable = Alertable;
        }

        internal NTSTATUS ContinueParked(EmulatedThread Thread)
        {
            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            State.ApcAlertable = State.WaitAlertable;
            Thread.State = EmulatedThreadState.Waiting;
            Emulator._emulator.WriteRegister(Emulator.IPRegister, State.WaitResumeRIP);
            Emulator._emulator.StopEmulation();
            return NTSTATUS.STATUS_PENDING;
        }

        public void ClearWaitState(EmulatedThread Thread)
        {
            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            if (Thread == null)
                return;

            Emulator.UnfileWait(Thread);
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            Thread.WaitActive = false;
            EndWaitSet(Thread, State);
            Thread.WaitAll = false;
            Thread.WaitDeadline = -1;
            Thread.WaitClaimed = false;
            State.ResetSyncIo();
            State.PipeWaitHandle = 0;
            State.PipeWaitDeadline = -1;
        }

        // NT frees the TEB and the initial stack when a thread ends, and keeps the thread object while a
        // handle refers to it. A thread still on a processor is released by its worker at the end of the slice.
        public void ReleaseThreadResources(EmulatedThread Thread)
        {
            if (Thread == null || Thread.State != EmulatedThreadState.Terminated)
                return;

            WinEmulatedThread.TryGetState(Thread)?.DropHostWork();
            Clipboard?.ThreadEnded(Thread.ThreadId);
            Dde.ThreadEnded(Thread.ThreadId);
            Hooks.ThreadEnded(Thread);
            Win32kHelper.DropSendsTo(Emulator, Thread.ThreadId);
            Win32kHelper.DropThreadMessages(Emulator, Thread.ThreadId, DestroyThreadWindows(Thread.ThreadId));
            Win32kHelper.DropSendsFrom(Emulator, Thread);
            EndReceivedSends(Thread);
            Win32kRoutine.EndAll(WinEmulatedThread.TryGetState(Thread));
            Win32kQueuePort.ReleasePort(Emulator, WinEmulatedThread.TryGetState(Thread));
            NtTimerHelpers.RundownTimers(Emulator, Thread);
            AlpcMessaging.DeliverConnectReplies(Emulator, Thread.ThreadId);
            AlpcMessaging.EndThreadAnswers(Emulator, Thread.ThreadId);
            WinEmulatedThread.TryGetState(Thread)?.MmcssRegistration?.Leave(Emulator);

            bool Current = Emulator.CurrentThreadId == (int)Thread.ThreadId;
            if (Thread.HostWorker != -1 && !Emulator.OwnsThread(Thread))
                return;

            if (!Current)
                Emulator.ReleaseThreadProcessor(Thread);

            ReleaseThreadStack(Thread);
            Warbird?.ReleaseThread(Thread.ThreadId);

            // NT keeps stacks and TEBs during process exit for pending wait blocks.
            bool ProcessExiting = OwnProcess.Exiting;

            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State != null)
            {
                ulong TebBase = State.NativeTeb != 0 ? State.NativeTeb : State.Teb;
                if (TebBase != 0 && !ProcessExiting)
                {
                    ForgetLockedRegion(TebBase);
                    Emulator.UnmapMemoryRegion(TebBase);
                }
                State.Teb = 0;
                State.NativeTeb = 0;
            }

            ForgetThreadIfUnreferenced(Thread);
        }

        // A receiver reads a send's data from the sender's stack, so the stack stays until every send has its reply.
        internal void ReleaseThreadStack(EmulatedThread Thread)
        {
            if (Thread.StackAddress == 0 || Thread.State != EmulatedThreadState.Terminated || OwnProcess.Exiting)
                return;

            if (Thread.HostWorker != -1 && !Emulator.OwnsThread(Thread))
                return;

            List<WinSentMessageReply> Sends = WinEmulatedThread.TryGetState(Thread)?.PendingSends;
            if (Sends != null)
            {
                foreach (WinSentMessageReply Send in Sends)
                {
                    if (!Send.Replied)
                        return;
                }
            }

            ForgetLockedPages(Thread.StackAddress, Thread.StackAddress + Thread.StackSize);
            if (!Emulator.ReleaseMemory(Thread.StackAddress))
                Emulator.UnmapMemoryRegion(Thread.StackAddress);
            Thread.StackAddress = 0;
        }

        // NT replies 0 to the sends a dying thread was running (xxxReceiverDied).
        private void EndReceivedSends(EmulatedThread Thread)
        {
            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null)
                return;

            foreach (WinUserCallbackFrame Frame in State.UserCallbackFrames)
            {
                Frame.ReceivedSend?.EndDelivery(Emulator, 0, ReceiverDied: true);
                Frame.ReceivedSend = null;
                if (Frame.TextBuffer != 0)
                    Emulator.UnmapMemoryRegion(Frame.TextBuffer);
                Frame.TextBuffer = 0;
            }
        }

        public void ForgetThreadIfUnreferenced(EmulatedThread Thread)
        {
            if (Thread == null || Thread.State != EmulatedThreadState.Terminated || HandleManager.HasHandleToObject(Thread))
                return;

            Thread.Unreferenced = true;
            if ((Thread.HostWorker != -1 && !Emulator.OwnsThread(Thread)) || Emulator.CurrentThreadId == (int)Thread.ThreadId)
                return;

            Emulator.ReleaseThreadProcessor(Thread);
            Emulator.ForgetThread(Thread.ThreadId);
        }

        public void ClearTerminationState(EmulatedThread Thread)
        {
            if (Thread == null)
                return;

            ClearWaitState(Thread);

            // NT cancels thread I/O while its IO_STATUS_BLOCKs are still mapped.
            PendingIo.CancelThread(Emulator, (int)Thread.ThreadId);
            AfdRequests.CancelThread(Emulator, (int)Thread.ThreadId);
            Win32kHelper.DetachThreadInput(Emulator, Thread.ThreadId);

            WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
            if (State == null)
                return;

            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            if (State.ExitTime == 0)
                State.ExitTime = Emulator.GetEmulatedSystemTimeFileTimeUtc();

            State.WaitCompleted = false;
            State.WaitStatus = NTSTATUS.STATUS_SUCCESS;
            State.DispatchException = false;
            State.ExceptionInformation = null;
            State.AlertByThreadIdPending = false;
        }

        /// <summary>
        /// Writes an IO_STATUS_BLOCK to emulated memory using the guest pointer width.
        /// </summary>
        public bool WriteIoStatusBlock(ulong IoStatusBlockPtr, NTSTATUS Status, ulong Information)
        {
            return WriteIoStatusBlock(Emulator, IoStatusBlockPtr, Status, Information);
        }

        /// <summary>
        /// Queues the completion packet a finished request owes its handle's completion port. Requests that carry
        /// no APC context are synchronous waits rather than overlapped I/O and queue nothing.
        /// </summary>
        public void QueueFileCompletion(BinaryEmulator Instance, WinFile File, ulong ApcContext, NTSTATUS Status, ulong Information)
        {
            if (File == null || File.CompletionHandle == 0 || ApcContext == 0)
                return;

            WinIoCompletion Completion = HandleManager.GetObjectByHandle<WinIoCompletion>(File.CompletionHandle);
            if (Completion == null)
                return;

            PostCompletion(Instance, Completion, new WinIoCompletionEntry
            {
                KeyContext = File.CompletionKey,
                ApcContext = ApcContext,
                IoStatus = Status,
                IoStatusInformation = Information
            });
        }

        public void PostCompletion(BinaryEmulator Instance, WinIoCompletion Completion, WinIoCompletionEntry Entry)
        {
            Completion.Post(Entry);

            if (Instance.WakeWaitersForObject(Completion))
                Instance.LimitSliceAfterWake();
        }

        /// <param name="QueueCompletion">False for a request that failed without pending, which gets no APC or packet.</param>
        /// <param name="Pended">False for a request that finished inside the call that issued it.</param>
        public void CompletePendingIo(in WinPendingIo Io, NTSTATUS Status, ulong Information, bool QueueCompletion = true, bool Pended = true)
        {
            if (IsPendingIoLive(in Io))
                WriteIoStatusBlock(Emulator, Io.IoStatusBlock, Status, Information);

            // NT releases the waiters inside the signal, so another request that starts right after cannot hide it from them.
            Io.Event?.SetState(true);
            FileRequestObject Waited = Io.File != null && (Io.Event == null || Io.File.Synchronous) ? Io.File.EndRequest() : null;
            if (Waited != null && Emulator.WakeWaitersForObject(Waited))
                Emulator.LimitSliceAfterWake();

            if (!QueueCompletion)
                return;

            Emulator.Threads.TryGetValue((uint)Io.ThreadId, out EmulatedThread? Thread);
            QueueIoCompletion(Io.File, Thread, Io.ApcRoutine, Io.ApcContext, Io.IoStatusBlock, Status, Information, Pended);
        }

        // NT cancels a thread's I/O when the thread exits, except I/O that completes to a port.
        public bool IsPendingIoLive(in WinPendingIo Io)
        {
            if (CompletesToPort(in Io))
                return true;

            return Io.ThreadId >= 0 && Emulator.Threads.TryGetValue((uint)Io.ThreadId, out EmulatedThread? Thread) &&
                Thread.State != EmulatedThreadState.Terminated;
        }

        internal const uint FILE_SKIP_COMPLETION_PORT_ON_SUCCESS = 0x1;
        internal const uint FILE_SKIP_SET_EVENT_ON_HANDLE = 0x2;

        // NT: IopCompleteRequest still queues a warning status.
        private static bool SkipsCompletionPort(WinFile File, NTSTATUS Status) =>
            File != null && (File.CompletionNotificationModes & FILE_SKIP_COMPLETION_PORT_ON_SUCCESS) != 0 && ((uint)Status >> 30) != 2;

        public static bool CompletesToPort(in WinPendingIo Io) =>
            Io.ApcRoutine == 0 && Io.ApcContext != 0 && Io.File != null && Io.File.CompletionHandle != 0;

        public void QueueIoCompletion(WinFile File, EmulatedThread? Thread, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, NTSTATUS Status, ulong Information, bool Pended)
        {
            if (ApcRoutine == 0)
            {
                if (!Pended && SkipsCompletionPort(File, Status))
                    return;

                QueueFileCompletion(Emulator, File, ApcContext, Status, Information);
                return;
            }

            if (Thread != null && Thread.State != EmulatedThreadState.Terminated)
                NtQueueApcThread.Queue(Emulator, Thread, 0, ApcRoutine, ApcContext, IoStatusBlock, 0);
        }

        // NT queues no APC or packet for a request that fails without pending.
        public void QueueImmediateCompletion(WinFile File, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, NTSTATUS Status, ulong Information)
        {
            if (File == null || Status == NTSTATUS.STATUS_PENDING || ((uint)Status >> 30) == 3)
                return;

            QueueIoCompletion(File, Emulator.CurrentThread, ApcRoutine, ApcContext, IoStatusBlock, Status, Information, false);
        }

        // NT references and resets the event once per request, so a re-run skips the reset. Event handles keep the raw
        // DesiredAccess, so EVENT_MODIFY_STATE is not checked.
        internal NTSTATUS ReferenceIoEvent(ulong EventHandle, WinEvent? Resolved, out WinEvent? Event)
        {
            CallState State = Call;
            if (State.TryGetIoEvent(EventHandle, out Event))
                return NTSTATUS.STATUS_SUCCESS;

            State.TakeIoEvent(null, EventHandle);
            if (EventHandle == 0)
                return NTSTATUS.STATUS_SUCCESS;

            Event = Resolved;
            if (Event == null)
            {
                if (State.ResolvedEventStatus != NTSTATUS.STATUS_SUCCESS && State.ResolvedEventHandle == EventHandle)
                    return State.ResolvedEventStatus;

                NTSTATUS Status = ReferenceObjectByHandle(EventHandle, AccessMask.GiveTemp, out WinEvent Found);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
                Event = Found;
            }

            Event.MarkKept();
            Event.SetState(false);
            State.IoEvent = Event;
            return NTSTATUS.STATUS_SUCCESS;
        }

        /// <summary>
        /// Signals the optional event a file request carries, which is what GetOverlappedResult waits on.
        /// </summary>
        internal static void SignalIoEvent(WinEvent? Event, NTSTATUS Status)
        {
            if (Status != NTSTATUS.STATUS_PENDING)
                Event?.SetState(true);
        }

        // NT: the cleanup of the file's last handle came first. The request completes with its status and its event.
        internal NTSTATUS CompleteOnCleanedUpFile(ulong IoStatusBlockPtr, WinEvent? Event)
        {
            WriteIoStatusBlock(Emulator, IoStatusBlockPtr, NTSTATUS.STATUS_FILE_CLOSED, 0);
            SignalIoEvent(Event, NTSTATUS.STATUS_FILE_CLOSED);
            return NTSTATUS.STATUS_FILE_CLOSED;
        }

        // False leaves the call to KernelLock, whose path answers every failure in NT's order.
        internal bool TryResolveFileRequest(ulong FileHandle, ulong IoStatusBlockPtr, out WinFile File, out AccessMask Granted)
        {
            if (ReferenceObjectByHandle(FileHandle, AccessMask.GiveTemp, out File, out Granted) != NTSTATUS.STATUS_SUCCESS)
                return WindowsGuest.SyscallDomainStats.FileFellBack(WindowsGuest.SyscallDomainStats.FileReason.Check);
            if (File.Domain != WinSyscallDomain.Self)
                return WindowsGuest.SyscallDomainStats.FileFellBack(WindowsGuest.SyscallDomainStats.FileReason.Kind);
            if (File.KernelCell is { HasView: true })
                return WindowsGuest.SyscallDomainStats.FileFellBack(WindowsGuest.SyscallDomainStats.FileReason.KernelView);
            if (!IsAccessibleUserRange(IoStatusBlockPtr, sizeof(uint), true))
                return WindowsGuest.SyscallDomainStats.FileFellBack(WindowsGuest.SyscallDomainStats.FileReason.Check);

            return true;
        }

        // From the page records, with no KernelLock. False for a guard page or an untouched page.
        internal bool IsAccessibleUserRange(ulong Address, ulong Length, bool Write)
            => Length == 0 || (NtWow64GetNativeSystemInformation.IsUserRange(Address, Length)
                               && Emulator._emulator.IsRangeAccessible(Address, Length, Write));

        // NT write-probes only the ULONG Status at the start of the block.
        internal bool TryProbeIoStatusBlock(ulong IoStatusBlockPtr, out NTSTATUS Status)
        {
            Status = ProbeForWrite(IoStatusBlockPtr, sizeof(uint));
            return Status == NTSTATUS.STATUS_SUCCESS;
        }

        // NT writes one byte of each page in order, so a guard page faults as it would for the guest (IopReadFile).
        internal NTSTATUS ProbeForWrite(ulong Address, uint Length)
        {
            if (!NtWow64GetNativeSystemInformation.IsUserRange(Address, Length))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong Done = Emulator.AccessibleLength(Address, Length, true);
            while (Done < Length)
            {
                if (!Emulator.TryResolveGuardPage(Address + Done, out NTSTATUS Status))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                ulong More = Emulator.AccessibleLength(Address + Done, Length - Done, true);
                if (More == 0)
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
                Done += More;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT probes the block when the request starts and ignores a fault when it completes.
        public bool WriteIoStatusBlock(BinaryEmulator Instance, ulong IoStatusBlockPtr, NTSTATUS Status, ulong Information)
        {
            if (PointerSize == 8)
            {
                Span<byte> Buffer64 = stackalloc byte[0x10];
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer64.Slice(0x00, 8), (uint)Status);
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer64.Slice(0x08, 8), Information);
                return Instance._emulator.WriteMemory(IoStatusBlockPtr, Buffer64);
            }

            Span<byte> Buffer32 = stackalloc byte[0x08];
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer32.Slice(0x00, 4), (uint)Status);
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer32.Slice(0x04, 4), (uint)Information);
            return Instance._emulator.WriteMemory(IoStatusBlockPtr, Buffer32);
        }

        /// <returns>A span over the shared scratch buffer, or an empty span if the read failed.</returns>
        public Span<byte> ReadMemorySpan(ulong Address, uint Size)
        {
            if (Size == 0)
                return Span<byte>.Empty;

            Span<byte> Buffer = Shared.GetSpan(Size);
            return Emulator._emulator.ReadMemory(Address, Buffer, Size) ? Buffer.Slice(0, (int)Size) : Span<byte>.Empty;
        }

        // Good until this worker enters the guest again. Empty when the range is not one run of host memory.
        internal unsafe ReadOnlySpan<byte> HostView(ulong Address, int Length)
        {
            IntPtr Host = Emulator.GetHostPointer(Address, (ulong)Length);
            return Host == IntPtr.Zero ? default : new ReadOnlySpan<byte>((void*)Host, Length);
        }

        /// <summary>
        /// Writes zero bytes from the reusable Windows syscall scratch buffer.
        /// </summary>
        public bool WriteZeroMemory(ulong Address, uint Size)
        {
            if (Size == 0)
                return true;

            Span<byte> Buffer = Shared.GetSpan(Size);
            Buffer.Clear();
            return Emulator._emulator.WriteMemory(Address, Buffer, Size);
        }

        public bool WritePadded(ulong Address, ulong Length, ReadOnlySpan<byte> Produced)
        {
            if (!Produced.IsEmpty && !Emulator.WriteMemory(Address, Produced))
                return false;

            ulong Done = (ulong)Produced.Length;
            while (Done < Length)
            {
                uint Chunk = (uint)Math.Min(Length - Done, (ulong)NtReadFile.IoChunkBytes);
                if (!WriteZeroMemory(Address + Done, Chunk))
                    return false;
                Done += Chunk;
            }

            return true;
        }

        public bool WriteByte(ulong Address, byte Value)
        {
            Span<byte> Buffer = stackalloc byte[1];
            Buffer[0] = Value;
            return Emulator._emulator.WriteMemory(Address, Buffer);
        }

        public bool WriteUInt32(ulong Address, uint Value)
        {
            Span<byte> Buffer = stackalloc byte[sizeof(uint)];
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, Value);
            return Emulator._emulator.WriteMemory(Address, Buffer);
        }

        public bool WriteUInt64(ulong Address, ulong Value)
        {
            Span<byte> Buffer = stackalloc byte[sizeof(ulong)];
            BinaryPrimitives.WriteUInt64LittleEndian(Buffer, Value);
            return Emulator._emulator.WriteMemory(Address, Buffer);
        }

        public bool TryReadUInt32(ulong Address, out uint Value)
        {
            Span<byte> Buffer = stackalloc byte[sizeof(uint)];
            bool Read = Emulator._emulator.ReadMemory(Address, Buffer);
            Value = Read ? BinaryPrimitives.ReadUInt32LittleEndian(Buffer) : 0;
            return Read;
        }

        public bool TryReadUInt64(ulong Address, out ulong Value)
        {
            Span<byte> Buffer = stackalloc byte[sizeof(ulong)];
            bool Read = Emulator._emulator.ReadMemory(Address, Buffer);
            Value = Read ? BinaryPrimitives.ReadUInt64LittleEndian(Buffer) : 0;
            return Read;
        }

        public bool TryReadPointer(ulong Address, out ulong Value)
        {
            if (PointerSize == 8)
                return TryReadUInt64(Address, out Value);

            bool Read = TryReadUInt32(Address, out uint Value32);
            Value = Value32;
            return Read;
        }

        public int PointerSize => Emulator._binary.Architecture == BinaryArchitecture.x64 ? 8 : 4;

        internal ulong ReadStackPointer()
        {
            return PointerSize == 8
                ? Emulator.ReadRegister(Registers.UC_X86_REG_RSP)
                : Emulator.ReadRegister32(Registers.UC_X86_REG_ESP);
        }

        private void WriteStackPointer(ulong Value)
        {
            if (PointerSize == 8)
                Emulator.WriteRegister(Registers.UC_X86_REG_RSP, Value);
            else
                Emulator.WriteRegister32(Registers.UC_X86_REG_ESP, (uint)Value);
        }

        // Only while the registers still hold the arguments of the syscall.
        internal void RestartSyscall()
        {
            ResumeAt(GetSyscallRip());
            Emulator.SuppressSyscallStatusWrite = true;
        }

        // The syscall hook skips the 2-byte syscall after the handler, and int 2E has already moved EIP past itself.
        private void ResumeAt(ulong Address)
        {
            Emulator.WriteRegister(Emulator.IPRegister, PointerSize == 8 ? Address - 2 : Address);
        }

        private const uint ObjectAttributes32Size = 0x18;

        public bool TryReadUnicodeString(ulong UnicodeStringPtr, out string Value, out NTSTATUS Status)
        {
            return PointerSize == 8
                ? TryReadUnicodeString64(UnicodeStringPtr, out Value, out Status)
                : TryReadUnicodeString32((uint)UnicodeStringPtr, out Value, out Status);
        }

        public bool TryReadObjectAttributesName(ulong ObjectAttributesPtr, out ulong RootDirectory, out string Name, out string FullName, out NTSTATUS Status)
            => TryReadObjectAttributesName(ObjectAttributesPtr, out RootDirectory, out _, out Name, out FullName, out Status);

        public bool TryReadObjectAttributesName(ulong ObjectAttributesPtr, out ulong RootDirectory, out uint Attributes, out string Name, out string FullName, out NTSTATUS Status)
        {
            if (PointerSize == 8)
            {
                bool Ok64 = TryReadObjectAttributesName64(ObjectAttributesPtr, out OBJECT_ATTRIBUTES64 Captured, out Name, out FullName, out Status);
                RootDirectory = Captured.RootDirectory;
                Attributes = Captured.Attributes;
                return Ok64;
            }

            bool Ok32 = TryReadObjectAttributesName32((uint)ObjectAttributesPtr, out uint Root32, out _, out Attributes, out Name, out FullName, out Status);
            RootDirectory = Root32;
            return Ok32;
        }

        // NT: a value name is captured as an object name is, but an odd length gets another status.
        internal bool TryReadValueName(ulong UnicodeStringPtr, out string Name, out NTSTATUS Status)
        {
            if (TryReadObjectName(UnicodeStringPtr, out Name, out Status))
                return true;

            if (Status == NTSTATUS.STATUS_OBJECT_NAME_INVALID)
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
            return false;
        }

        // ObpCaptureObjectName ignores MaximumLength, so a name with a zero maximum still opens.
        private bool TryReadObjectName(ulong UnicodeStringPtr, out string Name, out NTSTATUS Status)
        {
            Name = string.Empty;
            Status = NTSTATUS.STATUS_SUCCESS;

            int Size = PointerSize * 2;
            Span<byte> Raw = stackalloc byte[16];
            if (!Emulator.ReadMemory(UnicodeStringPtr, Raw.Slice(0, Size)))
            {
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return false;
            }

            ushort Length = BinaryPrimitives.ReadUInt16LittleEndian(Raw);
            ulong Buffer = PointerSize == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(8)) : BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(4));

            if (Length == 0)
                return true;

            if ((Buffer & 1) != 0)
            {
                Status = NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;
                return false;
            }

            if ((Length & 1) != 0 || Length == 0xFFFE)
            {
                Status = NTSTATUS.STATUS_OBJECT_NAME_INVALID;
                return false;
            }

            if (!TryReadUnicodeBuffer(Buffer, Length, out Name))
            {
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return false;
            }

            return true;
        }

        internal bool TryReadUnicodeBuffer(ulong Buffer, ushort Length, out string Value)
        {
            Value = string.Empty;
            if (Length == 0)
                return true;

            byte[] Rented = ArrayPool<byte>.Shared.Rent(Length);
            try
            {
                Span<byte> Data = Rented.AsSpan(0, Length);
                if (!Emulator._emulator.ReadMemory(Buffer, Data))
                    return false;

                ReadOnlySpan<char> Units = MemoryMarshal.Cast<byte, char>(Data.Slice(0, Length & ~1));
                int Terminator = Units.IndexOf('\0');
                Value = new string(Terminator >= 0 ? Units.Slice(0, Terminator) : Units);
                return true;
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Rented);
            }
        }

        private const uint OBJ_PROTECT_CLOSE = 0x1;
        internal const uint OBJ_INHERIT = 0x2;
        internal const uint OBJ_CASE_INSENSITIVE = 0x40;
        internal const uint OBJ_OPENIF = 0x80;
        private const uint OBJ_KERNEL_HANDLE = 0x200;
        private const uint ValidObjectAttributes = 0x00011FF2;

        internal static ObjectHandleFlags HandleFlagsOf(uint Attributes)
        {
            ObjectHandleFlags Flags = ObjectHandleFlags.None;
            if ((Attributes & OBJ_INHERIT) != 0)
                Flags |= ObjectHandleFlags.Inherit;
            if ((Attributes & OBJ_PROTECT_CLOSE) != 0)
                Flags |= ObjectHandleFlags.ProtectFromClose;
            return Flags;
        }

        // NT: only OBJ_INHERIT from object attributes or a user-mode HandleAttributes reaches the new handle.
        internal static ObjectHandleFlags NewHandleFlagsOf(uint Attributes) =>
            (Attributes & OBJ_INHERIT) != 0 ? ObjectHandleFlags.Inherit : ObjectHandleFlags.None;

        internal NTSTATUS ReadNewHandleFlags(ulong ObjectAttributesPtr, out ObjectHandleFlags Flags)
        {
            NTSTATUS Status = ReadObjectAttributes(ObjectAttributesPtr, out _, out _, out _, out uint Attributes);
            Flags = NewHandleFlagsOf(Attributes);
            return Status;
        }

        internal NTSTATUS PublishNewHandle(ulong HandlePtr, ulong Handle, NTSTATUS Success = NTSTATUS.STATUS_SUCCESS)
        {
            if (Emulator.IsAccessible(HandlePtr, (ulong)PointerSize, true) && WritePointer(HandlePtr, Handle))
                return Success;

            CloseHandle(Handle);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        public NTSTATUS ReadObjectAttributes(ulong ObjectAttributesPtr, out uint Length, out ulong RootDirectory, out ulong ObjectName, out uint Attributes)
            => ReadObjectAttributes(ObjectAttributesPtr, out Length, out RootDirectory, out ObjectName, out Attributes, out _);

        internal NTSTATUS ReadObjectAttributes(ulong ObjectAttributesPtr, out uint Length, out ulong RootDirectory, out ulong ObjectName, out uint Attributes,
            out ulong SecurityDescriptor)
        {
            Length = 0;
            RootDirectory = 0;
            ObjectName = 0;
            Attributes = 0;
            SecurityDescriptor = 0;

            if (ObjectAttributesPtr == 0)
                return NTSTATUS.STATUS_SUCCESS;

            bool Is64 = PointerSize == 8;
            if (Is64 && (ObjectAttributesPtr & 7) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            Span<byte> Raw = stackalloc byte[0x30];
            Raw = Raw.Slice(0, Is64 ? 0x30 : 0x18);
            if (!Emulator.IsAccessible(ObjectAttributesPtr, (ulong)Raw.Length, false) || !Emulator.ReadMemory(ObjectAttributesPtr, Raw))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Length = BinaryPrimitives.ReadUInt32LittleEndian(Raw);
            if (Is64)
            {
                RootDirectory = BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(0x08));
                ObjectName = BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(0x10));
                Attributes = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x18));
                SecurityDescriptor = BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(0x20));
            }
            else
            {
                RootDirectory = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x04));
                ObjectName = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x08));
                Attributes = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x0C));
                SecurityDescriptor = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x10));
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // For win32k's creates, which take a missing or empty name and resolve the name themselves. The structure passes
        // the checks of every create.
        internal NTSTATUS ReadOptionalObjectName(ulong ObjectAttributesPtr, out ulong RootDirectory, out uint Attributes, out string Name)
        {
            Name = string.Empty;
            if (ObjectAttributesPtr == 0)
            {
                RootDirectory = 0;
                Attributes = 0;
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            NTSTATUS Status = ReadObjectAttributes(ObjectAttributesPtr, out uint Length, out RootDirectory, out ulong ObjectName, out Attributes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = CheckCreateObjectAttributes(Length, Attributes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (ObjectName != 0 && !TryReadObjectName(ObjectName, out Name, out Status))
                return Status;

            return NTSTATUS.STATUS_SUCCESS;
        }

        // Same checks as ObpCaptureObjectCreateInformation.
        public NTSTATUS ReadCreateObjectName(ulong ObjectAttributesPtr, out string? FullName, out uint Attributes)
            => ReadCreateObjectName(ObjectAttributesPtr, out FullName, out Attributes, out _);

        internal NTSTATUS ReadCreateObjectName(ulong ObjectAttributesPtr, out string? FullName, out uint Attributes, out ulong SecurityDescriptor)
        {
            FullName = null;

            NTSTATUS Status = ReadObjectAttributes(ObjectAttributesPtr, out uint Length, out ulong RootDirectory, out ulong ObjectName, out Attributes,
                out SecurityDescriptor);
            if (Status != NTSTATUS.STATUS_SUCCESS || ObjectAttributesPtr == 0)
                return Status;

            return ReadCreateObjectName(Length, RootDirectory, ObjectName, Attributes, out FullName);
        }

        // A name takes the lock inside the handler.
        internal WinSyscallDomain ResolveCreateDomain(ulong HandlePtr) =>
            HandlePtr != 0 && IsAccessibleUserRange(HandlePtr, (ulong)PointerSize, Write: true)
                ? WinSyscallDomain.Self
                : WinSyscallDomain.KernelLock;

        // A named create holds KernelLock from the name read through its handle insert, so a last close cannot unname
        // the object it finds. The caller disposes NameScope.
        internal NTSTATUS BeginCreateObjectName(ulong ObjectAttributesPtr, out RankedLock.Scope NameScope, out string? FullName, out uint Attributes)
        {
            NameScope = default;
            FullName = null;

            NTSTATUS Status = ReadObjectAttributes(ObjectAttributesPtr, out uint Length, out ulong RootDirectory, out ulong ObjectName, out Attributes);
            if (Status != NTSTATUS.STATUS_SUCCESS || ObjectAttributesPtr == 0)
                return Status;

            if (ObjectName != 0)
                NameScope = EnterNamespaceScope();
            return ReadCreateObjectName(Length, RootDirectory, ObjectName, Attributes, out FullName);
        }

        private RankedLock.Scope EnterNamespaceScope()
        {
            if (!Emulator.KernelLockCovered)
                WindowsGuest.SyscallDomainStats.FellBack(WindowsGuest.SyscallDomainStats.Reason.Namespace);
            return Emulator.EnterKernelLockScope();
        }

        private NTSTATUS CheckCreateObjectAttributes(uint Length, uint Attributes)
        {
            if (Length != (uint)(PointerSize == 8 ? 0x30 : 0x18))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if ((Attributes & ~OBJ_KERNEL_HANDLE & ~ValidObjectAttributes) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS ReadCreateObjectName(uint Length, ulong RootDirectory, ulong ObjectName, uint Attributes, out string? FullName)
        {
            FullName = null;
            NTSTATUS Status = CheckCreateObjectAttributes(Length, Attributes);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (ObjectName == 0)
                return RootDirectory != 0 ? NTSTATUS.STATUS_OBJECT_NAME_INVALID : NTSTATUS.STATUS_SUCCESS;

            if (!TryReadObjectName(ObjectName, out string Name, out Status))
                return Status;

            if (Name.Length != 0)
                FullName = ResolveObjectNameWithRootDirectory(RootDirectory, Name) ?? Name;

            return NTSTATUS.STATUS_SUCCESS;
        }

        public ulong ReadPointer(ulong Address) => ReadPointer(Address, (uint)PointerSize);

        /// <summary>
        /// A WOW64 caller passes 64-bit values whatever the guest width is.
        /// </summary>
        public ulong ReadPointer(ulong Address, uint PointerWidth)
        {
            return PointerWidth == 8 ? Emulator._emulator.ReadMemoryULong(Address) : Emulator._emulator.ReadMemoryUInt(Address);
        }

        internal static ulong ReadPointerField(ReadOnlySpan<byte> Fields, int Index, uint PointerSize)
        {
            return PointerSize == 8
                ? BinaryPrimitives.ReadUInt64LittleEndian(Fields.Slice(Index * 8))
                : BinaryPrimitives.ReadUInt32LittleEndian(Fields.Slice(Index * 4));
        }

        internal static void WritePointerField(Span<byte> Fields, int Index, uint PointerSize, ulong Value)
        {
            if (PointerSize == 8)
                BinaryPrimitives.WriteUInt64LittleEndian(Fields.Slice(Index * 8), Value);
            else
                BinaryPrimitives.WriteUInt32LittleEndian(Fields.Slice(Index * 4), (uint)Value);
        }

        public bool WritePointer(ulong Address, ulong Value)
        {
            return PointerSize == 8 ? WriteUInt64(Address, Value) : WriteUInt32(Address, (uint)Value);
        }

        public bool TryReadUnicodeString32(uint UnicodeStringPtr, out string Value, out NTSTATUS Status)
        {
            Value = string.Empty;
            Status = NTSTATUS.STATUS_SUCCESS;

            if (UnicodeStringPtr == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!StructSerializer.ParseStruct(Emulator, UnicodeStringPtr, out UNICODE_STRING UnicodeString))
            {
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return false;
            }

            return TryReadUnicodeString32(UnicodeString, out Value, out Status);
        }

        public bool TryReadUnicodeString32(UNICODE_STRING UnicodeString, out string Value, out NTSTATUS Status)
        {
            Value = string.Empty;
            Status = NTSTATUS.STATUS_SUCCESS;

            if (UnicodeString.Length > UnicodeString.MaximumLength)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (UnicodeString.Length == 0)
                return true;

            if ((UnicodeString.Length & 1) != 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (UnicodeString.Buffer == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!TryReadUnicodeBuffer(UnicodeString.Buffer, UnicodeString.Length, out Value))
            {
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return false;
            }

            return true;
        }

        public bool TryReadUnicodeString64(ulong UnicodeStringPtr, out string Value, out NTSTATUS Status)
        {
            Value = string.Empty;
            Status = NTSTATUS.STATUS_SUCCESS;

            if (UnicodeStringPtr == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!StructSerializer.ParseStruct(Emulator, UnicodeStringPtr, out UNICODE_STRING64 UnicodeString))
            {
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return false;
            }

            return TryReadUnicodeString64(UnicodeString, out Value, out Status);
        }

        public bool TryReadUnicodeString64(UNICODE_STRING64 UnicodeString, out string Value, out NTSTATUS Status)
        {
            Value = string.Empty;
            Status = NTSTATUS.STATUS_SUCCESS;

            if (UnicodeString.Length > UnicodeString.MaximumLength)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (UnicodeString.Length == 0)
                return true;

            if ((UnicodeString.Length & 1) != 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (UnicodeString.Buffer == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!TryReadUnicodeBuffer(UnicodeString.Buffer, UnicodeString.Length, out Value))
            {
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return false;
            }

            return true;
        }

        private ulong NextImageSectionId = 1;
        private readonly Dictionary<string, ulong> ImageSectionIdsByPath = new(StringComparer.OrdinalIgnoreCase);

        public ulong GetOrCreateImageSectionId(string Path)
        {
            string CanonicalPath = CanonicalizeImagePath(Path);
            if (string.IsNullOrEmpty(CanonicalPath))
                return 0;

            if (!ImageSectionIdsByPath.TryGetValue(CanonicalPath, out ulong Id))
            {
                Id = NextImageSectionId++;
                ImageSectionIdsByPath[CanonicalPath] = Id;
            }

            return Id;
        }

        public void AttachImageSectionIdentity(WinSection Section, string Path)
        {
            if (Section == null)
                return;

            string CanonicalPath = CanonicalizeImagePath(Path);
            if (string.IsNullOrEmpty(CanonicalPath))
                return;

            Section.ImageSectionId = GetOrCreateImageSectionId(CanonicalPath);
            Section.MappedImageCanonicalPath = CanonicalPath;
        }

        public void AttachImageSectionIdentity(WinModule Module, string Path)
        {
            if (Module == null)
                return;

            string CanonicalPath = CanonicalizeImagePath(Path);
            if (string.IsNullOrEmpty(CanonicalPath))
                return;

            Module.ImageSectionId = GetOrCreateImageSectionId(CanonicalPath);
            Module.CanonicalImagePath = CanonicalPath;
        }

        public bool TryReadObjectAttributesName64(ulong ObjectAttributesPtr, out OBJECT_ATTRIBUTES64 Attributes, out string Name, out string FullName, out NTSTATUS Status)
        {
            Attributes = default;
            Name = string.Empty;
            FullName = string.Empty;
            Status = NTSTATUS.STATUS_SUCCESS;

            if (ObjectAttributesPtr == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!StructSerializer.ParseStruct(Emulator, ObjectAttributesPtr, out Attributes))
            {
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return false;
            }

            if (Attributes.ObjectName == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!TryReadObjectName(Attributes.ObjectName, out Name, out Status))
                return false;

            FullName = ResolveObjectNameWithRootDirectory(Attributes.RootDirectory, Name);
            if (string.IsNullOrEmpty(FullName))
                FullName = Name;

            return true;
        }

        public bool TryReadObjectAttributesName32(uint ObjectAttributesPtr, out uint RootDirectory, out uint ObjectName, out uint Attributes, out string Name, out string FullName, out NTSTATUS Status)
        {
            RootDirectory = 0;
            ObjectName = 0;
            Attributes = 0;
            Name = string.Empty;
            FullName = string.Empty;
            Status = NTSTATUS.STATUS_SUCCESS;

            if (ObjectAttributesPtr == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            Span<byte> Raw = stackalloc byte[(int)ObjectAttributes32Size];
            if (!Emulator.ReadMemory(ObjectAttributesPtr, Raw))
            {
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return false;
            }

            RootDirectory = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x04));
            ObjectName = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x08));
            Attributes = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x0C));

            if (ObjectName == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!TryReadObjectName(ObjectName, out Name, out Status))
                return false;

            FullName = ResolveObjectNameWithRootDirectory(RootDirectory, Name);
            if (string.IsNullOrEmpty(FullName))
                FullName = Name;

            return true;
        }

        public string ResolveObjectNameWithRootDirectory(ulong RootDirectory, string Name)
        {
            string FullName;
            if (!string.IsNullOrEmpty(Name) && Name.StartsWith("\\", StringComparison.Ordinal))
                FullName = Name;
            else
            {
                string RootPath = GetKnownObjectDirectoryPath(RootDirectory);
                if (string.IsNullOrEmpty(RootPath))
                    return null;

                FullName = string.IsNullOrEmpty(Name) ? RootPath : RootPath.TrimEnd('\\') + "\\" + Name.TrimStart('\\');
            }

            // The object namespace is KernelLock state. A name outside its roots, such as a file path, never walks it.
            if (!TryStripNamedObjectRoot(FullName, out _, out _))
                return FullName;

            using RankedLock.Scope KernelScope = EnterNamespaceScope();
            return TryGetNamedObjectDirectory(FullName, out WinObjectDirectory Parent, out string LeafName, out _)
                ? Parent.Path + "\\" + LeafName
                : FullName;
        }

        public string GetKnownObjectDirectoryPath(ulong RootDirectory)
        {
            if (RootDirectory == HandleManager.KNOWN_DLLS_DIRECTORY)
                return "\\KnownDlls";

            if (RootDirectory == HandleManager.KNOWN_DLLS32_DIRECTORY)
                return "\\KnownDlls32";

            if (RootDirectory == HandleManager.RPC_CONTROL_DIRECTORY)
                return "\\RPC Control";

            return HandleManager.GetObjectByHandle<WinPrivateNamespace>(RootDirectory)?.Path ??
                HandleManager.GetObjectByHandle<WinObjectDirectory>(RootDirectory)?.Path;
        }

        public bool TryGetKnownObjectDirectoryHandle(string ObjectName, out ulong Handle)
        {
            Handle = 0;

            if (string.IsNullOrEmpty(ObjectName))
                return false;

            string Normalized = ObjectName.TrimEnd('\0');

            if (Normalized.Equals("\\KnownDlls", StringComparison.OrdinalIgnoreCase))
            {
                Handle = HandleManager.KNOWN_DLLS_DIRECTORY;
                return true;
            }

            if (Normalized.Equals("\\KnownDlls32", StringComparison.OrdinalIgnoreCase))
            {
                Handle = HandleManager.KNOWN_DLLS32_DIRECTORY;
                return true;
            }

            if (Normalized.Equals("\\RPC Control", StringComparison.OrdinalIgnoreCase))
            {
                Handle = HandleManager.RPC_CONTROL_DIRECTORY;
                return true;
            }

            return false;
        }

        internal enum ObjectDirectoryLookup
        {
            Outside,
            Found,
            Failed
        }

        private const int MaxObjectDirectoryReparse = 32;

        // OpenLink returns a last-component link instead of following it. Outside leaves the resolved path in
        // FullName. Found, and Failed on the last component, set Parent and LeafName.
        internal ObjectDirectoryLookup LookupObjectDirectoryName(ref string FullName, bool OpenLink, bool Open, out IHandleObject Object, out WinObjectDirectory Parent, out string LeafName, out NTSTATUS Status)
        {
            Object = null;
            Parent = null;
            LeafName = null;
            Status = NTSTATUS.STATUS_SUCCESS;

            string Path = FullName;
            for (int Reparse = 0; Reparse <= MaxObjectDirectoryReparse; Reparse++)
            {
                WinObjectDirectory Directory;
                string Remaining;
                if (TryStripObjectRoot(Path, "\\??", out Remaining))
                    Directory = DosDevices;
                else if (TryStripObjectRoot(Path, GlobalDosDevicesPath, out Remaining))
                    Directory = GlobalDosDevices;
                else if (TryStripObjectRoot(Path, DosDevices.Path, out Remaining))
                    Directory = DosDevices;
                else if (TryStripNamedObjectRoot(Path, out WinObjectDirectory NamedObjectRoot, out Remaining))
                    Directory = NamedObjectRoot;
                else if (TryStripObjectRoot(Path, DosDevicesRootLink.FullName, out Remaining))
                {
                    if (Remaining.Length == 0 && OpenLink)
                    {
                        Object = DosDevicesRootLink;
                        return ObjectDirectoryLookup.Found;
                    }

                    Path = DosDevicesRootLink.Target + Remaining;
                    continue;
                }
                else if (Reparse == 0)
                    return ObjectDirectoryLookup.Outside;
                else if (Path.Length == 0)
                {
                    Status = NTSTATUS.STATUS_OBJECT_NAME_INVALID;
                    return ObjectDirectoryLookup.Failed;
                }
                else if (Path[0] != '\\')
                {
                    Status = NTSTATUS.STATUS_OBJECT_PATH_SYNTAX_BAD;
                    return ObjectDirectoryLookup.Failed;
                }
                else if (Path.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase))
                {
                    Status = NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
                    return ObjectDirectoryLookup.Failed;
                }
                else
                {
                    FullName = Path;
                    return ObjectDirectoryLookup.Outside;
                }

                while (true)
                {
                    if (Remaining.Length == 0)
                    {
                        Object = Directory;
                        return ObjectDirectoryLookup.Found;
                    }

                    int Start = 0;
                    while (Start < Remaining.Length && Remaining[Start] == '\\')
                        Start++;

                    if (Start == Remaining.Length)
                    {
                        Status = NTSTATUS.STATUS_OBJECT_NAME_INVALID;
                        return ObjectDirectoryLookup.Failed;
                    }

                    int End = Remaining.IndexOf('\\', Start);
                    if (End < 0)
                        End = Remaining.Length;

                    string Component = Remaining.Substring(Start, End - Start);
                    Remaining = Remaining.Substring(End);

                    WinObjectDirectory Holder = Directory;
                    IHandleObject Entry = Directory.Find(Component);
                    if (Entry == null && Open && Directory.Shadow != null)
                    {
                        Holder = Directory.Shadow;
                        Entry = Holder.Find(Component);
                    }

                    if (Entry == null)
                    {
                        Parent = Directory;
                        LeafName = Component;
                        Status = Remaining.Length == 0 ? NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND : NTSTATUS.STATUS_OBJECT_PATH_NOT_FOUND;
                        return ObjectDirectoryLookup.Failed;
                    }

                    if (Entry is WinSymbolicLink Link && (Remaining.Length != 0 || !OpenLink))
                    {
                        Path = Link.Target + Remaining;
                        break;
                    }

                    if (Remaining.Length == 0)
                    {
                        Object = Entry;
                        Parent = Holder;
                        LeafName = Component;
                        return ObjectDirectoryLookup.Found;
                    }

                    if (Entry is not WinObjectDirectory Subdirectory)
                    {
                        Status = NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
                        return ObjectDirectoryLookup.Failed;
                    }

                    Directory = Subdirectory;
                }
            }

            Status = NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
            return ObjectDirectoryLookup.Failed;
        }

        private bool TryStripNamedObjectRoot(string Path, out WinObjectDirectory Root, out string Remaining)
        {
            foreach (WinObjectDirectory Candidate in NamedObjectRoots)
            {
                if (TryStripObjectRoot(Path, Candidate.Path, out Remaining))
                {
                    Root = Candidate;
                    return true;
                }
            }

            Root = null;
            Remaining = null;
            return false;
        }

        private bool TryGetNamedObjectDirectory(string? FullName, out WinObjectDirectory Parent, out string LeafName, out IHandleObject? Existing)
        {
            Parent = null;
            LeafName = null;
            Existing = null;

            if (FullName == null || !TryStripNamedObjectRoot(FullName, out _, out _))
                return false;

            ObjectDirectoryLookup Lookup = LookupObjectDirectoryName(ref FullName, true, false, out Existing, out Parent, out LeafName, out NTSTATUS Status);
            return Parent != null && (Lookup == ObjectDirectoryLookup.Found || Status == NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND);
        }

        internal bool KnowsDirectoryOf(string FullName) => TryGetNamedObjectDirectory(FullName, out _, out _, out _);

        private static void AddNamedObjectLinks(WinObjectDirectory Directory, string AppContainerNamedObjects, string SessionLinks)
        {
            Directory.AddLink("Local", Directory.Path);
            Directory.AddLink("Session", SessionLinks);
            Directory.AddLink("Global", GlobalNamedObjectsPath);
            Directory.AddLink("AppContainerNamedObjects", AppContainerNamedObjects);
        }

        // NT: kernelbase BasepCreateAppContainerObjectDirectories.
        internal void CreateAppContainerNamedObjects(string AppContainerSid)
        {
            WinObjectDirectory Own = AppContainerNamedObjects.AddDirectory(AppContainerSid, AccessMask.DirectoryAllAccess, AccessMask.DirectoryAllAccess, AccessMask.SymbolicLinkAllAccess, SessionNamedObjects);
            Own.AddDirectory("RPC Control", AccessMask.DirectoryAllAccess, AccessMask.DirectoryAllAccess, AccessMask.None, ShadowPath: "\\RPC Control");
            Own.AddDirectory("Global", AccessMask.DirectoryAllAccess, AccessMask.DirectoryAllAccess, AccessMask.None, GlobalNamedObjects);
            Own.AddLink("Local", Own.Path);
            Own.AddLink("Session", Own.Path);
            AppContainerDirectory = Own;
        }

        internal AccessMask GetGrantableAccess(WinObjectDirectory Directory)
        {
            return IsAppContainerProcess() ? Directory.AppContainerAccess : Directory.UserAccess;
        }

        private bool IsAppContainerProcess() => OwnProcess?.PrimaryToken?.IsAppContainer == true;

        // NT: npfs NpTranslateContainerLocalAlias.
        internal string TranslatePipeAlias(string GuestPath)
        {
            const string LocalAlias = "LOCAL\\";
            int Start = GuestNamedPipe.DeviceName.Length + 1;
            if (AppContainerDirectory == null || !GuestNamedPipe.IsPipePath(GuestPath) || GuestPath.Length <= Start + LocalAlias.Length ||
                string.Compare(GuestPath, Start, LocalAlias, 0, LocalAlias.Length, StringComparison.OrdinalIgnoreCase) != 0)
                return GuestPath;

            return GuestNamedPipe.DeviceName + AppContainerDirectory.Path + "\\" + GuestPath.Substring(Start + LocalAlias.Length);
        }

        // NT: DACLs of the AppContainer npfs prefixes.
        internal bool TryGetPipeDirectoryAccess(string DevicePath, out AccessMask Grantable)
        {
            const AccessMask PipeDirectoryAccess = AccessMask.StandardRightsRequired | AccessMask.Synchronize | AccessMask.FileWriteData | AccessMask.FileAppendData;
            Grantable = AccessMask.None;

            if (!GuestNamedPipe.IsPipePath(DevicePath))
                return false;

            string Name = DevicePath.Substring(GuestNamedPipe.DeviceName.Length);
            if (string.Equals(Name, AppContainerNamedObjects.Path, StringComparison.OrdinalIgnoreCase))
            {
                Grantable = IsAppContainerProcess() ? AccessMask.None : PipeDirectoryAccess;
                return true;
            }

            if (AppContainerDirectory != null && string.Equals(Name, AppContainerDirectory.Path, StringComparison.OrdinalIgnoreCase))
            {
                Grantable = PipeDirectoryAccess;
                return true;
            }

            return false;
        }

        internal bool IsObjectHandle(ulong Handle)
        {
            return HandleManager.HandleExists(Handle) || HandleManager.IsCurrentProcessPseudoHandle(Handle) ||
                HandleManager.IsCurrentThreadPseudoHandle(Handle) || GetKnownObjectDirectoryPath(Handle) != null;
        }

        private static bool TryStripObjectRoot(string Path, string Root, out string Remaining)
        {
            Remaining = null;
            if (!Path.StartsWith(Root, StringComparison.OrdinalIgnoreCase) || (Path.Length > Root.Length && Path[Root.Length] != '\\'))
                return false;

            Remaining = Path.Substring(Root.Length);
            return true;
        }

        internal enum ObjectAccessKind
        {
            Directory,
            SymbolicLink,
            File,
            Key
        }

        internal static readonly GENERIC_MAPPING DirectoryGenericMapping = new GENERIC_MAPPING
        {
            GenericRead = (uint)(AccessMask.ReadControl | AccessMask.DirectoryQuery | AccessMask.DirectoryTraverse),
            GenericWrite = (uint)(AccessMask.ReadControl | AccessMask.DirectoryCreateObject | AccessMask.DirectoryCreateSubdirectory),
            GenericExecute = (uint)(AccessMask.ReadControl | AccessMask.DirectoryQuery | AccessMask.DirectoryTraverse),
            GenericAll = (uint)AccessMask.DirectoryAllAccess
        };

        internal static readonly GENERIC_MAPPING SymbolicLinkGenericMapping = new GENERIC_MAPPING
        {
            GenericRead = (uint)(AccessMask.ReadControl | AccessMask.SymbolicLinkQuery),
            GenericWrite = (uint)AccessMask.ReadControl,
            GenericExecute = (uint)(AccessMask.ReadControl | AccessMask.SymbolicLinkQuery),
            GenericAll = (uint)AccessMask.SymbolicLinkAllAccess
        };

        internal static readonly GENERIC_MAPPING KeyGenericMapping = new GENERIC_MAPPING
        {
            GenericRead = (uint)AccessMask.KeyRead, GenericWrite = (uint)AccessMask.KeyWrite, GenericExecute = (uint)AccessMask.KeyExecute,
            GenericAll = (uint)AccessMask.KeyAllAccess
        };

        internal static bool TryGrantObjectAccess(AccessMask DesiredAccess, ObjectAccessKind Kind, AccessMask Grantable, out AccessMask Granted)
        {
            uint Requested = (uint)DesiredAccess & ~(uint)AccessMask.MaximumAllowed;
            uint Mapped = Kind switch
            {
                ObjectAccessKind.Directory => NtAccessCheck.ApplyGenericMapping(Requested, DirectoryGenericMapping),
                ObjectAccessKind.SymbolicLink => NtAccessCheck.ApplyGenericMapping(Requested, SymbolicLinkGenericMapping),
                ObjectAccessKind.Key => NtAccessCheck.ApplyGenericMapping(Requested, KeyGenericMapping),
                _ => NtAccessCheck.ApplyGenericMapping(Requested, NtCreateFile.FileGenericMapping)
            };

            if ((DesiredAccess & AccessMask.MaximumAllowed) != 0)
            {
                Mapped |= (uint)Grantable;
                if (Mapped == 0)
                {
                    Granted = AccessMask.None;
                    return false;
                }
            }

            Granted = (AccessMask)Mapped;
            return (Mapped & ~(uint)Grantable) == 0;
        }

        internal uint AddDosDeviceDrives(uint DriveMap, Span<byte> DriveTypes)
        {
            for (int Index = 0; Index < DosDevices.Count; Index++)
            {
                string Name = DosDevices.GetEntry(Index, out IHandleObject Entry);
                if (Entry is not WinSymbolicLink Link || !TryGetDriveLetter(Name, out int Letter))
                    continue;

                DriveMap |= 1u << Letter;
                DriveTypes[Letter] = GetDosDriveType(Link.Target);
            }

            return DriveMap;
        }

        internal static bool TryGetDriveLetter(string Name, out int Letter)
        {
            Letter = Name.Length == 2 && Name[1] == ':' ? char.ToUpperInvariant(Name[0]) - 'A' : -1;
            return (uint)Letter < 26;
        }

        // NT: ObpCreateSymbolicLinkName. DOSDEVICE_DRIVE_CALCULATE for a DOS path target.
        private static byte GetDosDriveType(string Target)
        {
            const byte DriveUnknown = 0;
            const byte DriveCalculate = 1;
            const byte DriveFixed = 3;
            const byte DriveRemote = 4;

            if (WindowsStorageDeviceSupport.TryGetVolumeLetter(Target, out _, out _) || IsDevicePath(Target, WindowsStorageDeviceSupport.PhysicalDiskDeviceName))
                return DriveFixed;

            if (IsDevicePath(Target, "\\Device\\Mup"))
                return DriveRemote;

            return Target.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase) ? DriveUnknown : DriveCalculate;
        }

        private static bool IsDevicePath(string Path, string Device)
        {
            return TryStripObjectRoot(Path, Device, out _);
        }

        /// <summary>
        /// Resolves a registry OBJECT_ATTRIBUTES value to a full NT registry path.
        /// </summary>
        public bool TryResolveRegistryObjectPath(ulong ObjectAttributesPtr, NTSTATUS MemoryFailureStatus, NTSTATUS InvalidNameStatus, NTSTATUS InvalidRootStatus,
            out string KeyPath, out WinRegKey ParentKey, out NTSTATUS Status, out uint ObjectAttributes)
        {
            KeyPath = string.Empty;
            ParentKey = null;
            Status = NTSTATUS.STATUS_SUCCESS;
            ObjectAttributes = 0;

            if (ObjectAttributesPtr == 0)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            bool Is64 = PointerSize == 8;
            ulong RootDirectory;
            ulong ObjectNamePtr;
            if (Is64)
            {
                if (!StructSerializer.ParseStruct(Emulator, ObjectAttributesPtr, out OBJECT_ATTRIBUTES64 Attributes))
                {
                    Status = MemoryFailureStatus;
                    return false;
                }

                RootDirectory = Attributes.RootDirectory;
                ObjectNamePtr = Attributes.ObjectName;
                ObjectAttributes = Attributes.Attributes;
            }
            else
            {
                Span<byte> Raw = stackalloc byte[(int)ObjectAttributes32Size];
                if (!Emulator.ReadMemory(ObjectAttributesPtr, Raw))
                {
                    Status = MemoryFailureStatus;
                    return false;
                }

                RootDirectory = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x04));
                ObjectNamePtr = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x08));
                ObjectAttributes = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x0C));
            }

            if (!TryReadObjectName(ObjectNamePtr, out KeyPath, out Status))
            {
                if (Status == NTSTATUS.STATUS_ACCESS_VIOLATION)
                    Status = MemoryFailureStatus;
                else if (Status == NTSTATUS.STATUS_OBJECT_NAME_INVALID)
                    Status = InvalidNameStatus;
                return false;
            }

            bool ThroughAppHive = false;
            if (RootDirectory != 0)
            {
                ParentKey = HandleManager.GetObjectByHandle<WinRegKey>(RootDirectory);
                if (ParentKey == null || string.IsNullOrEmpty(ParentKey.FullPath))
                {
                    Status = InvalidRootStatus;
                    return false;
                }

                if (IsRegistryKeyDeleted(ParentKey))
                {
                    Status = NTSTATUS.STATUS_KEY_DELETED;
                    return false;
                }

                if (string.IsNullOrEmpty(KeyPath))
                {
                    KeyPath = ParentKey.FullPath;
                    return true;
                }

                if (KeyPath[0] == '\\')
                {
                    Status = NTSTATUS.STATUS_OBJECT_PATH_SYNTAX_BAD;
                    return false;
                }

                string ParentPath = ParentKey.FullPath.TrimEnd('\\', '\0');
                KeyPath = ParentPath + "\\" + KeyPath;
                ThroughAppHive = RegistryManager.IsAppHivePath(ParentPath);
            }
            else if (string.IsNullOrEmpty(KeyPath))
            {
                Status = InvalidNameStatus;
                return false;
            }

            // NT: an application hive is reached only through a handle into it, never by name.
            if (!ThroughAppHive && RegistryManager.IsAppHivePath(KeyPath))
            {
                Status = NTSTATUS.STATUS_ACCESS_DENIED;
                return false;
            }

            return true;
        }

        internal static string ToDosDevicePath(string Path)
        {
            return WindowsStorageDeviceSupport.TryGetVolumeLetter(Path, out char Letter, out int Length) && Length < Path.Length
                ? Letter + ":" + Path.Substring(Length)
                : Path;
        }

        internal static string ToNtDevicePath(string Path)
        {
            if (string.IsNullOrWhiteSpace(Path))
                return string.Empty;

            Path = Path.Trim().TrimEnd('\0').Replace('/', '\\');

            if (Path.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase))
                return Path;

            while (Path.StartsWith("\\??\\", StringComparison.OrdinalIgnoreCase))
                Path = Path.Substring(4);

            if (Path.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase) ||
                Path.StartsWith("\\\\.\\", StringComparison.OrdinalIgnoreCase))
                Path = Path.Substring(4);

            if (Path.Length >= 3 && char.IsLetter(Path[0]) && Path[1] == ':' && Path[2] == '\\')
                return WindowsStorageDeviceSupport.VolumeNameOf(Path[0]) + GeneralHelper.IO.FromSysnative(Path).Substring(2);

            if (Path.StartsWith("\\\\", StringComparison.OrdinalIgnoreCase))
                return "\\Device\\Mup" + Path.Substring(1);

            return Path;
        }

        /// <summary>
        /// Writes the process list in the SYSTEM_PROCESS_INFORMATION layout of the guest architecture.
        /// </summary>
        /// <param name="Buffer">Guest buffer the list goes to.</param>
        /// <param name="BufferLength">Bytes the caller offered.</param>
        /// <param name="RequiredLength">Bytes the whole list takes.</param>
        /// <returns>False when the buffer is too small, and nothing was written.</returns>
        public bool TryWriteProcessInformationList(ulong Buffer, uint BufferLength, out uint RequiredLength)
        {
            bool Is64 = PointerSize == 8;
            uint HeaderSize = Is64 ? 0x100u : 0xB8u;
            uint ThreadSize = Is64 ? 0x50u : 0x40u;

            CollectListedProcesses();

            ulong Total = 0;
            for (int i = 0; i < ListedProcesses.Count; i++)
                Total += GetProcessEntrySize(ListedProcesses[i].Process, ListedProcesses[i].Name, HeaderSize, ThreadSize);

            RequiredLength = Total > uint.MaxValue ? uint.MaxValue : (uint)Total;
            if (BufferLength < RequiredLength)
                return false;

            ulong Current = Buffer;
            for (int i = 0; i < ListedProcesses.Count; i++)
            {
                ListedProcess Entry = ListedProcesses[i];
                uint EntrySize = GetProcessEntrySize(Entry.Process, Entry.Name, HeaderSize, ThreadSize);

                Span<byte> Data = Shared.GetSpan(EntrySize);
                Data.Clear();

                WriteProcessEntry(Data, Current, in Entry, i == ListedProcesses.Count - 1 ? 0u : EntrySize, HeaderSize, ThreadSize, Is64);

                if (!Emulator._emulator.WriteMemory(Current, Data))
                    return false;

                Current += EntrySize;
            }

            return true;
        }

        private void CollectListedProcesses()
        {
            ReapAdoptedSessionProcesses();

            ListedProcesses.Clear();
            ListedProcessIds.Clear();

            for (int i = 0; i < WinProcesses.Count; i++)
            {
                WinProcess Process = WinProcesses[i];
                if (!IsOwnProcess(Process) && !IsProcessAlive(Process))
                    continue;

                if (Process.MainThreadId == 0 && Process.PID != 0)
                    Process.MainThreadId = GenerateRandomPID();

                UpdateProcessTimes(Process);
                ListedProcesses.Add(new ListedProcess(Process, Process.PID, Process.PPID, Process.MainThreadId, Process.CreationTime,
                    Process.Status != ProtectionStatus.Unaccessible ? Process.Name : null));
                ListedProcessIds.Add(Process.PID);
            }

            // The other guest processes of the session run in their own emulator instances, and a guest that
            // enumerates processes has to see them the same way it sees its own.
            foreach ((_, MemberProcess Member) in GetSessionMembers())
            {
                if (ListedProcessIds.Add(Member.ProcessId))
                    ListedProcesses.Add(new ListedProcess(null, Member.ProcessId, Member.ParentProcessId, Member.MainThreadId, Member.CreationTime, Member.ImageName));
            }
        }

        public bool TryWriteBasicProcessInformationList(ulong Buffer, uint BufferLength, out uint RequiredLength)
        {
            bool Is64 = PointerSize == 8;
            uint HeaderSize = Is64 ? 0x30u : 0x20u;

            CollectListedProcesses();

            ulong Total = 0;
            for (int i = 0; i < ListedProcesses.Count; i++)
                Total += HeaderSize + GetBasicProcessNameSlot(ListedProcesses[i].Name);

            RequiredLength = Total > uint.MaxValue ? uint.MaxValue : (uint)Total;
            if (BufferLength < RequiredLength)
                return false;

            ulong Current = Buffer;
            for (int i = 0; i < ListedProcesses.Count; i++)
            {
                ListedProcess Entry = ListedProcesses[i];
                uint NameSlot = GetBasicProcessNameSlot(Entry.Name);
                uint EntrySize = HeaderSize + NameSlot;

                Span<byte> Data = Shared.GetSpan(EntrySize);
                Data.Clear();

                BinaryPrimitives.WriteUInt32LittleEndian(Data, i == ListedProcesses.Count - 1 ? 0u : EntrySize);
                if (Is64)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(0x08), Entry.Pid);
                    BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(0x10), Entry.ParentPid);
                }
                else
                {
                    BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x04), Entry.Pid);
                    BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x08), Entry.ParentPid);
                }

                if (NameSlot != 0)
                {
                    int NameString = Is64 ? 0x20 : 0x18;
                    BinaryPrimitives.WriteUInt16LittleEndian(Data.Slice(NameString), (ushort)(Entry.Name.Length * 2));
                    BinaryPrimitives.WriteUInt16LittleEndian(Data.Slice(NameString + 2), (ushort)NameSlot);
                    if (Is64)
                        BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(NameString + 8), Current + HeaderSize);
                    else
                        BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(NameString + 4), (uint)(Current + HeaderSize));

                    Encoding.Unicode.GetBytes(Entry.Name.AsSpan(), Data.Slice((int)HeaderSize));
                }

                if (!Emulator._emulator.WriteMemory(Current, Data))
                    return false;

                Current += EntrySize;
            }

            return true;
        }

        private static uint GetBasicProcessNameSlot(string Name)
        {
            return string.IsNullOrEmpty(Name) ? 0u : ((uint)Name.Length * 2 + 2 + 7) & ~7u;
        }

        private uint GetProcessEntrySize(WinProcess Process, string Name, uint HeaderSize, uint ThreadSize)
        {
            uint Threads = IsOwnProcess(Process) ? CountLiveThreads() : 1u;
            uint NameBytes = string.IsNullOrEmpty(Name) ? 0u : (uint)Name.Length * 2 + 2;
            return HeaderSize + Threads * ThreadSize + ((NameBytes + 7) & ~7u);
        }

        private uint CountLiveThreads()
        {
            uint Count = 0;
            foreach (EmulatedThread Thread in Emulator.Threads.Values)
            {
                if (Thread != null && Thread.State != EmulatedThreadState.Terminated)
                    Count++;
            }

            return Math.Max(Count, 1u);
        }

        private void WriteProcessEntry(Span<byte> Data, ulong Address, in ListedProcess Entry, uint NextEntryOffset, uint HeaderSize, uint ThreadSize, bool Is64)
        {
            WinProcess? Process = Entry.Process;
            uint Pid = Entry.Pid;
            string? Name = Entry.Name;
            bool Own = IsOwnProcess(Process);
            uint PointerBytes = Is64 ? 8u : 4u;

            void WritePointerField(Span<byte> Target, int Offset, ulong Value)
            {
                if (Is64)
                    BinaryPrimitives.WriteUInt64LittleEndian(Target.Slice(Offset, 8), Value);
                else
                    BinaryPrimitives.WriteUInt32LittleEndian(Target.Slice(Offset, 4), (uint)Value);
            }

            uint ThreadCount = Own ? CountLiveThreads() : 1u;
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x00, 4), NextEntryOffset);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x04, 4), ThreadCount);
            BinaryPrimitives.WriteInt64LittleEndian(Data.Slice(0x20, 8), Entry.CreationTime);
            BinaryPrimitives.WriteInt64LittleEndian(Data.Slice(0x28, 8), Process?.UserTime ?? 0);
            BinaryPrimitives.WriteInt64LittleEndian(Data.Slice(0x30, 8), Process?.KernelTime ?? 0);

            uint NameOffset = HeaderSize + ThreadCount * ThreadSize;
            if (!string.IsNullOrEmpty(Name))
            {
                int NameBytes = Name.Length * 2;
                BinaryPrimitives.WriteUInt16LittleEndian(Data.Slice(0x38, 2), (ushort)NameBytes);
                BinaryPrimitives.WriteUInt16LittleEndian(Data.Slice(0x3A, 2), (ushort)(NameBytes + 2));
                WritePointerField(Data, 0x38 + (int)PointerBytes, Address + NameOffset);
                Encoding.Unicode.GetBytes(Name.AsSpan(), Data.Slice((int)NameOffset, NameBytes));
            }

            int Cursor = Is64 ? 0x48 : 0x40;
            uint BasePriority = Own ? CurrentPriority : PriorityClassBase(Process?.PriorityClass ?? 2);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(Cursor, 4), BasePriority);
            WritePointerField(Data, Is64 ? 0x50 : 0x44, Pid);
            WritePointerField(Data, Is64 ? 0x58 : 0x48, Entry.ParentPid);

            User Owner = Process?.RunningUser ?? CurrentUser;
            bool ServiceSession = Owner == User.System || Owner == User.LocalService;
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(Is64 ? 0x60 : 0x4C, 4), Own ? (uint)HandleManager.Count : 0u);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(Is64 ? 0x64 : 0x50, 4), ServiceSession || Pid <= 4 ? 0u : 1u);

            if (Own)
            {
                Emulator.SumGuestMemoryUsage(out ulong VirtualSize, out ulong CommittedSize);
                int Counters = Is64 ? 0x70 : 0x58;
                WritePointerField(Data, Counters, VirtualSize);
                WritePointerField(Data, Counters + (int)PointerBytes, VirtualSize);
                WritePointerField(Data, Counters + (int)PointerBytes * 3, CommittedSize);
                WritePointerField(Data, Counters + (int)PointerBytes * 4, CommittedSize);
                WritePointerField(Data, Counters + (int)PointerBytes * 9, CommittedSize);
                WritePointerField(Data, Counters + (int)PointerBytes * 10, CommittedSize);
                WritePointerField(Data, Counters + (int)PointerBytes * 11, CommittedSize);
            }

            int ThreadIndex = 0;
            if (Own)
            {
                foreach (EmulatedThread Thread in Emulator.Threads.Values)
                {
                    if (Thread == null || Thread.State == EmulatedThreadState.Terminated || ThreadIndex >= ThreadCount)
                        continue;

                    WriteThreadEntry(Data.Slice((int)(HeaderSize + ThreadIndex * ThreadSize), (int)ThreadSize), Thread, Pid, Thread.ThreadId, Is64);
                    ThreadIndex++;
                }
            }

            if (ThreadIndex == 0)
                WriteThreadEntry(Data.Slice((int)HeaderSize, (int)ThreadSize), null, Pid, Entry.MainThreadId, Is64);
        }

        private void WriteThreadEntry(Span<byte> Data, EmulatedThread Thread, uint Pid, uint Tid, bool Is64)
        {
            const uint KernelStateReady = 1;
            const uint KernelStateRunning = 2;
            const uint KernelStateWaiting = 5;
            const uint WaitReasonSuspended = 5;
            const uint WaitReasonUserRequest = 6;

            uint State = KernelStateWaiting;
            uint WaitReason = WaitReasonUserRequest;
            int Priority = 8;
            int BasePriority = 8;

            if (Thread != null)
            {
                GetThreadTimes(Thread, out long CreateTime, out _, out long KernelTime, out long UserTime);
                BinaryPrimitives.WriteInt64LittleEndian(Data.Slice(0x00, 8), KernelTime);
                BinaryPrimitives.WriteInt64LittleEndian(Data.Slice(0x08, 8), UserTime);
                BinaryPrimitives.WriteInt64LittleEndian(Data.Slice(0x10, 8), CreateTime);

                EmulatedThreadState Now = Emulator.GuestThreads?.StateOf(Thread) ?? Thread.State;
                if (Now == EmulatedThreadState.Running)
                    State = KernelStateRunning;
                else if (Now == EmulatedThreadState.Ready)
                    State = KernelStateReady;
                else if (Now == EmulatedThreadState.Suspended || Thread.SuspendCount > 0)
                    WaitReason = WaitReasonSuspended;

                Priority = Thread.EffectivePriority;
                BasePriority = Thread.BasePriority;
            }

            if (Is64)
            {
                BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(0x20, 8), Thread?.StartAddress ?? 0);
                BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(0x28, 8), Pid);
                BinaryPrimitives.WriteUInt64LittleEndian(Data.Slice(0x30, 8), Tid);
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(0x38, 4), Priority);
                BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(0x3C, 4), BasePriority);
                BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x44, 4), State);
                BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x48, 4), State == KernelStateWaiting ? WaitReason : 0);
                return;
            }

            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x1C, 4), (uint)(Thread?.StartAddress ?? 0));
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x20, 4), Pid);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x24, 4), Tid);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(0x28, 4), Priority);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(0x2C, 4), BasePriority);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x34, 4), State);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(0x38, 4), State == KernelStateWaiting ? WaitReason : 0);
        }

        // All CPU time counts as user time.
        internal void GetThreadTimes(EmulatedThread Thread, out long CreateTime, out long ExitTime, out long KernelTime, out long UserTime)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            CreateTime = State.CreateTime;
            ExitTime = Thread.State == EmulatedThreadState.Terminated ? State.ExitTime : 0;
            KernelTime = 0;
            UserTime = (long)((Emulator.GuestThreads?.RunTicksOf(Thread) ?? Thread.RunTicks) * (10_000_000.0 / System.Diagnostics.Stopwatch.Frequency));
        }

        public ulong GetArg64(int Index, bool UInt = false)
        {
            CallState State = Call;
            ref SyscallArgCache Args = ref State.Args;
            if (Args.Valid)
            {
                switch (Index)
                {
                    case 0: return Args.R10;
                    case 1: return Args.RDX;
                    case 2: return Args.R8;
                    case 3: return Args.R9;
                }
                ulong Slot = ReadArgSlot(State, Index - 4, Args.RSP + 0x28UL + (ulong)((Index - 4) * 8), true);
                return UInt ? (uint)Slot : Slot;
            }

            if (Index == 0) return Emulator._emulator.ReadRegister(Registers.UC_X86_REG_R10);
            if (Index == 1) return Emulator._emulator.ReadRegister(Registers.UC_X86_REG_RDX);
            if (Index == 2) return Emulator._emulator.ReadRegister(Registers.UC_X86_REG_R8);
            if (Index == 3) return Emulator._emulator.ReadRegister(Registers.UC_X86_REG_R9);

            ulong RSP = Emulator._emulator.ReadRegister(Registers.UC_X86_REG_RSP);
            ulong StackArgAddress2 = RSP + 0x28UL + (ulong)((Index - 4) * 8);
            return UInt ? Emulator._emulator.ReadMemoryUInt(StackArgAddress2) : Emulator._emulator.ReadMemoryULong(StackArgAddress2);
        }

        public ulong GetArg(int Index)
        {
            if (Emulator._binary.Architecture == BinaryArchitecture.x64)
                return GetArg64(Index);

            CallState State = Call;
            ulong Address = State.Args.ArgBase + (ulong)(Index * 4);
            return State.Args.Valid ? ReadArgSlot(State, Index, Address, false) : Emulator._emulator.ReadMemoryUInt(Address);
        }

        // NT copies the stack arguments once at entry, so one argument has one value for the whole call.
        private ulong ReadArgSlot(CallState State, int Slot, ulong Address, bool Wide)
        {
            if ((uint)Slot >= CallState.ArgSlots)
                return Wide ? Emulator._emulator.ReadMemoryULong(Address) : Emulator._emulator.ReadMemoryUInt(Address);

            ulong Bit = 1UL << Slot;
            ref SyscallArgCache Args = ref State.Args;
            if ((Args.SlotsRead & Bit) != 0)
                return State.ArgSlotValues[Slot];

            ulong Value = Wide ? Emulator._emulator.ReadMemoryULong(Address) : Emulator._emulator.ReadMemoryUInt(Address);
            State.ArgSlotValues[Slot] = Value;
            Args.SlotsRead |= Bit;
            return Value;
        }

        public uint GetArg32(int Index) => (uint)GetArg(Index);

        /// <summary>
        /// A 64-bit argument a WOW64 caller passes as two 32-bit slots, low half first.
        /// </summary>
        public ulong GetWideArg(int Index) => GetArg(Index) | (GetArg(Index + 1) << 32);

        private uint SequentialIdCursor = 30000;
        private uint AnonymousObjectCursor;

        private const long SessionMemberCacheMilliseconds = 250;

        private readonly record struct ListedProcess(WinProcess? Process, uint Pid, uint ParentPid, uint MainThreadId, long CreationTime, string? Name);

        private readonly List<SessionMember> SessionMembers = new();
        private readonly List<ListedProcess> ListedProcesses = new();
        private readonly HashSet<uint> ListedProcessIds = new();
        private long SessionMemberCacheDeadline;

        /// <summary>
        /// The live session members, refreshed at most a few times a second. Reading them takes the session
        /// lock every member of the session shares, so a polling guest must not reach it on every call.
        /// </summary>
        private List<SessionMember> GetSessionMembers()
        {
            long Now = Environment.TickCount64;
            if (Now < SessionMemberCacheDeadline)
                return SessionMembers;

            SessionMembers.Clear();
            GuestSession.ListLive(SessionMembers);
            SessionMemberCacheDeadline = Now + SessionMemberCacheMilliseconds;
            return SessionMembers;
        }

        internal bool IsProcessOfSession(uint ProcessId)
        {
            if (FindProcessById(WinProcesses, ProcessId, out _) != null)
                return true;

            foreach (SessionMember Member in GetSessionMembers())
            {
                if (Member.Process.ProcessId == ProcessId)
                    return true;
            }

            return false;
        }

        private uint AdoptHostProcessId()
        {
            uint HostId = (uint)Environment.ProcessId;
            if (HostId != 0 && PIDs.Add(HostId))
                return HostId;

            return GenerateRandomPID();
        }

        public uint GenerateRandomPID()
        {
            for (int Attempt = 0; Attempt < 64; Attempt++)
            {
                uint Candidate = (uint)RandomGen.Next(500, 29999);
                if (PIDs.Add(Candidate))
                    return Candidate;
            }

            // Long-running guests exhaust the random pool, so hand out sequential ids instead of retrying.
            while (true)
            {
                uint Candidate = SequentialIdCursor++;
                if (Candidate != 0 && PIDs.Add(Candidate))
                    return Candidate;
            }
        }

        // Process and thread ids share one namespace across the session.
        internal void ClaimProcessId(uint Id) => PIDs.Add(Id);

        // NT bounds locked memory by the working set quota.
        private readonly HashSet<ulong> LockedPages = new HashSet<ulong>();
        private const int MaxLockedPages = 0x10000;

        internal NTSTATUS LockPages(ulong Start, ulong End)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            ulong First = Start >> 12;
            ulong Last = End >> 12;
            if (Last - First > MaxLockedPages)
                return NTSTATUS.STATUS_WORKING_SET_QUOTA;

            ulong Added = 0;
            for (ulong Page = First; Page < Last; Page++)
            {
                if (!LockedPages.Contains(Page))
                    Added++;
            }

            if (Added > (ulong)(MaxLockedPages - LockedPages.Count))
                return NTSTATUS.STATUS_WORKING_SET_QUOTA;

            for (ulong Page = First; Page < Last; Page++)
                LockedPages.Add(Page);

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS UnlockPages(ulong Start, ulong End)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            ulong First = Start >> 12;
            ulong Last = End >> 12;
            if (Last - First > (ulong)LockedPages.Count)
                return NTSTATUS.STATUS_NOT_LOCKED;

            for (ulong Page = First; Page < Last; Page++)
            {
                if (!LockedPages.Contains(Page))
                    return NTSTATUS.STATUS_NOT_LOCKED;
            }

            for (ulong Page = First; Page < Last; Page++)
                LockedPages.Remove(Page);

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal void ForgetLockedPages(ulong Start, ulong End)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            if (LockedPages.Count == 0)
                return;

            ulong First = Start >> 12;
            ulong Last = BinaryEmulator.AlignUp(End, 0x1000) >> 12;
            if (Last - First > (ulong)LockedPages.Count)
            {
                RemoveLockedPagesBetween(First, Last);
                return;
            }

            for (ulong Page = First; Page < Last; Page++)
                LockedPages.Remove(Page);
        }

        private void RemoveLockedPagesBetween(ulong First, ulong Last) => LockedPages.RemoveWhere(Page => Page >= First && Page < Last);

        private void ForgetLockedRegion(ulong Address)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            if (LockedPages.Count != 0 && Emulator.TryFindMemoryRegion(Address, out MemoryRegion Region))
                ForgetLockedPages(Region.BaseAddress, Region.BaseAddress + Region.Size);
        }

        public uint GenerateAnonymousObjectId() => Interlocked.Increment(ref AnonymousObjectCursor);

        public string GenerateAnonymousObjectName(string Prefix) => $"{Prefix}{GenerateAnonymousObjectId()}";

        private User GenerateRandomSvchostUser()
        {
            int User = RandomGen.Next(0, 2);
            if (User == 0)
                return Windows.User.System;
            else if (User == 1)
                return Windows.User.LocalService;
            else
                return Windows.User.Standard;
        }

        // A process that another member launched runs with the token it was given, or not at all.
        private WinToken TakeLaunchToken(byte[] Identity)
        {
            // The first program runs elevated, as with Run as administrator. This grants no host rights.
            if (!ProcessInheritance.IsLaunched)
            {
                string SecurityHive = Path.Combine(WinRegPath, "SECURITY");
                LogonPrivileges Logon = LogonPrivileges.ReadPolicy(SecurityHive, out bool Missing, out bool Unfinished);
                if (Logon == null && (Missing || Unfinished) && WindowsImageImporter.TryUpgradePrivileges(AppContext.BaseDirectory))
                    Logon = LogonPrivileges.ReadPolicy(SecurityHive, out _, out _);

                if (Logon == null)
                {
                    Utils.Exit(unchecked((int)NTSTATUS.STATUS_REGISTRY_CORRUPT), RunEndKind.Fatal,
                        "[Privileges] No logon can be made without the privilege policy, so the program does not start.");
                }

                LogonPrivileges.SetSession(Logon);
                return WinToken.CreatePrimary(WinToken.FullHalf, PID);
            }

            if (Identity != null && TokenTransfer.TryRead(Identity, PID, out WinToken Token))
                return Token;

            Utils.Exit(unchecked((int)NTSTATUS.STATUS_ACCESS_DENIED), RunEndKind.Fatal,
                "[ProcessInheritance] This process was launched without a token it can take, so it does not start.");
            return null;
        }

        private WinProcess AddHostService(uint ServicesPID, User RunningUser)
        {
            WinProcess Service = new WinProcess { PID = GenerateRandomPID(), PPID = ServicesPID, Name = "svchost.exe", Path = "C:\\Windows\\System32\\svchost.exe", Status = ProtectionStatus.None, RunningUser = RunningUser, Critical = true, Arch = BinaryArchitecture.x64 };
            WinProcesses.Add(Service);
            return Service;
        }

        private void AddHostApartmentPort(RPC.HostApartment Apartment, bool SessionWide = false)
        {
            WinPort Port = AlpcMessaging.CreateHostPort(Apartment.PortName, Apartment);
            WinPorts.Add(Port);
            if (SessionWide)
                Apartment.SessionPort = Port;
        }

        public void InitializeProcessTimes(WinProcess Process, long AgeMilliseconds, bool GenerateCpuTimes)
        {
            if (Process == null)
                return;

            long Now = Emulator.GetEmulatedSystemTimeFileTimeUtc();
            long AgeTime = SaturatingMillisecondsToFileTimeDuration(AgeMilliseconds);
            Process.CreationTime = Now >= AgeTime ? Now - AgeTime : Now;
            Process.ClearExitTime();

            if (!GenerateCpuTimes || AgeMilliseconds <= 0)
                return;

            long MaxCpuMilliseconds = Math.Max(1, AgeMilliseconds / 8);
            int CpuMilliseconds = (int)Math.Min(MaxCpuMilliseconds, int.MaxValue);
            Process.KernelTime = SaturatingMillisecondsToFileTimeDuration(RandomGen.Next(0, CpuMilliseconds));
            Process.UserTime = SaturatingMillisecondsToFileTimeDuration(RandomGen.Next(0, CpuMilliseconds));
        }

        public void UpdateProcessTimes(WinProcess Process)
        {
            if (Process == null)
                return;

            if (Process.CreationTime == 0)
                InitializeProcessTimes(Process, IsOwnProcess(Process) ? Emulator.EmulatedTickCount64 : 0, false);

            if (IsOwnProcess(Process) && Process.ExitTime == 0)
                Process.UserTime = Math.Max(Process.UserTime, SaturatingMillisecondsToFileTimeDuration(Emulator.EmulatedTickCount64));
        }

        private static long SaturatingMillisecondsToFileTimeDuration(long Milliseconds)
        {
            if (Milliseconds <= 0)
                return 0;

            if (Milliseconds > long.MaxValue / 10000)
                return long.MaxValue;

            return Milliseconds * 10000;
        }

        /// <summary>
        /// Per-processor idle, kernel and user times since guest boot. The host process's own CPU time
        /// stands in for the whole system's busy time.
        /// </summary>
        public void GetProcessorTimes(out long IdleTime, out long KernelTime, out long UserTime)
        {
            int CpuCount = (int)ProcessorCount;
            long Uptime = SaturatingMillisecondsToFileTimeDuration(Emulator.EmulatedTickCount64);
            long HostUser = Math.Max(0, (HostProcess.UserProcessorTime - HostUserTimeAtBoot).Ticks);
            long HostKernel = Math.Max(0, (HostProcess.PrivilegedProcessorTime - HostKernelTimeAtBoot).Ticks);

            UserTime = HostUser / CpuCount;
            long BusyKernelTime = HostKernel / CpuCount;
            IdleTime = Math.Max(0, Uptime - UserTime - BusyKernelTime);
            // NT: the idle thread runs in kernel mode, so KernelTime includes IdleTime.
            KernelTime = BusyKernelTime + IdleTime;
        }

        private readonly System.Diagnostics.Process HostProcess;
        private readonly TimeSpan HostUserTimeAtBoot;
        private readonly TimeSpan HostKernelTimeAtBoot;

        public uint PID = 0;
        public uint PPID = 0;
        public uint InitialThreadId;
        public WinHandle STD_OUT;
        public WinHandle STD_IN;
        public WinHandle STD_ERR;

        // Inherited standard handles go into the process parameters whatever the subsystem is.
        internal bool InheritedStandardHandles;

        internal byte[] InheritedEnvironment;
        internal StartupParameters InheritedStartup;

        private WinHandle InheritedStandardHandle(ulong Value)
        {
            if (Value == 0 || !HandleManager.TryGetHandle(Value, out HandleEntry Entry))
                return null;

            InheritedStandardHandles = true;
            return new WinHandle { Handle = Value, HandleType = Entry.Object.ObjectType, Permissions = Entry.Permissions };
        }

        // Null until this process has a file of a served console.
        internal ConsoleConnections Consoles { get; private set; }

        internal ConsoleConnections MakeConsoles() => Consoles ??= new ConsoleConnections();

        // CtrlRoutine of kernelbase.
        internal ulong ControlRoutine { get; private set; }

        // BaseClientConnectRoutine of basesrv.
        internal NTSTATUS TakeControlRoutine(ulong Data, uint Length)
        {
            Span<byte> Routine = stackalloc byte[sizeof(ulong)];
            if (Length != Routine.Length)
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            if (!Emulator.ReadMemory(Data, Routine))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ControlRoutine = BinaryPrimitives.ReadUInt64LittleEndian(Routine);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal ulong InheritedConsole;

        // Null in a process that starts without a console.
        public WinHandle ConsoleHandle;

        // False when the start gave this process a console or none, and then its standard handles are the ones of the start.
        private bool TryMakeConsole()
        {
            if (InheritedConsole != 0 && HandleManager.TryGetHandle(InheritedConsole, out HandleEntry Entry))
            {
                ConsoleHandle = new WinHandle { Handle = InheritedConsole, HandleType = Entry.Object.ObjectType, Permissions = Entry.Permissions };
                return false;
            }

            long Given = InheritedStartup?.ConsoleHandle ?? 0;
            if (Given == StartupParameters.DetachedConsole)
                return false;

            // NT leaves the value of a handle it could not duplicate, and then the start of a console program fails.
            if ((int)Given > 0 && Emulator._binary.IsConsoleImage)
            {
                ConsoleHandle = new WinHandle { Handle = (ulong)Given };
                return false;
            }

            ConsoleHandle = HandleManager.AddHandle(CreateConsoleObject(ConsoleObjectKind.Reference), NtCreateFile.ConsoleAccess);
            return true;
        }

        public readonly ConsoleState ConsoleState = new ConsoleState();

        public static WinFile CreateStandardHandleFile(HostStreamKind Stream)
        {
            return HostTerminal.Current.Stream(Stream) switch
            {
                HostStreamTarget.Null => CreateNullDeviceFile(),
                HostStreamTarget.Pipe => CreateHostStreamFile(Stream),
                _ => CreateConsoleObject(Stream == HostStreamKind.Input ? ConsoleObjectKind.Input : ConsoleObjectKind.Output),
            };
        }

        private static WinFile CreateNullDeviceFile()
        {
            return new WinFile() { Device = true, Path = NullDevice.ObjectName, Handler = NullDevice.Handle, Mode = WinFile.FILE_SYNCHRONOUS_IO_NONALERT };
        }

        // NT: standard input holds the generic read rights of a file, and standard output and error hold the generic
        // write rights with FILE_READ_ATTRIBUTES.
        private static AccessMask StandardInputAccess => (AccessMask)NtCreateFile.FileGenericMapping.GenericRead;
        private static AccessMask StandardOutputAccess => (AccessMask)NtCreateFile.FileGenericMapping.GenericWrite | AccessMask.FileReadAttributes;

        internal void AddConsoleStandardHandles()
        {
            STD_IN ??= HandleManager.AddHandle(CreateStandardHandleFile(HostStreamKind.Input), StandardInputAccess, ObjectHandleFlags.Inherit);
            STD_OUT ??= HandleManager.AddHandle(CreateStandardHandleFile(HostStreamKind.Output), StandardOutputAccess, ObjectHandleFlags.Inherit);
            STD_ERR ??= HandleManager.AddHandle(CreateStandardHandleFile(HostStreamKind.Error), StandardOutputAccess, ObjectHandleFlags.Inherit);
        }

        internal static WinFile CreateConsoleObject(ConsoleObjectKind Kind, uint Mode = WinFile.FILE_SYNCHRONOUS_IO_NONALERT)
        {
            if (Kind is ConsoleObjectKind.Input or ConsoleObjectKind.Output)
                HostTerminal.Current.Attach();

            return new WinFile()
            {
                Device = true,
                Path = Kind switch
                {
                    ConsoleObjectKind.Input => "\\Device\\ConDrv\\CurrentIn",
                    ConsoleObjectKind.Output => "\\Device\\ConDrv\\CurrentOut",
                    ConsoleObjectKind.Reference => "\\Device\\ConDrv\\Reference",
                    _ => "\\Device\\ConDrv\\Connect",
                },
                Mode = Mode,
                ConsoleKind = Kind,
                Handler = ConsoleServer.Handle
            };
        }

        // Synchronous, as CreatePipe and a shell redirect open it.
        internal static WinFile CreateHostStreamFile(HostStreamKind Stream)
        {
            return new WinFile() { Device = true, Path = "\\Device\\NamedPipe\\Brovan", HostStream = Stream, Mode = WinFile.FILE_SYNCHRONOUS_IO_NONALERT };
        }
        public uint CurrentPriority = 0x8; // Default priority (Normal), changes only if the program changed it explicitly.
        internal const uint InitialHardErrorMode = 1;
        public uint DefaultHardErrorMode = InitialHardErrorMode;
        public uint ProcessDebugFlags = 1;

        internal const uint ExecuteOptionDisable = 0x1;
        internal const uint ExecuteOptionEnable = 0x2;

        // The loader of a 32-bit process sets them for its image (LdrpInitializeProcess).
        internal uint ExecuteOptions;

        // One processor group, so no more processors than the guest pointer has bits.
        internal uint ProcessorCount => HostProcessorCount(PointerSize * 8);

        internal ulong ActiveProcessorMask => ProcessorMask(ProcessorCount);

        private ulong ChosenProcessAffinity;

        internal ulong ProcessAffinityMask
        {
            get => ChosenProcessAffinity != 0 ? ChosenProcessAffinity : ActiveProcessorMask;
            set => ChosenProcessAffinity = value;
        }

        internal static uint HostProcessorCount(int MaskBits) => (uint)Math.Clamp(Environment.ProcessorCount, 1, MaskBits);

        internal static ulong ProcessorMask(uint Count) => Count >= 64 ? ulong.MaxValue : (1UL << (int)Count) - 1;

        internal static uint PriorityClassBase(byte PriorityClass) => PriorityClass switch
        {
            1 => 4,
            5 => 6,
            6 => 10,
            3 => 13,
            4 => 24,
            _ => 8,
        };

        internal int BasePriorityOf(int Increment)
        {
            (int Low, int High) = PriorityRange;
            return Math.Clamp((int)CurrentPriority + Increment, Low, High);
        }

        private (int Low, int High) PriorityRange => CurrentPriority >= 16 ? (16, 31) : (1, 15);

        internal void ApplyThreadBasePriority(EmulatedThread Thread)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.ActualBasePriority != 0)
                Thread.BasePriority = State.ActualBasePriority;
            else if (State.PrioritySaturation != 0)
                Thread.BasePriority = State.PrioritySaturation > 0 ? PriorityRange.High : PriorityRange.Low;
            else
                Thread.BasePriority = BasePriorityOf(State.PriorityIncrement);
            Emulator.GuestThreads?.NoteLevel(Thread);
        }

        // A QPC tick is 100 ns, the unit of a thread or process time.
        internal static ulong TimeToCycles(long Time)
        {
            if (Time <= 0)
                return 0;

            return (ulong)Time > ulong.MaxValue / BinaryEmulator.TscTicksPerQpcTick ? ulong.MaxValue : (ulong)Time * BinaryEmulator.TscTicksPerQpcTick;
        }

        internal int QueryThreadBasePriorityIncrement(EmulatedThread Thread)
        {
            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.ActualBasePriority != 0)
                return State.ActualBasePriority - (int)CurrentPriority;

            return State.PrioritySaturation != 0 ? 16 * State.PrioritySaturation : Thread.BasePriority - (int)CurrentPriority;
        }
        public User CurrentUser => OwnProcess?.GetPrimaryToken().User ?? User.Standard;

        // Integrity lets the full half open the limited half's processes, but not the other way round.
        internal bool OwnsAccountOf(User RunningUser)
        {
            User Holder = CurrentUser;
            return RunningUser == Holder || (Holder == WinToken.FullHalf && RunningUser == WinToken.LimitedHalf);
        }
        public string CurrentUserSid => NtQueryInformationToken.InteractiveUserSidText;
        public const string CurrentUserName = WindowsGuestIdentity.UserName;
        public const string CurrentUserProfile = WindowsGuestIdentity.ProfilePath;

        public List<WinProcess> WinProcesses = new List<WinProcess>();
        internal WinProcess ShellProcess { get; private set; }
        internal WinProcess OwnProcess { get; private set; }

        internal bool IsOwnProcess(WinProcess Process) => Process != null && ReferenceEquals(Process, OwnProcess);
        internal readonly Dictionary<Guid, RPC.Ports.RpcssPortHandler.HostClass> HostClasses = new();
        internal readonly Dictionary<string, RPC.Ports.RpcssPortHandler.HostClass> HostActivatableClasses = new(StringComparer.OrdinalIgnoreCase);
        internal readonly Dictionary<(Guid Interface, ushort Major), RPC.Ports.EndpointMapper.Entry> HostEndpoints = new();
        // Timers that are armed or carry an APC. The scan refreshes these and no other timer.
        internal readonly List<WinTimer> ArmedTimers = new List<WinTimer>();
        internal RPC.Shell.ActivatableApplicationRegistrar ShellRegistrar { get; private set; }
        internal RPC.CoreUI.NavigationServer ShellNavigation { get; private set; }
        internal RPC.UserManager.UserManagerService UserManager { get; private set; }
        public List<WinFile> WinFiles = new List<WinFile>();

        private readonly Dictionary<string, List<WinFile>> OpenFilesByPath = new Dictionary<string, List<WinFile>>(StringComparer.OrdinalIgnoreCase);
        public List<WinMutex> WinMutexes = new List<WinMutex>();
        public List<WinModule> WinModules = new List<WinModule>();

        private ulong FaultSequence;
        internal KuserSharedDataManager KuserSharedData;
        internal RPC.Ports.BaseSrvNlsUserInfo NlsUserInfo;
        internal Warbird? Warbird;
        internal HandleManager HandleManager;
        internal readonly ObjectSecurity ObjectSecurity = new ObjectSecurity();
        internal HostJobs HostJobs;

        // Under KernelLock.
        internal readonly List<GuestProcessLauncher.PendingLaunch> Launches = new List<GuestProcessLauncher.PendingLaunch>();
        internal int LazySectionFiles;
        internal readonly RPC.Ports.ScmServices Services = new RPC.Ports.ScmServices();

        internal ServiceAttempt ServiceAttempt;
        internal bool Background;
        private static string WinRegPath = Path.Combine(AppContext.BaseDirectory, WindowsImageImporter.RegistryDirectory);
        public RegistryManager RegManager = new RegistryManager(WinRegPath);
        /// <summary>
        /// Bumped by every registry change, so a reader can cache what it derived from the registry and notice
        /// when that result is stale.
        /// </summary>
        public uint RegistryGeneration;

        // REG_OPTION_VOLATILE keys, plus the keys of a hive that could not be opened for writing.
        internal readonly VolatileRegistryKeyTable VolatileRegistryKeys = new();
        private readonly HashSet<string> SyntheticDirectories = new(StringComparer.OrdinalIgnoreCase);
        internal string SyntheticVolumeGuid { get; private set; }

        internal Guid VolumeGuidOf(char Letter) => WindowsStorageDeviceSupport.VolumeGuidOf(Guid.Parse(SyntheticVolumeGuid), Letter);

        internal string VolumeLinkOf(char Letter) => $"Volume{{{VolumeGuidOf(Letter):D}}}";

        internal IEnumerable<char> VolumeLetters
        {
            get
            {
                for (char Letter = 'A'; Letter <= 'Z'; Letter++)
                {
                    if ((DriveMap & (1u << (Letter - 'A'))) != 0)
                        yield return Letter;
                }
            }
        }
        internal readonly WinObjectDirectory GlobalDosDevices;
        // \?? of the interactive logon.
        internal readonly WinObjectDirectory DosDevices;
        private readonly WinSymbolicLink DosDevicesRootLink = new WinSymbolicLink { FullName = "\\DosDevices", Target = "\\??" };
        // Also the named object directory of session 0.
        internal readonly WinObjectDirectory GlobalNamedObjects;
        internal readonly WinObjectDirectory SessionNamedObjects;
        internal readonly WinObjectDirectory AppContainerNamedObjects;
        internal WinObjectDirectory AppContainerDirectory { get; private set; }
        internal readonly KnownDlls KnownDlls = new();

        private RegistryLinks _registryLinks;
        private RegistryLinks RegistryLinks => _registryLinks ??= RegistryLinks.Load();
        internal readonly DxgkProcess DxgkProcess = new();
        internal readonly DeviceNodes DeviceNodes = new();
        internal readonly GamepadNodes GamepadNodes;
        internal readonly CompositionProcess Composition = new();
        private GuestNetworkInterfaces NetworkInterfaces;
        private readonly WinObjectDirectory[] NamedObjectRoots;
        internal BinaryEmulator Emulator;

        private uint CachedDriveMap;

        // Bit 0 is A:.
        internal uint DriveMap
        {
            get
            {
                if (CachedDriveMap == 0)
                    CachedDriveMap = GeneralHelper.IO.GetWindowsDriveMap();

                return CachedDriveMap;
            }
        }

        // NT: a path on a drive letter that has no DOS device link fails with STATUS_OBJECT_PATH_NOT_FOUND.
        internal bool IsMissingDrive(string GuestPath)
        {
            if (GuestPath.Length < 2 || GuestPath[1] != ':' || !char.IsAsciiLetter(GuestPath[0]))
                return false;

            return (DriveMap & (1u << (char.ToUpperInvariant(GuestPath[0]) - 'A'))) == 0;
        }

        // Windows' own file, never a VirtualFS copy such as DXVK's. Wow64 reads the SysWOW64 copy.
        internal bool TryGetSystemFileVersion(string Name, out ushort Build, out ushort Revision, bool Wow64 = false)
        {
            Build = 0;
            Revision = 0;
            string HostPath = GeneralHelper.IO.ResolveSystemCopy(WindowsVersionInfo.SystemRoot + (Wow64 ? @"\SysWOW64\" : @"\System32\") + Name);
            return HostPath != null && ImageResources.TryReadFileVersion(HostPath, out Build, out Revision);
        }

        internal static string ResolveSystemFile(string Name, bool Wow64 = false)
        {
            return GeneralHelper.IO.ResolveHostPath(WindowsVersionInfo.SystemRoot + (Wow64 ? @"\SysWOW64\" : @"\System32\") + Name, BinaryFormat.PE,
                NativeSystemView: true);
        }

        internal string ResolveSystemMuiFile(string Name)
        {
            string Installed = NtQueryInstallUILanguage.QueryInstallLanguageName(Emulator);
            return ResolveExistingMuiFile(Installed, Name)
                ?? (Installed == NtQueryInstallUILanguage.DefaultInstallLanguageName ? null : ResolveExistingMuiFile(NtQueryInstallUILanguage.DefaultInstallLanguageName, Name));
        }

        private static string ResolveExistingMuiFile(string Culture, string Name)
        {
            string HostPath = ResolveSystemFile(Culture + @"\" + Name + ".mui");
            return HostPath != null && File.Exists(HostPath) ? HostPath : null;
        }

        internal struct SyscallArgCache
        {
            public bool Valid;
            public ulong R10;
            public ulong RDX;
            public ulong R8;
            public ulong R9;
            public ulong RSP;
            public ulong ArgBase;
            public ulong SlotsRead;
        }

        internal sealed class CallState
        {
            public const int ArgSlots = 64;

            public SyscallArgCache Args;
            public readonly ulong[] X64ArgValues = new ulong[5];
            public readonly ulong[] ArgSlotValues = new ulong[ArgSlots];
            public readonly WindowsSharedBuffer Shared = new WindowsSharedBuffer();
            public ulong ResolvedHandle;
            public IHandleObject? Resolved;
            public ulong ResolvedProcessHandle;
            public WinProcess? ResolvedProcess;
            public bool WaitResolved;
            public AccessMask ResolvedAccess;
            public ulong ResolvedEventHandle;
            public WinEvent? ResolvedEvent;
            public NTSTATUS ResolvedEventStatus;
            public WinEvent? IoEvent;
            public bool IoEventTaken;
            public ulong IoEventHandle;
            public FileControlBlock? AdmittedChange;

            public void TakeIoEvent(WinEvent? Event, ulong Handle)
            {
                IoEvent = Event;
                IoEventTaken = true;
                IoEventHandle = Handle;
            }

            // A kept event can come from another call. It answers only the handle value it was taken by.
            public bool TryGetIoEvent(ulong Handle, out WinEvent? Event)
            {
                if (IoEventTaken && IoEventHandle == Handle)
                {
                    Event = IoEvent;
                    return true;
                }

                DropIoEvent();
                Event = null;
                return false;
            }

            public void DropIoEvent()
            {
                IoEvent?.ReleaseKept();
                IoEvent = null;
                IoEventTaken = false;
                IoEventHandle = 0;
            }
        }

        private CallState Call => Emulator.WorkerCallState as CallState ?? CreateCallState();

        private CallState CreateCallState()
        {
            CallState State = new CallState();
            Emulator.WorkerCallState = State;
            return State;
        }

        internal bool X86GateArgs = true;

        private static readonly int[] WinX64SyscallArgRegs = new int[]
        {
            (int)Registers.UC_X86_REG_R10,
            (int)Registers.UC_X86_REG_RDX,
            (int)Registers.UC_X86_REG_R8,
            (int)Registers.UC_X86_REG_R9,
            (int)Registers.UC_X86_REG_RSP,
        };

        /// <summary>
        /// Runs once before each syscall handler and caches what GetArg reads.
        /// </summary>
        public void BeginSyscall()
        {
            CallState State = Call;
            DropResolved(State);
            ref SyscallArgCache Args = ref State.Args;
            Args.SlotsRead = 0;
            if (Emulator._binary.Architecture != BinaryArchitecture.x64)
            {
                Args.Valid = false;
                if (Emulator._binary.Architecture == BinaryArchitecture.x86)
                {
                    uint ESP = Emulator._emulator.ReadRegister32(Registers.UC_X86_REG_ESP);
                    Args.ArgBase = X86GateArgs ? ESP + (uint)GuestKernelCallBuilder.GateArgumentsOffset : ESP + 4u;
                    Args.Valid = true;
                    RefreshWow64FileRedirect();
                }
                return;
            }
            ulong[] Vals = State.X64ArgValues;
            if (!Emulator._emulator.ReadRegisterBatch(WinX64SyscallArgRegs, Vals, 5))
            {
                Vals[0] = Emulator._emulator.ReadRegister(Registers.UC_X86_REG_R10);
                Vals[1] = Emulator._emulator.ReadRegister(Registers.UC_X86_REG_RDX);
                Vals[2] = Emulator._emulator.ReadRegister(Registers.UC_X86_REG_R8);
                Vals[3] = Emulator._emulator.ReadRegister(Registers.UC_X86_REG_R9);
                Vals[4] = Emulator._emulator.ReadRegister(Registers.UC_X86_REG_RSP);
            }
            Args.R10 = Vals[0];
            Args.RDX = Vals[1];
            Args.R8 = Vals[2];
            Args.R9 = Vals[3];
            Args.RSP = Vals[4];
            Args.Valid = true;
        }

        // RtlWow64EnableFsRedirectionEx writes it, and ntdll turns redirection off through it
        private const ulong TebWow64FsRedirectSlotOffset = 0x1480 + 8 * 8;

        private void RefreshWow64FileRedirect()
        {
            ulong Teb = Emulator.NativeTEB;
            GeneralHelper.IO.Wow64FileRedirect = Teb == 0 || Emulator.ReadMemoryUInt(Teb + TebWow64FsRedirectSlotOffset) == 0;
        }

        public void EndSyscall()
        {
            CallState State = Call;
            State.Args.Valid = false;
            DropResolved(State);
        }

        private void DropResolved(CallState State)
        {
            State.Resolved = null;
            State.ResolvedProcess = null;
            State.ResolvedAccess = 0;
            State.ResolvedEventHandle = 0;
            State.ResolvedEvent = null;
            State.ResolvedEventStatus = NTSTATUS.STATUS_SUCCESS;
            State.DropIoEvent();
            EndUnlockedChange(State);
            if (!State.WaitResolved)
                return;

            State.WaitResolved = false;
            WinEmulatedThread.TryGetState(Emulator.CurrentThread)?.ClearWaitObjects();
        }

        // The object ResolveDomain looked up, so the handler neither looks it up again nor sees a close in between.
        internal void SetResolvedObject(ulong Handle, IHandleObject Object)
        {
            CallState State = Call;
            State.ResolvedHandle = Handle;
            State.Resolved = Object;
        }

        // The object and the access of the one handle entry the resolve found, taken back as a pair.
        internal void SetResolvedObject(ulong Handle, IHandleObject Object, AccessMask Granted)
        {
            SetResolvedObject(Handle, Object);
            Call.ResolvedAccess = Granted;
        }

        internal NTSTATUS TakeOrReference<T>(ulong Handle, AccessMask RequiredAccess, out T Object, out AccessMask Granted) where T : class, IHandleObject
        {
            CallState State = Call;
            AccessMask Kept = State.ResolvedAccess;
            State.ResolvedAccess = AccessMask.None;
            T? Resolved = TakeResolvedObject<T>(Handle);
            if (Resolved == null)
                return ReferenceObjectByHandle(Handle, RequiredAccess, out Object, out Granted);

            Object = Resolved;
            Granted = Kept;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal T? TakeResolvedObject<T>(ulong Handle) where T : class, IHandleObject
        {
            CallState State = Call;
            IHandleObject? Object = State.Resolved;
            State.Resolved = null;
            return State.ResolvedHandle == Handle ? Object as T : null;
        }

        // A write also holds its file's admission for a change without KernelLock until the call ends.
        internal void SetFileRequest(ulong FileHandle, WinFile File, AccessMask Granted, ulong EventHandle, WinEvent? Event,
            bool AdmittedChange)
        {
            CallState State = Call;
            State.ResolvedHandle = FileHandle;
            State.Resolved = File;
            State.ResolvedAccess = Granted;
            State.ResolvedEventHandle = EventHandle;
            State.ResolvedEvent = Event;
            State.AdmittedChange = AdmittedChange ? File.Fcb : null;
        }

        internal bool TakeFileRequest(ulong FileHandle, ulong EventHandle, out WinFile File, out AccessMask Granted,
            out WinEvent? Event)
        {
            CallState State = Call;
            File = TakeResolvedObject<WinFile>(FileHandle)!;
            Granted = State.ResolvedAccess;
            Event = State.ResolvedEvent;
            State.ResolvedEvent = null;
            return File != null && State.ResolvedEventHandle == EventHandle;
        }

        internal void SetFailedIoEvent(ulong EventHandle, NTSTATUS Status)
        {
            CallState State = Call;
            State.ResolvedEventHandle = EventHandle;
            State.ResolvedEventStatus = Status;
        }

        internal void ResumeIoEvent(WinEvent? Event, ulong Handle) => Call.TakeIoEvent(Event, Handle);

        private static void EndUnlockedChange(CallState State)
        {
            FileControlBlock? Admitted = State.AdmittedChange;
            State.AdmittedChange = null;
            Admitted?.EndUnlockedChange();
        }

        // ResolveDomain filled the current thread's WaitObjects. A set the handler does not take is dropped.
        internal void SetResolvedWait() => Call.WaitResolved = true;

        internal bool TakeResolvedWait()
        {
            CallState State = Call;
            bool Resolved = State.WaitResolved;
            State.WaitResolved = false;
            return Resolved;
        }

        // The host work inside the using block must read no handle, object, guest memory or helper state.
        internal KernelLockRelease LeaveKernelLock() => new KernelLockRelease(this);

        internal readonly struct KernelLockRelease : IDisposable
        {
            private readonly BinaryEmulator Emulator;
            private readonly RankedLock.LeftLocks LeftLocks;

            public KernelLockRelease(WinSysHelper Helper)
            {
                Emulator = Helper.Emulator;
                LeftLocks = Emulator.TryLeaveKernelLock();
            }

            public bool Left => LeftLocks.Any;

            public void Dispose() => Emulator?.ReturnKernelLock(LeftLocks);
        }

        // A deleted namespace leaves this list but lives on through its handles.
        public readonly List<WinPrivateNamespace> PrivateNamespaces = new List<WinPrivateNamespace>();

        public WinPrivateNamespace FindPrivateNamespace(uint BoundarySize, byte[][] BoundaryEntries)
        {
            foreach (WinPrivateNamespace Namespace in PrivateNamespaces)
            {
                if (Namespace.Matches(BoundarySize, BoundaryEntries))
                    return Namespace;
            }

            return null;
        }

        private readonly Dictionary<string, List<IHandleObject>> NamedObjects = new Dictionary<string, List<IHandleObject>>(StringComparer.OrdinalIgnoreCase);

        public void AddNamedObject(IHandleObject Object)
        {
            if (Object is WaitableHandleObject Waitable)
                Waitable.IsNamed = true;

            if (!NamedObjects.TryGetValue(Object.ObjectId, out List<IHandleObject> Spellings))
            {
                Spellings = new List<IHandleObject>(1);
                NamedObjects[Object.ObjectId] = Spellings;
            }

            Spellings.Add(Object);

            if (TryGetNamedObjectDirectory(Object.ObjectId, out WinObjectDirectory Parent, out string LeafName, out _))
                Parent.Add(LeafName, Object);
        }

        internal void RemoveNamedObject(IHandleObject Object)
        {
            if (Object is WaitableHandleObject { IsNamed: false })
                return;

            if (!NamedObjects.TryGetValue(Object.ObjectId, out List<IHandleObject> Spellings) || !Spellings.Remove(Object))
                return;

            if (Spellings.Count == 0)
                NamedObjects.Remove(Object.ObjectId);

            if (TryGetNamedObjectDirectory(Object.ObjectId, out WinObjectDirectory Parent, out string LeafName, out _))
                Parent.Remove(LeafName, Object);
        }

        public bool IsNamedObject(IHandleObject Object)
        {
            if (Object is WaitableHandleObject { IsNamed: false })
                return false;

            return NamedObjects.TryGetValue(Object.ObjectId, out List<IHandleObject> Spellings) && Spellings.Contains(Object);
        }

        internal bool IsNamedInSessionDirectory(IHandleObject Object)
        {
            return IsNamedObject(Object) && TryGetNamedObjectDirectory(Object.ObjectId, out WinObjectDirectory Parent, out _, out _)
                && Parent == SessionNamedObjects;
        }

        public IHandleObject? FindNamedObject(string? FullName, bool IgnoreCase)
        {
            if (FullName == null || !NamedObjects.TryGetValue(FullName, out List<IHandleObject> Spellings))
                return null;

            foreach (IHandleObject Object in Spellings)
            {
                if (IgnoreCase || string.Equals(Object.ObjectId, FullName, StringComparison.Ordinal))
                    return Object;
            }

            return null;
        }

        public bool TryLookupNameForCreate<T>(string? FullName, uint Attributes, out T? Existing, out NTSTATUS Status, bool TypeIgnoresCase = false) where T : class, IHandleObject
        {
            Existing = null;
            Status = NTSTATUS.STATUS_SUCCESS;

            IHandleObject? Found = FindNamedObject(FullName, TypeIgnoresCase || (Attributes & OBJ_CASE_INSENSITIVE) != 0) ?? FindDirectoryOrLink(FullName);
            if (Found == null)
                return true;

            if (Found is not T Typed)
            {
                Status = NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
                return false;
            }

            if ((Attributes & OBJ_OPENIF) == 0)
            {
                Status = NTSTATUS.STATUS_OBJECT_NAME_COLLISION;
                return false;
            }

            Existing = Typed;
            Status = NTSTATUS.STATUS_OBJECT_NAME_EXISTS;
            return true;
        }

        public bool TryLookupNameForOpen<T>(string FullName, uint Attributes, [NotNullWhen(true)] out T? Found, out NTSTATUS Status, bool TypeIgnoresCase = false) where T : class, IHandleObject
        {
            Found = null;

            bool IgnoreCase = TypeIgnoresCase || (Attributes & OBJ_CASE_INSENSITIVE) != 0;
            IHandleObject? Named = FindNamedObject(FullName, IgnoreCase) ?? FindNamedObject(GetShadowObjectName(FullName), IgnoreCase);
            if (Named == null)
            {
                Status = NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
                return false;
            }

            if (Named is not T Typed)
            {
                Status = NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
                return false;
            }

            Found = Typed;
            Status = NTSTATUS.STATUS_SUCCESS;
            return true;
        }

        // The arguments are those of every NtOpen call on a named object. NT: ObOpenObjectByName.
        internal NTSTATUS OpenNamedObject<T>(SharedObjectKind? Shared = null, bool TypeIgnoresCase = false) where T : class, IHandleObject
        {
            ulong HandlePtr = GetArg(0);
            AccessMask DesiredAccess = (AccessMask)(uint)GetArg(1);
            ulong ObjectAttributesPtr = GetArg(2);

            if (!Emulator.IsMemoryRangeMapped(HandlePtr, (uint)PointerSize))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (ObjectAttributesPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!TryReadObjectAttributesName(ObjectAttributesPtr, out _, out uint Attributes, out _, out string FullName, out NTSTATUS Status))
                return Status;

            if (string.IsNullOrEmpty(FullName))
                return NTSTATUS.STATUS_OBJECT_PATH_SYNTAX_BAD;

            if (!TryLookupNameForOpen(FullName, Attributes, out T? Found, out Status, TypeIgnoresCase))
            {
                if (Status == NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND && Shared is SharedObjectKind Kind && SharedObjectClient.Covers(Emulator, FullName))
                    return SharedObjectClient.CreateOrOpen(Emulator, Kind, FullName, Attributes, SharedDisposition.Open, default, DesiredAccess, HandlePtr);

                if ((Emulator.Settings.Flags & LogFlags.Syscall) != 0)
                    Emulator.TriggerEventMessage($"[!] No {typeof(T).Name} can be opened as \"{FullName}\": {Status}.", LogFlags.Syscall);

                return Status;
            }

            WinHandle Handle = OpenObjectHandle(Found, DesiredAccess, NewHandleFlagsOf(Attributes));
            return PublishNewHandle(HandlePtr, Handle.Handle);
        }

        private IHandleObject? FindDirectoryOrLink(string? FullName)
        {
            return TryGetNamedObjectDirectory(FullName, out _, out _, out IHandleObject? Existing) && Existing is WinSymbolicLink or WinObjectDirectory
                ? Existing
                : null;
        }

        // NT: ObpLookupObjectName goes on in the shadow directory only when it does not insert an object.
        internal string? GetShadowObjectName(string FullName)
        {
            if (!TryGetNamedObjectDirectory(FullName, out WinObjectDirectory Parent, out string LeafName, out IHandleObject? Existing) || Existing != null || Parent.ShadowPath == null)
                return null;

            return Parent.ShadowPath + "\\" + LeafName;
        }

        internal HeldHandle Hold(IHandleObject Object, AccessMask Access)
        {
            ulong Handle = OpenObjectHandle(Object, Access).Handle;
            HandleManager.MarkHeld(Handle);
            return new HeldHandle(Handle, Object, Access);
        }

        // A handle value the guest closed can name another object by now.
        internal bool StillHolds(in HeldHandle Held)
            => Held.Object != null && ReferenceEquals(HandleManager.GetObjectByHandle(Held.Handle), Held.Object);

        internal void Release(in HeldHandle Held)
        {
            if (StillHolds(Held))
                CloseHandle(Held.Handle);
        }

        // NT: a handle has no generic right, but what its type makes of it.
        public WinHandle OpenObjectHandle(IHandleObject Object, AccessMask Permissions, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            if (ObjectSecurity.TypeRightsOf(Object) is { } Type)
                Permissions = (AccessMask)NtAccessCheck.ApplyGenericMapping((uint)Permissions, Type.Mapping);
            return HandleManager.AddHandle(Object, Permissions, Flags);
        }

        public List<WinRegistryNotification> RegistryNotifications = new List<WinRegistryNotification>();
        internal readonly AfdDevice.HostConnects AfdConnects = new AfdDevice.HostConnects();
        internal readonly AfdDevice.PendingRequests AfdRequests = new AfdDevice.PendingRequests();

        // Worker factories that got a packet while they have bindings, for the pass to serve.
        internal readonly System.Collections.Concurrent.ConcurrentQueue<WinWorkerFactory> WorkerFactoryArrivals = new System.Collections.Concurrent.ConcurrentQueue<WinWorkerFactory>();
        internal readonly PendingIoQueue PendingIo = new PendingIoQueue();
        internal readonly TakenHandles Taken = new TakenHandles();
        internal readonly ForeignWindows ForeignWindows = new();
        internal readonly ForeignFrames ForeignFrames;
        internal readonly RemoteThreads RemoteThreads;
        private Mmcss MmcssState;
        internal Mmcss Mmcss => MmcssState ??= new Mmcss(this);
        internal KernelFileTable KernelFiles;
        internal KernelAlerts KernelAlerts;
        internal KernelObjects? KernelObjects;
        internal KernelFileReads KernelFileReads;
        internal KernelFileInformation KernelFileInformation;
        internal KernelFileVolumeInformation? KernelFileVolumeInformation;
        public List<WinSection> WinSections = new List<WinSection>();

        public List<WinPort> WinPorts = new List<WinPort>();
        private readonly List<AlpcConnection> _pendingConnectReplies = new List<AlpcConnection>();
        private int _pendingConnectReplyCount;

        // Changed under KernelLock. The count is read without it as a hint, and the delivery reads the list again.
        internal IReadOnlyList<AlpcConnection> PendingConnectReplies => _pendingConnectReplies;

        internal bool HasPendingConnectReplies => Volatile.Read(ref _pendingConnectReplyCount) != 0;

        internal void AddPendingConnectReply(AlpcConnection Connection)
        {
            _pendingConnectReplies.Add(Connection);
            NoteConnectReplies(Connection, 1);
        }

        internal void RemovePendingConnectReplyAt(int Index)
        {
            AlpcConnection Connection = _pendingConnectReplies[Index];
            _pendingConnectReplies.RemoveAt(Index);
            NoteConnectReplies(Connection, -1);
        }

        internal void RemovePendingConnectReply(AlpcConnection Connection)
        {
            if (_pendingConnectReplies.Remove(Connection))
                NoteConnectReplies(Connection, -1);
        }

        private void NoteConnectReplies(AlpcConnection Connection, int Change)
        {
            Volatile.Write(ref _pendingConnectReplyCount, _pendingConnectReplies.Count);
            using RankedLock.Scope SchedulerScope = Emulator.SchedulerLock.EnterScope();
            if (!Emulator.Threads.TryGetValue(Connection.PendingReplyThread, out EmulatedThread Thread))
                return;

            WinEmulatedThread.GetState(Thread).AwaitedConnectReplies += Change;
            Emulator.GuestThreads?.NoteHostOnly(Thread);
        }

        internal WinEvent? EtwNotificationEvent;
        internal PebLdrTracker LdrTracker;
        public readonly Dictionary<ulong, WinWindow> WinWindows = new();
        internal readonly WinWindow.PaintCandidateCount PaintCandidates = new();
        private const int MaxDestroyedWindows = 64;
        private readonly Dictionary<ulong, WinWindow> DestroyedWindows = new();
        private readonly Queue<ulong> DestroyedWindowOrder = new();
        public readonly Dictionary<ushort, WinWindowClass> WinWindowClassesByAtom = new();
        private readonly Dictionary<string, ushort> WinWindowClassAtomsByKey = new(StringComparer.OrdinalIgnoreCase);
        private ushort NextWindowClassAtom = 0xC000;
        private readonly Dictionary<ushort, ushort> ReservedSystemClassAtoms = new();
        private readonly Dictionary<string, ushort> NamedSystemClassAtoms = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<ushort, string> ReservedSystemClassNames = new();
        // Bottom of the z-order first.
        public readonly List<ulong> TopLevelWindows = new();
        private UserHandles _userHandles;
        private UserHandleTable UserHandleTable;
        private UserHandles UserHandles => _userHandles ??= CreateUserHandles();

        // Null without a session.
        internal SessionWindows SessionWindows { get; private set; }
        private const ulong UserWindowObjectSize = 0x200;
        private const ulong UserClassObjectSize = 0x100;
        private const ulong UserDesktopInfoSize = 0x48;

        private const ulong UserPrimaryMonitorSize = 0x1000;
        private const ulong Win32ClientInfoX64Base = 0x800;
        private const ulong Win32ClientInfoX86Base = 0x6CC;
        private const ulong Win32ClientInfoX64ExpWinVerOffset = 0x10;
        private const ulong Win32ClientInfoX86ExpWinVerOffset = 0x08;
        private const ulong Win32ClientInfoX64CompatFlags2Offset = 0x18;
        private const ulong Win32ClientInfoX86CompatFlags2Offset = 0x10;
        private const uint CompatFlags2OldFrameMetrics = 0x20000000;
        private const uint ClientInfoFromOtherThread = 0x10;
        private const int Win32ClientInfoDesktopSlot = 4;
        private const int Win32ClientInfoNextHookSlot = 6;
        private const int Win32ClientInfoHookFlagsSlot = 7;
        private const int Win32ClientInfoSendResultSlot = 13;
        private const ulong UserDeskInfoWindowOffset = 0x08;
        private const ulong UserDeskInfoHooksOffset = 0x10;
        private const ulong UserDeskInfoFlagsOffset = 0x40;
        private const uint DeskInfoComposited = 0x1;
        private const int Win32ClientInfoActiveWindowSlot = 8;
        private const int Win32ClientInfoThreadInfoSlot = 35;

        // The SysWOW64 user32 reads this pointer 4 bytes below the x64 slot in the native TEB (ClientThreadSetup).
        private const ulong Win32ClientInfoWow64ThreadInfoOffset = 0x114;
        private const int Win32ClientInfoFocusInfoSlot = 12;
        private const uint ClientFocusInfoSize = 0x40;
        private const ulong ClientFocusInfoFocusOffset = 0x20;
        private const ulong ClientFocusInfoActiveOffset = 0x28;

        private const ulong ClientFocusInfoNewInputOffset = 0x04;
        private const ulong ClientFocusInfoWakeBitsOffset = 0x08;
        internal const uint QueueStatusRawInput = 0x0400;
        private const uint ClientThreadInfoSize = 0x40;
        private const int Win32ClientInfoActiveWindowPointerSlot = 9;
        private const int Win32ClientInfoCoreMessagingSlot = 61;
        private const ulong UserSharedInfoMirrorSize = 0x1B54;

        private const ulong UserServerInfoSize = 0x2000;

        // NT: IsIMMEnabledSystem. user32 loads imm32 for it, and imm32 keeps user32 loaded.
        private const uint UserServerInfoInputMethods = 0x4;
        private const ulong UserServerInfoWindowExtraOffset = 0x148;
        private const ulong UserServerInfoSysClassAtomOffset = 0x364;
        private const int UserServerInfoSysClassCount = 25;

        private const ulong UserServerInfoDpiBlockOffset = 104 * 49;
        private const int UserServerInfoDpiBlockSize = 104;
        private const int UserServerInfoDpiBlockCount = 18;
        private const int UserServerInfoDpiCharWidthOffset = 32;
        private const int UserServerInfoDpiCharHeightOffset = 36;
        private const int UserServerInfoDpiTextMetricsOffset = 40;
        private const int DpiPlateauBase = 72;
        private const int UnawareDpiBlock = 1;
        private const int DpiPlateauStep = 24;
        private const string CharDimensionSample = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
        private static readonly ushort[] UserServerInfoWindowExtraBytes =
        {
            0x50, // Scrollbar.
            0x00, // Icon title.
            0x18, // Menu.
            0x00, // Desktop.
            0x00, // Default window procedure.
            0x04, // Message-only window.
            0x00, // Task switch window.
            0x08, // Button.
            0x08, // Combo box.
            0x08, // Combo list box.
            0x1E, // Dialog.
            0x08, // Edit.
            0x08, // List box.
            0x00, // MDI client.
            0x08, // Static.
            0x08, // IME.
            0x08, // Ghost.
        };

        private const ulong UserServerInfoMessageFontOffset = 0x138C;
        private const ulong UserServerInfoMessageBoxStringsOffset = 0x3A4;
        private const int MessageBoxStringStride = 40;
        private const int MessageBoxStringCaptionBytes = 32;
        private const ulong UserServerInfoBorderWidthOffset = 0x1454;
        private const ulong UserServerInfoBitsPixelOffset = 0x1B54;
        private const ulong UserServerInfoLogPixelsOffset = 0x1B56;
        private const ulong UserServerInfoProcessDpiGenerationOffset = 0x1B66;
        private const ulong UserServerInfoOemToAnsiOffset = 0x564;
        private const ulong UserServerInfoAnsiToOemOffset = 0x664;
        private const int OemTranslationTableSize = 256;
        private const byte OemTranslationDefaultChar = (byte)'_';
        private const string NlsCodePageKey = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Nls\\CodePage";
        private const uint Utf8CodePage = 65001;
        internal const int RegNone = 0;
        internal const int RegSz = 1;
        internal const int RegExpandSz = 2;
        internal const int RegBinary = 3;
        internal const int RegDword = 4;
        internal const int RegMultiSz = 7;
        internal const int RegQword = 11;

        // aiSysMet, then one block of DPI dependent metrics per DPI plateau.
        private const ulong UserServerInfoSystemMetricsOffset = 0x768;
        private const int UserSystemMetricCount = 97;
        private const ulong UserServerInfoDpiMetricsOffset = 0x8EC;
        private const int UserDpiMetricSlotCount = 30;
        private const int SmCxMinSpacing = 47;
        private const int SmCyMinSpacing = 48;
        private const int SmCxMinimized = 57;
        private const int SmCyMinimized = 58;
        private const int MinimizedWidth96 = 154;
        private const int MinimizedExtra = 6;

        private static readonly (int Index, int Value)[] UserFixedSystemMetrics =
        {
            (5, 1), (6, 1), (7, 3), (8, 3), (19, 1), (36, Win32kHelper.DoubleClickSize), (37, Win32kHelper.DoubleClickSize), (43, 5), (45, 2), (46, 2), (56, 8), (63, 3),
            (68, 4), (69, 4), (75, 1), (80, 1), (81, 1), (82, 1), (83, 1), (84, 1), (85, 4),
        };

        // Windows defaults at 96 DPI, in user32's slot order.
        private static readonly int[] UserDpiMetrics96 =
        {
            17, 17, 23, 17, 17, 32, 32, 32, 32, 20, 17, 17, 22, 22, 4, 4, 136, 39, 75, 75, 16, 16, 23, 22, 22, 19, 19, 15, 15, 4,
        };
        internal const int DpiMetricVScrollWidth = 0;
        internal const int DpiMetricHScrollHeight = 1;
        internal const int DpiMetricVThumb = 3;
        internal const int DpiMetricHThumb = 4;
        internal const int DpiMetricIconWidth = 5;
        internal const int DpiMetricIconHeight = 6;
        internal const int DpiMetricVScrollArrow = 10;
        internal const int DpiMetricHScrollArrow = 11;
        internal const int DpiMetricCaptionWidth = 12;
        internal const int DpiMetricCaptionHeight = 13;
        internal const int DpiMetricFrameWidth = 14;
        internal const int DpiMetricFrameHeight = 15;
        internal const int DpiMetricMinimumWidth = 16;
        internal const int DpiMetricMinimumHeight = 17;
        internal const int DpiMetricMenuWidth = 25;
        internal const int DpiMetricMenuHeight = 26;
        internal const int DpiMetricMenuCheck = 27;
        internal const int DpiMetricPaddedBorder = 29;
        private const ulong UserServerInfoKeyStateGenerationOffset = 0x1B48;
        private const ulong UserServerInfoAsyncKeyStateGenerationOffset = 0x1B4C;
        private const ulong UserServerInfoPreferencesOffset = 0x1B5C;

        // NT: the UserPreferencesMask bits user32 tests for keyboard cues, UI effects and list animations.
        private const uint UserServerInfoPreferenceBits = 0x8000002C;
        internal const int LogFontSize = 92;
        internal const int LogFontFaceNameOffset = 28;
        internal const int LogFontFaceNameChars = 32;
        private const int MessageFontPointSize = 9;
        private const string MessageFontFace = "Segoe UI";
        private const int MessageFontWeight = 400;
        private const byte MessageFontCharSet = 1;

        internal const int NonClientMetricsSize = 504;
        internal const int IconMetricsSize = 108;
        private const int NonClientBorderWidthOffset = 4;
        private const int WindowBorderWidth = 1;
        private const int IconTitleWrap = 1;

        // NONCLIENTMETRICSW offsets and SERVERINFO metric slots.
        private static readonly (int Offset, int Slot)[] NonClientMetricSlots =
        {
            (8, 0), (12, 10), (16, 12), (20, 13), (116, 23), (120, 24), (216, 25), (220, 26), (500, 29),
        };

        // Caption, small caption, menu, status and message fonts.
        private static readonly int[] NonClientFontOffsets = { 24, 124, 224, 316, 408 };

        private static readonly (int Offset, int Slot)[] IconMetricSlots = { (4, 18), (8, 19) };
        private const int IconMetricsTitleWrapOffset = 12;
        private const int IconMetricsFontOffset = 16;

        private const int MaxWindowAncestorDepth = 32;

        // Parents that several processes write can form a circle.
        internal const int MaxWindowNesting = 256;

        // user32 answers GetSysColor from the first array and GetSysColorBrush from the second.
        private const ulong UserServerInfoSystemColorOffset = 0x11D8;
        private const ulong UserServerInfoSystemBrushOffset = 0x1258;
        private static readonly uint[] UserSystemColors =
        {
            0x00C8C8C8, 0x00000000, 0x00D1B499, 0x00DBCDBF, 0x00F0F0F0, 0x00FFFFFF, 0x00646464, 0x00000000,
            0x00000000, 0x00000000, 0x00B4B4B4, 0x00FCF7F4, 0x00ABABAB, 0x00D77800, 0x00FFFFFF, 0x00F0F0F0,
            0x00A0A0A0, 0x006D6D6D, 0x00000000, 0x00000000, 0x00FFFFFF, 0x00696969, 0x00E3E3E3, 0x00000000,
            0x00E1FFFF, 0x00000000, 0x00CC6600, 0x00EAD1B9, 0x00F2E4D7, 0x00FF9933, 0x00F0F0F0,
        };
        private bool SystemColorsPublished;
        private readonly ulong[] SystemColorBrushes = new ulong[31];
        private const ulong UserMessageBitmaskSize = 0x80;

        private const int UserSharedInfoMessageTablesOffset = 0x28;
        private const int UserSharedInfoMessageTableSize = 0x10;
        internal const int UserSharedInfoMessageTableCount = Win32kHelper.FnidCount + 2;
        internal const int UserDefWindowMessageTableIndex = Win32kHelper.FnidCount;
        internal const uint UserMessageBitmaskLastMessage = 0x3FF;

        internal static int UserSharedInfoMessageTableOffset(int Index)
        {
            return UserSharedInfoMessageTablesOffset + Index * UserSharedInfoMessageTableSize;
        }
        private ulong UserMessageBitmaskAddress;
        private const uint GdiHandleEntryCount = 0x1000;
        private const uint GdiHandleEntrySize = 0x18;

        private const int GdiHandleTypeMask = 0x7F;
        private const int GdiHandleStockBit = 0x80;
        private const int GdiHandleUniqShift = 8;

        private ulong GdiHandleTableAddress;
        private ushort NextGdiHandleIndex = 1;
        private readonly Stack<ushort> FreeGdiHandleIndices = new();
        private readonly byte[] GdiHandleUniq = new byte[GdiHandleEntryCount];
        private readonly ulong[] GdiHandleAttributes = new ulong[GdiHandleEntryCount];
        private const int EnumCurrentSettings = -1;
        private const ushort DevModeSize = 0xDC;
        private const int DevModeOffsetSize = 0x44;
        private const int DevModeOffsetDisplayFrequency = 0xB8;
        private const uint DefaultDisplayFrequency = 60;
        private uint PrimaryDisplayFrequency;
        internal Win32kClipboard Clipboard;
        internal readonly WindowHooks Hooks;
        internal readonly DdeInstances Dde;

        // A null handle names it. The session has one, but keys of two processes never meet.
        internal readonly WinKeyedEvent SystemKeyedEvent = new WinKeyedEvent { Name = "SystemKeyedEvent" };

        internal const byte UserHandleTypeWindow = 1;
        internal const byte UserHandleTypeMenu = 2;
        internal const byte UserHandleTypeCursor = 3;
        internal const byte UserHandleTypeHook = 5;
        private const byte UserHandleTypeCallProc = 7;
        internal const byte UserHandleTypeAccelerator = 8;
        internal const byte UserHandleTypeDdeAccess = 9;
        private const byte UserHandleTypeMonitor = 0xC;
        private ulong UserPrimaryMonitorHandle;
        private ulong UserServerInfoAddress;
        private ulong UserDesktopInfoAddress;
        private ulong UserPrimaryMonitorAddress;

        // NT keeps this per monitor (tagMONITOR +0x4A) for the whole session.
        internal ushort TiledWindowCount;
        private const uint DpiChangeRectSize = 0x10;
        private ulong DpiChangeRectAddress;
        private ulong UserSharedInfoMirrorAddress;
        public ulong ActiveWindow
        {
            get => ActiveWindowHandle;
            set
            {
                if (value != ActiveWindowHandle)
                    ActivationChanges++;
                ActiveWindowHandle = value;
            }
        }

        private ulong ActiveWindowHandle;
        internal uint ActivationChanges { get; private set; }
        public ulong FocusWindow;
        // Ordinal: the result keeps the input's case.
        private readonly Dictionary<string, LinkedListNode<(string Input, string Normalized)>> _normalizedPathCache = new(StringComparer.Ordinal);
        private readonly LinkedList<(string Input, string Normalized)> _normalizedPathOrder = new();

        public WinSysHelper(BinaryEmulator Emulator)
        {
            this.Emulator = Emulator;
            GamepadNodes = new GamepadNodes(Emulator.Gamepads);
            HostProcess = System.Diagnostics.Process.GetCurrentProcess();
            HostUserTimeAtBoot = HostProcess.UserProcessorTime;
            HostKernelTimeAtBoot = HostProcess.PrivilegedProcessorTime;
            HandleManager = new HandleManager(Emulator);
            HostJobs = new HostJobs(Emulator.WakeSignal);
            RemoteThreads = new RemoteThreads(Emulator);
            Hooks = new WindowHooks(Emulator);
            ForeignFrames = new ForeignFrames(Emulator);
            Dde = new DdeInstances(Emulator);
            SyntheticVolumeGuid = Guid.NewGuid().ToString("D").ToLowerInvariant();

            GlobalDosDevices = new WinObjectDirectory(GlobalDosDevicesPath, AccessMask.ReadControl | AccessMask.DirectoryQuery | AccessMask.DirectoryTraverse, AccessMask.None, AccessMask.ReadControl | AccessMask.SymbolicLinkQuery);
            foreach ((string Name, string Target) in GlobalDosDeviceLinks)
                GlobalDosDevices.AddLink(Name, Target);
            foreach (char Letter in VolumeLetters)
            {
                GlobalDosDevices.AddLink(Letter + ":", WindowsStorageDeviceSupport.VolumeNameOf(Letter));
                GlobalDosDevices.AddLink(VolumeLinkOf(Letter), WindowsStorageDeviceSupport.VolumeNameOf(Letter));
            }

            DosDevices = new WinObjectDirectory($"\\Sessions\\0\\DosDevices\\{(uint)(WinToken.InteractiveLogonId >> 32):x8}-{(uint)WinToken.InteractiveLogonId:x8}", AccessMask.DirectoryAllAccess, AccessMask.None, AccessMask.SymbolicLinkAllAccess, GlobalDosDevices);
            DosDevices.AddLink("Global", "\\Global??");

            string Session = WinToken.InteractiveSessionDirectory;
            AccessMask LinkQuery = AccessMask.ReadControl | AccessMask.SymbolicLinkQuery;
            AccessMask QueryTraverse = AccessMask.DirectoryQuery | AccessMask.DirectoryTraverse;
            AccessMask GlobalAccess = AccessMask.ReadControl | QueryTraverse | AccessMask.DirectoryCreateObject | AccessMask.DirectoryCreateSubdirectory;
            GlobalNamedObjects = new WinObjectDirectory(GlobalNamedObjectsPath, GlobalAccess, AccessMask.None, LinkQuery);
            SessionNamedObjects = new WinObjectDirectory(Session + "\\BaseNamedObjects", AccessMask.DirectoryAllAccess, AccessMask.None, AccessMask.SymbolicLinkQuery);
            WinObjectDirectory SessionLinks = new WinObjectDirectory("\\Sessions\\BNOLINKS", AccessMask.ReadControl | QueryTraverse, AccessMask.None, LinkQuery);
            AppContainerNamedObjects = new WinObjectDirectory(Session + "\\AppContainerNamedObjects", AccessMask.DirectoryAllAccess, QueryTraverse, AccessMask.None);

            AddNamedObjectLinks(GlobalNamedObjects, "\\Sessions\\0\\AppContainerNamedObjects", SessionLinks.Path);
            AddNamedObjectLinks(SessionNamedObjects, AppContainerNamedObjects.Path, SessionLinks.Path);
            GlobalNamedObjects.AddDirectory("Restricted", GlobalAccess, AccessMask.None, LinkQuery).AddLink("Global", GlobalNamedObjects.Path);
            SessionNamedObjects.AddDirectory("Restricted", QueryTraverse, AccessMask.None, AccessMask.SymbolicLinkQuery).AddLink("Global", GlobalNamedObjects.Path);
            SessionLinks.AddLink("0", GlobalNamedObjects.Path);
            SessionLinks.AddLink(WinToken.InteractiveSessionId.ToString(), SessionNamedObjects.Path);
            NamedObjectRoots = new[] { GlobalNamedObjects, SessionNamedObjects, SessionLinks, AppContainerNamedObjects };

            // Before any handle of this process, so every inherited one keeps its value.
            ulong[] InheritedStd = ProcessInheritance.Apply(Emulator, this, out byte[] InheritedIdentity, out uint GuestParent);
            KuserSharedData = new KuserSharedDataManager(Emulator);
            Taskbar = new Win32k.Taskbar(Emulator);
            PID = AdoptHostProcessId();
            WinToken OwnToken = TakeLaunchToken(InheritedIdentity);

            // Must be set before startup is published. The creator reports it as the new process's thread.
            InitialThreadId = GenerateRandomPID();

            // A guest spawned by another guest has a real parent in the session, and a check for
            // "who started me" has to see the creator rather than an invented shell.
            if (GuestParent != 0)
                PIDs.Add(GuestParent);

            PPID = GuestParent != 0 ? GuestParent : GenerateRandomPID();
            uint ShellPID = GuestParent != 0 ? GenerateRandomPID() : PPID;
            string FileName = null;
            BinaryFile Binary = Emulator._binary;
            if (Emulator.GuestImagePath != null)
            {
                try
                {
                    FileName = GeneralHelper.IO.GetWindowsFileName(Emulator.GuestImagePath);
                }
                catch
                {
                }
            }

            DesktopWindowTitle = string.IsNullOrWhiteSpace(FileName) ? "Brovan" : FileName;

            Steam = SteamAppContext.Resolve(Emulator, GenerateRandomPID());

            bool MakesConsole = TryMakeConsole();
            if (MakesConsole && Binary.IsConsoleImage && InheritedStartup is { NamesStandardHandles: false })
                Array.Clear(InheritedStd);

            STD_IN = InheritedStandardHandle(InheritedStd[0]);
            STD_OUT = InheritedStandardHandle(InheritedStd[1]);
            STD_ERR = InheritedStandardHandle(InheritedStd[2]);

            if (Binary.IsConsoleImage)
            {
                if (MakesConsole)
                {
                    AddConsoleStandardHandles();
                }
                else
                {
                    STD_IN ??= new WinHandle { Handle = InheritedStd[0] };
                    STD_OUT ??= new WinHandle { Handle = InheritedStd[1] };
                    STD_ERR ??= new WinHandle { Handle = InheritedStd[2] };
                }
            }
            else if (!InheritedStandardHandles)
            {
                STD_IN ??= HandleManager.AddHandle(new WinFile { Mode = WinFile.FILE_SYNCHRONOUS_IO_NONALERT }, AccessMask.None);
                STD_OUT ??= HandleManager.AddHandle(new WinFile { Mode = WinFile.FILE_SYNCHRONOUS_IO_NONALERT }, AccessMask.FileWriteData);
                STD_ERR ??= STD_OUT;
            }
            uint WininitPID = GenerateRandomPID();
            uint ServicesPID = GenerateRandomPID();
            uint WinlogonPID = GenerateRandomPID();
            int MsMpRand = RandomGen.Next();
            uint FirefoxParent = GenerateRandomPID();
            WinProcesses = new List<WinProcess> {
                new WinProcess{ PID = 0, PPID = 0, Name = "System Idle Process", Path = null, Status = ProtectionStatus.Unaccessible, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = 4, PPID = 0, Name = "System", Path = "C:\\Windows\\System32\\ntoskrnl.exe", Status = ProtectionStatus.Full, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = 4, Name = "Secure System", Path = "C:\\Windows\\System32\\securekernel.exe", Status = ProtectionStatus.SecureFull, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = 4, Name = "Registry", Path = "Registry", Status = ProtectionStatus.Full, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = 4, Name = "smss.exe", Path = "C:\\Windows\\System32\\smss.exe", Status = ProtectionStatus.LightTCB, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = 4, Name = "Memory Compression", Path = "MemCompression", Status = ProtectionStatus.Full, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = PID, PPID = PPID, Name = FileName, Path = Emulator.GuestImagePath, Status = ProtectionStatus.None, Critical = false, Arch = Binary.Architecture, MainThreadId = InitialThreadId, PrimaryToken = OwnToken },
                new WinProcess{ PID = ShellPID, PPID = GenerateRandomPID(), Name = "explorer.exe", Path = "C:\\Windows\\explorer.exe", Status = ProtectionStatus.None, RunningUser = User.Standard, Critical = false, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = FirefoxParent, PPID = ShellPID, Name = "firefox.exe", Arch = BinaryArchitecture.x64, Critical = false, Path = "C:\\Program Files\\Mozilla Firefox\\firefox.exe", RunningUser = User.Standard, Status = ProtectionStatus.None},
                new WinProcess{ PID = GenerateRandomPID(), PPID = FirefoxParent, Name = "crashhelper.exe", Arch = BinaryArchitecture.x64, Critical = false, Path = "C:\\Program Files\\Mozilla Firefox\\crashhelper.exe", RunningUser = User.Standard, Status = ProtectionStatus.None},
                new WinProcess{ PID = WininitPID, PPID = GenerateRandomPID(), Name = "wininit.exe", Path = "C:\\Windows\\System32\\wininit.exe", Status = ProtectionStatus.LightTCB, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = ServicesPID, PPID = WininitPID, Name = "services.exe", Path = "C:\\Windows\\System32\\services.exe", Status = ProtectionStatus.LightTCB, RunningUser = User.System, SeedPrivileges = LogonPrivileges.ServicesProcess, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = WinlogonPID, PPID = GenerateRandomPID(), Name = "winlogon.exe", Path = "C:\\Windows\\System32\\winlogon.exe", Status = ProtectionStatus.None, RunningUser = User.System, Critical = false, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = WinlogonPID, Name = "dwm.exe", Path = "C:\\Windows\\System32\\dwm.exe", Status = ProtectionStatus.None, RunningUser = User.WindowManager, Critical = false, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = WinlogonPID, Name = "fontdrvhost.exe", Path = "C:\\Windows\\System32\\fontdrvhost.exe", Status = ProtectionStatus.None, RunningUser = User.FontManager, Critical = false, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = GenerateRandomPID(), Name = "csrss.exe", Path = "C:\\Windows\\System32\\csrss.exe", Status = ProtectionStatus.LightTCB, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = ServicesPID, Name = "MsMpEng.exe", Path = $"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.{MsMpRand.ToString()}\\MsMpEng.exe", Status = ProtectionStatus.LightAM, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
                new WinProcess{ PID = GenerateRandomPID(), PPID = ServicesPID, Name = "MpDefenderCoreService.exe", Path = $"C:\\ProgramData\\Microsoft\\Windows Defender\\Platform\\4.18.{MsMpRand.ToString()}\\MpDefenderCoreService.exe", Status = ProtectionStatus.LightAM, RunningUser = User.System, Critical = true, Arch = BinaryArchitecture.x64 },
            };

            if (Steam.Enabled)
            {
                WinProcesses.Add(new WinProcess { PID = Steam.ClientPid, PPID = ShellPID, Name = "steam.exe", Path = SteamAppContext.GuestExe, Status = ProtectionStatus.None, RunningUser = CurrentUser, Critical = false, Arch = BinaryArchitecture.x86 });
            }

            uint RegistrarPID = AddHostService(ServicesPID, User.LocalService).PID;
            WinProcess UserManagerProcess = AddHostService(ServicesPID, User.System);

            int RandomSvchostNumber = RandomGen.Next(10, 17);
            for (int i = 0; i < RandomSvchostNumber; i++)
            {
                WinProcesses.Add(new WinProcess { PID = GenerateRandomPID(), PPID = ServicesPID, Name = "svchost.exe", Path = "C:\\Windows\\System32\\svchost.exe", Status = ProtectionStatus.None, RunningUser = GenerateRandomSvchostUser(), Critical = true, Arch = BinaryArchitecture.x64 });
            }

            int RandomFirefoxNumber = RandomGen.Next(5, 10);
            for (int i = 0; i < RandomFirefoxNumber; i++)
            {
                WinProcesses.Add(new WinProcess { PID = GenerateRandomPID(), PPID = FirefoxParent, Name = "firefox.exe", Path = "C:\\Program Files\\Mozilla Firefox\\firefox.exe", Status = ProtectionStatus.None, RunningUser = User.Standard, Critical = false, Arch = BinaryArchitecture.x64 });
            }

            foreach (WinProcess Process in WinProcesses)
            {
                if (Process.PID == ShellPID)
                    ShellProcess = Process;

                if (Process.PID == PID)
                {
                    OwnProcess = Process;
                    InitializeProcessTimes(Process, Emulator.EmulatedTickCount64, false);
                }
                else
                    InitializeProcessTimes(Process, RandomGen.Next(60 * 1000, 2 * 60 * 60 * 1000), true);
            }

            RegManager.LoadBootHives();
            InitializeSyntheticRegistryDefaults();

            const ulong PreAllocSharedSectionSize = 0x10000;
            ulong PreAllocSharedBase = Emulator.MapUniqueAddress(PreAllocSharedSectionSize, MemoryProtection.ReadWrite);
            if (PreAllocSharedBase != 0)
            {
                WinSection Shared = new WinSection
                {
                    Name = "\\Windows\\SharedSection",
                    Size = PreAllocSharedSectionSize,
                    Protection = 0x04,
                    Attributes = 0,
                    BackingAddress = PreAllocSharedBase,
                    Initialized = false
                };
                WinSections.Add(Shared);
                TrackSectionRange(PreAllocSharedBase, PreAllocSharedSectionSize, SectionRangeKind.Backing, Shared);
            }

            foreach (string PortName in new[]
            {
                "\\Windows\\ApiPort",
                "\\Windows\\SbApiPort",
                RPC.Ports.CsrssPortHandler.SessionApiPortName,
                "\\RPC Control\\ntsvcs",
                "\\RPC Control\\lsarpc",
                "\\RPC Control\\samr",
                "\\RPC Control\\srvsvc",
                "\\RPC Control\\epmapper",
                "\\RPC Control\\svcctl",
                "\\RPC Control\\wkssvc",
                "\\RPC Control\\netlogon",
                "\\RPC Control\\winreg",
                "\\RPC Control\\atsvc",
                "\\RPC Control\\plugplay",
                "\\RPC Control\\tapsrv",
                "\\RPC Control\\keysvc",
                "\\RPC Control\\lsapolicylookup",
                RPC.Ports.LsarpcPortHandler.PortName,
                RPC.Ports.LsaSspiPortHandler.PortName,
                RPC.Ports.ProtectedStoragePortHandler.PortName,
            })
            {
                WinPorts.Add(new WinPort
                {
                    Name = PortName,
                    Handler = RPC.Ports.CsrssPortHandler.Handle
                });
            }

            foreach (string AudioPort in RPC.Ports.AudioSrvPortHandler.PortNames)
            {
                WinPorts.Add(new WinPort
                {
                    Name = AudioPort,
                    Handler = RPC.Ports.AudioSrvPortHandler.Handle
                });
            }

            WinPorts.Add(new WinPort
            {
                Name = RPC.Ports.DnsResolverPortHandler.PortName,
                Handler = RPC.Ports.DnsResolverPortHandler.Handle
            });

            RPC.HostApartment ShellApartment = new RPC.HostApartment(ShellProcess.PID, GenerateRandomPID());
            AddHostApartmentPort(ShellApartment);
            ShellRegistrar = new RPC.Shell.ActivatableApplicationRegistrar(ShellApartment);
            RPC.Ports.RpcssPortHandler.RegisterClass(this, RPC.Shell.ActivatableApplicationRegistrar.Class, ShellApartment, ShellRegistrar);
            RPC.Ports.RpcssPortHandler.RegisterClass(this, RPC.Shell.ServiceHostBrokerProvider.Class, ShellApartment, new RPC.Shell.ServiceHostBrokerProvider());

            RPC.Ports.CoreMessagingRegistrarPort CoreMessagingRegistrar = new RPC.Ports.CoreMessagingRegistrarPort { ProcessId = RegistrarPID, ThreadId = GenerateRandomPID() };
            WinPorts.Add(AlpcMessaging.CreateHostPort(RPC.Ports.CoreMessagingRegistrarPort.PortName, CoreMessagingRegistrar));
            ShellNavigation = RPC.CoreUI.NavigationServer.Create(this, CoreMessagingRegistrar, ShellProcess.PID, GenerateRandomPID());

            RPC.HostApartment UserManagerApartment = new RPC.HostApartment(UserManagerProcess.PID, GenerateRandomPID());
            AddHostApartmentPort(UserManagerApartment, SessionWide: true);
            UserManager = RPC.UserManager.UserManagerService.Create(this, UserManagerProcess, UserManagerApartment);

            // The kernel publishes these under \KernelObjects on every system. ntdll's commit-condition
            // path and CreateMemoryResourceNotification open them by name and expect them to exist.
            foreach (string ConditionName in new[]
            {
                "\\KernelObjects\\MaximumCommitCondition",
                "\\KernelObjects\\LowCommitCondition",
                "\\KernelObjects\\HighCommitCondition",
                "\\KernelObjects\\LowMemoryCondition",
                "\\KernelObjects\\HighMemoryCondition",
                "\\KernelObjects\\LowNonPagedPoolCondition",
                "\\KernelObjects\\HighNonPagedPoolCondition",
                "\\KernelObjects\\LowPagedPoolCondition",
                "\\KernelObjects\\HighPagedPoolCondition",
                "\\KernelObjects\\MemoryErrors",
            })
            {
                CreateEventHandle(ConditionName, 0, false, AccessMask.StandardRightsAll);
            }

            // services.exe signals this once the SCM is up. A caller that does not find it creates its own
            // and waits for a service controller that never arrives. winmm's audio path fast fails on that
            CreateEventHandle(GlobalNamedObjectsPath + "\\SvcctrlStartEvent_A3752DX", 0, true, AccessMask.EventAllAccess);

            // lsass.exe signals this once its packages are loaded, and sspicli asks for nothing before that.
            CreateEventHandle(RPC.Ports.LsaSspiPortHandler.ReadyEventName, 0, true, AccessMask.EventAllAccess);
        }

        public enum ExceptionType
        {
            Read = 0,
            Write = 1,
            Execute = 8
        }

        public class ExceptionInformation
        {
            internal const int RecordSize64 = 0x98;
            internal const int RecordSize32 = 0x50;
            internal const int MaximumParameters = 15;

            public ulong Address;
            public ExceptionType Type;
            public NTSTATUS Status;
            public ulong[] CustomParameters;
            public uint Flags;

            public ulong NestedRecord;

            // NT reports some traps at an address other than the context RIP.
            public ulong? ExceptionAddress;

            public ulong[] Parameters
            {
                get
                {
                    if (CustomParameters != null)
                        return CustomParameters;

                    if (Status == NTSTATUS.STATUS_ACCESS_VIOLATION ||
                        Status == NTSTATUS.STATUS_GUARD_PAGE_VIOLATION ||
                        Status == NTSTATUS.STATUS_IN_PAGE_ERROR)
                        return new[] { (ulong)Type, Address };

                    if (Status == NTSTATUS.STATUS_BREAKPOINT)
                        return SingleZeroParameter;

                    if (Type != 0 || Address != 0)
                        return new[] { (ulong)Type, Address };

                    return Array.Empty<ulong>();
                }
            }

            internal static readonly ulong[] SingleZeroParameter = new ulong[1];
        }

        internal enum SectionRangeKind
        {
            View,
            Backing,
            System,
            Image,
        }

        // The one index from an address to its section or image. Section is null for a system view and an image.
        private readonly record struct SectionRange(ulong Base, ulong End, SectionRangeKind Kind, bool GuestUnmaps, WinSection? Section,
            WinImageView? Image = null);

        // Sorted by base and disjoint. The address space lock covers it, the section views and their counts.
        private readonly List<SectionRange> SectionRanges = new();

        private int FindSectionRangeIndex(ulong Address)
        {
            Emulator.AddressSpace.AssertLocked(nameof(FindSectionRangeIndex));
            int Low = 0;
            int High = SectionRanges.Count - 1;
            int Found = -1;

            while (Low <= High)
            {
                int Middle = Low + ((High - Low) >> 1);
                if (SectionRanges[Middle].Base <= Address)
                {
                    Found = Middle;
                    Low = Middle + 1;
                }
                else
                {
                    High = Middle - 1;
                }
            }

            return Found;
        }

        internal void TrackSectionRange(ulong Base, ulong Size, SectionRangeKind Kind, WinSection? Section = null, bool GuestUnmaps = false,
            WinImageView? Image = null)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            int Index = FindSectionRangeIndex(Base);
            if (Index >= 0 && SectionRanges[Index].Base == Base)
                return;

            SectionRanges.Insert(Index + 1, new SectionRange(Base, Base + Size, Kind, GuestUnmaps, Section, Image));
        }

        private bool TryFindSectionRange(ulong Address, out int Index)
        {
            Index = FindSectionRangeIndex(Address);
            return Index >= 0 && Address < SectionRanges[Index].End;
        }

        internal void UntrackSectionRange(ulong Base)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            int Index = FindSectionRangeIndex(Base);
            if (Index >= 0 && SectionRanges[Index].Base == Base)
                SectionRanges.RemoveAt(Index);
        }

        internal bool TryMapStorage(IntPtr Storage, ulong Size, out ulong Base)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            return Emulator.TryFindFreeBaseAddress(Size, AllocationGranularity, Emulator.BaseAddress, Emulator.MaxAddress, out Base)
                && Emulator.MapSharedMemoryRegion(Base, Size, MemoryProtection.ReadWrite, Storage, PAGE_READWRITE, Base);
        }

        // A guest that freed the view may have put its own memory at the address.
        internal void UnmapStorage(ulong Base, IntPtr Storage)
        {
            if (Base != 0 && Emulator.GetHostPointer(Base, PageSize) == Storage)
                Emulator.UnmapMemoryRegion(Base);
        }

        // The caller keeps the storage, also after the guest unmaps the view.
        internal bool TryMapSystemView(IntPtr Storage, ulong Size, bool GuestUnmaps, bool NoChange, out ulong Base)
        {
            if (!TryMapStorage(Storage, Size, out Base))
                return false;

            TrackSectionRange(Base, Size, SectionRangeKind.System, GuestUnmaps: GuestUnmaps);
            if (NoChange)
                Emulator.MarkNoChangeView(Base);
            return true;
        }

        // The guest may have unmapped the view and put another one at its address.
        internal void UnmapSystemView(ulong Base, IntPtr Storage)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            int Index = FindSectionRangeIndex(Base);
            if (Base != 0 && Index >= 0 && SectionRanges[Index].Base == Base && Emulator.GetHostPointer(Base, PageSize) == Storage)
                RemoveSystemView(Index);
        }

        private void RemoveSystemView(int Index)
        {
            SectionRange Range = SectionRanges[Index];
            SectionRanges.RemoveAt(Index);
            ForgetLockedPages(Range.Base, Range.End);
            Emulator.ReleaseAllocation(Range.Base, Range.End);
        }

        public bool IsSectionViewAddress(ulong Address)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            return TryFindSectionRange(Address, out int Index) && SectionRanges[Index].Kind != SectionRangeKind.Image;
        }

        // A gap between the image's regions can hold a private allocation, which is not part of the view.
        internal WinImageView? FindMappedImageViewByAddress(ulong Address)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            return TryFindSectionRange(Address, out int Index) && SectionRanges[Index].Image is WinImageView View
                && Emulator.TryFindMemoryRegion(Address, out MemoryRegion Region) && IsRegionOfImage(Region, View)
                ? View
                : null;
        }

        private static bool IsRegionOfImage(in MemoryRegion Region, WinImageView View)
            => (Region.Flags & AllocationType.Image) != 0 && Region.AllocationBase == View.Base;

        // NT: a section view, data or image, of any kind; Region is the region at Address.
        internal bool IsViewAddress(ulong Address, in MemoryRegion Region)
            => (Region.Flags & AllocationType.Image) != 0 || IsSectionViewAddress(Address);

        internal bool TryFindSectionView(ulong Address, out WinSectionView View) => TryFindSectionView(Address, out _, out View);

        internal bool TryFindSectionView(ulong Address, out WinSection Section, out WinSectionView View)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            if (TryFindSectionRange(Address, out int Index) && SectionRanges[Index] is { Kind: SectionRangeKind.View, Section: not null } Range
                && Range.Section.TryFindView(Address, out View))
            {
                Section = Range.Section;
                return true;
            }

            Section = null!;
            View = default;
            return false;
        }

        // The section a view or a backing range maps at Address, with its offset there and the bytes left in that range.
        internal WinSection? FindSectionAt(ulong Address, out ulong SectionOffset, out ulong Remaining)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            SectionOffset = 0;
            Remaining = 0;
            if (!TryFindSectionRange(Address, out int Index) || SectionRanges[Index].Section is not WinSection Section)
                return null;

            if (SectionRanges[Index].Kind == SectionRangeKind.Backing)
            {
                SectionOffset = Address - Section.BackingAddress;
                Remaining = Section.Size - SectionOffset;
                return Section;
            }

            if (!Section.TryFindView(Address, out WinSectionView View))
                return null;

            SectionOffset = View.Offset + (Address - View.Base);
            Remaining = View.Size - (Address - View.Base);
            return Section;
        }

        // NT: a committed page belongs to the section, so every view shows it, with the protection of that view.
        internal bool ShowCommitInOtherViews(ulong Address, ulong Size)
        {
            if (!TryFindSectionRange(Address, out int RangeIndex) || SectionRanges[RangeIndex].Kind != SectionRangeKind.View)
                return true;

            WinSection? Section = SectionRanges[RangeIndex].Section;
            if (Section?.Views == null || Section.Views.Count < 2 || Section.Storage != IntPtr.Zero || !Section.TryFindView(Address, out WinSectionView Source))
                return true;

            ulong SectionOffset = Source.Offset + (Address - Source.Base);
            foreach (WinSectionView View in Section.Views)
            {
                if (View.Base != Source.Base && !ShowPagesOfView(View.Base, View.Offset, View.Size, Address, SectionOffset, Size))
                    return false;
            }

            return true;
        }

        internal bool ShowCommittedPages(WinSection Section, ulong ViewBase, ulong SectionOffset, ulong ViewSize)
        {
            if (Section.Views == null)
                return true;

            foreach (WinSectionView Source in Section.Views)
            {
                if (!ShowPagesOfView(ViewBase, SectionOffset, ViewSize, Source.Base, Source.Offset, Source.Size))
                    return false;
            }

            return true;
        }

        private bool ShowPagesOfView(ulong ViewBase, ulong ViewOffset, ulong ViewSize, ulong SourceBase, ulong SourceOffset, ulong SourceSize)
        {
            ulong Start = Math.Max(ViewOffset, SourceOffset);
            ulong End = Math.Min(ViewOffset + ViewSize, SourceOffset + SourceSize);
            if (Start >= End || Emulator.ShowSharedPages(ViewBase + (Start - ViewOffset), SourceBase + (Start - SourceOffset), End - Start))
                return true;

            Utils.LogError($"[Section] The view at 0x{ViewBase:X} does not show 0x{End - Start:X} committed bytes at section offset 0x{Start:X}: {Emulator._emulator.GetLastError()}.");
            return false;
        }

        // What an unmap leaves for after its address space scope, both under KernelLock: the release of a section that
        // lost a view, and the module list and loader tracker of an image.
        internal readonly record struct UnmapTail(WinSection? Section, WinImageView? Image);

        internal readonly WinImageLayoutCache.CopyAllowance ImageCopyAllowance = new WinImageLayoutCache.CopyAllowance();

        // For a caller under KernelLock that unmaps a view it made. An image at the address is not such a view.
        public bool UnmapViewOfSection(ulong BaseAddress)
        {
            bool Unmapped = TryUnmapView(BaseAddress, Images: false, out UnmapTail Tail);
            FinishUnmap(Tail);
            return Unmapped;
        }

        // Every kind needs only the address space. The caller runs FinishUnmap once it holds no address space scope.
        internal bool TryUnmapView(ulong BaseAddress, bool Images, out UnmapTail Tail)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            Tail = default;
            if (BaseAddress == 0 || !TryFindSectionRange(BaseAddress, out int RangeIndex))
                return false;

            if (SectionRanges[RangeIndex].Kind != SectionRangeKind.Image)
                return UnmapIndexedView(BaseAddress, RangeIndex, out Tail);

            return Images && Emulator.TryFindMemoryRegion(BaseAddress, out MemoryRegion Region) && IsRegionOfImage(Region, SectionRanges[RangeIndex].Image!)
                && UnmapImageView(RangeIndex, out Tail);
        }

        internal void FinishUnmap(in UnmapTail Tail)
        {
            if (Tail.Section != null && MayRelease(Tail.Section))
            {
                if (!Emulator.KernelLockCovered)
                    WindowsGuest.SyscallDomainStats.FellBack(WindowsGuest.SyscallDomainStats.Reason.SectionRelease);
                using (Emulator.EnterKernelLockScope())
                    ReleaseSectionIfUnreferenced(Tail.Section);
            }

            if (Tail.Image != null)
            {
                if (!Emulator.KernelLockCovered)
                    WindowsGuest.SyscallDomainStats.FellBack(WindowsGuest.SyscallDomainStats.Reason.ImageUnmap);
                using (Emulator.EnterKernelLockScope())
                {
                    ImageCopyAllowance.Return(Tail.Image.Module.CopyAllowanceTaken);
                    Tail.Image.Module.CopyAllowanceTaken = 0;
                    ForgetUnmappedImage(Tail.Image);
                }
            }
        }

        private bool UnmapIndexedView(ulong BaseAddress, int RangeIndex, out UnmapTail Tail)
        {
            Tail = default;
            SectionRange Range = SectionRanges[RangeIndex];
            if (Range.Kind == SectionRangeKind.System)
            {
                if (!Range.GuestUnmaps)
                    return false;

                RemoveSystemView(RangeIndex);
                return true;
            }

            WinSection Section = Range.Section!;
            if (Range.Kind == SectionRangeKind.Backing)
            {
                if (Section.BackingViewCount == 0)
                    return false;

                Section.BackingViewCount--;
                if (Section.MappedViewCount > 0)
                    Section.MappedViewCount--;

                ForgetLockedPages(Section.BackingAddress, Section.BackingAddress + Section.Size);
                Tail = new UnmapTail(Section, null);
                return true;
            }

            // A section that keeps its storage in the views themselves has to forget the range as it goes
            // away, or a later view of the same section offset would alias pages that are no longer mapped.
            if (!Section.RemoveViewContaining(BaseAddress, out WinSectionView Removed))
                return false;

            UntrackSectionRange(Removed.Base);

            if (Section.MappedViewCount > 0)
                Section.MappedViewCount--;

            if (Section.BackingAddress == Removed.Base)
                Section.BackingAddress = 0;

            bool UnmappedView = Emulator.ReleaseAllocation(Removed.Base, Removed.Base + Removed.Size);
            if (Removed.PrivateStorage != IntPtr.Zero)
                Emulator._emulator.ReleaseSharedStorage(Removed.PrivateStorage);
            ForgetLockedPages(Removed.Base, Removed.Base + Removed.Size);
            Tail = new UnmapTail(Section, null);
            return UnmappedView;
        }

        private bool UnmapImageView(int RangeIndex, out UnmapTail Tail)
        {
            Tail = default;
            WinImageView View = SectionRanges[RangeIndex].Image!;
            ulong End = View.Base + View.Size;

            if (!Emulator.ReleaseAllocation(View.Base, End))
                return false;

            SectionRanges.RemoveAt(RangeIndex);
            ForgetLockedPages(View.Base, End);
            Tail = new UnmapTail(null, View);
            return true;
        }

        // A load that took the base again before this ran keeps its module marked loaded. A view the guest's loader list
        // never held changes nothing the tracker mirrors. The view of a second load at one base has a module that the
        // tracker did not mark, so the base answers as well.
        private void ForgetUnmappedImage(WinImageView View)
        {
            if (View.Module.IsSectionView && LdrTracker?.HasRead(View.Base) != true)
                return;

            bool Reused;
            using (Emulator.AddressSpace.Hold())
                Reused = TryFindSectionRange(View.Base, out int Index) && SectionRanges[Index].Kind == SectionRangeKind.Image;

            if (!Reused)
            {
                WinModule? Loaded = WinModules.FirstOrDefault(M => M != null && M.MappedBase == View.Base);
                if (Loaded != null)
                    Loaded.Initialized = false;
            }

            LdrTracker?.NotifyImageUnmapped(View.Base);
        }

        // A section that lost its last view and has no handle left; the release itself needs KernelLock.
        internal bool MayRelease(WinSection Section)
        {
            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            return Section.MappedViewCount == 0 && !Section.Released && HandleManager.CountHandlesByObjectId(Section.ObjectId) == 0;
        }

        internal void ReleaseSectionIfUnreferenced(WinSection Section)
        {
            if (RankedLock.OrderChecked && !Emulator.KernelLockCovered)
                RankedLock.FailOrder("A section release runs without KernelLock.");

            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            if (Section.Released || Section.MappedViewCount != 0)
                return;

            if (HandleManager.CountHandlesByObjectId(Section.ObjectId) != 0)
                return;

            if (Section.BackingAddress != 0)
            {
                ForgetLockedPages(Section.BackingAddress, Section.BackingAddress + Section.Size);
                Emulator.UnmapMemoryRegion(Section.BackingAddress);
                UntrackSectionRange(Section.BackingAddress);
                Section.BackingAddress = 0;
            }

            ReleaseSectionStorage(Section);
            Section.Fill?.CloseFile();
            Section.Released = true;
            Section.ReleaseFileStream();
            WinSections.Remove(Section);
        }

        // Under KernelLock and the address space lock.
        private void ReleaseSectionStorage(WinSection Section)
        {
            if (Section.Storage == IntPtr.Zero)
                return;

            Emulator._emulator.ReleaseSharedStorage(Section.Storage);
            Section.Storage = IntPtr.Zero;
            if (Section.File is not { } File)
                return;

            Section.File = null;
            EndingFiles.RemoveAll(static Ending => Ending.File.IsDisposed);
            if (!File.IsDisposed)
                EndingFiles.Add((File, Section.Path, Environment.TickCount64));
        }

        /// <param name="ExceptionInformation">Optional exception parameters (up to 15).</param>
        public void InvokeException(NTSTATUS Exception, ExceptionInformation ExceptionInformation = null)
        {
            if (Emulator == null)
                return;

            if (Emulator._binary == null)
                return;

            if (ExceptionInformation == null)
                ExceptionInformation = new ExceptionInformation { Status = Exception };
            else
                ExceptionInformation.Status = Exception;

            WinModule ntdll = WinModules.FirstOrDefault(m => m.Name != null && m.Name.Equals("ntdll.dll", StringComparison.OrdinalIgnoreCase));
            if (ntdll == null)
            {
                Emulator.TriggerEventMessage("[-] InvokeException failed: ntdll.dll is not loaded.", LogFlags.Issues);
                return;
            }

            WindowsThreadState State = WinEmulatedThread.GetState(Emulator.CurrentThread);
            State.DropIoEvent();
            ulong dispatcher = State.ExceptionFunc;
            if (dispatcher == 0)
            {
                dispatcher = GetExportAddress(ntdll, "KiUserExceptionDispatcher");
                if (dispatcher == 0 && ntdll.ExportsByName != null && ntdll.ExportsByName.TryGetValue("KiUserExceptionDispatcher", out ulong originalVa))
                {
                    dispatcher = Emulator.TranslateVirtualAddress(originalVa, "ntdll.dll");
                }
                WinEmulatedThread.GetState(Emulator.CurrentThread).ExceptionFunc = dispatcher;
            }

            if (dispatcher == 0)
            {
                Emulator.TriggerEventMessage("[-] InvokeException failed: KiUserExceptionDispatcher export was not found.", LogFlags.Issues);
                return;
            }

            bool Dispatched = PointerSize == 4
                ? DispatchExceptionX86(dispatcher, Exception, ExceptionInformation)
                : DispatchExceptionX64(dispatcher, Exception, ExceptionInformation);

            // NT sends an exception whose frame does not fit on the stack to the second chance (KiDispatchException).
            if (!Dispatched)
                NtTerminateProcess.TerminateCurrentProcess(Emulator, (uint)Exception);
        }

        private static ulong AlignDown(ulong Value, ulong Align)
        {
            return Value & ~(Align - 1);
        }

        private static void WriteUInt16(Span<byte> Buffer, int Offset, ushort Value)
        {
            if (Offset < 0 || Offset + 2 > Buffer.Length)
                return;

            BinaryPrimitives.WriteUInt16LittleEndian(Buffer.Slice(Offset, 2), Value);
        }

        private static void WriteUInt32(Span<byte> Buffer, int Offset, uint Value)
        {
            if (Offset < 0 || Offset + 4 > Buffer.Length)
                return;

            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.Slice(Offset, 4), Value);
        }

        private static void WriteUInt64(Span<byte> Buffer, int Offset, ulong Value)
        {
            if (Offset < 0 || Offset + 8 > Buffer.Length)
                return;

            BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(Offset, 8), Value);
        }

        private uint GuessContextSizeFromDispatcher(ulong DispatcherAddress)
        {
            try
            {
                Span<byte> Code = stackalloc byte[0x80];
                if (!Emulator._emulator.ReadMemory(DispatcherAddress, Code, 0x80))
                    return 0;

                for (int i = 0; i + 8 <= Code.Length; i++)
                {
                    // lea rcx, [rsp + imm32]
                    if (Code[i] == 0x48 && Code[i + 1] == 0x8D && Code[i + 2] == 0x8C && Code[i + 3] == 0x24)
                    {
                        uint Disp = BinaryPrimitives.ReadUInt32LittleEndian(Code.Slice(i + 4, 4));

                        if (Disp >= 0x400 && Disp <= 0x600 && (Disp % 0x10) == 0)
                            return Disp;
                    }
                    // add rcx, imm32
                    else if (Code[i] == 0x48 && Code[i + 1] == 0x81 && Code[i + 2] == 0xC1)
                    {
                        uint Disp = BinaryPrimitives.ReadUInt32LittleEndian(Code.Slice(i + 3, 4));

                        if (Disp >= 0x400 && Disp <= 0x600 && (Disp % 0x10) == 0)
                            return Disp;
                    }
                }
            }
            catch
            {
                // Ignore and fall back to a default.
            }

            return 0;
        }

        private const ulong PageSize = 0x1000;

        // A guard page on the thread's own stack grows it, as in NT. Any other page the guest cannot write fails the dispatch.
        internal bool TryMapUserFrame(ulong FrameBase, ulong FrameSize, out ulong FaultAddress)
        {
            FaultAddress = FrameBase;
            if (Emulator.IsAccessible(FrameBase, FrameSize, true))
                return true;

            for (ulong Page = AlignDown(FrameBase + FrameSize - 1, PageSize); ; Page -= PageSize)
            {
                FaultAddress = Math.Max(Page, FrameBase);
                if (!Emulator.IsAccessible(Page, PageSize, true))
                {
                    if (!Emulator.IsOnCurrentStack(Page, out _))
                        return false;
                    if (!TryCommitStackPage(Page) || !Emulator.IsAccessible(Page, PageSize, true))
                        return false;
                }

                if (Page <= FrameBase)
                    return true;
            }
        }

        private bool TryCommitStackPage(ulong Page)
            => Emulator.TryGrowCurrentStack(Page)
                || (Emulator.TryFindMemoryRegion(Page, out MemoryRegion Region) && Region.IsReserved && !Region.IsCommitted
                    && Emulator.CommitMemory(Page, PageSize, PAGE_READWRITE));

        // Only an error-severity status is a crash.
        private void RecordFault(NTSTATUS Exception, ulong Address, ulong[] Parameters)
        {
            if (((uint)Exception >> 30) != 3)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Emulator.CurrentThread);
            if (State == null)
                return;

            State.Fault ??= new GuestFault();
            State.Fault.Record(Emulator, Exception, Address, Parameters, ++FaultSequence);
            if (Exception == NTSTATUS.STATUS_ACCESS_VIOLATION)
                Direct3DRuntimeChoice.NoteAccessViolation(this, Address);
        }

        internal GuestFault FindFault(uint Status)
        {
            GuestFault Own = WinEmulatedThread.TryGetState(Emulator.CurrentThread)?.Fault;
            if (Own != null && Own.Matches(Status))
                return Own;

            GuestFault Newest = null;
            foreach (EmulatedThread Thread in Emulator.Threads.Values)
            {
                GuestFault Fault = WinEmulatedThread.TryGetState(Thread)?.Fault;
                if (Fault != null && Fault.Matches(Status) && (Newest == null || Fault.Sequence > Newest.Sequence))
                    Newest = Fault;
            }

            return Newest;
        }

        private bool DispatchExceptionX86(ulong DispatcherAddress, NTSTATUS Exception, ExceptionInformation ExceptionInformation)
        {
            const uint ExceptionRecordSize = ExceptionInformation.RecordSize32;
            const uint ContextSize = (uint)WindowsThreadContext64.MinimumContextSize32;
            const uint ContextFlags = WindowsThreadContext64.CONTEXT_I386 | WindowsThreadContext64.CONTEXT_CONTROL | WindowsThreadContext64.CONTEXT_INTEGER
                | WindowsThreadContext64.CONTEXT_SEGMENTS | WindowsThreadContext64.CONTEXT_FLOATING_POINT | WindowsThreadContext64.CONTEXT_DEBUG_REGISTERS
                | WindowsThreadContext64.CONTEXT_EXTENDED_REGISTERS;

            // NT: a fault in 64-bit code of a WOW64 process does not reach the 32-bit handlers.
            if ((ushort)Emulator.ReadRegister(Registers.UC_X86_REG_CS) == WindowsGuest.NtUserCodeSelector)
                return false;

            uint InitialEsp = Emulator.ReadRegister32(Registers.UC_X86_REG_ESP);
            uint InitialEip = Emulator.ReadRegister32(Registers.UC_X86_REG_EIP);
            uint InitialEFlags = Emulator.ReadRegister32(Registers.UC_X86_REG_EFLAGS);

            uint AllocationSize = ContextSize + ExceptionRecordSize + 0x20;
            uint NewEsp = (uint)AlignDown(InitialEsp - AllocationSize, 0x10);

            if (NewEsp > InitialEsp || !TryMapUserFrame(NewEsp, AllocationSize, out _))
            {
                if ((Emulator.Settings.Flags & LogFlags.Issues) != 0)
                    Emulator.TriggerEventMessage($"[-] InvokeException failed: the exception frame does not fit on the stack (ESP=0x{InitialEsp:X}, NewESP=0x{NewEsp:X}).", LogFlags.Issues);
                return false;
            }

            uint ContextAddress = NewEsp + 0x10;
            uint ExceptionRecordAddress = ContextAddress + ContextSize;

            Span<byte> Frame = Shared.GetSpan(ContextSize + ExceptionRecordSize);
            Frame.Clear();
            WindowsThreadContext64.WriteContext(Emulator, Emulator.CurrentThread, ContextAddress, ContextFlags, Frame: Frame);

            Span<byte> Record = Frame.Slice((int)ContextSize, (int)ExceptionRecordSize);
            WriteUInt32(Record, 0x00, (uint)Exception);
            WriteUInt32(Record, 0x04, ExceptionInformation?.Flags ?? 0);
            WriteUInt32(Record, 0x08, (uint)(ExceptionInformation?.NestedRecord ?? 0));
            WriteUInt32(Record, 0x0C, (uint)(ExceptionInformation?.ExceptionAddress ?? InitialEip));

            ulong[] Parameters = ExceptionInformation?.Parameters ?? Array.Empty<ulong>();
            RecordFault(Exception, ExceptionInformation?.ExceptionAddress ?? InitialEip, Parameters);
            uint NumberParameters = (uint)Math.Min(Parameters.Length, ExceptionInformation.MaximumParameters);
            WriteUInt32(Record, 0x10, NumberParameters);
            for (int i = 0; i < (int)NumberParameters; i++)
                WriteUInt32(Record, 0x14 + (i * 4), (uint)Parameters[i]);

            Emulator._emulator.WriteMemory(ContextAddress, Frame);

            Span<byte> Arguments = stackalloc byte[8];
            WriteUInt32(Arguments, 0x00, ExceptionRecordAddress);
            WriteUInt32(Arguments, 0x04, ContextAddress);
            Emulator._emulator.WriteMemory(NewEsp, Arguments);

            Emulator.WriteRegister32(Registers.UC_X86_REG_ESP, NewEsp);
            Emulator.WriteRegister32(Registers.UC_X86_REG_EIP, (uint)DispatcherAddress);
            if ((InitialEFlags & (uint)CPUFlags.TF) != 0)
                Emulator.WriteRegister32(Registers.UC_X86_REG_EFLAGS, InitialEFlags & ~(uint)CPUFlags.TF);
            return true;
        }

        private bool DispatchExceptionX64(ulong DispatcherAddress, NTSTATUS Exception, ExceptionInformation ExceptionInformation)
        {
            const uint ExceptionRecordSize = ExceptionInformation.RecordSize64;
            const uint MachineFrameSize = 0x40;

            ulong InitialRsp = Emulator.ReadRegister(Registers.UC_X86_REG_RSP);
            ulong InitialRip = Emulator.ReadRegister(Registers.UC_X86_REG_RIP);
            ulong InitialEFlags = Emulator.ReadRegister(Registers.UC_X86_REG_EFLAGS);

            uint ContextSize = GuessContextSizeFromDispatcher(DispatcherAddress);
            if (ContextSize == 0)
                ContextSize = 0x4F0; // Common on many builds; field offsets remain fixed.
            ContextSize = (uint)BinaryEmulator.AlignUp(ContextSize, 0x10);

            ulong CombinedSize = BinaryEmulator.AlignUp((ulong)ContextSize + ExceptionRecordSize, 0x10);
            ulong AllocationSize = CombinedSize + MachineFrameSize;

            // The XSTATE area sits above the machine frame, out of the fixed frame offsets ntdll unwinds by.
            bool XState = WindowsThreadContext64.XStateEnabled(Emulator);
            ulong XStateAreaOffset = 0;
            if (XState)
            {
                XStateAreaOffset = BinaryEmulator.AlignUp(AllocationSize, 0x40);
                AllocationSize = XStateAreaOffset + (ulong)WindowsThreadContext64.XStateAreaSize;
            }

            ulong NewRsp = AlignDown(InitialRsp - AllocationSize, 0x100);

            EmulatedThread Thread = Emulator.CurrentThread;
            if (NewRsp > InitialRsp || !TryMapUserFrame(NewRsp, AllocationSize, out _))
            {
                if ((Emulator.Settings.Flags & LogFlags.Issues) != 0)
                    Emulator.TriggerEventMessage($"[-] InvokeException failed: the exception frame does not fit on the stack (RSP=0x{InitialRsp:X}, NewRSP=0x{NewRsp:X}, Need=0x{AllocationSize:X}).", LogFlags.Issues);
                return false;
            }

            ulong FrameLength = Math.Max(Math.Min(InitialRsp - NewRsp, 0x2000), AllocationSize);
            Span<byte> FrameBytes = Shared.GetSpan(FrameLength);
            FrameBytes.Clear();

            ulong ContextAddress = NewRsp;

            const uint Flags = WindowsThreadContext64.CONTEXT_AMD64 | WindowsThreadContext64.CONTEXT_CONTROL | WindowsThreadContext64.CONTEXT_INTEGER
                | WindowsThreadContext64.CONTEXT_SEGMENTS | WindowsThreadContext64.CONTEXT_FLOATING_POINT | WindowsThreadContext64.CONTEXT_DEBUG_REGISTERS;
            WindowsThreadContext64.WriteContext(Emulator, Thread, ContextAddress, Flags, XStateAreaOffset: XStateAreaOffset, Frame: FrameBytes);
            ulong CodeSelector = BinaryPrimitives.ReadUInt16LittleEndian(FrameBytes.Slice(0x38));
            ulong StackSelector = BinaryPrimitives.ReadUInt16LittleEndian(FrameBytes.Slice(0x42));

            Span<byte> Record = FrameBytes.Slice((int)ContextSize, (int)ExceptionRecordSize);
            WriteUInt32(Record, 0x00, (uint)Exception);
            WriteUInt32(Record, 0x04, ExceptionInformation?.Flags ?? 0u);
            WriteUInt64(Record, 0x08, ExceptionInformation?.NestedRecord ?? 0);
            WriteUInt64(Record, 0x10, ExceptionInformation?.ExceptionAddress ?? InitialRip);

            // Generic ExceptionInformation vector (0..15 QWORDs)
            ulong[] Parameters = ExceptionInformation?.Parameters ?? Array.Empty<ulong>();
            RecordFault(Exception, ExceptionInformation?.ExceptionAddress ?? InitialRip, Parameters);
            int Count = Math.Min(Parameters.Length, ExceptionInformation.MaximumParameters);

            WriteUInt32(Record, 0x18, (uint)Count); // NumberParameters
            WriteUInt32(Record, 0x1C, 0u); // __unusedAlignment

            for (int i = 0; i < Count; i++)
                WriteUInt64(Record, 0x20 + (i * 8), Parameters[i]);

            // Build MACHINE_FRAME (as the kernel would).
            Span<byte> Frame = FrameBytes.Slice((int)CombinedSize, (int)MachineFrameSize);
            WriteUInt64(Frame, 0x00, InitialRip);
            WriteUInt64(Frame, 0x08, CodeSelector);
            WriteUInt64(Frame, 0x10, InitialEFlags);
            WriteUInt64(Frame, 0x18, InitialRsp);
            WriteUInt64(Frame, 0x20, StackSelector);

            Emulator.WriteMemory(NewRsp, FrameBytes);

            // Enter KiUserExceptionDispatcher exactly like the kernel does: RSP points at CONTEXT, RIP = dispatcher.
            // NT keeps TF in the CONTEXT but runs the dispatcher without it (KiDispatchException).
            Emulator.WriteRegister(Registers.UC_X86_REG_RSP, ContextAddress);
            Emulator.WriteRegister(Registers.UC_X86_REG_RIP, DispatcherAddress);
            Emulator.EnterUserCode(WindowsGuest.NtUserCodeSelector);
            if ((InitialEFlags & (ulong)CPUFlags.TF) != 0)
                Emulator.WriteRegister(Registers.UC_X86_REG_EFLAGS, InitialEFlags & ~(ulong)CPUFlags.TF);
            EmulatedThread EmuThread = Emulator.CurrentThread;
            WinEmulatedThread.GetState(EmuThread).DispatchException = true;
            WinEmulatedThread.GetState(EmuThread).ExceptionInformation = ExceptionInformation;
            EmuThread.ExitCode = (int)Exception;
            return true;
        }

        public bool CanDispatchUserApc(EmulatedThread Thread)
        {
            return CanDispatchUserApc(Thread, false);
        }

        /// <param name="ForceAlert">true to emulate NtTestAlert/NtContinue(TestAlert) draining the user APC queue.</param>
        public bool CanDispatchUserApc(EmulatedThread Thread, bool ForceAlert)
        {
            return GetDispatchableUserApcIndex(Thread, ForceAlert) >= 0;
        }

        private int GetDispatchableUserApcIndex(EmulatedThread Thread, bool ForceAlert)
        {
            if (Thread == null)
                return -1;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.PendingUserApcs == null || State.PendingUserApcs.Count == 0)
                return -1;

            if (ForceAlert || State.ApcAlertable)
                return 0;

            // NT: a user APC ends a user-mode wait only when it is alertable (KiSignalThreadForApc). A special one runs when the syscall returns.
            if (State.InNonAlertableWait(Thread))
                return -1;

            for (int i = 0; i < State.PendingUserApcs.Count; i++)
            {
                WinPendingUserApc Apc = State.PendingUserApcs[i];
                if (Apc != null && Apc.IsSpecial)
                    return i;
            }

            return -1;
        }

        private static void WriteInt32(Span<byte> Buffer, int Offset, int Value)
        {
            if (Offset < 0 || Offset + 4 > Buffer.Length)
                return;

            BinaryPrimitives.WriteInt32LittleEndian(Buffer.Slice(Offset, 4), Value);
        }

        public ulong GetUserApcDispatcher(EmulatedThread Thread)
        {
            if (Thread == null)
                return 0;

            if (WinEmulatedThread.GetState(Thread).ApcFunc != 0)
                return WinEmulatedThread.GetState(Thread).ApcFunc;

            ulong Dispatcher = ResolveNtdllExport("KiUserApcDispatcher");
            WinEmulatedThread.GetState(Thread).ApcFunc = Dispatcher;
            return Dispatcher;
        }

        private ulong ResolveNtdllExport(string Name)
        {
            WinModule Ntdll = WinModules.FirstOrDefault(m => m != null && m.Name != null && m.Name.Equals("ntdll.dll", StringComparison.OrdinalIgnoreCase));
            if (Ntdll == null)
                return 0;

            ulong Address = GetExportAddress(Ntdll, Name);
            if (Address == 0 && Ntdll.ExportsByName != null && Ntdll.ExportsByName.TryGetValue(Name, out ulong OriginalVa))
                Address = Emulator.TranslateVirtualAddress(OriginalVa, "ntdll.dll");
            return Address;
        }

        private void InterruptAlertableWaitWithUserApc(EmulatedThread Thread)
        {
            if (Thread == null || !Thread.WaitActive)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            WindowsWaitKind Kind = State.WaitKind;
            Thread.WaitActive = false;
            Thread.WaitDeadline = -1;
            Thread.WaitAll = false;

            NTSTATUS InterruptStatus = NTSTATUS.STATUS_USER_APC;
            if (Kind == WindowsWaitKind.IoCompletion && State.IoCompletionEntriesRemovedPtr != 0
                && !Emulator._emulator.WriteMemory(State.IoCompletionEntriesRemovedPtr, 0u, 4))
                InterruptStatus = NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Kind.IsRetry())
            {
                Thread.Context.RIP = State.WaitResumeRIP;
                Thread.Context.RAX = State.RetrySyscallNumber;
                State.ResetSyncIo();
            }
            else
            {
                ulong ResumeRip = State.WaitReturnRIP != 0 ? State.WaitReturnRIP : (State.WaitResumeRIP != 0 ? State.WaitResumeRIP + 2 : Thread.Context.RIP);
                Thread.Context.RIP = ResumeRip;
                Thread.Context.RAX = (ulong)InterruptStatus;
            }

            EndWaitSet(Thread, State);
            if (Emulator.CurrentThread == Thread)
                WindowsGuest.WriteWaitReturn(Emulator, Thread.Context, false);
        }

        // NT checks for a queued user APC before the wait objects and the timeout.
        public bool TryEndWaitWithUserApc(EmulatedThread Thread, bool Alertable)
        {
            if (!Alertable || Thread == null)
                return false;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.PendingUserApcs.Count == 0)
                return false;

            State.ApcAlertable = true;
            Thread.State = EmulatedThreadState.Ready;
            Emulator._emulator.StopEmulation();
            return true;
        }

        public bool DispatchNextUserApc(EmulatedThread Thread)
        {
            return DispatchNextUserApc(Thread, false);
        }

        /// <param name="ForceAlert">true to drain a normal user APC without requiring an alertable wait.</param>
        public bool DispatchNextUserApc(EmulatedThread Thread, bool ForceAlert)
        {
            if (Emulator == null || Emulator._binary == null)
                return false;

            int ApcIndex = GetDispatchableUserApcIndex(Thread, ForceAlert);
            if (ApcIndex < 0)
                return false;

            ulong Dispatcher = GetUserApcDispatcher(Thread);
            if (Dispatcher == 0)
            {
                Emulator.TriggerEventMessage("[-] DispatchNextUserApc failed: KiUserApcDispatcher export was not found.", LogFlags.Issues);
                WinEmulatedThread.GetState(Thread).ApcAlertable = false;
                return false;
            }

            if (Emulator.CurrentThread == Thread)
                Emulator.SaveContext(Thread);

            if (Thread.WaitActive)
                InterruptAlertableWaitWithUserApc(Thread);

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            WinPendingUserApc Apc = State.PendingUserApcs[ApcIndex];
            State.ApcAlertable = false;
            State.DropIoEvent();

            if (PointerSize == 4)
                return DispatchUserApcX86(Thread, State, ApcIndex, Apc, Dispatcher);

            const int ContinueOffset = 0x4F0;
            const int CallbackDataOffset = 0x510;
            int StackLayoutSize = Apc.WantsContext ? CallbackDataOffset + 4 * sizeof(ulong) : 0x508;

            ulong InitialRsp = Thread.Context.RSP;

            // NT saves the extended state only for a special user APC (KiInitializeUserApc).
            ulong AllocationSize = (ulong)StackLayoutSize;
            bool XState = Apc.IsSpecial && WindowsThreadContext64.XStateEnabled(Emulator);
            ulong XStateAreaOffset = 0;
            if (XState)
            {
                XStateAreaOffset = BinaryEmulator.AlignUp(AllocationSize, 0x40);
                AllocationSize = XStateAreaOffset + (ulong)WindowsThreadContext64.XStateAreaSize;
            }

            ulong NewRsp = AlignDown(InitialRsp - AllocationSize, 0x100);
            ulong FaultAddress = NewRsp;
            if (NewRsp > InitialRsp || !TryMapUserFrame(NewRsp, AllocationSize, out FaultAddress))
                return FailUserApcFrame(State, ApcIndex, InitialRsp, NewRsp, FaultAddress);

            Span<byte> StackLayout = Shared.GetSpan((uint)StackLayoutSize);
            StackLayout.Clear();

            WriteUInt64(StackLayout, 0x00, Apc.ApcArgument1);
            WriteUInt64(StackLayout, 0x08, Apc.ApcArgument2);
            WriteUInt64(StackLayout, 0x10, Apc.ApcArgument3);
            WriteUInt64(StackLayout, 0x18, Apc.ApcRoutine);
            WriteInt32(StackLayout, ContinueOffset, 1);
            WriteInt32(StackLayout, ContinueOffset + 0x4, 1);
            if (Apc.WantsContext)
            {
                WriteUInt64(StackLayout, 0x08, NewRsp + CallbackDataOffset);
                WriteUInt64(StackLayout, CallbackDataOffset, Apc.ApcArgument2);
                WriteUInt64(StackLayout, CallbackDataOffset + sizeof(ulong), NewRsp);
            }

            const uint ApcContextFlags = WindowsThreadContext64.CONTEXT_AMD64 | WindowsThreadContext64.CONTEXT_CONTROL | WindowsThreadContext64.CONTEXT_INTEGER
                | WindowsThreadContext64.CONTEXT_FLOATING_POINT | WindowsThreadContext64.CONTEXT_DEBUG_REGISTERS;
            WindowsThreadContext64.WriteContext(Emulator, Thread, NewRsp, ApcContextFlags, XStateAreaOffset: XStateAreaOffset, Frame: StackLayout);
            Emulator.WriteMemory(NewRsp, StackLayout);

            using (Emulator.SchedulerLock.EnterScope())
                State.PendingUserApcs.RemoveAt(ApcIndex);
            Thread.Context.RSP = NewRsp;
            Thread.Context.RIP = Dispatcher;
            Emulator.WriteRegister(Registers.UC_X86_REG_RSP, NewRsp);
            Emulator.WriteRegister(Registers.UC_X86_REG_RIP, Dispatcher);
            Emulator.EnterUserCode(WindowsGuest.NtUserCodeSelector);
            return true;
        }

        // NT raises a frame fault to user mode as a first-chance exception (KiInitializeUserApc).
        // WOW64 drops the APC instead (Wow64ApcRoutineInternal).
        private bool FailUserApcFrame(WindowsThreadState State, int ApcIndex, ulong StackPointer, ulong NewStackPointer, ulong FaultAddress)
        {
            using (Emulator.SchedulerLock.EnterScope())
                State.PendingUserApcs.RemoveAt(ApcIndex);
            if ((Emulator.Settings.Flags & LogFlags.Issues) != 0)
                Emulator.TriggerEventMessage($"[-] DispatchNextUserApc failed: the APC frame does not fit on the stack (SP=0x{StackPointer:X}, NewSP=0x{NewStackPointer:X}).", LogFlags.Issues);

            if (PointerSize == 8)
                Emulator.WindowsGuest?.RaiseStoreFault(Emulator, FaultAddress);
            return false;
        }

        private bool DispatchUserApcX86(EmulatedThread Thread, WindowsThreadState State, int ApcIndex, WinPendingUserApc Apc, ulong Dispatcher)
        {
            const uint ContextOffset = 0x14;
            const uint CallbackDataOffset = 0x300;
            const uint ExceptionRegistrationOffset = 0x310;
            const uint FrameSize = ExceptionRegistrationOffset + 0x10;

            const uint ContextFlags = WindowsThreadContext64.CONTEXT_I386 | WindowsThreadContext64.CONTEXT_CONTROL | WindowsThreadContext64.CONTEXT_INTEGER;

            Thread.Context ??= new CpuContext();
            uint InitialEsp = (uint)Thread.Context.RSP;
            uint NewEsp = (uint)AlignDown(InitialEsp - FrameSize, 0x10);
            ulong FaultAddress = NewEsp;
            if (NewEsp > InitialEsp || !TryMapUserFrame(NewEsp, FrameSize, out FaultAddress))
                return FailUserApcFrame(State, ApcIndex, InitialEsp, NewEsp, FaultAddress);

            Span<byte> Frame = Shared.GetSpan(FrameSize);
            Frame.Clear();

            WriteUInt32(Frame, 0x00, (uint)Apc.ApcRoutine);
            WriteUInt32(Frame, 0x04, (uint)Apc.ApcArgument1);
            WriteUInt32(Frame, 0x08, (uint)Apc.ApcArgument2);
            WriteUInt32(Frame, 0x0C, (uint)Apc.ApcArgument3);
            WriteUInt32(Frame, 0x10, 1);
            if (Apc.WantsContext)
            {
                WriteUInt32(Frame, 0x08, NewEsp + CallbackDataOffset);
                WriteUInt32(Frame, (int)CallbackDataOffset, (uint)Apc.ApcArgument2);
                WriteUInt32(Frame, (int)CallbackDataOffset + sizeof(uint), NewEsp + ContextOffset);
            }
            WindowsThreadContext64.WriteContext(Emulator, Thread, NewEsp + ContextOffset, ContextFlags, ContextSource.SavedContext,
                Frame: Frame.Slice((int)ContextOffset));
            WriteUInt32(Frame, (int)ExceptionRegistrationOffset, 0xFFFFFFFF);

            Emulator.WriteMemory(NewEsp, Frame);
            using (Emulator.SchedulerLock.EnterScope())
                State.PendingUserApcs.RemoveAt(ApcIndex);

            Thread.Context.RSP = NewEsp;
            Thread.Context.RIP = Dispatcher;

            if (Emulator.CurrentThread == Thread)
            {
                Emulator.WriteRegister32(Registers.UC_X86_REG_ESP, NewEsp);
                Emulator.WriteRegister32(Registers.UC_X86_REG_EIP, (uint)Dispatcher);
                Emulator.EnterUserCode(WindowsGuest.NtUserCodeSelector32);
            }
            return true;
        }

        /// <param name="Path">Guest or host path for the image.</param>
        public string CanonicalizeImagePath(string Path)
        {
            string Value = NormalizeWindowsImagePath(Path);
            if (string.IsNullOrEmpty(Value))
                return string.Empty;

            string Lower = Value.ToLowerInvariant();

            int System32Index = Lower.LastIndexOf("\\windows\\system32\\", StringComparison.OrdinalIgnoreCase);
            if (System32Index >= 0)
                return "system32\\" + Lower.Substring(System32Index + "\\windows\\system32\\".Length);

            int SysWow64Index = Lower.LastIndexOf("\\windows\\syswow64\\", StringComparison.OrdinalIgnoreCase);
            if (SysWow64Index >= 0)
                return "syswow64\\" + Lower.Substring(SysWow64Index + "\\windows\\syswow64\\".Length);

            return Lower;
        }

        public string NormalizeWindowsImagePath(string Path)
        {
            if (string.IsNullOrWhiteSpace(Path))
                return string.Empty;

            string Value = CleanWindowsPath(Path);

            if (Value.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase))
                return "C:\\Windows\\" + Value.Substring("\\SystemRoot\\".Length);

            if (Value.StartsWith("SystemRoot\\", StringComparison.OrdinalIgnoreCase))
                return "C:\\Windows\\" + Value.Substring("SystemRoot\\".Length);

            if (Value.StartsWith("\\KnownDlls32\\", StringComparison.OrdinalIgnoreCase) ||
                Value.StartsWith("KnownDlls32\\", StringComparison.OrdinalIgnoreCase))
                return "C:\\Windows\\SysWOW64\\" + FileNameOf(Value);

            if (Value.StartsWith("\\KnownDlls\\", StringComparison.OrdinalIgnoreCase) ||
                Value.StartsWith("KnownDlls\\", StringComparison.OrdinalIgnoreCase))
                return "C:\\Windows\\System32\\" + FileNameOf(Value);

            string Relative = Value.TrimStart('\\');
            if (Relative.StartsWith("System32\\", StringComparison.OrdinalIgnoreCase) ||
                Relative.Equals("System32", StringComparison.OrdinalIgnoreCase) ||
                Relative.StartsWith("SysWOW64\\", StringComparison.OrdinalIgnoreCase) ||
                Relative.Equals("SysWOW64", StringComparison.OrdinalIgnoreCase))
                return "C:\\Windows\\" + Relative;

            if (Relative.StartsWith("Windows\\", StringComparison.OrdinalIgnoreCase) ||
                Relative.Equals("Windows", StringComparison.OrdinalIgnoreCase))
                return "C:\\" + Relative;

            return Value;
        }

        public string ResolveWindowsFilePath(string Path, ulong RootDirectory = 0)
        {
            string Resolved = ResolveFilePath(Path, RootDirectory);

            // NT: wow64 redirects a relative name by the path of its handle, and an absolute name only in \??\.
            return RootDirectory != 0
                ? GeneralHelper.IO.BindSystem32(GeneralHelper.IO.FromSysnative(Resolved), true)
                : GeneralHelper.IO.BindSystem32(Resolved, !IsGlobalObjectName(Path));
        }

        private static bool IsGlobalObjectName(string Path)
        {
            const string DosDevices = "\\??\\";
            ReadOnlySpan<char> Name = Path;
            if (Name.StartsWith(DosDevices))
                Name = Name.Slice(DosDevices.Length);

            foreach (string Prefix in GlobalNamePrefixes)
            {
                if (Name.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
                    return true;
            }

            return false;
        }

        private static readonly string[] GlobalNamePrefixes = { "\\SystemRoot\\", "\\Device\\", "\\GLOBAL??\\", "\\DosDevices\\", "GLOBALROOT\\" };

        private string ResolveFilePath(string Path, ulong RootDirectory)
        {
            if (string.IsNullOrWhiteSpace(Path))
                return string.Empty;

            string Value = CleanWindowsPath(Path);

            if (Value.StartsWith("UNC\\", StringComparison.OrdinalIgnoreCase))
                return "\\\\" + Value.Substring(4);

            if (Value.StartsWith("GLOBALROOT\\", StringComparison.OrdinalIgnoreCase))
                Value = Value.Substring("GLOBALROOT\\".Length);
            else if (Value.StartsWith("\\GLOBALROOT\\", StringComparison.OrdinalIgnoreCase))
                Value = Value.Substring("\\GLOBALROOT\\".Length);

            if (TryResolveNtDeviceFilePath(Value, out string DevicePath))
                return DevicePath;

            if (TryResolveVolumeGuidPath(Value, out string VolumeGuidPath))
                return VolumeGuidPath;

            if (Value.Length == 2 && char.IsLetter(Value[0]) && Value[1] == ':')
                return char.ToUpperInvariant(Value[0]).ToString() + ":\\";

            if (RootDirectory == HandleManager.KNOWN_DLLS_DIRECTORY ||
                Value.StartsWith("\\KnownDlls\\", StringComparison.OrdinalIgnoreCase) ||
                Value.StartsWith("KnownDlls\\", StringComparison.OrdinalIgnoreCase))
                return "C:\\Windows\\System32\\" + FileNameOf(Value);

            if (RootDirectory == HandleManager.KNOWN_DLLS32_DIRECTORY ||
                Value.StartsWith("\\KnownDlls32\\", StringComparison.OrdinalIgnoreCase) ||
                Value.StartsWith("KnownDlls32\\", StringComparison.OrdinalIgnoreCase))
                return "C:\\Windows\\SysWOW64\\" + FileNameOf(Value);

            if (Value.StartsWith("\\SystemRoot\\", StringComparison.OrdinalIgnoreCase))
                Value = "C:\\Windows\\" + Value.Substring("\\SystemRoot\\".Length);
            else if (Value.StartsWith("SystemRoot\\", StringComparison.OrdinalIgnoreCase))
                Value = "C:\\Windows\\" + Value.Substring("SystemRoot\\".Length);
            else if (Value.Equals("\\SystemRoot", StringComparison.OrdinalIgnoreCase))
                Value = "C:\\Windows";
            else if (Value.StartsWith("\\Windows\\", StringComparison.OrdinalIgnoreCase))
                Value = "C:\\" + Value.TrimStart('\\');
            else if (Value.Equals("\\Windows", StringComparison.OrdinalIgnoreCase))
                Value = "C:\\Windows";

            // NT resolves a relative object name against the RootDirectory handle. Every file syscall has
            // to agree with NtCreateFile about where that lands, or a path opens but cannot be queried.
            if (RootDirectory != 0 && !Value.StartsWith("\\", StringComparison.Ordinal) &&
                !(Value.Length >= 2 && char.IsLetter(Value[0]) && Value[1] == ':'))
            {
                WinFile Root = HandleManager.GetObjectByHandle<WinFile>(RootDirectory);
                if (Root != null && !string.IsNullOrEmpty(Root.Path))
                {
                    string Base = Root.Path.EndsWith("\\", StringComparison.Ordinal) ? Root.Path : Root.Path + "\\";
                    return ResolveFilePath(Base + Value, 0);
                }
            }

            return Value.Length >= 3 && char.IsLetter(Value[0]) && Value[1] == ':' && Value[2] == '\\' ? Value : string.Empty;
        }

        private static string WithoutPrefix(string Value, string Prefix) =>
            Value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) ? Value.Substring(Prefix.Length) : Value;

        private static string CleanWindowsPath(string Path)
        {
            string Value = Path.Trim().TrimEnd('\0').Replace('/', '\\');

            if (Value.StartsWith("\\\\?\\", StringComparison.OrdinalIgnoreCase) ||
                Value.StartsWith("\\\\.\\", StringComparison.OrdinalIgnoreCase))
                Value = Value.Substring(4);

            while (Value.StartsWith("\\??\\", StringComparison.OrdinalIgnoreCase))
                Value = Value.Substring(4);

            Value = WithoutPrefix(WithoutPrefix(Value, "\\GLOBAL??\\"), "\\DosDevices\\");

            while (Value.Contains("\\\\", StringComparison.Ordinal) && !Value.StartsWith("\\\\", StringComparison.Ordinal))
                Value = Value.Replace("\\\\", "\\", StringComparison.Ordinal);

            return Value;
        }

        private bool TryResolveVolumeGuidPath(string Path, out string DosPath)
        {
            DosPath = string.Empty;

            if (string.IsNullOrWhiteSpace(Path))
                return false;

            string Value = Path.Trim().TrimEnd('\0').Replace('/', '\\').TrimStart('\\');
            const string Prefix = "Volume{";
            if (!Value.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase))
                return false;

            int CloseBrace = Value.IndexOf('}');
            if (CloseBrace < Prefix.Length)
                return false;

            string GuidText = Value.Substring(Prefix.Length, CloseBrace - Prefix.Length);
            if (!WindowsStorageDeviceSupport.TryGetLetterOfGuid(SyntheticVolumeGuid, GuidText, out char Letter))
                return false;

            DosPath = Letter + ":\\" + Value.Substring(CloseBrace + 1).TrimStart('\\');
            return true;
        }

        private static bool TryResolveNtDeviceFilePath(string Path, out string DosPath)
        {
            DosPath = string.Empty;

            if (string.IsNullOrWhiteSpace(Path))
                return false;

            string Value = Path.Trim().TrimEnd('\0').Replace('/', '\\');
            if (Value.StartsWith("Device\\", StringComparison.OrdinalIgnoreCase))
                Value = "\\" + Value;

            if (Value.StartsWith("\\Device\\Mup\\", StringComparison.OrdinalIgnoreCase))
            {
                string UncRest = Value.Substring("\\Device\\Mup\\".Length).TrimStart('\\');
                DosPath = "\\\\" + UncRest;
                return true;
            }

            if (!WindowsStorageDeviceSupport.TryGetVolumeLetter(Value, out char Letter, out int Length))
                return false;

            DosPath = Letter + ":\\" + Value.Substring(Length).TrimStart('\\');
            return true;
        }

        private static string FileNameOf(string Path)
        {
            int Slash = Path.LastIndexOf('\\');
            return Slash >= 0 ? Path.Substring(Slash + 1) : Path;
        }

        // NT binds an image section to its file when the section is made, with the creator's WOW64 redirection.
        internal static string? ImageHostPathOf(WindowsFileStream Stream) => Stream.ExistsAsFile ? Stream.EffectiveReadHostPath : null;

        internal void RegisterImageView(WinModule Module, ulong ImageSectionId, string? CanonicalPath, string GuestPath)
        {
            if (CanonicalPath == null)
            {
                if (RankedLock.OrderChecked && !Emulator.KernelLockCovered)
                    RankedLock.FailOrder("An image identity is taken from its path without KernelLock.");

                CanonicalPath = CanonicalizeImagePath(!string.IsNullOrEmpty(Module.Path) ? Module.Path : Module.Name);
                ImageSectionId = string.IsNullOrEmpty(CanonicalPath) ? 0 : GetOrCreateImageSectionId(CanonicalPath);
            }

            Module.CanonicalImagePath = CanonicalPath;
            Module.ImageSectionId = ImageSectionId;
            WinImageView View = new WinImageView(Module.MappedBase, Module.SizeOfImage, ImageSectionId, CanonicalPath, GuestPath, Module);
            // An unmap finds only tracked views, so until then no other image can take this address.
            ImageOrderList.Publish(Emulator, Module);
            TrackSectionRange(View.Base, View.Size, SectionRangeKind.Image, Image: View);
            Direct3DRuntimeChoice.NoteImageMapped(this, GuestPath);
        }

        public void AddModule(WinModule Module, bool TriggerMessage)
        {
            bool Finished = false;

            LdrTracker?.NotifyImageMapped();

            try
            {
                Finished = true;
                if (TriggerMessage)
                    if ((Emulator.Settings.Flags & LogFlags.General) != 0)
                        Emulator.TriggerEventMessage($"[+] Loaded {Module.Name} at 0x{Module.MappedBase:X}.", LogFlags.General);
            }
            finally
            {
                Module.Initialized = Finished;

                WinModule Existing = WinModules.FirstOrDefault(m => m != null && m.MappedBase == Module.MappedBase);
                if (Existing == null)
                    WinModules.Add(Module);
                else
                {
                    Existing.Architecture = Module.Architecture;
                    Existing.EntryPoint = Module.EntryPoint;
                    Existing.OriginalBase = Module.OriginalBase;
                    Existing.SizeOfImage = Module.SizeOfImage;
                    Existing.Name = Module.Name;
                    Existing.Path = Module.Path;
                    Existing.CanonicalImagePath = Module.CanonicalImagePath;
                    Existing.ImageSectionId = Module.ImageSectionId;
                    Existing.IsSectionView = Module.IsSectionView;
                    Existing.Initialized = Module.Initialized;
                    Existing.ShareExports(Module);
                    Existing.Sections = Module.Sections;
                }
            }
        }

        public ulong GetExportAddress(WinModule Module, string ExportName)
        {
            if (Module.Exports == null || Module.Exports.Count == 0 || string.IsNullOrEmpty(ExportName))
                return 0;

            foreach (var Exp in Module.Exports)
            {
                if (string.Equals(Exp.Value, ExportName, StringComparison.OrdinalIgnoreCase))
                {
                    return Exp.Key - Module.OriginalBase + Module.MappedBase;
                }
            }

            return 0;
        }

        /// <summary>
        /// Reads one entry of the kernel callback table user32 publishes in the PEB.
        /// </summary>
        /// <returns>The callback address, or zero while the table is not published.</returns>
        public ulong GetKernelCallbackEntry(uint Index)
        {
            ulong Peb = Emulator.PEB;
            if (Peb == 0)
                return 0;

            bool Is64 = Emulator._binary.Architecture == BinaryArchitecture.x64;
            ulong Table = Is64 ? Emulator.ReadMemoryULong(Peb + 0x58) : Emulator.ReadMemoryUInt(Peb + 0x2C);
            if (Table == 0)
                return 0;

            return Is64
                ? Emulator.ReadMemoryULong(Table + (ulong)Index * 8)
                : Emulator.ReadMemoryUInt(Table + (ulong)Index * 4);
        }

        private bool? UserCallbacksKnown;
        private static ReadOnlySpan<byte> SharedTextCallbacks => new byte[] { 52, 55, 90, 91, 97 };

        // win32k numbers the callbacks and user32 lays out the table. In every version seen these entries share one procedure or two,
        // and they lie on both sides of the numbers from 40 to 49 and of 76.
        internal bool AreUserCallbacksKnown()
        {
            if (UserCallbacksKnown is bool Known)
                return Known;

            ulong Shared = GetKernelCallbackEntry(6);
            ulong Text = GetKernelCallbackEntry(51);
            if (Shared == 0 || Text == 0)
                return false;

            Known = Shared == GetKernelCallbackEntry(96);
            foreach (byte Index in SharedTextCallbacks)
                Known &= Text == GetKernelCallbackEntry(Index);

            UserCallbacksKnown = Known;
            return Known;
        }

        // Wow64KiUserCallbackDispatcher builds this frame. It holds the interrupted EIP, the API index, the buffer, its
        // length, a registration record and the old ESP.
        private const int UserCallbackFrameSize32 = 0x1C;

        private static readonly int[] CallbackRegisters32 =
        {
            (int)Registers.UC_X86_REG_EAX, (int)Registers.UC_X86_REG_EBX, (int)Registers.UC_X86_REG_ECX, (int)Registers.UC_X86_REG_EDX,
            (int)Registers.UC_X86_REG_ESI, (int)Registers.UC_X86_REG_EDI, (int)Registers.UC_X86_REG_EBP, (int)Registers.UC_X86_REG_EFLAGS,
            (int)Registers.UC_X86_REG_ESP, (int)Registers.UC_X86_REG_EIP,
        };

        private const int SavedCallbackRegisters32 = 8;

        // NT: KiCallUserMode. A callback ends inside its own frame, so it never gives these back itself.
        private static readonly int[] KeptRegisters64 =
        {
            (int)Registers.UC_X86_REG_RBX, (int)Registers.UC_X86_REG_RBP, (int)Registers.UC_X86_REG_RSI, (int)Registers.UC_X86_REG_RDI,
            (int)Registers.UC_X86_REG_R12, (int)Registers.UC_X86_REG_R13, (int)Registers.UC_X86_REG_R14, (int)Registers.UC_X86_REG_R15,
        };

        private ulong UserCallbackDispatcher;

        private ulong GetUserCallbackDispatcher()
        {
            if (UserCallbackDispatcher == 0)
                UserCallbackDispatcher = ResolveNtdllExport("KiUserCallbackDispatcher");
            return UserCallbackDispatcher;
        }

        private ulong UserCallbackDispatcherSp(ulong ArgumentBuffer)
        {
            return PointerSize == 8
                ? (ArgumentBuffer - 0x80) & ~0xFUL
                : (ArgumentBuffer - UserCallbackFrameSize32) & ~0x7UL;
        }

        // NT probes the whole callback frame before it writes anything (KeUserModeCallback).
        internal bool TryMapUserCallbackFrame(ulong ArgumentBuffer, ulong StackPointer)
        {
            ulong FrameBase = UserCallbackDispatcherSp(ArgumentBuffer) - (PointerSize == 8 ? 8UL : 0UL);
            return FrameBase < StackPointer && TryMapUserFrame(FrameBase, StackPointer - FrameBase, out _);
        }

        private WinUserCallbackFrame SaveUserCallbackFrame(EmulatedThread Thread, ulong StackPointer, ulong SyscallRetryRip)
        {
            WinUserCallbackFrame Frame = new WinUserCallbackFrame
            {
                SavedRsp = StackPointer,
                SyscallRetryRip = SyscallRetryRip,
            };

            if (PointerSize == 4)
            {
                Frame.SavedReturnAddress = Emulator.ReadRegister32(Registers.UC_X86_REG_EIP);
                Frame.SavedRegisters32 = new ulong[SavedCallbackRegisters32];
                Emulator._emulator.ReadRegisterBatch(CallbackRegisters32, Frame.SavedRegisters32, SavedCallbackRegisters32);
                TryReadUInt32(WinEmulatedThread.GetState(Thread).Teb, out Frame.SavedExceptionList);
                Win32kRoutine.Stamp(WinEmulatedThread.GetState(Thread), Frame);
                return Frame;
            }

            Frame.SavedRegisters64 = new ulong[KeptRegisters64.Length];
            Emulator._emulator.ReadRegisterBatch(KeptRegisters64, Frame.SavedRegisters64, KeptRegisters64.Length);
            Frame.SavedReturnAddress = Emulator.ReadMemoryULong(StackPointer);
            if (SyscallRetryRip != 0)
            {
                Frame.SavedSyscallNumber = Emulator.ReadRegister(Registers.UC_X86_REG_RAX);
                Frame.SavedArg0 = Emulator.ReadRegister(Registers.UC_X86_REG_R10);
                Frame.SavedArg1 = Emulator.ReadRegister(Registers.UC_X86_REG_RDX);
                Frame.SavedArg2 = Emulator.ReadRegister(Registers.UC_X86_REG_R8);
                Frame.SavedArg3 = Emulator.ReadRegister(Registers.UC_X86_REG_R9);
            }

            Win32kRoutine.Stamp(WinEmulatedThread.GetState(Thread), Frame);
            return Frame;
        }

        private void RestoreUserCallbackContext32(EmulatedThread Thread, WinUserCallbackFrame Frame)
        {
            ulong[] Values = Emulator.RegisterScratch;
            Frame.SavedRegisters32.AsSpan().CopyTo(Values);
            Values[SavedCallbackRegisters32] = Frame.SavedRsp;
            Values[SavedCallbackRegisters32 + 1] = Frame.SavedReturnAddress;
            Emulator._emulator.WriteRegisterBatch(CallbackRegisters32, Values, CallbackRegisters32.Length);
            Emulator._emulator.WriteMemory(WinEmulatedThread.GetState(Thread).Teb, Frame.SavedExceptionList, 4);
        }

        /// <param name="ArgumentBuffer">Must lie in a frame that <see cref="TryMapUserCallbackFrame"/> accepted.</param>
        internal bool EnterUserCallback(ulong Callback, uint CallbackIndex, ulong ArgumentBuffer, WinCallbackContinuation Continuation = null,
            ulong SyscallRetryRip = 0, ulong? DeferredSyscallResult = null, WinSentMessageReply ReceivedSend = null, WinWindow Window = null,
            uint? DpiContext = null, ulong TextBuffer = 0)
        {
            if (TryEnterUserCallback(Callback, CallbackIndex, ArgumentBuffer, Continuation, SyscallRetryRip, DeferredSyscallResult, ReceivedSend, Window, DpiContext, TextBuffer))
                return true;

            if (TextBuffer != 0)
                Emulator.UnmapMemoryRegion(TextBuffer);
            return false;
        }

        private bool TryEnterUserCallback(ulong Callback, uint CallbackIndex, ulong ArgumentBuffer, WinCallbackContinuation Continuation, ulong SyscallRetryRip,
            ulong? DeferredSyscallResult, WinSentMessageReply ReceivedSend, WinWindow Window, uint? DpiContext, ulong TextBuffer)
        {
            EmulatedThread Thread = Emulator.CurrentThread;
            if (Thread == null || Callback == 0)
                return false;

            ulong CurrentSp = ReadStackPointer();
            if (!Emulator.IsRegionMapped(CurrentSp, (ulong)PointerSize))
                return false;

            // The x86 KiUserCallbackDispatcher calls the table entry itself.
            if (PointerSize == 4)
            {
                Callback = GetUserCallbackDispatcher();
                if (Callback == 0)
                    return false;
            }

            WinUserCallbackFrame Frame = SaveUserCallbackFrame(Thread, CurrentSp, SyscallRetryRip);
            Frame.Continuation = Continuation;
            Frame.DeferredSyscallResult = DeferredSyscallResult;
            Frame.ReceivedSend = ReceivedSend;
            Frame.TextBuffer = TextBuffer;

            ulong DispatcherSp = UserCallbackDispatcherSp(ArgumentBuffer);
            if (PointerSize == 4)
            {
                Span<byte> DispatcherFrame = stackalloc byte[UserCallbackFrameSize32];
                DispatcherFrame.Clear();
                BinaryPrimitives.WriteUInt32LittleEndian(DispatcherFrame.Slice(0x00), (uint)Frame.SavedReturnAddress);
                BinaryPrimitives.WriteUInt32LittleEndian(DispatcherFrame.Slice(0x04), CallbackIndex);
                BinaryPrimitives.WriteUInt32LittleEndian(DispatcherFrame.Slice(0x08), (uint)ArgumentBuffer);
                BinaryPrimitives.WriteUInt32LittleEndian(DispatcherFrame.Slice(0x18), (uint)CurrentSp);
                if (!Emulator._emulator.WriteMemory(DispatcherSp, DispatcherFrame))
                    return false;

                WriteStackPointer(DispatcherSp);
            }
            else
            {
                if (DispatcherSp < ArgumentBuffer)
                {
                    Span<byte> DispatcherFrame = stackalloc byte[(int)((ArgumentBuffer - DispatcherSp + 7) & ~7UL)];
                    BinaryPrimitives.WriteUInt64LittleEndian(DispatcherFrame.Slice(0x20), ArgumentBuffer);
                    BinaryPrimitives.WriteUInt32LittleEndian(DispatcherFrame.Slice(0x2C), CallbackIndex);
                    Emulator._emulator.WriteMemory(DispatcherSp, DispatcherFrame);
                }

                Emulator.WriteRegister(Registers.UC_X86_REG_RCX, ArgumentBuffer);
                WriteStackPointer(DispatcherSp - 8);
            }

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            Frame.DpiContext = Win32kDpi.EnterCallbackContext(Emulator, State, Window?.DpiContext ?? DpiContext);
            State.UserCallbackFrames.Push(Frame);
            ResumeAt(Callback);
            Emulator.SuppressSyscallStatusWrite = true;
            return true;
        }

        private const ulong UserServerInfoClientProcsAnsiOffset = 0x188;
        private const ulong UserServerInfoClientProcsUnicodeOffset = 0x248;
        private const ulong UserServerInfoClientProcsWorkerOffset = 0x308;
        private const int ClientPfnTableBytes = 192;

        // apfnClientWorker holds 11 procedures and ends at cbHandleTable, right below atomSysClass at 0x364.
        private const int ClientPfnWorkerBytes = 88;

        private ulong ClientPfnScratch;
        private bool ClientPfnFetched;
        private const int ClientPfnScratchSize = 0x18;
        private ulong ClientPfnAnsi;
        private ulong ClientPfnUnicode;

        // Windows has csrss fetch the client procedure tables. Brovan has no csrss, so the first thread that
        // needs them makes the call and repeats its own syscall. True means return at once and run again.
        public bool BeginClientPfnFetch()
        {
            if (ClientPfnFetched || WinEmulatedThread.TryGetState(Emulator.CurrentThread) is not { } State)
                return false;

            if (State.FetchesClientProcedures)
            {
                State.FetchesClientProcedures = false;
                ClientPfnFetched = true;
                PublishClientPfnArrays(
                    ReadPointer(ClientPfnScratch),
                    ReadPointer(ClientPfnScratch + (ulong)PointerSize),
                    ReadPointer(ClientPfnScratch + 2 * (ulong)PointerSize));
                return false;
            }

            WinModule Ntdll = WinModules.FirstOrDefault(m => m != null && m.Name != null && m.Name.Equals("ntdll.dll", StringComparison.OrdinalIgnoreCase));
            ulong Retrieve = Ntdll == null ? 0 : GetExportAddress(Ntdll, "RtlRetrieveNtUserPfn");
            ulong Scratch = ClientPfnScratch;
            if (Scratch == 0 && Retrieve != 0)
            {
                Scratch = Emulator.MapUniqueAddress(ClientPfnScratchSize, MemoryProtection.ReadWrite);
                if (Scratch != 0 && !WriteZeroMemory(Scratch, ClientPfnScratchSize))
                    Scratch = 0;
            }

            if (Scratch == 0)
            {
                ClientPfnFetched = true;
                return false;
            }

            ClientPfnScratch = Scratch;
            State.FetchesClientProcedures = true;
            if (BeginGuestCall(Retrieve, Scratch, Scratch + (ulong)PointerSize, Scratch + 2 * (ulong)PointerSize, 0, 0, GetSyscallRip()))
                return true;

            State.FetchesClientProcedures = false;
            ClientPfnFetched = true;
            return false;
        }

        public void PublishClientPfnArrays(ulong Ansi, ulong Unicode, ulong Worker)
        {
            ClientPfnAnsi = Ansi;
            ClientPfnUnicode = Unicode;

            // NT puts the 64-bit procedures there for every process, and the 32-bit user32 gives its own for them.
            ulong ServerInfo = EnsureUserServerInfo();
            if (ServerInfo == 0 || Unicode == 0)
                return;

            CopyGuestBytes(Ansi, ServerInfo + UserServerInfoClientProcsAnsiOffset, ClientPfnTableBytes);
            CopyGuestBytes(Unicode, ServerInfo + UserServerInfoClientProcsUnicodeOffset, ClientPfnTableBytes);
            CopyGuestBytes(Worker, ServerInfo + UserServerInfoClientProcsWorkerOffset, ClientPfnWorkerBytes);
        }

        // The entries are 8 bytes in both widths.
        internal ulong GetClientProcedure(int Index, bool Ansi)
        {
            ulong Table = Ansi ? ClientPfnAnsi : ClientPfnUnicode;
            return Table != 0 && TryReadPointer(Table + (ulong)Index * 8, out ulong Procedure) ? Procedure : 0;
        }

        public ushort GetWindowClassFunctionId(WinWindow Window)
        {
            return Window != null && WinWindowClassesByAtom.TryGetValue(Window.ClassAtom, out WinWindowClass WindowClass)
                ? Win32kHelper.MaskFunctionId(WindowClass.FunctionId)
                : (ushort)0;
        }

        internal ulong GetSystemProcedure(ushort Fnid, bool Ansi) => GetClientProcedure(Fnid - Win32kHelper.FnidScrollBar, Ansi);

        // NT: MapClientNeuterToClientPfn. user32 publishes each system class procedure in an ANSI and a Unicode table.
        internal ulong GetProcedureOfKind(ulong Procedure, ushort Fnid, bool Ansi)
        {
            int Index = Fnid - Win32kHelper.FnidScrollBar;
            if (Procedure == 0 || Index < 0 || Index >= ClientPfnTableBytes / 8 || GetClientProcedure(Index, !Ansi) != Procedure)
                return Procedure;

            ulong Twin = GetClientProcedure(Index, Ansi);
            return Twin != 0 ? Twin : Procedure;
        }

        private void CopyGuestBytes(ulong From, ulong To, int Length)
        {
            if (From == 0 || !Emulator.IsRegionMapped(From, (ulong)Length))
                return;

            byte[] Data = Emulator.ReadMemory(From, (uint)Length);
            if (Data != null && Data.Length == Length)
                Emulator.WriteMemory(To, Data);
        }

        private ulong GuestCallTrampoline;
        private const ulong GuestCallTrampolineSize = 0x1000;
        private const int GuestCallResultOffset = 0x00;
        private const int GuestCallScratchOffset = 0x08;
        private const int GuestCallCodeOffset = 0x20;
        private const int GuestCallFrameSize32 = 5 * sizeof(uint);

        /// <summary>
        /// Builds the page a guest callback returns to. Its code calls NtCallbackReturn, which unwinds the
        /// frame pushed by BeginGuestCall.
        /// </summary>
        private ulong EnsureGuestCallTrampoline()
        {
            if (GuestCallTrampoline != 0 && Emulator.IsRegionMapped(GuestCallTrampoline, GuestCallTrampolineSize))
                return GuestCallTrampoline;

            if (Emulator.WindowsGuest is not WindowsGuest Guest || !Guest.TryGetSyscallNumber(nameof(NtCallbackReturn), out uint CallbackReturn))
                return 0;

            ulong Page = Emulator.MapUniqueAddress(GuestCallTrampolineSize, MemoryProtection.All);
            if (Page == 0 || !WriteZeroMemory(Page, (uint)GuestCallTrampolineSize))
                return 0;

            Span<byte> Code = stackalloc byte[26];
            int At = PointerSize == 8
                ? WriteGuestCallReturn64(Code, CallbackReturn)
                : WriteGuestCallReturn32(Code, Page, CallbackReturn);

            if (!Emulator._emulator.WriteMemory(Page + GuestCallCodeOffset, Code.Slice(0, At)))
                return 0;

            GuestCallTrampoline = Page;
            return GuestCallTrampoline;
        }

        private int WriteGuestCallReturn32(Span<byte> Code, ulong Page, uint CallbackReturn)
        {
            int At = 0;
            Code[At++] = 0x6A; Code[At++] = 0x00;
            Code[At++] = 0x6A; Code[At++] = 0x04;
            Code[At++] = 0x68;
            BinaryPrimitives.WriteUInt32LittleEndian(Code.Slice(At, 4), (uint)(Page + GuestCallResultOffset));
            At += 4;

            // Stand-ins for the return addresses the gate skips before the arguments.
            int GateSlots = X86GateArgs ? 2 : 1;
            for (int i = 0; i < GateSlots; i++)
            {
                Code[At++] = 0x6A; Code[At++] = 0x00;
            }

            Code[At++] = 0xB8;
            BinaryPrimitives.WriteUInt32LittleEndian(Code.Slice(At, 4), CallbackReturn);
            At += 4;

            Code[At++] = 0xCD; Code[At++] = 0x2E;
            Code[At++] = 0xCC;
            return At;
        }

        private static int WriteGuestCallReturn64(Span<byte> Code, uint CallbackReturn)
        {
            int At = 0;

            Code[At++] = 0x48; Code[At++] = 0x8D; Code[At++] = 0x0D;
            int Displacement = GuestCallResultOffset - (GuestCallCodeOffset + 7);
            BinaryPrimitives.WriteInt32LittleEndian(Code.Slice(At, 4), Displacement);
            At += 4;

            Code[At++] = 0x49; Code[At++] = 0x89; Code[At++] = 0xCA;
            Code[At++] = 0xBA;
            BinaryPrimitives.WriteUInt32LittleEndian(Code.Slice(At, 4), 8u);
            At += 4;

            Code[At++] = 0x45; Code[At++] = 0x31; Code[At++] = 0xC0;
            Code[At++] = 0xB8;
            BinaryPrimitives.WriteUInt32LittleEndian(Code.Slice(At, 4), CallbackReturn);
            At += 4;

            Code[At++] = 0x0F; Code[At++] = 0x05;
            Code[At++] = 0xCC;
            return At;
        }

        public ulong EnsureGuestCallScratch()
        {
            ulong Page = EnsureGuestCallTrampoline();
            return Page == 0 ? 0 : Page + GuestCallScratchOffset;
        }

        /// <summary>
        /// Calls a guest function from inside a syscall and resumes the syscall's caller afterwards with
        /// ResultValue as its return value. Used for Win32 APIs whose kernel side calls back into user code.
        /// </summary>
        public bool BeginGuestCall(ulong Function, ulong Arg0, ulong Arg1, ulong Arg2, ulong Arg3, ulong ResultValue, ulong SyscallRetryRip = 0)
        {
            if (Function == 0 || !Emulator.IsRegionMapped(Function, 1))
                return false;

            EmulatedThread Thread = Emulator.CurrentThread;
            if (Thread == null)
                return false;

            ulong Page = EnsureGuestCallTrampoline();
            if (Page == 0)
                return false;

            ulong CurrentSp = ReadStackPointer();
            ulong CallBase = (CurrentSp - 0x200) & ~0xFUL;
            ulong CallSp = CallBase - (PointerSize == 8 ? 8UL : GuestCallFrameSize32);
            if (CallSp >= CurrentSp || !TryMapUserFrame(CallSp, CurrentSp - CallSp, out _))
                return false;

            WinUserCallbackFrame Frame = SaveUserCallbackFrame(Thread, CurrentSp, SyscallRetryRip);
            Frame.DeferredSyscallResult = ResultValue;

            if (PointerSize == 4)
            {
                Span<byte> CallFrame = stackalloc byte[GuestCallFrameSize32];
                BinaryPrimitives.WriteUInt32LittleEndian(CallFrame.Slice(0x00), (uint)(Page + GuestCallCodeOffset));
                BinaryPrimitives.WriteUInt32LittleEndian(CallFrame.Slice(0x04), (uint)Arg0);
                BinaryPrimitives.WriteUInt32LittleEndian(CallFrame.Slice(0x08), (uint)Arg1);
                BinaryPrimitives.WriteUInt32LittleEndian(CallFrame.Slice(0x0C), (uint)Arg2);
                BinaryPrimitives.WriteUInt32LittleEndian(CallFrame.Slice(0x10), (uint)Arg3);
                if (!Emulator._emulator.WriteMemory(CallSp, CallFrame))
                    return false;
            }
            else
            {
                Emulator._emulator.WriteMemory(CallSp, Page + GuestCallCodeOffset, 8);

                Emulator.WriteRegister(Registers.UC_X86_REG_RCX, Arg0);
                Emulator.WriteRegister(Registers.UC_X86_REG_RDX, Arg1);
                Emulator.WriteRegister(Registers.UC_X86_REG_R8, Arg2);
                Emulator.WriteRegister(Registers.UC_X86_REG_R9, Arg3);
            }

            WinEmulatedThread.GetState(Thread).UserCallbackFrames.Push(Frame);
            WriteStackPointer(CallSp);
            ResumeAt(Function);
            Emulator.SuppressSyscallStatusWrite = true;
            return true;
        }

        public ulong GetPrimaryMonitorHandle()
        {
            return EnsureUserPrimaryMonitor() == 0 ? 0 : UserPrimaryMonitorHandle;
        }

        private bool RegisterUserPrimaryMonitorHandle(ulong Monitor)
        {
            if (UserPrimaryMonitorHandle != 0)
                return true;

            ulong Handle = UserHandles.ReserveCommon(UserHandles.MonitorIndex, UserHandleTypeMonitor);

            if (!PublishUserHandle(Handle, Monitor, EnsureUserThreadInfo(Emulator.CurrentThread)))
            {
                ReleaseUserHandle(Handle);
                return false;
            }

            UserPrimaryMonitorHandle = Handle;
            return true;
        }

        // user32 reads CALLPROCDATA at +0x10 (procedure) and +0x18 (flags).
        private const uint CallProcObjectSize = 0x20;
        private const uint CallProcTag = 0xFFFF0000;
        private const ushort CallProcToUnicode = 0x01;
        private const ushort CallProcToAnsi = 0x02;
        internal const ushort CallProcOfClass = 0x10;
        internal const ushort CallProcOfWindow = 0x20;
        internal const ushort CallProcOfDialog = 0x40;

        // What user32 asks for in GetClassLongPtr.
        internal const ushort CallProcOfWindowClass = 0x80;

        private readonly record struct CallProc(ushort ClassAtom, ulong Procedure, ushort Options);

        private readonly Dictionary<ushort, CallProc> CallProcsByIndex = new();
        private readonly Dictionary<CallProc, ushort> CallProcIndexes = new();
        private ulong CallProcObjectPool;

        // user32 recognizes CALLPROCDATA handles by the all-ones uniqueness tag.
        public ulong GetCallProcHandle(ushort ClassAtom, ulong Procedure, ushort Options)
        {
            CallProc Key = new CallProc(ClassAtom, Procedure, Options);
            if (CallProcIndexes.TryGetValue(Key, out ushort Existing))
                return CallProcTag | Existing;

            if (CallProcObjectPool == 0)
            {
                CallProcObjectPool = Emulator.MapUniqueAddress((ulong)UserHandles.IndexCount * CallProcObjectSize, MemoryProtection.ReadWrite);
                if (CallProcObjectPool == 0)
                    return 0;
            }

            ulong Handle = ReserveUserHandle(UserHandleTypeCallProc);
            if (Handle == 0)
                return 0;

            ushort Index = (ushort)(Handle & 0xFFFF);
            ulong Object = CallProcObjectPool + (ulong)Index * CallProcObjectSize;

            Span<byte> Data = stackalloc byte[(int)CallProcObjectSize];
            WriteU64(Data, 0x00, Handle);
            WriteU64(Data, 0x10, Procedure);
            WriteU16(Data, 0x18, Options);
            if (!Emulator._emulator.WriteMemory(Object, Data)
                || !PublishUserHandle(Handle, Object, EnsureUserThreadInfo(Emulator.CurrentThread)))
            {
                ReleaseUserHandle(Handle);
                return 0;
            }

            CallProcsByIndex[Index] = Key;
            CallProcIndexes[Key] = Index;
            return CallProcTag | Index;
        }

        // A handle names a procedure and its kind.
        internal ulong ResolveProcedure(ulong Value, ref bool Ansi)
        {
            if (((uint)Value & CallProcTag) != CallProcTag || !CallProcsByIndex.TryGetValue((ushort)Value, out CallProc Entry))
                return Value;

            Ansi = (Entry.Options & CallProcToAnsi) != 0;
            return Entry.Procedure;
        }

        // What a caller of one kind gets for a procedure of the other. Without a handle left it gets the procedure.
        internal ulong GetForeignProcedure(ushort ClassAtom, ulong Procedure, ushort Options, bool Ansi)
        {
            ulong Handle = GetCallProcHandle(ClassAtom, Procedure, (ushort)(Options | (Ansi ? CallProcToUnicode : CallProcToAnsi)));
            return Handle != 0 ? Handle : Procedure;
        }

        private void ReleaseCallProcs(ushort ClassAtom)
        {
            if (CallProcsByIndex.Count == 0)
                return;

            List<ushort> Released = null;
            foreach (KeyValuePair<ushort, CallProc> Pair in CallProcsByIndex)
            {
                if (Pair.Value.ClassAtom == ClassAtom)
                    (Released ??= new List<ushort>()).Add(Pair.Key);
            }

            if (Released == null)
                return;

            foreach (ushort Index in Released)
            {
                CallProcIndexes.Remove(CallProcsByIndex[Index]);
                CallProcsByIndex.Remove(Index);
                ReleaseUserHandle(Index);
            }
        }

        public bool CompleteUserCallback(ulong ResultAddress, uint ResultLength)
        {
            EmulatedThread Thread = Emulator.CurrentThread;
            if (Thread == null)
                return false;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (!State.UserCallbackFrames.TryPop(out WinUserCallbackFrame Frame))
                return false;

            FinishUserCallback(Thread, State, Frame, ResultAddress, ResultLength);
            if (Frame.TextBuffer != 0)
                Emulator.UnmapMemoryRegion(Frame.TextBuffer);
            return true;
        }

        private void FinishUserCallback(EmulatedThread Thread, WindowsThreadState State, WinUserCallbackFrame Frame, ulong ResultAddress, uint ResultLength)
        {
            if (Frame.DpiContext is uint Previous)
                Win32kDpi.LeaveCallbackContext(Emulator, State, Previous);

            ulong ResultValue = 0;
            if (ResultAddress != 0 && ResultLength >= (uint)PointerSize)
                TryReadPointer(ResultAddress, out ResultValue);

            if (Frame.Continuation is not { AnswersSender: true })
                Frame.ReceivedSend?.EndDelivery(Emulator, ResultValue);

            if (PointerSize == 4)
                RestoreUserCallbackContext32(Thread, Frame);
            else
                Emulator._emulator.WriteRegisterBatch(KeptRegisters64, Frame.SavedRegisters64, KeptRegisters64.Length);

            if (Frame.SyscallRetryRip != 0)
            {
                if (PointerSize == 8)
                {
                    Emulator.WriteRegister(Registers.UC_X86_REG_RSP, Frame.SavedRsp);
                    Emulator.WriteRegister(Registers.UC_X86_REG_RAX, Frame.SavedSyscallNumber);
                    Emulator.WriteRegister(Registers.UC_X86_REG_R10, Frame.SavedArg0);
                    Emulator.WriteRegister(Registers.UC_X86_REG_RDX, Frame.SavedArg1);
                    Emulator.WriteRegister(Registers.UC_X86_REG_R8, Frame.SavedArg2);
                    Emulator.WriteRegister(Registers.UC_X86_REG_R9, Frame.SavedArg3);
                }

                if (Frame.Continuation != null && Frame.Continuation.Resume(Emulator, ref ResultValue))
                    return;

                Frame.Routine?.EndOperation(Frame.DeferredSyscallResult ?? ResultValue);
                ResumeAt(Frame.SyscallRetryRip);
                Emulator.SuppressSyscallStatusWrite = true;
                return;
            }

            if (PointerSize == 8)
                Emulator.WriteRegister(Registers.UC_X86_REG_RSP, Frame.SavedRsp);

            if (Frame.Continuation != null && Frame.Continuation.Resume(Emulator, ref ResultValue))
                return;

            ResultValue = Frame.DeferredSyscallResult ?? ResultValue;
            if (Win32kHelper.SendNotifications(Emulator, ResultValue))
                return;

            ReturnFromUserCallback(Frame, ResultValue);
        }

        // Memory for the text of a callback that is too long for its frame. EnterUserCallback takes it over.
        internal ulong MapCallbackText(byte[] Data, int Size)
        {
            ulong Address = Emulator.MapUniqueAddress((ulong)Size, MemoryProtection.ReadWrite);
            if (Address == 0 || Data == null || Emulator.WriteMemory(Address, Data))
                return Address;

            Emulator.UnmapMemoryRegion(Address);
            return 0;
        }

        private void ReturnFromUserCallback(WinUserCallbackFrame Frame, ulong ResultValue)
        {
            if (PointerSize == 8)
            {
                Emulator.WriteRegister(Registers.UC_X86_REG_RSP, Frame.SavedRsp + 8);
                Emulator.WriteRegister(Emulator.IPRegister, Frame.SavedReturnAddress - 2);
                Emulator.WriteRegister(Registers.UC_X86_REG_RAX, ResultValue);
            }
            else
            {
                Emulator.WriteRegister32(Registers.UC_X86_REG_EAX, (uint)ResultValue);
            }

            Emulator.SuppressSyscallStatusWrite = true;
        }

        internal bool BeginWindowCreation(WinWindow Window, WinWindowCreation Creation)
        {
            if (Hooks.Watches(WindowHookKind.Cbt))
            {
                RegisterWindow(Window);
                if (Win32kHelper.AskWindowCreation(Emulator, Window, Creation))
                    return true;
            }

            return PlaceNewWindow(Window, Creation);
        }

        private bool PlaceNewWindow(WinWindow Window, WinWindowCreation Creation)
        {
            Win32kHelper.ResolveDefaultPlacement(Emulator, Window.Style, Window.DpiContext, ref Creation.X, ref Creation.Y, ref Creation.Width, ref Creation.Height);

            // NT ConstrainWindowSIZERECT.
            Window.X = Math.Clamp(Creation.X, short.MinValue, short.MaxValue);
            Window.Y = Math.Clamp(Creation.Y, short.MinValue, short.MaxValue);
            Window.Width = (uint)Math.Clamp(Creation.Width, 0, ushort.MaxValue);
            Window.Height = (uint)Math.Clamp(Creation.Height, 0, ushort.MaxValue);
            Window.OwnerHwnd = Creation.Owner;

            // NT adds this style itself, and the CREATESTRUCT does not show it.
            if (Win32kHelper.IsChild(Window))
                Window.MenuHandle = Creation.Menu;
            else
                Window.Style |= Win32kHelper.WindowStyleClipSiblings;

            if (WinWindows.ContainsKey(Window.Hwnd))
                MaterializeUserWindow(Window);
            else
                RegisterWindow(Window);

            if (!Win32kHelper.IsChild(Window))
            {
                WinMenu Bar = Win32kMenu.Get(Emulator, Creation.Menu);
                if (Bar != null)
                {
                    Window.MenuBarStale = true;
                    Win32kMenu.LockWindowMenu(Emulator, Window, Bar, System: false);
                }
                else if (Win32kMenu.BeginLoadClassMenu(Emulator, Creation.Class, Creation))
                {
                    return true;
                }
            }

            return RunWindowCreation(Window, Creation);
        }

        // A window procedure refuses the window with FALSE from WM_NCCREATE or -1 from WM_CREATE, and the
        // caller gets NULL.
        internal bool ContinueWindowCreation(WinWindowCreation Creation, ulong Answer, out ulong Result)
        {
            WinWindow Window = GetWindow(Creation.Hwnd);

            // WOW64 sign-extends an x86 -1 before xxxCreateWindowEx compares it (whcbfnINLPCREATESTRUCT).
            bool Refused = Creation.Step switch
            {
                WinWindowCreationStep.Hook => Answer != 0,
                WinWindowCreationStep.NonClientCreate => Answer == 0,
                WinWindowCreationStep.Create => (long)Answer == -1 || (PointerSize == 4 && Answer == uint.MaxValue),
                _ => false,
            };

            if (Window == null || Refused)
            {
                Result = 0;
                if (Window == null)
                {
                    if (Creation.Step == WinWindowCreationStep.Hook)
                        Emulator.SetLastWinError(Win32kHelper.ERROR_INVALID_PARAMETER);

                    return false;
                }

                return Creation.Step is WinWindowCreationStep.NonClientCreate or WinWindowCreationStep.Hook
                    ? BeginWindowFree(Window)
                    : BeginWindowDestruction(Window, 0);
            }

            Result = Creation.Hwnd;

            switch (Creation.Step)
            {
                case WinWindowCreationStep.Hook:
                    Win32kHelper.TakeHookedPlace(Creation, PointerSize);
                    Creation.Step = WinWindowCreationStep.SizeLimits;
                    return PlaceNewWindow(Window, Creation);

                case WinWindowCreationStep.LoadMenu:
                    Win32kMenu.FinishLoadClassMenu(Emulator, Window, Answer);
                    Creation.Step = WinWindowCreationStep.SizeLimits;
                    return RunWindowCreation(Window, Creation);

                case WinWindowCreationStep.SizeLimits:
                    TakeNewSize(Window, Creation);
                    break;

                case WinWindowCreationStep.NonClientCreate:
                    // SetParent has linked it already.
                    if (Window.ParentHwnd != Creation.LinkParent)
                        break;

                    // The parent does not know its new child yet, so its end left the child alone.
                    if (Creation.HasLocalParent && !ForeignParents.ContainsKey(Window.ParentHwnd) && GetWindow(Window.ParentHwnd) is not { Destroyed: false })
                    {
                        Result = 0;
                        return BeginWindowDestruction(Window, 0);
                    }

                    LinkNewWindow(Window, Creation);
                    break;

                case WinWindowCreationStep.ClientSize:
                    Win32kHelper.TakeCalculatedClient(Emulator, Window, Creation);
                    break;
            }

            Creation.Step++;
            return RunWindowCreation(Window, Creation);
        }

        private bool RunWindowCreation(WinWindow Window, WinWindowCreation Creation)
        {
            const uint SizeRestored = 0;

            for (; ; Creation.Step++)
            {
                switch (Creation.Step)
                {
                    case WinWindowCreationStep.SizeLimits:
                        if (!Win32kHelper.HasSizeLimits(Window))
                            break;

                        // NT: xxxAdjustSize asks before the window has its rectangle.
                        Creation.Place = new WindowPlace(Window.X, Window.Y, Window.Width, Window.Height);
                        (Window.X, Window.Y, Window.Width, Window.Height) = (0, 0, 0, 0);
                        MaterializeUserWindow(Window);
                        if (Win32kHelper.SendMinMaxInfo(Emulator, Window, Win32kHelper.GetMaximizedPlace(Emulator, Window), out Creation.SizeLimits, Creation))
                            return true;

                        TakeNewSize(Window, Creation);
                        break;

                    case WinWindowCreationStep.NonClientCreate:
                        Creation.LinkParent = Window.ParentHwnd;
                        Creation.HasLocalParent = Window.ParentHwnd != 0 && WinWindows.ContainsKey(Window.ParentHwnd);
                        if (Win32kHelper.SendWindowCreateMessage(Emulator, Window, Win32kHelper.WM_NCCREATE, Creation))
                            return true;

                        LinkNewWindow(Window, Creation);
                        break;

                    case WinWindowCreationStep.ClientSize:
                        if (Win32kHelper.SendCalculateClient(Emulator, Window, Creation))
                            return true;
                        break;

                    case WinWindowCreationStep.Create:
                        if (Win32kHelper.SendWindowCreateMessage(Emulator, Window, Win32kHelper.WM_CREATE, Creation))
                            return true;
                        break;

                    case WinWindowCreationStep.Size:
                        if (Win32kHelper.IsOverlapped(Window))
                        {
                            Window.SizeMoveOwed = true;
                            break;
                        }

                        // A control sizes itself from WM_SIZE, not from the CREATESTRUCT.
                        Win32kHelper.GetClientSize(Emulator, Window, out int ClientWidth, out int ClientHeight);
                        if (Win32kHelper.InvokeWindowProc(Emulator, Window.Hwnd, Window.WndProc, Win32kHelper.WM_SIZE,
                            SizeRestored, HostEventQueue.MakeLParam(ClientWidth, ClientHeight), Creation))
                            return true;
                        break;

                    case WinWindowCreationStep.Move:
                        if (Win32kHelper.IsOverlapped(Window))
                            break;

                        Win32kHelper.GetClientRect(Emulator, Window, out int ClientLeft, out int ClientTop, out _, out _);
                        if (Win32kHelper.InvokeWindowProc(Emulator, Window.Hwnd, Window.WndProc, Win32kHelper.WM_MOVE,
                            0, HostEventQueue.MakeLParam(ClientLeft, ClientTop), Creation))
                            return true;
                        break;

                    case WinWindowCreationStep.State:
                        bool Minimized = (Creation.Style & Win32kHelper.WindowStyleMinimize) != 0;
                        bool Maximized = (Creation.Style & Win32kHelper.WindowStyleMaximize) != 0;
                        if (!Minimized && !Maximized)
                            break;

                        if (Window.ParentHwnd == 0)
                        {
                            Win32kHelper.SetShowState(Window, Minimized, Maximized);
                            break;
                        }

                        Window.Style &= ~(Win32kHelper.WindowStyleMinimize | Win32kHelper.WindowStyleMaximize);
                        MaterializeUserWindow(Window);
                        if (new MinMaximize(Window.Hwnd, Minimized ? NtUserShowWindow.SW_SHOWMINNOACTIVE : NtUserShowWindow.SW_SHOWMAXIMIZED, Creation.Hwnd)
                            { KeepsHidden = true, NoActivate = true, Then = Creation }.Run(Emulator))
                        {
                            return true;
                        }
                        break;

                    case WinWindowCreationStep.ParentNotify:
                        if (Win32kHelper.IsChild(Window) && Win32kHelper.NotifyParent(Emulator, Window, Win32kHelper.WM_CREATE, Creation))
                            return true;
                        break;

                    case WinWindowCreationStep.Show:
                        return (Creation.Style & Win32kHelper.WindowStyleVisible) != 0
                            && NtUserShowWindow.Show(Emulator, Window, NtUserShowWindow.SW_SHOW, Creation.Hwnd);
                }
            }
        }

        private void TakeNewSize(WinWindow Window, WinWindowCreation Creation)
        {
            int Width = (int)Math.Min(Creation.Place.Width, int.MaxValue);
            int Height = (int)Math.Min(Creation.Place.Height, int.MaxValue);
            if (Creation.SizeLimits != 0)
                Win32kHelper.LimitSize(Emulator, Window, Creation.SizeLimits, ref Width, ref Height);

            (Window.X, Window.Y, Window.Width, Window.Height) = (Creation.Place.X, Creation.Place.Y, (uint)Width, (uint)Height);
            MaterializeUserWindow(Window);
        }

        public MemoryProtection ConvertWinProtectToInternal(ulong Protect)
        {
            Protect &= 0xFF; // exclude PAGE_GUARD

            switch (Protect)
            {
                case 0x01: // PAGE_NOACCESS
                    return MemoryProtection.None;
                case 0x02: // PAGE_READONLY
                    return MemoryProtection.Read;
                case 0x04: // PAGE_READWRITE
                case 0x08: // PAGE_WRITECOPY -> treat as ReadWrite
                    return MemoryProtection.ReadWrite;
                case 0x10: // PAGE_EXECUTE
                    return MemoryProtection.Execute;
                case 0x20: // PAGE_EXECUTE_READ
                    return MemoryProtection.ReadExecute;
                case 0x40: // PAGE_EXECUTE_READWRITE
                case PAGE_EXECUTE_WRITECOPY: // treat as ExecuteReadWrite
                    return MemoryProtection.All;
                default:
                    return MemoryProtection.None;
            }
        }

        private const uint PAGE_NOACCESS = 0x01;
        private const uint PAGE_READONLY = 0x02;
        internal const uint PAGE_READWRITE = 0x04;
        private const uint PAGE_WRITECOPY = 0x08;
        private const uint PAGE_EXECUTE = 0x10;
        internal const uint PAGE_EXECUTE_READ = 0x20;
        private const uint PAGE_EXECUTE_READWRITE = 0x40;
        internal const uint PAGE_EXECUTE_WRITECOPY = 0x80;

        public ulong ConvertInternalToWinProtect(MemoryProtection Protection) => ToWinProtect(Protection);

        internal static uint ToWinProtect(MemoryProtection Protection)
        {
            bool HasExec = (Protection & MemoryProtection.Execute) != 0;
            bool HasRead = (Protection & MemoryProtection.Read) != 0;
            bool HasWrite = (Protection & MemoryProtection.Write) != 0;

            if (HasExec && HasWrite)
                return PAGE_EXECUTE_READWRITE;

            if (HasExec && HasRead)
                return PAGE_EXECUTE_READ;

            if (HasExec)
                return PAGE_EXECUTE;

            if (HasWrite)
                return PAGE_READWRITE;

            if (HasRead)
                return PAGE_READONLY;

            return PAGE_NOACCESS;
        }

        internal const uint PageTargetsInvalid = 0x40000000;

        private const int ProtectionMaskNoAccess = 0x18;

        private static ReadOnlySpan<sbyte> ProtectionMaskByLowNibble => new sbyte[] { -1, ProtectionMaskNoAccess, 1, -1, 4, -1, -1, -1, 5, -1, -1, -1, -1, -1, -1, -1 };

        private static ReadOnlySpan<sbyte> ProtectionMaskByHighNibble => new sbyte[] { -1, 2, 3, -1, 6, -1, -1, -1, 7, -1, -1, -1, -1, -1, -1, -1 };

        // NT: MiMakeProtectionMask.
        internal static int MakeProtectionMask(uint Protect)
        {
            if (Protect >= 0x800)
                return -1;

            uint Low = Protect & 0xF;
            uint High = (Protect >> 4) & 0xF;
            if ((Low != 0) == (High != 0))
                return -1;

            int Mask = Low != 0 ? ProtectionMaskByLowNibble[(int)Low] : ProtectionMaskByHighNibble[(int)High];
            if (Mask < 0)
                return -1;

            if ((Protect & 0x100) != 0)
            {
                if (Mask == ProtectionMaskNoAccess || (Protect & 0x600) != 0)
                    return -1;

                Mask |= 0x10;
            }

            if ((Protect & 0x200) != 0)
                return Mask == ProtectionMaskNoAccess || (Protect & 0x400) != 0 ? -1 : Mask | 0x08;

            if ((Protect & 0x400) != 0)
                return Mask == ProtectionMaskNoAccess || (Mask & 0x02) != 0 ? -1 : Mask | 0x18;

            return Mask;
        }

        public bool IsProtectedStatus(ProtectionStatus Status)
        {
            if (Status != ProtectionStatus.None) return true;
            return false;
        }

        public bool HandleExists(ulong Handle)
        {
            return HandleManager.HandleExists(Handle);
        }

        public bool HandleExists(ulong Handle, HandleType Type)
        {
            return HandleManager.HandleExists(Handle, Type);
        }

        // NT grants the limited rights with the full ones (PspProcessOpen).
        internal static AccessMask ProcessOpenRights(AccessMask Access)
        {
            const AccessMask WriteAndProtect = AccessMask.ProcessVMWrite | AccessMask.ProcessVMOperation;
            if ((Access & WriteAndProtect) == WriteAndProtect || (Access & AccessMask.ProcessQueryInformation) != 0)
                Access |= AccessMask.ProcessQueryLimitedInformation;
            if ((Access & AccessMask.ProcessSetInformation) != 0)
                Access |= AccessMask.ProcessSetLimitedInformation;
            return Access;
        }

        public WinHandle OpenProcessHandle(WinProcess Process, AccessMask Permissions, ObjectHandleFlags Flags = ObjectHandleFlags.None)
            => HandleManager.AddHandle(Process, ProcessOpenRights(Permissions), Flags);

        public WinProcess? GetProcessByHandle(ulong Handle, AccessMask Purpose)
        {
            return HandleManager.GetObjectByHandle<WinProcess>(Handle, HandleType.ProcessHandle, Purpose);
        }

        public bool ValidProcessHandle(ulong Handle)
        {
            if (!HandleExists(Handle, HandleType.ProcessHandle))
                return false;

            return IsRegisteredProcess(WinProcesses, HandleManager.GetObjectByHandle<WinProcess>(Handle));
        }

        internal static bool IsRegisteredProcess(List<WinProcess> Processes, WinProcess Process)
        {
            if (Process == null)
                return false;

            for (int Index = 0; Index < Processes.Count; Index++)
            {
                if (ReferenceEquals(Processes[Index], Process))
                    return true;
            }

            return false;
        }

        /// <summary>
        /// The proxy of an ended process does not hide a live process that has the same ID.
        /// </summary>
        /// <param name="Ended">The newest proxy with the ID whose process has ended, when no other entry has the ID.</param>
        internal static WinProcess FindProcessById(List<WinProcess> Processes, uint ProcessId, out WinProcess Ended)
        {
            Ended = null;

            for (int Index = 0; Index < Processes.Count; Index++)
            {
                WinProcess Candidate = Processes[Index];
                if (Candidate.PID != ProcessId)
                    continue;

                if (Candidate.Remote == null || !Candidate.Remote.HasExited)
                {
                    Ended = null;
                    return Candidate;
                }

                Ended = Candidate;
            }

            return null;
        }

        internal static bool IsProcessIdRegistered(List<WinProcess> Processes, uint Id)
        {
            for (int Index = 0; Index < Processes.Count; Index++)
            {
                if (Processes[Index].PID == Id || Processes[Index].MainThreadId == Id)
                    return true;
            }

            return false;
        }

        /// <summary>
        /// Adopts a live guest process of the session into this instance's process list, so a handle can be
        /// opened to a sibling that runs in its own emulator instance.
        /// </summary>
        /// <returns>Null when the id is not a live member of the session.</returns>
        internal WinProcess TryAdoptSessionProcess(uint ProcessId)
        {
            if (ProcessId == 0 || ProcessId == PID)
                return null;

            if (!GuestSession.TryResolveMember(ProcessId, out uint HostProcessId, out MemberProcess Described, out ulong Peb, out ulong Parameters,
                    out MemberIncarnation Member, out long Cell))
                return null;

            // Zero until the member publishes startup.
            if (Peb == 0)
                return null;

            System.Diagnostics.Process Host;
            try
            {
                Host = System.Diagnostics.Process.GetProcessById((int)HostProcessId);
            }
            catch (Exception Error) when (Error is ArgumentException || Error is InvalidOperationException)
            {
                GuestSession.ReleaseCell(Cell);
                return null;
            }

            Host = GuestSession.PinVerifiedHost(Host, HostProcessId, Member.Holder);
            return AddSessionProcess(ProcessId, Described.ParentProcessId, Described.ImageName, Described.ImagePath, Described.CreationTime,
                (BinaryArchitecture)Described.Architecture, Described.MainThreadId, RemoteGuestProcess.Adopt(ProcessId, Member, Cell, Host, Emulator, Peb, Parameters));
        }

        // The proxy of a member this instance did not launch. It leaves the process list at the last close of its handles.
        /// <param name="ImagePath">Empty when the path of the member is not known here.</param>
        internal WinProcess AddSessionProcess(uint ProcessId, uint ParentProcessId, string ImageName, string ImagePath, long CreationTime,
            BinaryArchitecture Architecture, uint MainThreadId, RemoteGuestProcess Remote)
        {
            WinProcess Sibling = new WinProcess
            {
                PID = ProcessId,
                PPID = ParentProcessId,
                Name = string.IsNullOrEmpty(ImageName) ? "Brovan.exe" : ImageName,
                Path = ImagePath,
                Arch = Architecture,
                MainThreadId = MainThreadId,
                Status = ProtectionStatus.None,
                RunningUser = CurrentUser,
                CreationTime = CreationTime,
                Remote = Remote,
                Adopted = true,
            };

            PIDs.Add(ProcessId);
            if (MainThreadId != 0)
                PIDs.Add(MainThreadId);

            WinProcesses.Add(Sibling);
            return Sibling;
        }

        // A member is found by its incarnation, because a later process can have its ID.
        internal static WinProcess FindSessionProcess(List<WinProcess> Processes, in MemberIncarnation Member)
        {
            for (int Index = 0; Index < Processes.Count; Index++)
            {
                RemoteGuestProcess Remote = Processes[Index].Remote;
                if (Remote != null && Remote.Incarnation == Member)
                    return Processes[Index];
            }

            return null;
        }

        /// <summary>
        /// Drops the adopted session siblings that have exited and that no handle names. One with a handle leaves
        /// this instance's process list at its last close.
        /// </summary>
        private void ReapAdoptedSessionProcesses()
        {
            for (int Index = WinProcesses.Count - 1; Index >= 0; Index--)
            {
                WinProcess Candidate = WinProcesses[Index];
                if (!Candidate.Adopted || Candidate.Remote == null || !Candidate.Remote.HasExited)
                    continue;

                // NT keeps an exited process queryable while a handle is open.
                if (HandleManager.HasHandleToObject(Candidate))
                    continue;

                DropSessionProcess(Candidate);
            }
        }

        private void DropSessionProcess(WinProcess Sibling)
        {
            if (ForgetProcess(WinProcesses, PIDs, Sibling, PPID))
                Sibling.Remote.Detach();
        }

        // A newer process can reuse the IDs, but not the one this process reports as its parent.
        internal static bool ForgetProcess(List<WinProcess> Processes, HashSet<uint> Ids, WinProcess Process, uint ParentId)
        {
            int Index = -1;
            for (int Candidate = 0; Candidate < Processes.Count && Index < 0; Candidate++)
            {
                if (ReferenceEquals(Processes[Candidate], Process))
                    Index = Candidate;
            }

            if (Index < 0)
                return false;

            Processes.RemoveAt(Index);
            if (Process.PID != ParentId && !IsProcessIdRegistered(Processes, Process.PID))
                Ids.Remove(Process.PID);
            if (Process.MainThreadId != ParentId && !IsProcessIdRegistered(Processes, Process.MainThreadId))
                Ids.Remove(Process.MainThreadId);

            return true;
        }

        public List<WinProcess> GetProcessList()
        {
            return WinProcesses;
        }

        // Clipboard data has handle values that the session counts by itself.
        internal const uint ClipboardDataIndexBase = UserHandles.IndexCount;

        // The type lives here. The guest can write the shared table, so a lookup never trusts the entry.
        public ulong ReserveUserHandle(byte Type)
        {
            EnsureUserSharedInfo(out _, out _, out _);
            return UserHandles.Reserve(Type);
        }

        public bool PublishUserHandle(ulong Handle, ulong Object, ulong ThreadInfo)
            => EnsureUserSharedInfo(out _, out _, out _) && UserHandles.Publish((ushort)Handle, Object, ThreadInfo, UserDesktopTag);

        // user32 takes a window for one of its own desktop when the entry has the value that its CLIENTINFO names. No other
        // process has this one, so user32 asks for each window of another process (NtUserMapDesktopObject).
        private static ulong UserDesktopTag => 1UL << 63 | (ulong)(byte)GuestSession.OwnIncarnation.Slot << 48 | (uint)GuestSession.OwnIncarnation.Epoch;

        // The process that has a handle value of the session, also when it freed the object since.
        internal bool TryFindUserHandleOwner(ulong Handle, out MemberIncarnation Owner, out uint ProcessId) => UserHandles.TryFindOwner(Handle, out Owner, out ProcessId);

        // NT: HMMarkObjectDestroy. The entry stays until the object is freed, and user32 refuses it from now on.
        public void MarkUserHandleDestroyed(ulong Handle)
        {
            ushort Index = (ushort)Handle;
            if (!UserHandles.IsReserved(Index))
                return;

            UserHandles.MarkDestroyed(Index);
        }

        internal void ReleaseUserHandle(ulong Handle)
        {
            ushort Index = (ushort)(Handle & 0xFFFF);
            if (!UserHandles.IsReserved(Index))
                return;

            SessionWindows?.Remove(Index);
            UserHandles.Release(Index);
        }

        private UserHandles CreateUserHandles()
        {
            UserHandleTable = UserHandleTable.Create(Emulator);
            if (UserHandleTable is { IsShared: true })
            {
                EnsureProcessWindowStation();
                ulong Desktop = BinaryHelpers.FnvOffsetBasis;
                BinaryHelpers.FnvMixBytes(ref Desktop, MemoryMarshal.AsBytes(StartupWindowStation.DefaultDesktop.ObjectId.ToUpperInvariant().AsSpan()));
                SessionWindows = new SessionWindows(UserHandleTable, Desktop, StartupWindowStation.Interactive, FrameOf,
                    (Block, Create) => SessionWindows.OpenRecords(GuestSession.OpenDirectory, Block, Create));

                // The user started the first process of the session.
                if (!ProcessInheritance.IsLaunched || SessionWindows.InheritsForegroundRight(OwnProcess.PPID, ParentOfSessionProcess))
                    Win32kHelper.GiveStartForegroundRight(Emulator);
            }

            return new UserHandles(UserHandleTable);
        }

        private WindowInsets FrameOf(WinWindow Window)
        {
            Win32kHelper.GetFrameInsets(Emulator, Window, out int Left, out int Top, out int Right, out int Bottom);
            return new WindowInsets(Left, Top, Right, Bottom);
        }

        private void PublishSessionWindow(WinWindow Window)
        {
            if (SessionWindows == null || !UserHandles.TryGetIndex(Window.Hwnd, UserHandleTypeWindow, out ushort Index) || Index < UserHandleTable.OwnEntries
                || !SessionWindows.Publish(Index, Window))
                return;

            if (AdoptionSlots.Count != 0)
            {
                ulong Slots = AdoptionSlots.GetValueOrDefault(Window.Hwnd);
                if (AdoptingParents.Contains(Window.ParentHwnd))
                    Slots |= AdoptionSlots.GetValueOrDefault(Window.ParentHwnd);
                RingSlots(Slots);
            }

            if (ForeignParents.Count != 0 && ForeignParents.ContainsKey(Window.ParentHwnd))
                SessionPump.Ring(SessionWindows.SlotOf(Window.ParentHwnd));
            ForeignFrames.WindowPublished(Window.Hwnd);
        }

        // The own windows with a parent of another process, by that parent, the top one first. An own parent keeps its row itself.
        private readonly Dictionary<ulong, ForeignParent> ForeignParents = new();

        private sealed class ForeignParent
        {
            internal readonly List<ulong> Children = new();

            // What the objects of the children show of the parent and of their neighbours.
            internal ulong Shown;
            internal ulong Order;

            // The parent is gone, and the threads of the children end them.
            internal bool Ending;
        }

        // The own windows with a child of another process. They and all windows above them have the slots of the processes that own such children.
        private readonly HashSet<ulong> AdoptingParents = new();
        private readonly Dictionary<ulong, ulong> AdoptionSlots = new();
        private readonly List<(ulong Child, ulong Parent, int Slot)> Adoptions = new();

        // What the parent's window shows of each foreign child.
        private readonly record struct AdoptedPlace(ulong Parent, ulong Number, GdiClipRect Rect, bool Shown);

        private Dictionary<ulong, AdoptedPlace> AdoptedPlaces = new();
        private ulong HeardOrder = ulong.MaxValue;

        private List<ulong> OwnChildrenOf(ulong ParentHwnd)
            => GetWindow(ParentHwnd) is { } Parent ? Parent.Children : ForeignParents.GetValueOrDefault(ParentHwnd)?.Children;

        private bool HasMixedRow(ulong ParentHwnd) => AdoptingParents.Contains(ParentHwnd) || ForeignParents.ContainsKey(ParentHwnd);

        private static void RingSlots(ulong Slots)
        {
            for (; Slots != 0; Slots &= Slots - 1)
                SessionPump.Ring(BitOperations.TrailingZeroCount(Slots));
        }

        // Another process rang. It changed a window above or below one of this process, or a parent went with its process.
        internal void HearRelatives()
        {
            if (SessionWindows == null)
                return;

            HearAdoptedChildren();
            if (Adoptions.Count != 0 || AdoptedPlaces.Count != 0)
                HearAdoptedPlaces();
            if (ForeignParents.Count != 0)
                HearForeignParents();
            ForeignFrames.HearRoots();
            ForeignFrames.CheckPlaces(true);
        }

        private void HearAdoptedChildren()
        {
            ulong Order = SessionWindows.Order;
            if (Order == HeardOrder)
                return;

            HeardOrder = Order;
            Adoptions.Clear();
            SessionWindows.AddAdoptions(Adoptions);
            if (Adoptions.Count == 0 && AdoptingParents.Count == 0)
                return;

            HashSet<ulong> Changed = new HashSet<ulong>(AdoptingParents);
            Dictionary<ulong, ulong> Before = new Dictionary<ulong, ulong>(AdoptionSlots);
            AdoptingParents.Clear();
            foreach ((_, ulong ParentHwnd, int Slot) in Adoptions)
            {
                if (WinWindows.ContainsKey(ParentHwnd))
                {
                    AdoptingParents.Add(ParentHwnd);
                    Changed.Add(ParentHwnd);
                }
                else
                {
                    // The parent went before this process heard of the child.
                    SessionPump.Ring(Slot);
                }
            }

            FindAdoptionSlots();
            WindowLayoutGeneration++;
            foreach (ulong ParentHwnd in Changed)
            {
                RefreshRow(ParentHwnd);

                // The owner of a new child missed what the parent did until now. The children of two other processes are neighbours too,
                // and those two know only the owner of the parent.
                ulong Slots = AdoptionSlots.GetValueOrDefault(ParentHwnd);
                RingSlots((Slots & (Slots - 1)) != 0 ? Slots : Slots & ~Before.GetValueOrDefault(ParentHwnd));
            }
        }

        private void FindAdoptionSlots()
        {
            AdoptionSlots.Clear();
            foreach ((_, ulong ParentHwnd, int Slot) in Adoptions)
            {
                WinWindow Above = GetWindow(ParentHwnd);
                for (int Depth = 0; Above != null && Slot >= 0 && Depth < MaxWindowNesting; Depth++)
                {
                    AdoptionSlots[Above.Hwnd] = AdoptionSlots.GetValueOrDefault(Above.Hwnd) | 1UL << Slot;
                    Above = GetWindow(Above.ParentHwnd);
                }
            }
        }

        // A child that only moves or hides changes no order.
        private void HearAdoptedPlaces()
        {
            bool Same = Adoptions.Count == AdoptedPlaces.Count;
            foreach ((ulong Child, ulong ParentHwnd, _) in Adoptions)
            {
                Same = Same && AdoptedPlaces.TryGetValue(Child, out AdoptedPlace Known) && Known.Parent == ParentHwnd
                    && Known.Number == GetSessionWindow(Child)?.Foreign?.Number;
            }

            if (Same)
                return;

            Dictionary<ulong, AdoptedPlace> Before = AdoptedPlaces;
            AdoptedPlaces = new Dictionary<ulong, AdoptedPlace>();
            WindowLayoutGeneration++;
            foreach ((ulong Hwnd, ulong ParentHwnd, _) in Adoptions)
            {
                if (GetSessionWindow(Hwnd) is not { Foreign: not null } Child || GetWindow(ParentHwnd) == null)
                    continue;

                AdoptedPlace Now = new AdoptedPlace(ParentHwnd, Child.Foreign.Number, Win32kHelper.MakeRect(Child.X, Child.Y, Child.Width, Child.Height), Child.Visible);
                AdoptedPlaces[Hwnd] = Now;
                if (Before.Remove(Hwnd, out AdoptedPlace Old) && Old.Shown)
                    Win32kHelper.InvalidateUncovered(Emulator, GetWindow(Old.Parent), Old.Rect, Now.Shown && Old.Parent == ParentHwnd ? Now.Rect : default);
            }

            foreach (AdoptedPlace Gone in Before.Values)
            {
                if (Gone.Shown)
                    Win32kHelper.InvalidateUncovered(Emulator, GetWindow(Gone.Parent), Gone.Rect, default);
            }

            PresentChildSurfaces();
        }

        private void HearForeignParents()
        {
            foreach (ulong ParentHwnd in ForeignParents.Keys.ToArray())
            {
                ForeignParent Row = ForeignParents[ParentHwnd];
                if (Row.Ending)
                    continue;

                if (SessionWindows.IsGone(ParentHwnd))
                {
                    // NT: the children go with their parent, also those of another process. Their own threads run the procedures, but
                    // they hear nothing from a process that ended.
                    Row.Ending = true;
                    bool Heard = SessionWindows.SlotOf(ParentHwnd) >= 0;
                    using BinaryEmulator.NoCurrentThread Scope = new BinaryEmulator.NoCurrentThread(Emulator);
                    foreach (ulong Hwnd in Row.Children.ToArray())
                    {
                        HideDestroyedWindow(GetWindow(Hwnd));
                        if (Heard)
                            Win32kHelper.QueueEndWithParent(Emulator, GetWindow(Hwnd));
                        else
                            EndWithParent(GetWindow(Hwnd));
                    }

                    continue;
                }

                if (HeldObject(ParentHwnd) == 0)
                    continue;

                ulong Shown = GetSessionWindow(ParentHwnd)?.Foreign.Shown ?? 0;
                ulong Order = SessionWindows.Order;
                if (Shown == Row.Shown && Order == Row.Order)
                    continue;

                (Row.Shown, Row.Order) = (Shown, Order);
                WindowLayoutGeneration++;
                foreach (ulong Hwnd in Row.Children)
                {
                    MaterializeUserWindow(GetWindow(Hwnd));
                    RingSlots(AdoptionSlots.GetValueOrDefault(Hwnd));
                }
            }
        }

        // The messages went before.
        internal void EndWithParent(WinWindow Window)
        {
            ulong Hwnd = Window.Hwnd;
            WinWindowDestruction Destruction = new WinWindowDestruction { ExitingThreadId = Window.OwnerThreadId };
            Destruction.Planned.Add(Hwnd);
            Destruction.Steps.Add(new WinWindowDestructionStep(Hwnd, Win32kHelper.WM_DESTROY, true));
            PlanTreeDestroyMessages(Destruction, Window, 0);
            PlanTreeNonClientDestroyMessages(Destruction, Window, 0);
            RunWindowDestruction(Destruction);
        }

        // Its root belongs to another process, so no host window of this one shows it. Also when a parent is gone already.
        internal bool HasForeignRoot(WinWindow Window) => ForeignParents.Count != 0 && Window != null && GetSessionRoot(Window) is not { Foreign: null };

        internal WinWindow GetSessionRoot(WinWindow Window)
        {
            for (int Depth = 0; Window != null && Window.ParentHwnd != 0 && Depth < MaxWindowNesting; Depth++)
                Window = GetSessionWindow(Window.ParentHwnd);

            return Window;
        }

        internal bool HasForeignParents => ForeignParents.Count != 0;

        internal IEnumerable<(ulong ParentHwnd, List<ulong> Children)> ForeignRows => ForeignParents.Select(static Each => (Each.Key, Each.Value.Children));

        internal void PublishForegroundRight(long Until) => SessionWindows?.SetForegroundRight(Until);

        private uint ParentOfSessionProcess(uint ProcessId)
        {
            foreach ((_, MemberProcess Member) in GetSessionMembers())
            {
                if (Member.ProcessId == ProcessId)
                    return Member.ParentProcessId;
            }

            return 0;
        }

        // The session has seen the end of a member.
        internal void ClearEndedUserHandles() => _userHandles?.ClearEnded();

        internal void CloseUserHandles()
        {
            // NT: a process that this one started just before keeps the right for 5 s.
            const int EndedRightMilliseconds = 5000;

            if (SessionWindows != null)
            {
                long Now = Environment.TickCount64;
                SessionWindows.SetForegroundRight(GetForegroundWindow() != 0 || Win32kHelper.ForegroundRightUntil(Emulator) > Now ? Now + EndedRightMilliseconds : 0);
                ForegroundWindow = 0;
            }

            _userHandles?.Close();

            // The next owner of a block writes its records.
            SessionWindows?.Dispose();
            SessionWindows = null;
            SessionWindows.FlushStats();
        }

        public bool TryGetUserHandleIndex(ulong Handle, byte ExpectedType, out ushort Index) => UserHandles.TryGetIndex(Handle, ExpectedType, out Index);

        internal ulong DesktopHeapBytes => (ulong)(StartupWindowStation?.DefaultDesktop.HeapKilobytes ?? DefaultSharedSection[1]) * 1024;

        // The logon's window station. Its Default desktop stays the desktop of every thread.
        private WinWindowStation StartupWindowStation;
        private WinWindowStation ProcessWindowStation;
        private ulong ProcessWindowStationHandle;
        private ulong ThreadDesktopHandle;

        private const string SubsystemsKey = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\Session Manager\\SubSystems";
        private const string SharedSectionOption = "SharedSection=";
        private static readonly uint[] DefaultSharedSection = { 1024, 20480, 768 };

        // NT: win32k opens these at GUI connect, and a close of either handle value is refused while the process uses it.
        public ulong EnsureProcessWindowStationHandle()
        {
            EnsureProcessWindowStation();
            return ProcessWindowStationHandle;
        }

        // The handle is made with the name, so no close can take the name from the window station in use.
        private WinWindowStation EnsureProcessWindowStation()
        {
            if (ProcessWindowStation == null)
            {
                StartupWindowStation = WinWindowStation.ForLogon(NtQueryInformationToken.AuthenticationIdOf(OwnProcess.GetPrimaryToken()), ReadSharedSection());
                ProcessWindowStation = StartupWindowStation;
                AddNamedObject(StartupWindowStation);
                ProcessWindowStationHandle = HandleManager.AddHandle(StartupWindowStation, WinWindowStation.AllAccess).Handle;
            }

            return ProcessWindowStation;
        }

        // NT: CloseDesktop refuses the handle value the threads use as their desktop, not the object.
        internal bool IsThreadDesktopHandle(ulong Key) => ThreadDesktopHandle != 0 && Key == ThreadDesktopHandle;

        // NT: GetProcessWindowStation answers the handle value that was set, and the earlier value stays an open handle.
        internal void SetProcessWindowStation(ulong Key, WinWindowStation Station)
        {
            EnsureProcessWindowStation();
            ProcessWindowStation = Station;
            ProcessWindowStationHandle = Key;
        }

        // A window station lives in the WindowStations directory of its session, so the root the caller names is not read.
        // Station is the existing one when the name is taken and the caller asked for OBJ_OPENIF.
        internal NTSTATUS CreateWindowStation(string Name, uint Attributes, out WinWindowStation Station)
        {
            string Directory = EnsureProcessWindowStation().Directory;
            if (Name.Length == 0)
                Name = WinWindowStation.ServiceName(NtQueryInformationToken.AuthenticationIdOf(OwnProcess.GetPrimaryToken()));

            if (!TryLookupNameForCreate(Directory + "\\" + Name, Attributes, out Station, out NTSTATUS Status, TypeIgnoresCase: true))
                return Status;

            if (Station == null)
            {
                Station = WinWindowStation.Create(Name, Directory, ReadSharedSection()[2]);
                AddNamedObject(Station);
            }

            return Status;
        }

        // NT: a create of a window station or a desktop that asks for ACCESS_SYSTEM_SECURITY fails with
        // ERROR_PRIVILEGE_NOT_HELD unless the caller holds SeSecurityPrivilege enabled.
        internal bool LacksSecurityPrivilegeFor(AccessMask Desired)
        {
            return (Desired & WinWindowStation.AccessSystemSecurity) != 0 &&
                (NtQueryInformationToken.EffectiveToken(Emulator) is not { } Token || !NtQueryInformationToken.HoldsSecurityPrivilege(Token));
        }

        // NT: CloseWindowStation refuses the handle value the process uses as its window station, not the object.
        internal bool IsProcessWindowStationHandle(ulong Key) => ProcessWindowStationHandle != 0 && Key == ProcessWindowStationHandle;

        // NT keeps the access of the handle the process was given its window station with.
        internal bool TryUseWindowStation(AccessMask Access, out WinWindowStation Station)
        {
            Station = EnsureProcessWindowStation();
            return HandleManager.TryGetHandle(ProcessWindowStationHandle, out HandleEntry Entry) && (Entry.Permissions & Access) == Access;
        }

        // NT: the close check of the two object types refuses these values in NtClose too, with no handle flag set.
        internal bool IsUserObjectInUse(ulong Handle)
        {
            return HandleManager.TryGetHandle(Handle, out ulong Key, out _) && (IsProcessWindowStationHandle(Key) || IsThreadDesktopHandle(Key));
        }

        // NT: NtClose refuses such a handle, and a duplicate that closes its source leaves it open.
        internal bool MayNotClose(ulong Handle)
        {
            return HandleManager.TryGetHandle(Handle, out ulong Key, out HandleEntry Entry) &&
                ((Entry.Flags & ObjectHandleFlags.ProtectFromClose) != 0 || IsProcessWindowStationHandle(Key) || IsThreadDesktopHandle(Key));
        }

        // user32 only tests this for zero, but a zero answer makes it fall back to a display DC of its own.
        public ulong EnsureThreadDesktopHandle()
        {
            if (ThreadDesktopHandle == 0)
            {
                EnsureProcessWindowStationHandle();
                ThreadDesktopHandle = HandleManager.AddHandle(StartupWindowStation.DefaultDesktop, WinDesktop.AllAccess).Handle;
            }

            return ThreadDesktopHandle;
        }

        // The desktop heap sizes in KB: the shared heap, an interactive desktop and a non-interactive desktop.
        private uint[] ReadSharedSection()
        {
            if (!TryReadRegistryValue(SubsystemsKey, "Windows", out ValueNode Value) || Value.Data == null ||
                (Value.Type != RegSz && Value.Type != RegExpandSz))
                return DefaultSharedSection;

            string Command = DecodeRegistryString(Value.Data);
            int Start = Command.IndexOf(SharedSectionOption, StringComparison.OrdinalIgnoreCase);
            if (Start < 0)
                return DefaultSharedSection;

            Start += SharedSectionOption.Length;
            int End = Command.IndexOf(' ', Start);
            string[] Sizes = Command.Substring(Start, (End < 0 ? Command.Length : End) - Start).Split(',');

            uint[] Section = (uint[])DefaultSharedSection.Clone();
            for (int i = 0; i < Section.Length && i < Sizes.Length; i++)
            {
                if (uint.TryParse(Sizes[i], out uint Size))
                    Section[i] = Size;
            }

            return Section;
        }

        public bool EnsureUserMessageBitmask(out ulong Bitmask)
        {
            Bitmask = EnsureUserMessageBitmaskPage(ref UserMessageBitmaskAddress, ReadOnlySpan<uint>.Empty);
            return Bitmask != 0;
        }

        // DefWindowMsgs. user32 answers a message itself when its bit is clear.
        public bool EnsureUserDefWindowMessageBitmask(out ulong Bitmask)
        {
            Bitmask = EnsureUserMessageBitmaskPage(ref UserDefWindowMessageBitmaskAddress, UserClientDefWindowMessages);
            return Bitmask != 0;
        }

        private ulong UserDefWindowMessageBitmaskAddress;
        private static readonly uint[] UserClientDefWindowMessages = { Win32kHelper.WM_WINDOWPOSCHANGING, Win32kHelper.WM_WINDOWPOSCHANGED };

        private ulong EnsureUserMessageBitmaskPage(ref ulong Cached, ReadOnlySpan<uint> ClientMessages)
        {
            if (Cached != 0 && Emulator.IsRegionMapped(Cached, UserMessageBitmaskSize))
                return Cached;

            ulong Address = Emulator.MapUniqueAddress(UserMessageBitmaskSize, MemoryProtection.ReadWrite);
            if (Address == 0)
                return 0;

            Span<byte> Buffer = Shared.GetSpan((int)UserMessageBitmaskSize).Slice(0, (int)UserMessageBitmaskSize);
            Buffer.Fill(0xFF);
            foreach (uint Message in ClientMessages)
                Buffer[(int)(Message >> 3)] &= (byte)~(1 << (int)(Message & 7));

            if (!Emulator._emulator.WriteMemory(Address, Buffer))
                return 0;

            Cached = Address;
            return Cached;
        }

        private void EnsureGdiHandleTable()
        {
            if (GdiHandleTableAddress != 0 && Emulator.IsRegionMapped(GdiHandleTableAddress, GdiHandleEntryCount * GdiHandleEntrySize))
                return;

            ulong Peb = Emulator.NativePEB;
            if (Peb == 0)
                return;

            ulong Table = Emulator.ReadMemoryULong(Peb + 0xF8);
            GdiHandleTableAddress = Table != 0 && Emulator.IsRegionMapped(Table, GdiHandleEntryCount * GdiHandleEntrySize)
                ? Table
                : 0;
        }

        public bool EnsureUserSharedInfo(out ulong ServerInfo, out ulong HandleTable, out uint EntrySize)
        {
            ServerInfo = EnsureUserServerInfo();
            _ = UserHandles;
            HandleTable = UserHandleTable?.Address ?? 0;
            EntrySize = UserHandleTable.EntryBytes;
            EnsureUserMessageBitmask(out _);
            EnsureGdiHandleTable();

            return ServerInfo != 0 && HandleTable != 0;
        }

        public ulong AllocateGdiHandle(byte type, bool Stock = false, bool Public = false)
        {
            EnsureGdiHandleTable();
            if (GdiHandleTableAddress == 0)
                return 0;

            if (!TryTakeGdiHandleIndex(out ushort Index))
                return 0;

            ulong Entry = GdiHandleTableAddress + (ulong)Index * GdiHandleEntrySize;

            // NT uses PID 0 for public GDI objects.
            uint W32Pid = Stock || Public ? 0 : PID & 0xFFFFFFFCu;
            ushort Upper = (ushort)((type & GdiHandleTypeMask) | (Stock ? GdiHandleStockBit : 0) | (GdiHandleUniq[Index] << GdiHandleUniqShift));

            Span<byte> EntryData = stackalloc byte[(int)GdiHandleEntrySize];
            EntryData.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(EntryData.Slice(0x08), W32Pid);
            BinaryPrimitives.WriteUInt16LittleEndian(EntryData.Slice(0x0C), Upper);
            EntryData[0x0E] = (byte)(type & 0x1F);
            Emulator._emulator.WriteMemory(Entry, EntryData);

            if (type == 1)
            {
                ulong DcAttr = ResetDcAttributes(Index);
                if (DcAttr != 0)
                    Emulator._emulator.WriteMemory(Entry + 0x10, EncryptGdiPointer(DcAttr), 8);
            }

            return ((ulong)Upper << 16) | Index;
        }

        internal ulong ResetDcAttributes(ushort Index)
        {
            ulong DcAttr = EnsureDcAttributeBlock(Index);
            if (DcAttr == 0)
                return 0;

            Span<byte> Zeroed = Shared.GetSpan(0x600);
            Zeroed.Clear();

            BinaryPrimitives.WriteUInt64LittleEndian(Zeroed.Slice(DcAttrSelectedBrushOffset), Win32kHelper.GetStockObject(Emulator, Win32kHelper.WhiteBrushIndex));
            BinaryPrimitives.WriteUInt64LittleEndian(Zeroed.Slice(DcAttrSelectedPenOffset), Win32kHelper.GetStockObject(Emulator, Win32kHelper.BlackPenIndex));
            BinaryPrimitives.WriteUInt64LittleEndian(Zeroed.Slice(DcAttrSelectedFontOffset), Win32kHelper.GetDefaultDcFont(Emulator));

            ReadOnlySpan<uint> Defaults = DefaultDcAttributes;
            for (int i = 0; i < Defaults.Length; i += 2)
                BinaryPrimitives.WriteUInt32LittleEndian(Zeroed.Slice((int)Defaults[i]), Defaults[i + 1]);

            // Mark matrices stale so gdi32 calls NtGdiTransformPoints.
            BinaryPrimitives.WriteUInt32LittleEndian(Zeroed.Slice(DcAttrXformFlagsOffset), XformFlagsWorldIdentity | (XformFlagsWorldChanged & ~XformFlagsWorldSet));
            Emulator._emulator.WriteMemory(DcAttr, Zeroed);
            return DcAttr;
        }

        private bool TryTakeGdiHandleIndex(out ushort Index)
        {
            if (FreeGdiHandleIndices.TryPop(out Index))
                return true;

            if (NextGdiHandleIndex == 0 || NextGdiHandleIndex >= GdiHandleEntryCount)
                return false;

            Index = NextGdiHandleIndex++;
            return true;
        }

        /// <summary>
        /// The DC_ATTR block stays mapped for the lifetime of the slot rather than the lifetime of the DC. A
        /// window repainting maps and abandons one per BeginPaint otherwise, and nothing ever reclaims it.
        /// </summary>
        private ulong EnsureDcAttributeBlock(ushort Index)
        {
            ulong Cached = GdiHandleAttributes[Index];
            if (Cached != 0 && Emulator.IsRegionMapped(Cached, 0x600))
                return Cached;

            ulong DcAttr = Emulator.MapUniqueAddress(0x600, MemoryProtection.ReadWrite);
            GdiHandleAttributes[Index] = DcAttr;
            return DcAttr;
        }

        // A 32 bit gdi32 decodes only the low half of the entry, with a 32 bit rotation.
        private ulong EncryptGdiPointer(ulong Pointer)
        {
            ulong Cookie = 1;
            ulong Xored = Pointer ^ Cookie;
            if (PointerSize == 4)
                return ((uint)Xored << 31) | ((uint)Xored >> 1);

            return ((Xored << 63) | (Xored >> 1));
        }

        private ulong DecryptGdiPointer(ulong Encrypted)
        {
            ulong RotatedBack = PointerSize == 4
                ? ((uint)Encrypted << 1) | ((uint)Encrypted >> 31)
                : (Encrypted << 1) | (Encrypted >> 63);
            return RotatedBack ^ 1;
        }

        internal const int DcAttrMapModeOffset = 0x68;
        private const int DcAttrGraphicsModeOffset = 0xD0;
        private const int GraphicsModeCompatible = 1;
        internal const int DcAttrBreakExtraOffset = 0x11C;
        internal const int DcAttrBreakCountOffset = 0x120;
        internal const uint MapModeText = 1;
        internal const uint MapModeIsotropic = 7;
        internal const uint MapModeAnisotropic = 8;
        private const int DcAttrFlagsOffset = 0x00;
        private const uint DcAttrDibSectionSelected = 0x1;
        private const int DcAttrDirtyOffset = 0x98;
        private const int DcAttrBackgroundRealizedOffset = 0xB0;
        private const int DcAttrBackgroundColorOffset = 0xB4;
        private const int DcAttrTextRealizedOffset = 0xB8;
        private const int DcAttrTextColorOffset = 0xBC;
        private const uint DcAttrRealizedColorMask = 0x13FFFFFF;
        private const uint DirtyBackgroundColor = 0xB;
        private const uint DirtyTextColor = 0x7;
        private const int DcAttrBackgroundModeOffset = 0xE0;
        private const int DcAttrTextAlignOffset = 0x110;
        private const uint TransparentBackgroundMode = 1;
        private const int DcAttrSelectedBrushOffset = 0xA0;
        private const int DcAttrSelectedPenOffset = 0xA8;
        private const int DcAttrDcBrushRealizedColorOffset = 0xC0;
        private const int DcAttrDcBrushColorOffset = 0xC4;
        private const int DcAttrDcPenColorOffset = 0xCC;
        private const int DcAttrSelectedFontOffset = 0x128;
        private const uint DefaultDcBrushColor = 0x00FFFFFF;
        private const uint DefaultBackgroundColor = 0x00FFFFFF;
        private const int DcAttrModeBytesOffset = 0xD4;
        private const uint DefaultModeBytes = 0x0101020D;
        private const uint OpaqueBackgroundMode = 2;
        private const int DcAttrFillModeOffset = 0xE4;
        private const uint FillModeAlternate = 1;
        private const int DcAttrStretchModeOffset = 0xE8;
        private const uint StretchModeBlackOnWhite = 1;
        private const uint StretchModeWhiteOnBlack = 2;
        private const int DcAttrWindowExtXOffset = 0x13C;
        private const int DcAttrWindowExtYOffset = 0x140;
        private const int DcAttrViewportExtXOffset = 0x14C;
        private const int DcAttrViewportExtYOffset = 0x150;

        // NT: InitializeDefaultDCAttributes below 0x160, the part DC::RestoreAttributes copies to the user block. Offset, value.
        private static ReadOnlySpan<uint> DefaultDcAttributes =>
        [
            DcAttrMapModeOffset, MapModeText,
            0x88, 1,
            DcAttrBackgroundRealizedOffset, DefaultBackgroundColor,
            DcAttrBackgroundColorOffset, DefaultBackgroundColor,
            DcAttrDcBrushRealizedColorOffset, DefaultDcBrushColor,
            DcAttrDcBrushColorOffset, DefaultDcBrushColor,
            DcAttrGraphicsModeOffset, GraphicsModeCompatible,
            DcAttrModeBytesOffset, DefaultModeBytes,
            DcAttrBackgroundModeOffset, OpaqueBackgroundMode,
            DcAttrFillModeOffset, FillModeAlternate,
            DcAttrStretchModeOffset, StretchModeBlackOnWhite,
            0x100, 0xFFFFFFFF,
            0x104, 0xFFFFFFFF,
            DcAttrWindowExtXOffset, 1,
            DcAttrWindowExtYOffset, 1,
            DcAttrViewportExtXOffset, 1,
            DcAttrViewportExtYOffset, 1,
        ];

        private const int DcAttrUnmirroredWindowOrgXOffset = 0x130;
        private const int DcAttrWindowOrgXOffset = 0x134;
        private const int DcAttrWindowOrgYOffset = 0x138;
        private const int DcAttrViewportOrgXOffset = 0x144;
        private const int DcAttrViewportOrgYOffset = 0x148;
        private const int DcAttrCurrentPosXOffset = 0xD8;
        private const int DcAttrCurrentPosYOffset = 0xDC;
        private const int DcAttrBrushOriginXOffset = 0x158;
        private const int DcAttrBrushOriginYOffset = 0x15C;

        public ulong GetGdiKernelObject(ulong Handle, byte ExpectedType)
        {
            if (Handle == 0 || ((Handle >> 16) & GdiHandleTypeMask) != ExpectedType || !ValidateGdiHandle(Handle))
                return 0;

            EnsureGdiHandleTable();
            if (GdiHandleTableAddress == 0)
                return 0;

            ushort Index = (ushort)(Handle & 0xFFFF);
            if (Index == 0 || Index >= GdiHandleEntryCount)
                return 0;

            ulong Encrypted = Emulator.ReadMemoryULong(GdiHandleTableAddress + (ulong)Index * GdiHandleEntrySize + 0x10);
            return Encrypted == 0 ? 0 : DecryptGdiPointer(Encrypted);
        }

        public ulong GetDcAttributeAddress(ulong Hdc)
        {
            if (Hdc == 0 || ((Hdc >> 16) & GdiHandleTypeMask) != 1 || !ValidateGdiHandle(Hdc))
                return 0;

            ushort Index = (ushort)(Hdc & 0xFFFF);
            ulong Entry = GdiHandleTableAddress + (ulong)Index * GdiHandleEntrySize;
            ulong Encrypted = Emulator.ReadMemoryULong(Entry + 0x10);
            return Encrypted == 0 ? 0 : DecryptGdiPointer(Encrypted);
        }

        public bool ReadDcCurrentPosition(ulong Hdc, out int X, out int Y)
        {
            X = 0;
            Y = 0;

            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return false;

            X = unchecked((int)Emulator.ReadMemoryUInt(DcAttr + DcAttrCurrentPosXOffset));
            Y = unchecked((int)Emulator.ReadMemoryUInt(DcAttr + DcAttrCurrentPosYOffset));
            return true;
        }

        public void WriteDcCurrentPosition(ulong Hdc, int X, int Y)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            Emulator._emulator.WriteMemory(DcAttr + DcAttrCurrentPosXOffset, unchecked((uint)X), 4);
            Emulator._emulator.WriteMemory(DcAttr + DcAttrCurrentPosYOffset, unchecked((uint)Y), 4);
        }

        // NT: MoveToEx in gdi32 starts the dashes again.
        internal bool TakeDcDashRestart(ulong Hdc) => TakeDcDirty(Hdc, 0x400);

        // NT: MoveToEx in gdi32 only writes the logical position.
        internal bool TakeDcMoved(ulong Hdc) => TakeDcDirty(Hdc, 0x200);

        private bool TakeDcDirty(ulong Hdc, uint Flag)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return true;

            uint Dirty = Emulator.ReadMemoryUInt(DcAttr + DcAttrDirtyOffset);
            if ((Dirty & Flag) == 0)
                return false;

            Emulator._emulator.WriteMemory(DcAttr + DcAttrDirtyOffset, Dirty & ~Flag, 4);
            return true;
        }

        public ulong ReadDcSelectedPen(ulong Hdc)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            return DcAttr == 0 ? 0 : Emulator.ReadMemoryUInt(DcAttr + DcAttrSelectedPenOffset);
        }

        private const int DcAttrLayoutOffset = 0x6C;
        private const uint LayoutMirrorBits = 0x7;

        // NT: DC::dwSetLayout. Drawing is never mirrored here, so a change of the mirror bits is refused.
        public bool TrySetDcLayout(ulong Hdc, uint Layout, out uint Previous)
        {
            Previous = 0;
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return false;

            Previous = Emulator.ReadMemoryUInt(DcAttr + DcAttrLayoutOffset);
            if (((Previous ^ Layout) & LayoutMirrorBits) != 0)
            {
                Utils.LogError($"[-] win32k: SetLayout 0x{Layout:X} on DC 0x{Hdc:X} asks for mirrored drawing, which Brovan does not do.");
                return false;
            }

            Emulator._emulator.WriteMemory(DcAttr + DcAttrLayoutOffset, Layout, 4);
            return true;
        }

        private const int DcAttrVisibleTypeOffset = 0x74;

        public void WriteDcVisibleArea(ulong Hdc, int Type, in GdiClipRect Bounds)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            Span<byte> Buffer = stackalloc byte[20];
            BinaryPrimitives.WriteInt32LittleEndian(Buffer, Type);
            Win32kHelper.WriteGuestRect(Buffer.Slice(4), Bounds);
            Emulator._emulator.WriteMemory(DcAttr + DcAttrVisibleTypeOffset, Buffer);
        }

        private const int DcAttrXformFlagsOffset = 0x154;
        private const uint XformFlagsWorldIdentity = 0x2;
        private const uint XformFlagsWorldChanged = 0x80B0;
        private const uint XformFlagsWorldSet = 0x20;
        private const uint XformFlagsOriginChanged = 0x2010;

        public void MarkDcWorldTransformChanged(ulong Hdc, bool Identity)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            uint Flags = Emulator.ReadMemoryUInt(DcAttr + DcAttrXformFlagsOffset) | XformFlagsWorldChanged;
            Flags = Identity ? Flags | XformFlagsWorldIdentity : Flags & ~XformFlagsWorldIdentity;
            Emulator._emulator.WriteMemory(DcAttr + DcAttrXformFlagsOffset, Flags, 4);
        }

        // NT: WORLD_TRANSFORM_SET stays when the transform is gone, and a shape keeps its last row and column from then on.
        internal bool HadDcWorldTransform(ulong Hdc)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            return DcAttr != 0 && (Emulator.ReadMemoryUInt(DcAttr + DcAttrXformFlagsOffset) & XformFlagsWorldSet) != 0;
        }

        // Device position of logical 0,0.
        public void ReadDcOrigin(ulong Hdc, out int X, out int Y)
        {
            DcTransform Transform = Win32kHelper.GetDcTransform(Emulator, Hdc);
            X = Transform.OriginX;
            Y = Transform.OriginY;
        }

        internal bool TryReadDcMapping(ulong Hdc, uint MapMode, in WorldTransform World, out DcMapping Mapping)
        {
            Mapping = default;
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            Span<byte> Attributes = stackalloc byte[DcAttrViewportExtYOffset + 4 - DcAttrGraphicsModeOffset];
            if (DcAttr == 0 || !Emulator.ReadMemory(DcAttr + DcAttrGraphicsModeOffset, Attributes))
                return false;

            static int Field(ReadOnlySpan<byte> From, int Offset) => BinaryPrimitives.ReadInt32LittleEndian(From.Slice(Offset - DcAttrGraphicsModeOffset));
            int WindowCx = MapMode == MapModeText ? 1 : Field(Attributes, DcAttrWindowExtXOffset);
            int WindowCy = MapMode == MapModeText ? 1 : Field(Attributes, DcAttrWindowExtYOffset);
            int ViewportCx = MapMode == MapModeText ? 1 : Field(Attributes, DcAttrViewportExtXOffset);
            int ViewportCy = MapMode == MapModeText ? 1 : Field(Attributes, DcAttrViewportExtYOffset);
            if (MapMode == MapModeIsotropic && MakeIsotropic(WindowCx, WindowCy, ref ViewportCx, ref ViewportCy))
            {
                Emulator._emulator.WriteMemory(DcAttr + DcAttrViewportExtXOffset, (uint)ViewportCx, 4);
                Emulator._emulator.WriteMemory(DcAttr + DcAttrViewportExtYOffset, (uint)ViewportCy, 4);
            }

            Mapping = new DcMapping(Field(Attributes, DcAttrGraphicsModeOffset) != GraphicsModeCompatible, Field(Attributes, DcAttrWindowOrgXOffset),
                Field(Attributes, DcAttrWindowOrgYOffset), WindowCx, WindowCy, Field(Attributes, DcAttrViewportOrgXOffset),
                Field(Attributes, DcAttrViewportOrgYOffset), ViewportCx, ViewportCy, World);
            return true;
        }

        // NT: DC::vMakeIso takes the smaller of the two scales for both axes, and decides with the rounded height.
        private static bool MakeIsotropic(int WindowCx, int WindowCy, ref int ViewportCx, ref int ViewportCy)
        {
            if (WindowCx == 0 || WindowCy == 0)
                return false;

            (int BeforeCx, int BeforeCy) = (ViewportCx, ViewportCy);
            long Down = Scale(ViewportCx, WindowCy, WindowCx);
            if (Math.Abs((long)ViewportCy) >= Down)
                ViewportCy = (int)(ViewportCy > 0 ? Down : -Down);
            else
                ViewportCx = (int)(ViewportCx > 0 ? 1 : -1) * (int)Math.Min(Scale(ViewportCy, WindowCx, WindowCy), int.MaxValue);
            return ViewportCx != BeforeCx || ViewportCy != BeforeCy;

            static long Scale(int Viewport, int Window, int OtherWindow)
                => (long)MathF.Round(MathF.Abs((float)Viewport * Window / OtherWindow), MidpointRounding.AwayFromZero);
        }

        internal void SetDcMapMode(ulong Hdc, uint Mode, int WindowCx, int WindowCy, int ViewportCx, int ViewportCy, uint SetFlags, uint ClearFlags)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            Emulator._emulator.WriteMemory(DcAttr + DcAttrMapModeOffset, Mode, 4);
            if (Mode != MapModeAnisotropic)
            {
                Emulator._emulator.WriteMemory(DcAttr + DcAttrWindowExtXOffset, (uint)WindowCx, 4);
                Emulator._emulator.WriteMemory(DcAttr + DcAttrWindowExtYOffset, (uint)WindowCy, 4);
                Emulator._emulator.WriteMemory(DcAttr + DcAttrViewportExtXOffset, (uint)ViewportCx, 4);
                Emulator._emulator.WriteMemory(DcAttr + DcAttrViewportExtYOffset, (uint)ViewportCy, 4);
            }

            uint Flags = Emulator.ReadMemoryUInt(DcAttr + DcAttrXformFlagsOffset);
            Emulator._emulator.WriteMemory(DcAttr + DcAttrXformFlagsOffset, (Flags & ~ClearFlags) | SetFlags, 4);
        }

        public bool ReadDcPageOrigin(ulong Hdc, out int X, out int Y)
        {
            X = 0;
            Y = 0;

            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return false;

            Span<byte> Origins = stackalloc byte[DcAttrViewportOrgYOffset + 4 - DcAttrWindowOrgXOffset];
            if (!Emulator.ReadMemory(DcAttr + DcAttrWindowOrgXOffset, Origins))
                return false;

            X = unchecked(BinaryPrimitives.ReadInt32LittleEndian(Origins.Slice(DcAttrViewportOrgXOffset - DcAttrWindowOrgXOffset))
                - BinaryPrimitives.ReadInt32LittleEndian(Origins));
            Y = unchecked(BinaryPrimitives.ReadInt32LittleEndian(Origins.Slice(DcAttrViewportOrgYOffset - DcAttrWindowOrgXOffset))
                - BinaryPrimitives.ReadInt32LittleEndian(Origins.Slice(DcAttrWindowOrgYOffset - DcAttrWindowOrgXOffset)));
            return true;
        }

        internal bool MoveDcOrigin(ulong Hdc, int X, int Y)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0 || !TryReadUInt32(DcAttr + DcAttrViewportOrgXOffset, out uint OldX) || !TryReadUInt32(DcAttr + DcAttrViewportOrgYOffset, out uint OldY))
                return false;

            return Emulator._emulator.WriteMemory(DcAttr + DcAttrViewportOrgXOffset, unchecked(OldX + (uint)X), 4)
                && Emulator._emulator.WriteMemory(DcAttr + DcAttrViewportOrgYOffset, unchecked(OldY + (uint)Y), 4);
        }

        internal void ReadDcWindowOrigin(ulong Hdc, out int X, out int Y)
        {
            X = 0;
            Y = 0;
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            X = unchecked((int)Emulator.ReadMemoryUInt(DcAttr + DcAttrWindowOrgXOffset));
            Y = unchecked((int)Emulator.ReadMemoryUInt(DcAttr + DcAttrWindowOrgYOffset));
        }

        // NT: GreSetWindowOrg.
        internal void SetDcWindowOrigin(ulong Hdc, int X, int Y)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            Span<byte> Origin = stackalloc byte[12];
            BinaryPrimitives.WriteInt32LittleEndian(Origin, X);
            BinaryPrimitives.WriteInt32LittleEndian(Origin.Slice(DcAttrWindowOrgXOffset - DcAttrUnmirroredWindowOrgXOffset), X);
            BinaryPrimitives.WriteInt32LittleEndian(Origin.Slice(DcAttrWindowOrgYOffset - DcAttrUnmirroredWindowOrgXOffset), Y);
            Emulator.WriteMemory(DcAttr + DcAttrUnmirroredWindowOrgXOffset, Origin);
            Emulator._emulator.WriteMemory(DcAttr + DcAttrXformFlagsOffset, Emulator.ReadMemoryUInt(DcAttr + DcAttrXformFlagsOffset) | XformFlagsOriginChanged, 4);
        }

        // gdi32 reads this back out of DC_ATTR and only calls the kernel when it cannot batch the change.
        public bool ReadDcBrushOrigin(ulong Hdc, out int X, out int Y)
        {
            X = 0;
            Y = 0;

            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return false;

            X = unchecked((int)Emulator.ReadMemoryUInt(DcAttr + DcAttrBrushOriginXOffset));
            Y = unchecked((int)Emulator.ReadMemoryUInt(DcAttr + DcAttrBrushOriginYOffset));
            return true;
        }

        public void WriteDcBrushOrigin(ulong Hdc, int X, int Y)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            Emulator._emulator.WriteMemory(DcAttr + DcAttrBrushOriginXOffset, unchecked((uint)X), 4);
            Emulator._emulator.WriteMemory(DcAttr + DcAttrBrushOriginYOffset, unchecked((uint)Y), 4);
        }

        // gdi32 keeps the text colours in DC_ATTR and never tells the kernel about them.
        public void ReadDcTextColors(ulong Hdc, out uint TextColor, out uint BackColor, out bool Opaque)
        {
            TextColor = 0;
            BackColor = 0x00FFFFFF;
            Opaque = true;

            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            TextColor = Emulator.ReadMemoryUInt(DcAttr + DcAttrTextColorOffset) & 0x00FFFFFF;
            BackColor = Emulator.ReadMemoryUInt(DcAttr + DcAttrBackgroundColorOffset) & 0x00FFFFFF;
            Opaque = Emulator.ReadMemoryUInt(DcAttr + DcAttrBackgroundModeOffset) != TransparentBackgroundMode;
        }

        internal uint ReadDcMix(ulong Hdc, out bool Advanced)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            ulong Modes = DcAttr == 0 ? (ulong)DefaultModeBytes << 32 | GraphicsModeCompatible : Emulator.ReadMemoryULong(DcAttr + DcAttrGraphicsModeOffset);
            Advanced = (uint)Modes != GraphicsModeCompatible;
            return (uint)(Modes >> 32) & 0xFF;
        }

        internal bool ReadDcWindingFill(ulong Hdc)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            return DcAttr != 0 && Emulator.ReadMemoryUInt(DcAttr + DcAttrFillModeOffset) != FillModeAlternate;
        }

        // NT: HALFTONE averages, which Brovan does not. It takes one source pixel, as COLORONCOLOR does.
        internal Win32k.StretchJoin ReadDcStretchJoin(ulong Hdc)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            return DcAttr == 0 ? Win32k.StretchJoin.None : Emulator.ReadMemoryUInt(DcAttr + DcAttrStretchModeOffset) switch
            {
                StretchModeBlackOnWhite => Win32k.StretchJoin.And,
                StretchModeWhiteOnBlack => Win32k.StretchJoin.Or,
                _ => Win32k.StretchJoin.None,
            };
        }

        // NT: GreSetTextColor and GreSetBkColor. A change publishes the realized colour and marks the DC dirty.
        public void SetDcColors(ulong Hdc, uint TextColor, uint BackColor)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            SetDcColor(DcAttr, DcAttrTextColorOffset, DcAttrTextRealizedOffset, TextColor, DirtyTextColor);
            SetDcColor(DcAttr, DcAttrBackgroundColorOffset, DcAttrBackgroundRealizedOffset, BackColor, DirtyBackgroundColor);
        }

        private void SetDcColor(ulong DcAttr, int ColorOffset, int RealizedOffset, uint Color, uint Dirty)
        {
            uint Previous = Emulator.ReadMemoryUInt(DcAttr + (ulong)ColorOffset);
            Emulator._emulator.WriteMemory(DcAttr + (ulong)ColorOffset, Color, 4);
            if (Color == Previous)
                return;

            Emulator._emulator.WriteMemory(DcAttr + (ulong)RealizedOffset, Color & DcAttrRealizedColorMask, 4);
            Emulator._emulator.WriteMemory(DcAttr + DcAttrDirtyOffset, Emulator.ReadMemoryUInt(DcAttr + DcAttrDirtyOffset) | Dirty, 4);
        }

        // NT: CreateCompatibleBitmap in gdi32full makes a DIB section itself when the DC has one selected, and reads this bit.
        internal void PublishDcDibSection(ulong Hdc, bool Selected)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            uint Flags = Emulator.ReadMemoryUInt(DcAttr + DcAttrFlagsOffset) & ~DcAttrDibSectionSelected;
            Emulator._emulator.WriteMemory(DcAttr + DcAttrFlagsOffset, Selected ? Flags | DcAttrDibSectionSelected : Flags, 4);
        }

        // DC_ATTR holds the alignment GDI applies, with TA_RIGHT already flipped for a right-to-left layout.
        public uint ReadDcTextAlign(ulong Hdc)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            return DcAttr == 0 ? 0 : Emulator.ReadMemoryUInt(DcAttr + DcAttrTextAlignOffset);
        }

        public ulong ReadDcSelectedBrush(ulong Hdc)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            return DcAttr == 0 ? 0 : Emulator.ReadMemoryUInt(DcAttr + DcAttrSelectedBrushOffset);
        }

        public uint ReadDcObjectColor(ulong Hdc, bool Pen)
        {
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            return DcAttr == 0 ? 0 : Emulator.ReadMemoryUInt(DcAttr + (ulong)(Pen ? DcAttrDcPenColorOffset : DcAttrDcBrushColorOffset));
        }

        public bool IsSystemColorBrush(ulong Handle) => Handle != 0 && Array.IndexOf(SystemColorBrushes, Handle) >= 0;

        public bool ValidateGdiHandle(ulong Handle)
        {
            if (Handle == 0 || GdiHandleTableAddress == 0)
                return false;

            ushort Index = (ushort)(Handle & 0xFFFF);
            ushort Upper = (ushort)((Handle >> 16) & 0xFFFF);

            if (Index == 0 || Index >= GdiHandleEntryCount)
                return false;

            ulong Entry = GdiHandleTableAddress + (ulong)Index * GdiHandleEntrySize;
            ushort StoredUpper = (ushort)Emulator.ReadMemoryUInt(Entry + 0x0C);
            return StoredUpper == Upper;
        }

        public ulong GetGdiHandleTableAddress()
        {
            EnsureGdiHandleTable();
            return GdiHandleTableAddress;
        }

        // A 32 bit gdi32 batches into the native TEB with the same layout. It sign-extends the handles, which have 32 bits.
        private const ulong TebGdiBatchOffsetOffset = 0x2F0;
        private const ulong TebGdiBatchHdcOffset = 0x2F8;
        private const ulong TebGdiBatchBufferOffset = 0x300;
        private const ulong TebGdiBatchCountOffset = 0x1740;
        private const int GdiBatchBufferBytes = 310 * 4;
        private const uint GdiBatchMaxCount = 0x134;
        private const uint GdiBatchOffsetKeepMask = 0x40000000;

        private const int GdiBatchPatBlt = 0;
        private const int GdiBatchPolyPatBlt = 1;
        private const int GdiBatchTextOut = 2;
        private const int GdiBatchTextOutRect = 3;
        private const int GdiBatchExtSelectClipRgn = 5;
        private const int GdiBatchSelectFont = 6;
        private const int GdiBatchDeleteRegion = 7;
        private const int GdiBatchDeleteObject = 8;

        private const uint GdiBatchNoRectFlag = 0x80000000u;
        private const uint GdiBatchOpaqueMode = 2;
        private const int GdiBatchTextOutStringOffset = 0x54;
        private const int GdiBatchTextOutAlignOffset = 0x48;

        // NT: the system service entry flushes the GDI batch before any win32k service.
        public void FlushGdiBatch()
        {
            ulong Teb = Emulator.NativeTEB;
            if (Teb == 0)
                return;

            uint Count = Emulator.ReadMemoryUInt(Teb + TebGdiBatchCountOffset);
            if (Count == 0)
                return;

            uint Offset = Emulator.ReadMemoryUInt(Teb + TebGdiBatchOffsetOffset);
            ulong Hdc = Emulator.ReadMemoryUInt(Teb + TebGdiBatchHdcOffset);
            Emulator._emulator.WriteMemory(Teb + TebGdiBatchCountOffset, 0u, 4);
            Emulator._emulator.WriteMemory(Teb + TebGdiBatchOffsetOffset, Offset & GdiBatchOffsetKeepMask, 4);
            Emulator._emulator.WriteMemory(Teb + TebGdiBatchHdcOffset, 0UL, 8);

            if (Count - 1 > GdiBatchMaxCount)
                return;

            Span<byte> Buffer = stackalloc byte[GdiBatchBufferBytes];
            if (!Emulator.ReadMemory(Teb + TebGdiBatchBufferOffset, Buffer))
                return;

            bool DcValid = Win32kHelper.IsKnownDc(Emulator, Hdc);
            int Position = 0;
            for (; Count > 0 && Position + 4 <= Buffer.Length; Count--)
            {
                int Size = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(Position));
                int Command = BinaryPrimitives.ReadUInt16LittleEndian(Buffer.Slice(Position + 2));
                if (Position + Size > Buffer.Length)
                    break;

                RunGdiBatchCommand(Hdc, DcValid, Command, Buffer.Slice(Position, Size));
                Position += (Size + 7) & ~7;
            }
        }

        // NT: NtGdiFlushUserBatchInternal. Only the deletions run when the batch's DC is gone.
        private void RunGdiBatchCommand(ulong Hdc, bool DcValid, int Command, ReadOnlySpan<byte> Entry)
        {
            switch (Command)
            {
                case GdiBatchDeleteRegion:
                case GdiBatchDeleteObject:
                    if (Entry.Length >= 0x10)
                        Win32kHelper.DeleteGdiObject(Emulator, BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(8)));
                    return;
            }

            if (!DcValid)
                return;

            switch (Command)
            {
                case GdiBatchPatBlt:
                    if (Entry.Length >= 0x48)
                    {
                        uint Rop = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(32));
                        if (!Win32kHelper.RopUsesSource(Rop))
                        {
                            Win32kHelper.PatBltDc(Emulator, Hdc, BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(4)),
                                BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(8)), BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(12)),
                                BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(16)), Rop, BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(24)));
                        }
                    }
                    return;

                case GdiBatchPolyPatBlt:
                    if (Entry.Length >= 0x38)
                    {
                        const int FirstRect = 48;
                        const int RectSize = 24;
                        uint Rop = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(4));
                        uint Rects = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(12));
                        if (Win32kHelper.RopUsesSource(Rop) || Rects > (uint)((Entry.Length - FirstRect) / RectSize))
                            return;

                        for (int i = 0; i < (int)Rects; i++)
                        {
                            ReadOnlySpan<byte> Rect = Entry.Slice(FirstRect + i * RectSize, RectSize);
                            Win32kHelper.PatBltDc(Emulator, Hdc, BinaryPrimitives.ReadInt32LittleEndian(Rect),
                                BinaryPrimitives.ReadInt32LittleEndian(Rect.Slice(4)), BinaryPrimitives.ReadInt32LittleEndian(Rect.Slice(8)),
                                BinaryPrimitives.ReadInt32LittleEndian(Rect.Slice(12)), Rop, BinaryPrimitives.ReadUInt32LittleEndian(Rect.Slice(16)));
                        }
                    }
                    return;

                case GdiBatchTextOut:
                    RunGdiBatchTextOut(Hdc, Entry);
                    return;

                case GdiBatchTextOutRect:
                    RunGdiBatchTextOutRect(Hdc, Entry);
                    return;

                case GdiBatchExtSelectClipRgn:
                    if (Entry.Length >= 0x18)
                    {
                        Win32kHelper.SelectDcClipRect(Emulator, Hdc, BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(4)),
                            Win32kHelper.ReadGuestRect(Entry.Slice(8)));
                    }
                    return;

                case GdiBatchSelectFont:
                    if (Entry.Length >= 0x10)
                        Win32kHelper.SelectFont(Emulator, Hdc, BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(8)));
                    return;
            }
        }

        private void RunGdiBatchTextOut(ulong Hdc, ReadOnlySpan<byte> Entry)
        {
            if (Entry.Length < GdiBatchTextOutStringOffset)
                return;

            int X = BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(0x18));
            int Y = BinaryPrimitives.ReadInt32LittleEndian(Entry.Slice(0x1C));
            uint Options = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(0x20));
            bool HasRect = (Options & GdiBatchNoRectFlag) == 0;
            GdiClipRect Rect = HasRect ? Win32kHelper.ReadGuestRect(Entry.Slice(0x24)) : default;

            uint Count = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(0x38));
            uint TextBytes = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(0x3C));
            ulong RecordViewport = BinaryPrimitives.ReadUInt64LittleEndian(Entry.Slice(0x4C));

            // ETO_OPAQUE can fill a rectangle with no text.
            int Payload = Entry.Length - GdiBatchTextOutStringOffset;
            if (Count > (uint)Payload / 2)
                return;

            // Glyph indices are any 16-bit value, so the units are kept as recorded.
            string Text = new string(MemoryMarshal.Cast<byte, char>(Entry.Slice(GdiBatchTextOutStringOffset, (int)Count * 2)));

            // NT: GrepBatchTextOut. A size of the string says that the Dx array follows it.
            int[] Dx = null;
            if (TextBytes != 0)
            {
                uint Advances = Count * ((Options & ITextMetricsSupport.EtoPdy) != 0 ? 2u : 1u);
                if (TextBytes > (uint)Payload || (TextBytes & 3) != 0 || Advances > ((uint)Payload - TextBytes) / sizeof(int))
                    return;

                Dx = MemoryMarshal.Cast<byte, int>(Entry.Slice(GdiBatchTextOutStringOffset + (int)TextBytes, (int)Advances * sizeof(int))).ToArray();
            }

            uint Align = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(GdiBatchTextOutAlignOffset));

            // NT: GrepBatchTextOut draws with the colours and background mode recorded with the call.
            uint TextColor = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(0x04)) & 0x00FFFFFF;
            uint BackColor = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(0x08)) & 0x00FFFFFF;
            bool Opaque = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(0x0C)) == GdiBatchOpaqueMode;
            Options &= ~GdiBatchNoRectFlag;

            GetBatchViewportShift(Hdc, RecordViewport, out int ShiftX, out int ShiftY);
            X = unchecked(X + ShiftX);
            Y = unchecked(Y + ShiftY);
            Rect.Left = unchecked(Rect.Left + ShiftX);
            Rect.Top = unchecked(Rect.Top + ShiftY);
            Rect.Right = unchecked(Rect.Right + ShiftX);
            Rect.Bottom = unchecked(Rect.Bottom + ShiftY);

            Win32kHelper.DrawDcText(Emulator, Hdc, Text, Dx, X, Y, Options, Align, HasRect ? Rect : null, TextColor, BackColor, Opaque);
        }

        private void RunGdiBatchTextOutRect(ulong Hdc, ReadOnlySpan<byte> Entry)
        {
            const int RecordSize = 0x28;
            if (Entry.Length < RecordSize)
                return;

            GdiClipRect Rect = Win32kHelper.ReadGuestRect(Entry.Slice(0x0C));
            ulong RecordViewport = BinaryPrimitives.ReadUInt64LittleEndian(Entry.Slice(0x1C));
            // NT: GrepBatchTextOutRect fills with the colour at +0x04. ExtTextOutA leaves +0x24 unwritten.
            uint BackColor = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(0x04)) & 0x00FFFFFF;

            GetBatchViewportShift(Hdc, RecordViewport, out int ShiftX, out int ShiftY);
            Win32kHelper.FillDcRect(Emulator, Hdc, Win32kHelper.ShiftRect(Rect, ShiftX, ShiftY), BackColor);
        }

        // gdi32 can change the viewport between recording and flushing a batch.
        private void GetBatchViewportShift(ulong Hdc, ulong RecordViewport, out int ShiftX, out int ShiftY)
        {
            ShiftX = 0;
            ShiftY = 0;

            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr == 0)
                return;

            ulong CurrentViewport = Emulator.ReadMemoryULong(DcAttr + DcAttrViewportOrgXOffset);
            ShiftX = unchecked((int)(uint)RecordViewport - (int)(uint)CurrentViewport);
            ShiftY = unchecked((int)(uint)(RecordViewport >> 32) - (int)(uint)(CurrentViewport >> 32));
        }

        public bool FreeGdiHandle(ulong Handle)
        {
            if (Handle == 0)
                return false;

            EnsureGdiHandleTable();

            if (!ValidateGdiHandle(Handle))
                return false;

            ushort Index = (ushort)(Handle & 0xFFFF);
            ulong Entry = GdiHandleTableAddress + (ulong)Index * GdiHandleEntrySize;
            for (uint i = 0; i < GdiHandleEntrySize; i += 8)
                Emulator._emulator.WriteMemory(Entry + i, 0UL, 8);

            GdiHandleUniq[Index]++;
            FreeGdiHandleIndices.Push(Index);
            return true;
        }

        private ulong GdiRegionObjectPool;

        public ulong GetGdiRegionObject(ulong Handle)
        {
            ushort Index = (ushort)(Handle & 0xFFFF);
            if (Index == 0 || Index >= GdiHandleEntryCount)
                return 0;

            ulong PoolSize = (ulong)GdiHandleEntryCount * Win32kHelper.RegionObjectSize;
            if (GdiRegionObjectPool == 0 || !Emulator.IsRegionMapped(GdiRegionObjectPool, PoolSize))
            {
                GdiRegionObjectPool = Emulator.MapUniqueAddress(PoolSize, MemoryProtection.ReadWrite);
                if (GdiRegionObjectPool == 0)
                    return 0;
            }

            return GdiRegionObjectPool + (ulong)Index * Win32kHelper.RegionObjectSize;
        }

        public bool AttachGdiKernelObject(ulong Handle, ulong KernelObject)
        {
            if (Handle == 0 || KernelObject == 0)
                return false;

            EnsureGdiHandleTable();
            if (GdiHandleTableAddress == 0)
                return false;

            ushort Index = (ushort)(Handle & 0xFFFF);
            if (Index == 0 || Index >= GdiHandleEntryCount)
                return false;

            ulong Entry = GdiHandleTableAddress + (ulong)Index * GdiHandleEntrySize;
            ulong Encrypted = EncryptGdiPointer(KernelObject);
            Emulator._emulator.WriteMemory(Entry + 0x10, Encrypted, 8);
            return true;
        }

        public ulong GetHwndFromDc(ulong Hdc)
        {
            return Win32kHelper.GetHwndFromDc(Emulator, Hdc);
        }

        public void GetSurfaceOrigin(ulong Hwnd, out int OffsetX, out int OffsetY)
        {
            GetSurfaceOrigin(Hwnd, out OffsetX, out OffsetY, out _);
        }

        // The client origin on the surface, which is what the host shows for the top level window: its client area and
        // the frame the guest draws (Win32kHelper.GetContentInsets).
        public void GetSurfaceOrigin(ulong Hwnd, out int OffsetX, out int OffsetY, out ulong Root)
        {
            OffsetX = 0;
            OffsetY = 0;
            Root = Hwnd;

            for (int Depth = 0; Depth < MaxWindowAncestorDepth; Depth++)
            {
                if (GetSessionWindow(Hwnd) is not { } Window)
                    return;

                if (Window.ParentHwnd == 0)
                {
                    Win32kHelper.GetContentInsets(Emulator, Window, out int GuestLeft, out int GuestTop, out _, out _);
                    OffsetX += GuestLeft;
                    OffsetY += GuestTop;
                    return;
                }

                Win32kHelper.GetFrameInsets(Emulator, Window, out int InsetLeft, out int InsetTop, out _, out _);
                OffsetX += Window.X + InsetLeft;
                OffsetY += Window.Y + InsetTop;
                Hwnd = Window.ParentHwnd;
                Root = Hwnd;
            }
        }

        // The window rect origin, on the surface of the top level window.
        public void GetWindowSurfaceOrigin(ulong Hwnd, out int OffsetX, out int OffsetY, out ulong Root)
        {
            GetSurfaceOrigin(Hwnd, out OffsetX, out OffsetY, out Root);
            if (GetSessionWindow(Hwnd) is not { } Window)
                return;

            Win32kHelper.GetFrameInsets(Emulator, Window, out int InsetLeft, out int InsetTop, out _, out _);
            OffsetX -= InsetLeft;
            OffsetY -= InsetTop;
        }

        internal void NoteWindowLayout(WinWindow Window)
        {
            WinWindowLayout Layout = new WinWindowLayout(Window.X, Window.Y, Window.Width, Window.Height, Window.Style, Window.ExStyle,
                Window.Visible, Window.RedrawDisabled, Window.ParentHwnd, Window.MenuBarHeight, Window.OwnFrame, Window.Shape);
            if (Layout == Window.PublishedLayout)
                return;

            Window.PublishedLayout = Layout;
            ChangeWindowLayout(Window);
            if (Window.OwnDc != 0)
                Win32kHelper.PublishDcVisibleArea(Emulator, Window.OwnDc);
        }

        // Comes after the change. The frame of a top level goes to the host with its own PresentDesktop.
        private void ChangeWindowLayout(WinWindow Window)
        {
            WindowLayoutGeneration++;
            if (Window.ParentHwnd != 0)
                PresentChildSurfaces();
        }

        private int WindowLayoutGeneration;
        internal int WindowLayout => Volatile.Read(ref WindowLayoutGeneration);
        private readonly Dictionary<ulong, WindowClipEntry> WindowClips = new();
        private readonly List<GdiClipRect> WindowClipScratch = new();

        private sealed class WindowClipEntry
        {
            public int Generation;
            public GdiClipRect[] Rects;
        }

        // NT: CalcVisRgn. Surface coordinates.
        public GdiClipRect[] GetWindowClip(ulong Hwnd)
        {
            // Its owner changes a foreign window without a new generation here.
            if (!WinWindows.TryGetValue(Hwnd, out WinWindow Window))
                return GetSessionWindow(Hwnd) is { } Foreign ? ComputeWindowClip(Foreign, true) : null;

            if (!WindowClips.TryGetValue(Hwnd, out WindowClipEntry Entry))
            {
                Entry = new WindowClipEntry { Generation = WindowLayoutGeneration - 1 };
                WindowClips[Hwnd] = Entry;
            }

            if (Entry.Generation != WindowLayoutGeneration)
            {
                Entry.Rects = ComputeWindowClip(Window, true);
                Entry.Generation = WindowLayoutGeneration;
            }

            return Entry.Rects;
        }

        // As a DCX_NOCLIPCHILDREN DC sees it.
        public GdiClipRect[] GetWindowClipWithChildren(ulong Hwnd)
        {
            if (!WinWindows.TryGetValue(Hwnd, out WinWindow Window))
                return null;

            return (Window.Style & Win32kHelper.WindowStyleClipChildren) == 0 ? GetWindowClip(Hwnd) : ComputeWindowClip(Window, false);
        }

        // As a window DC sees it: the whole window rect, frame included.
        public GdiClipRect[] GetWindowFrameClip(ulong Hwnd)
        {
            return WinWindows.TryGetValue(Hwnd, out WinWindow Window) ? ComputeWindowClip(Window, true, Frame: true) : null;
        }

        private GdiClipRect[] ComputeWindowClip(WinWindow Window, bool ClipChildren, bool Frame = false)
        {
            if (!Window.Visible)
                return Array.Empty<GdiClipRect>();

            if (HasForeignRoot(Window))
                return Array.Empty<GdiClipRect>();

            ClipChildren &= (Window.Style & Win32kHelper.WindowStyleClipChildren) != 0;
            List<GdiClipRect> Rects = WindowClipScratch;
            Rects.Clear();
            int OriginX = 0;
            int OriginY = 0;

            if (Window.ParentHwnd == 0)
            {
                Win32kHelper.GetContentInsets(Emulator, Window, out int GuestLeft, out int GuestTop, out int GuestRight, out int GuestBottom);
                bool Plain = (GuestLeft | GuestTop | GuestRight | GuestBottom) == 0;
                if (!ClipChildren && (Plain || Frame) && Window.Shape == null)
                    return null;

                Win32kHelper.GetClientRect(Emulator, Window, out _, out _, out int ClientWidth, out int ClientHeight);
                OriginX = GuestLeft;
                OriginY = GuestTop;
                if (Frame)
                {
                    (int Left, int Top) = GetTopLevelCorner(Window);
                    Rects.Add(Win32kHelper.MakeRect(Left, Top, Window.Width, Window.Height));
                }
                else
                {
                    Rects.Add(new GdiClipRect { Left = GuestLeft, Top = GuestTop, Right = GuestLeft + ClientWidth, Bottom = GuestTop + ClientHeight });
                }

                IntersectTopLevelShape(Rects, Window);
            }
            else
            {
                GetSurfaceOrigin(Window.Hwnd, out OriginX, out OriginY);
                Win32kHelper.GetFrameInsets(Emulator, Window, out int InsetLeft, out int InsetTop, out _, out _);
                if (Frame)
                {
                    Rects.Add(Win32kHelper.MakeRect(OriginX - InsetLeft, OriginY - InsetTop, Window.Width, Window.Height));
                }
                else
                {
                    Win32kHelper.GetClientRect(Emulator, Window, out _, out _, out int ClientWidth, out int ClientHeight);
                    Rects.Add(new GdiClipRect { Left = OriginX, Top = OriginY, Right = OriginX + ClientWidth, Bottom = OriginY + ClientHeight });
                }

                // Current is walked by window rect origin. A child's X is in its parent's client space.
                WinWindow Current = Window;
                int CurrentX = OriginX - InsetLeft;
                int CurrentY = OriginY - InsetTop;
                Win32kHelper.IntersectShape(Rects, Window.Shape, CurrentX, CurrentY);
                for (int Depth = 0; Depth < MaxWindowAncestorDepth && Rects.Count != 0; Depth++)
                {
                    if (GetSessionWindow(Current.ParentHwnd) is not { } Parent)
                        break;

                    if (!Parent.Visible)
                        return Array.Empty<GdiClipRect>();

                    int ParentX = CurrentX - Current.X;
                    int ParentY = CurrentY - Current.Y;
                    Win32kHelper.GetClientRect(Emulator, Parent, out _, out _, out int ParentWidth, out int ParentHeight);
                    if (Parent.ParentHwnd == 0)
                        Win32kHelper.GetContentInsets(Emulator, Parent, out ParentX, out ParentY, out _, out _);

                    Win32kHelper.IntersectClip(Rects, new GdiClipRect { Left = ParentX, Top = ParentY, Right = ParentX + ParentWidth, Bottom = ParentY + ParentHeight });

                    if ((Current.Style & Win32kHelper.WindowStyleClipSiblings) != 0)
                    {
                        foreach (ulong SiblingHwnd in SessionChildrenOf(Parent))
                        {
                            if (SiblingHwnd == Current.Hwnd)
                                break;

                            if (GetSessionWindow(SiblingHwnd) is { } Sibling && CoversVisibleRegion(Sibling))
                                Win32kHelper.SubtractWindow(Rects, Sibling, ParentX + Sibling.X, ParentY + Sibling.Y);
                        }
                    }

                    if (Parent.ParentHwnd == 0)
                    {
                        IntersectTopLevelShape(Rects, Parent);
                        break;
                    }

                    Win32kHelper.GetFrameInsets(Emulator, Parent, out int ParentInsetLeft, out int ParentInsetTop, out _, out _);
                    Current = Parent;
                    CurrentX = ParentX - ParentInsetLeft;
                    CurrentY = ParentY - ParentInsetTop;
                    Win32kHelper.IntersectShape(Rects, Parent.Shape, CurrentX, CurrentY);
                }
            }

            if (ClipChildren)
            {
                foreach (ulong ChildHwnd in SessionChildrenOf(Window))
                {
                    if (GetSessionWindow(ChildHwnd) is { } Child && CoversVisibleRegion(Child))
                        Win32kHelper.SubtractWindow(Rects, Child, OriginX + Child.X, OriginY + Child.Y);
                }
            }

            return Rects.ToArray();
        }

        private List<ulong> SessionChildrenOf(WinWindow Parent)
        {
            if (Parent.Foreign == null && !HasMixedRow(Parent.Hwnd))
                return Parent.Children;

            List<ulong> Row = new();
            GetSessionRow(Parent.Hwnd, Row);
            return Row;
        }

        private void IntersectTopLevelShape(List<GdiClipRect> Rects, WinWindow Window)
        {
            if (Window.Shape == null)
                return;

            (int Left, int Top) = GetTopLevelCorner(Window);
            Win32kHelper.IntersectShape(Rects, Window.Shape, Left, Top);
        }

        // The corner of a top-level window on its surface, which starts inside the frame that the host draws.
        private (int Left, int Top) GetTopLevelCorner(WinWindow Window)
        {
            Win32kHelper.GetHostFrameInsets(Emulator, Window, out int HostLeft, out int HostTop, out _, out _);
            return (-HostLeft, -HostTop);
        }

        // NT: CalcVisRgnWorker does not cut out a transparent or layered window.
        private static bool CoversVisibleRegion(WinWindow Window)
        {
            return Window.Visible
                && (Window.ExStyle & (Win32kHelper.WindowExStyleTransparent | Win32kHelper.WindowExStyleLayered)) == 0;
        }

        // Surface coordinates.
        internal void GetDcDrawTarget(ulong Hwnd, ulong Hdc, out int OffsetX, out int OffsetY, out ulong Root, out GdiClipRect[] Clip)
        {
            // Nothing of it is on a surface of this process.
            if (ForeignParents.Count != 0 && HasForeignRoot(GetWindow(Hwnd)))
            {
                (OffsetX, OffsetY, Root, Clip) = (0, 0, Hwnd, Array.Empty<GdiClipRect>());
                return;
            }

            int SurfaceX;
            int SurfaceY;
            if (Win32kHelper.IsWindowDc(Emulator, Hdc))
            {
                GetWindowSurfaceOrigin(Hwnd, out SurfaceX, out SurfaceY, out Root);
                Clip = GetWindowFrameClip(Hwnd);
            }
            else
            {
                GetSurfaceOrigin(Hwnd, out SurfaceX, out SurfaceY, out Root);
                Clip = GetWindowClip(Hwnd);
            }

            OffsetX = SurfaceX;
            OffsetY = SurfaceY;
            if (ForeignFrames.HasIncoming && GetSessionWindow(Hwnd) is { } Painted)
                Clip = ForeignFrames.CutFrames(Painted, Root, Clip);

            if (Hdc == 0)
                return;

            Clip = Win32kHelper.GetDcDrawClip(Emulator, Hdc, Clip, SurfaceX, SurfaceY);
            ReadDcOrigin(Hdc, out int DeviceX, out int DeviceY);
            OffsetX += DeviceX;
            OffsetY += DeviceY;
        }

        public void EnqueueTextRender(ulong Hwnd, ulong Hdc, IntPtr Font, string text, int x, int y, int rectLeft, int rectTop, int rectRight, int rectBottom, uint options,
            uint TextColor, uint BackColor, bool Opaque, TextLayout Layout = null)
        {
            if (DesktopDisplay is not GuiThreadManager guiManager)
                return;

            GetDcDrawTarget(Hwnd, Hdc, out int SurfaceX, out int SurfaceY, out ulong Root, out GdiClipRect[] Clip);
            if (Layout == null)
            {
                x += SurfaceX;
                y += SurfaceY;
            }
            else
            {
                Win32kHelper.MoveLayout(Layout, ref x, ref y, SurfaceX, SurfaceY);
                Clip = Win32kHelper.CutClip(Clip, Layout.CutTo);
            }

            guiManager.EnqueueTextRender(Root, Font, text, x, y,
                rectLeft + SurfaceX, rectTop + SurfaceY, rectRight + SurfaceX, rectBottom + SurfaceY, options, TextColor, BackColor, Opaque, Clip, Layout);
        }

        public void EnqueueGdiLine(ulong Hwnd, ulong Hdc, int X1, int Y1, int X2, int Y2, uint PenColor, int PenWidth)
        {
            if (DesktopDisplay is not GuiThreadManager guiManager)
                return;

            GetDcDrawTarget(Hwnd, Hdc, out int SurfaceX, out int SurfaceY, out ulong Root, out GdiClipRect[] Clip);

            guiManager.EnqueueGdiPrimitive(new GdiPrimitive
            {
                Hwnd = Root,
                Clip = Clip,
                Kind = GdiPrimitiveKind.Line,
                X1 = X1 + SurfaceX,
                Y1 = Y1 + SurfaceY,
                X2 = X2 + SurfaceX,
                Y2 = Y2 + SurfaceY,
                Pen = new GdiPenDescriptor { ColorRef = PenColor, Width = PenWidth },
                HasPen = true,
            });
        }

        public void EnqueueGdiFillRect(ulong Hwnd, ulong Hdc, int Left, int Top, int Right, int Bottom, uint BrushColor, uint Rop)
        {
            if (DesktopDisplay is not GuiThreadManager guiManager)
                return;

            GetDcDrawTarget(Hwnd, Hdc, out int SurfaceX, out int SurfaceY, out ulong Root, out GdiClipRect[] Clip);

            guiManager.EnqueueGdiPrimitive(new GdiPrimitive
            {
                Hwnd = Root,
                Clip = Clip,
                Kind = GdiPrimitiveKind.FillRect,
                X1 = Left + SurfaceX,
                Y1 = Top + SurfaceY,
                X2 = Right + SurfaceX,
                Y2 = Bottom + SurfaceY,
                Rop = Rop,
                Brush = new GdiBrushDescriptor { ColorRef = BrushColor },
                HasBrush = true,
            });
        }

        // The queue owns Pixels from here.
        public void EnqueueGdiBlit(ulong Hwnd, ulong Hdc, int Left, int Top, int Right, int Bottom, uint[] Pixels, bool Pooled,
            int SourceWidth, int SourceHeight, uint Rop, uint? BlendFunction = null)
        {
            if (DesktopDisplay is not GuiThreadManager guiManager)
            {
                if (Pooled)
                    ArrayPool<uint>.Shared.Return(Pixels);
                return;
            }

            GdiPrimitive Blit = CreateGdiBlit(Hwnd, Hdc, Left, Top, Right, Bottom, Pixels, Pooled, SourceWidth, SourceHeight, Rop);
            Blit.Blend = BlendFunction.HasValue;
            Blit.BlendFunction = BlendFunction.GetValueOrDefault();
            guiManager.EnqueueGdiPrimitive(Blit);
        }

        internal GuiThreadManager GuiManager => DesktopDisplay as GuiThreadManager;

        // Takes the pixels, whatever it returns. With ReadsRows the rows are read until the slot is consumed.
        internal bool TrySubmitFrame(WinWindow Window, in GdiPrimitive Frame, out GuiThreadManager.FrameSlot Slot, out long Serial, out bool ReadsRows)
        {
            ReadsRows = false;
            if (HasForeignRoot(Window))
                return ForeignFrames.TrySubmit(Window, Frame, out Slot, out Serial);

            if (GuiManager is GuiThreadManager Gui)
            {
                ReadsRows = Frame.Rows != IntPtr.Zero;
                return Gui.TrySubmitFrame(Window.Hwnd, Frame, out Slot, out Serial);
            }

            if (Frame.PixelsPooled)
                ArrayPool<uint>.Shared.Return(Frame.Pixels);
            Slot = null;
            Serial = 0;
            return false;
        }

        // The pixels are at another place or gone, and the producers still have them.
        internal void ShowFramesAgain(WinWindow Window)
        {
            Composition.Compositor.Redraw(Emulator, Win32kHelper.GetTopLevelWindow(Emulator, Window)?.Hwnd ?? 0);
            ShowFlipsAgain(Window, 0);
        }

        private void ShowFlipsAgain(WinWindow Window, int Depth)
        {
            DxgkComposition.ShowAgain(Emulator, Window);
            for (int i = 0; i < Window.Children.Count && Depth < MaxWindowNesting; i++)
            {
                if (GetWindow(Window.Children[i]) is { } Child)
                    ShowFlipsAgain(Child, Depth + 1);
            }
        }

        internal bool CanShowFrames(WinWindow Window) => GuiManager != null || HasForeignRoot(Window);

        internal GdiPrimitive CreateGdiBlit(ulong Hwnd, ulong Hdc, int Left, int Top, int Right, int Bottom, uint[] Pixels, bool Pooled,
            int SourceWidth, int SourceHeight, uint Rop)
        {
            GetDcDrawTarget(Hwnd, Hdc, out int SurfaceX, out int SurfaceY, out ulong Root, out GdiClipRect[] Clip);

            return new GdiPrimitive
            {
                Hwnd = Root,
                Clip = Clip,
                Kind = GdiPrimitiveKind.Blit,
                X1 = Left + SurfaceX,
                Y1 = Top + SurfaceY,
                X2 = Right + SurfaceX,
                Y2 = Bottom + SurfaceY,
                Rop = Rop,
                Pixels = Pixels,
                PixelsPooled = Pooled,
                SourceWidth = SourceWidth,
                SourceHeight = SourceHeight,
            };
        }

        // Client coordinates. The pixel at x, y comes from x - Dx, y - Dy.
        public void EnqueueGdiCopy(ulong Hwnd, List<GdiClipRect> Area, int Dx, int Dy)
        {
            if (DesktopDisplay is not GuiThreadManager guiManager || Area.Count == 0)
                return;

            GetSurfaceOrigin(Hwnd, out int SurfaceX, out int SurfaceY, out ulong Root);
            Win32kHelper.GetRegionBounds(Area, out GdiClipRect Bounds);

            GdiClipRect[] Clip = new GdiClipRect[Area.Count];
            for (int i = 0; i < Clip.Length; i++)
                Clip[i] = Win32kHelper.ShiftRect(Area[i], SurfaceX, SurfaceY);

            guiManager.EnqueueGdiPrimitive(new GdiPrimitive
            {
                Hwnd = Root,
                Clip = Clip,
                Kind = GdiPrimitiveKind.Copy,
                X1 = Bounds.Left + SurfaceX,
                Y1 = Bounds.Top + SurfaceY,
                X2 = Bounds.Right + SurfaceX,
                Y2 = Bounds.Bottom + SurfaceY,
                SourceX = Bounds.Left + SurfaceX - Dx,
                SourceY = Bounds.Top + SurfaceY - Dy,
            });
        }

        public void EnqueueGdiShape(ulong Hwnd, ulong Hdc, GdiPrimitiveKind Kind, int Left, int Top, int Right, int Bottom, uint PenColor, int PenWidth, uint BrushColor,
            bool HasPen = true, bool HasBrush = true, int RoundedWidth = 0, int RoundedHeight = 0)
        {
            if ((!HasPen && !HasBrush) || DesktopDisplay is not GuiThreadManager guiManager)
                return;

            GetDcDrawTarget(Hwnd, Hdc, out int SurfaceX, out int SurfaceY, out ulong Root, out GdiClipRect[] Clip);

            guiManager.EnqueueGdiPrimitive(new GdiPrimitive
            {
                Hwnd = Root,
                Clip = Clip,
                Kind = Kind,
                X1 = Left + SurfaceX,
                Y1 = Top + SurfaceY,
                X2 = Right + SurfaceX,
                Y2 = Bottom + SurfaceY,
                RoundedWidth = RoundedWidth,
                RoundedHeight = RoundedHeight,
                Pen = new GdiPenDescriptor { ColorRef = PenColor, Width = PenWidth },
                Brush = new GdiBrushDescriptor { ColorRef = BrushColor },
                HasPen = HasPen,
                HasBrush = HasBrush,
            });
        }

        public void EnqueueGdiPoly(ulong Hwnd, ulong Hdc, GdiPrimitiveKind Kind, GdiPoint[] Points, uint PenColor, int PenWidth, uint BrushColor, bool HasPen, bool HasBrush)
        {
            if ((!HasPen && !HasBrush) || DesktopDisplay is not GuiThreadManager guiManager)
                return;

            GetDcDrawTarget(Hwnd, Hdc, out int SurfaceX, out int SurfaceY, out ulong Root, out GdiClipRect[] Clip);

            // The shifted figure is the primitive's own, so a caller reusing its array is not moved with it.
            if (Points != null && (SurfaceX != 0 || SurfaceY != 0))
            {
                GdiPoint[] Shifted = new GdiPoint[Points.Length];
                for (int i = 0; i < Points.Length; i++)
                    Shifted[i] = new GdiPoint { X = Points[i].X + SurfaceX, Y = Points[i].Y + SurfaceY };

                Points = Shifted;
            }

            guiManager.EnqueueGdiPrimitive(new GdiPrimitive
            {
                Hwnd = Root,
                Clip = Clip,
                Kind = Kind,
                Points = Points,
                Pen = new GdiPenDescriptor { ColorRef = PenColor, Width = PenWidth },
                Brush = new GdiBrushDescriptor { ColorRef = BrushColor },
                HasPen = HasPen,
                HasBrush = HasBrush,
            });
        }

        public bool TryTranslateHostKey(uint VirtualKey, uint ScanCode, ReadOnlySpan<byte> KeyState, Span<char> Output, out int Count)
        {
            Count = 0;

            EnsureDesktopDisplay();
            return DesktopDisplay is GuiThreadManager guiManager && guiManager.TryTranslateKey(VirtualKey, ScanCode, KeyState, Output, out Count);
        }

        public bool MeasureText(IntPtr Font, string Text, out int Width, out int Height)
        {
            Width = 0;
            Height = 0;

            EnsureDesktopDisplay();
            if (DesktopDisplay is GuiThreadManager guiManager)
                return guiManager.MeasureText(Font, Text ?? string.Empty, out Width, out Height);

            return false;
        }

        public bool RasterizeText(IntPtr Font, string Text, Span<uint> Pixels, int Width, int Height,
            int X, int Y, uint TextColor, uint BackColor, bool Opaque, uint Options)
        {
            EnsureDesktopDisplay();
            if (DesktopDisplay is GuiThreadManager guiManager)
                return guiManager.RasterizeText(Font, Text ?? string.Empty, Pixels, Width, Height, X, Y, TextColor, BackColor, Opaque, Options);

            return false;
        }

        public bool RasterizeText(IntPtr Font, string Text, TextLayout Layout, Span<uint> Pixels, int Width, int Height,
            int X, int Y, uint TextColor, uint BackColor, bool Opaque, uint Options)
        {
            EnsureDesktopDisplay();
            return DesktopDisplay is GuiThreadManager guiManager
                && guiManager.RasterizeText(Font, Text, Layout, Pixels, Width, Height, X, Y, TextColor, BackColor, Opaque, Options);
        }

        public bool GetTextMetrics(IntPtr Font, out TextMetricsData Metrics)
        {
            Metrics = default;

            EnsureDesktopDisplay();
            if (DesktopDisplay is GuiThreadManager guiManager)
                return guiManager.GetTextMetrics(Font, out Metrics);

            return false;
        }

        public bool TryGetRealizedFonts(out ITextMetricsSupport Support)
        {
            Support = null;
            EnsureDesktopDisplay();
            return DesktopDisplay is GuiThreadManager guiManager && guiManager.TryGetRealizedFonts(out Support);
        }

        private ulong EnsureUserServerInfo()
        {
            if (UserServerInfoAddress != 0 && Emulator.IsRegionMapped(UserServerInfoAddress, UserSharedInfoMirrorSize))
                return UserServerInfoAddress;

            ulong Address = Emulator.MapUniqueAddress(UserServerInfoSize, MemoryProtection.ReadWrite);
            if (Address == 0)
                return 0;

            if (!WriteZeroMemory(Address, (uint)UserServerInfoSize))
                return 0;

            Emulator._emulator.WriteMemory(Address, UserServerInfoInputMethods, 4);
            Emulator._emulator.WriteMemory(Address + 0x08, (ulong)UserHandles.IndexCount, 8);

            for (int i = 0; i < UserServerInfoWindowExtraBytes.Length; i++)
                Emulator._emulator.WriteMemory(Address + UserServerInfoWindowExtraOffset + (ulong)(i * 2), UserServerInfoWindowExtraBytes[i], 2);

            // user32 answers GetKeyState for VK codes below 0x20 from a CLIENTINFO array nothing fills,
            // and syscalls only while these counters differ from its cached copy.
            Emulator._emulator.WriteMemory(Address + UserServerInfoKeyStateGenerationOffset, uint.MaxValue, 4);
            Emulator._emulator.WriteMemory(Address + UserServerInfoAsyncKeyStateGenerationOffset, uint.MaxValue, 4);
            Emulator._emulator.WriteMemory(Address + UserServerInfoPreferencesOffset,
                (uint)Win32kHelper.GetUserPreferencesMask(Emulator) & UserServerInfoPreferenceBits, 4);

            UserServerInfoAddress = Address;
            PublishUserDisplayDpi();
            WriteMessageBoxStrings(Address + UserServerInfoMessageBoxStringsOffset);
            WriteOemTranslationTables(Address);

            ReserveSystemClassAtoms();
            return UserServerInfoAddress;
        }

        // NT: user32!InitOemXlateTables, passed to NtUserInitAnsiOem.
        private void WriteOemTranslationTables(ulong ServerInfo)
        {
            Span<byte> OemToAnsi = stackalloc byte[OemTranslationTableSize];
            Span<byte> AnsiToOem = stackalloc byte[OemTranslationTableSize];
            if (!TryBuildOemTranslationTables(OemToAnsi, AnsiToOem))
                return;

            Emulator._emulator.WriteMemory(ServerInfo + UserServerInfoOemToAnsiOffset, OemToAnsi);
            Emulator._emulator.WriteMemory(ServerInfo + UserServerInfoAnsiToOemOffset, AnsiToOem);
        }

        private bool TryBuildOemTranslationTables(Span<byte> OemToAnsi, Span<byte> AnsiToOem)
        {
            ReadSystemCodePages(out uint AnsiCodePage, out uint OemCodePage);

            if (AnsiCodePage == OemCodePage)
            {
                for (int i = 0; i < OemTranslationTableSize; i++)
                {
                    OemToAnsi[i] = (byte)i;
                    AnsiToOem[i] = (byte)i;
                }

                return true;
            }

            if (!TryGetSingleByteCodePage(AnsiCodePage, out SingleByteCodePage Ansi) || !TryGetSingleByteCodePage(OemCodePage, out SingleByteCodePage Oem))
            {
                Utils.LogError($"[win32k] No single byte NLS tables for code pages {AnsiCodePage} and {OemCodePage}. The OEM translation tables stay empty.");
                return false;
            }

            Span<char> OemChars = stackalloc char[OemTranslationTableSize];
            for (int i = 0; i < OemTranslationTableSize; i++)
            {
                AnsiToOem[i] = Oem.FromUnicode(Ansi.ToUnicode((byte)i, false), OemTranslationDefaultChar);
                OemChars[i] = Oem.ToUnicode((byte)i, true);
            }

            // NT: user32 keeps BEL and DEL and maps 0x0F to the currency sign.
            OemChars[0x07] = (char)0x0007;
            OemChars[0x0F] = (char)0x00A4;
            OemChars[0x7F] = (char)0x007F;

            for (int i = 0; i < OemTranslationTableSize; i++)
                OemToAnsi[i] = Ansi.FromUnicode(OemChars[i], OemTranslationDefaultChar);

            for (int i = 1; i < 0x20; i++)
            {
                if (Ansi.ToUnicode(OemToAnsi[i], false) != OemChars[i])
                    OemToAnsi[i] = (byte)i;
            }

            return true;
        }

        internal byte[] EncodeText(string Text, bool Ansi)
        {
            if (Text == null)
                return null;

            Text += '\0';
            return Ansi ? ToAnsiBytes(Text) : Encoding.Unicode.GetBytes(Text);
        }

        // NT: RtlUnicodeToMultiByteN writes the code page's default character for any character it cannot map.
        internal byte[] ToAnsiBytes(string Text)
        {
            ReadSystemCodePages(out uint AnsiCodePage, out _);
            if (AnsiCodePage == Utf8CodePage)
                return Encoding.UTF8.GetBytes(Text);

            byte[] Bytes = new byte[Text.Length];
            if (TryGetSingleByteCodePage(AnsiCodePage, out SingleByteCodePage Table))
            {
                for (int i = 0; i < Text.Length; i++)
                    Bytes[i] = Table.ToMultiByte(Text[i]);

                return Bytes;
            }

            for (int i = 0; i < Text.Length; i++)
                Bytes[i] = Text[i] < 0x80 ? (byte)Text[i] : (byte)'?';

            return Bytes;
        }

        internal string FromAnsiBytes(ReadOnlySpan<byte> Bytes)
        {
            ReadSystemCodePages(out uint AnsiCodePage, out _);
            if (AnsiCodePage == Utf8CodePage)
                return Encoding.UTF8.GetString(Bytes);

            if (!TryGetSingleByteCodePage(AnsiCodePage, out SingleByteCodePage Table))
                return Encoding.ASCII.GetString(Bytes);

            char[] Text = new char[Bytes.Length];
            for (int i = 0; i < Bytes.Length; i++)
                Text[i] = Table.ToUnicode(Bytes[i], false);

            return new string(Text);
        }

        internal uint ReadOemCodePage()
        {
            ReadSystemCodePages(out _, out uint OemCodePage);
            return OemCodePage;
        }

        // NT: ntdll RtlpQueryNlsSystemCodePages.
        private void ReadSystemCodePages(out uint AnsiCodePage, out uint OemCodePage)
        {
            AnsiCodePage = Utf8CodePage;
            OemCodePage = Utf8CodePage;

            if (TryReadCodePageValue("ACP", ref AnsiCodePage) && TryReadCodePageValue("OEMCP", ref OemCodePage))
                return;

            AnsiCodePage = Utf8CodePage;
            OemCodePage = Utf8CodePage;
        }

        private bool TryReadCodePageValue(string Name, ref uint CodePage)
        {
            if (!TryReadRegistryValue(NlsCodePageKey, Name, out ValueNode Value))
                return false;

            if (Value.Type != RegSz)
                return true;

            return uint.TryParse(DecodeRegistryString(Value.Data), out CodePage);
        }

        // NT: SERVERINFO describes the display for the whole session, and user32 scales it for the thread that asks.
        private void PublishUserDisplayDpi()
        {
            if (UserServerInfoAddress == 0)
                return;

            uint Dpi = HostDisplayMetrics.SystemDpi;
            Emulator._emulator.WriteMemory(UserServerInfoAddress + UserServerInfoBitsPixelOffset, Win32kHelper.DisplayBitsPerPixel, 2);
            Emulator._emulator.WriteMemory(UserServerInfoAddress + UserServerInfoLogPixelsOffset, Dpi, 2);
            Emulator._emulator.WriteMemory(UserServerInfoAddress + UserServerInfoBorderWidthOffset, WindowBorderWidth, 4);
            WriteUserMessageFont(UserServerInfoAddress + UserServerInfoMessageFontOffset, Dpi);
            WriteUserSystemMetrics(UserServerInfoAddress, Dpi);

            // user32 keeps the process DPI until this changes.
            ulong Generation = UserServerInfoAddress + UserServerInfoProcessDpiGenerationOffset;
            Emulator._emulator.WriteMemory(Generation, (ushort)(Emulator._emulator.ReadMemoryUShort(Generation) + 1), 2);

            foreach (DefaultText Text in DefaultTexts.Values)
            {
                DeleteHostFont(Text.Font);
                foreach (IntPtr Font in Text.MenuFonts)
                    DeleteHostFont(Font);
                foreach (ulong Handle in Text.MenuFontHandles)
                {
                    if (Win32kHelper.RemoveFont(Emulator, Handle))
                        FreeGdiHandle(Handle);
                }
            }

            DefaultTexts.Clear();
        }

        // The first DPI plateau is the system DPI. Plateau N after it is 72 + 24 * N.
        private void WriteUserSystemMetrics(ulong ServerInfo, uint SystemDpi)
        {
            Span<byte> Metrics = Shared.GetSpan(UserSystemMetricCount * 4).Slice(0, UserSystemMetricCount * 4);
            Metrics.Clear();

            foreach ((int Index, int Value) in UserFixedSystemMetrics)
                BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(Index * 4), Value);

            int CxMinimized = MinimizedWidth(SystemDpi);
            int CyMinimized = MinimizedHeight(SystemDpi);
            BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(SmCxMinimized * 4), CxMinimized);
            BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(SmCyMinimized * 4), CyMinimized);
            BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(SmCxMinSpacing * 4), CxMinimized);
            BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(SmCyMinSpacing * 4), CyMinimized);
            Emulator._emulator.WriteMemory(ServerInfo + UserServerInfoSystemMetricsOffset, Metrics);

            int CacheSize = UserServerInfoDpiBlockCount * UserDpiMetricSlotCount * 4;
            Span<byte> Cache = Shared.GetSpan((ulong)CacheSize).Slice(0, CacheSize);
            for (int Plateau = 0; Plateau < UserServerInfoDpiBlockCount; Plateau++)
            {
                uint Dpi = Plateau == 0 ? SystemDpi : (uint)(DpiPlateauBase + DpiPlateauStep * Plateau);
                for (int Slot = 0; Slot < UserDpiMetricSlotCount; Slot++)
                    BinaryPrimitives.WriteInt32LittleEndian(Cache.Slice((Plateau * UserDpiMetricSlotCount + Slot) * 4), ScaleDpiMetric(Slot, Dpi));
            }

            Emulator._emulator.WriteMemory(ServerInfo + UserServerInfoDpiMetricsOffset, Cache);
        }

        internal static int MinimizedTitleWidth(uint Dpi) => ScaleMetric(MinimizedWidth96, Dpi);

        internal static int MinimizedWidth(uint Dpi) => MinimizedTitleWidth(Dpi) + MinimizedExtra;

        internal static int MinimizedHeight(uint Dpi) => ScaleDpiMetric(DpiMetricCaptionHeight, Dpi) + MinimizedExtra;

        // NT: win32k ScaleSystemMetricForDPIWithoutCache.
        internal static int ScaleDpiMetric(int Slot, uint Dpi)
        {
            switch (Slot)
            {
                case 2:
                    return ScaleDpiMetric(13, Dpi) + 1;
                case 7:
                case 8:
                    return Dpi < 144 ? 32 : Dpi < 192 ? 48 : Dpi < 288 ? 64 : Dpi < 384 ? 96 : 128;
                case 9:
                    return ScaleDpiMetric(26, Dpi) + 1;
                case 14:
                case 15:
                    return ScaleMetric(1, Dpi) + 3;
                case 17:
                    return 2 * (ScaleDpiMetric(15, Dpi) + ScaleDpiMetric(29, Dpi)) + ScaleDpiMetric(2, Dpi);
                case 20:
                    return Math.Min(ScaleDpiMetric(12, Dpi) - 2, ScaleDpiMetric(5, Dpi) / 2);
                case 21:
                    return Math.Min(ScaleDpiMetric(13, Dpi) - 2, ScaleDpiMetric(6, Dpi) / 2);
                case 22:
                    return ScaleDpiMetric(24, Dpi) + 1;
            }

            int Value = ScaleMetric(UserDpiMetrics96[Slot], Dpi);
            return Slot switch
            {
                0 or 1 or 3 or 4 or 10 or 11 or 12 or 23 or 25 => Math.Max(Value, 8),
                18 => Math.Max(Value, ScaleDpiMetric(5, Dpi)),
                19 => Math.Max(Value, ScaleDpiMetric(6, Dpi)),
                29 => Math.Clamp(Value, 0, 100),
                _ => Value,
            };
        }

        // NT: MulDiv(Value, Dpi, 96), which rounds.
        internal static int ScaleMetric(int Value, uint Dpi)
        {
            return Dpi == 96 || Dpi == 0 ? Value : (int)(((long)Value * Dpi + 48) / 96);
        }

        private void ReserveSystemClassAtoms()
        {
            foreach ((ushort FunctionId, int Index, ushort WellKnownAtom, string Name) in Win32kHelper.ReservedClasses)
            {
                if (ReservedSystemClassAtoms.ContainsKey(FunctionId))
                    continue;

                ushort Atom = WellKnownAtom != 0 ? WellKnownAtom : NextWindowClassAtom++;
                ReservedSystemClassAtoms[FunctionId] = Atom;
                ReservedSystemClassNames[Atom] = Name;

                PublishSystemClassAtom(Index, Atom);
            }

            foreach ((int Index, string Name) in Win32kHelper.DdeClasses)
            {
                if (!NamedSystemClassAtoms.TryAdd(Name, NextWindowClassAtom))
                    continue;

                ReservedSystemClassNames[NextWindowClassAtom] = Name;
                PublishSystemClassAtom(Index, NextWindowClassAtom++);
            }
        }

        // user32 takes each message box button caption and control id from these slots.
        private void WriteMessageBoxStrings(ulong Address)
        {
            Span<byte> Entry = stackalloc byte[MessageBoxStringStride];

            for (int i = 0; i < HostMessageBox.ButtonCaptions.Length; i++)
            {
                Entry.Clear();
                Encoding.Unicode.GetBytes(HostMessageBox.ButtonCaptions[i], Entry);
                BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(MessageBoxStringCaptionBytes), (uint)i + 1);
                Emulator.WriteMemory(Address + (ulong)(i * MessageBoxStringStride), Entry);
            }
        }

        private sealed class DefaultText
        {
            public IntPtr Font;
            public readonly IntPtr[] MenuFonts = new IntPtr[4];
            public readonly ulong[] MenuFontHandles = new ulong[2];
            public int CharWidth;
            public int CharHeight;
        }

        private readonly Dictionary<uint, DefaultText> DefaultTexts = new();

        // Must stay the message font user32 gets for this DPI, or the dialog units a guest converts with will
        // not match the text Brovan draws.
        private DefaultText EnsureDefaultText(uint Dpi)
        {
            if (!DefaultTexts.TryGetValue(Dpi, out DefaultText Text))
                DefaultTexts.Add(Dpi, Text = new DefaultText());
            if (Text.Font != IntPtr.Zero)
                return Text;

            EnsureDesktopDisplay();
            Text.Font = CreateHostFont(DescribeMessageFont(Dpi, false));

            return Text;
        }

        public IntPtr EnsureDefaultTextFont(uint Dpi) => EnsureDefaultText(Dpi).Font;

        // NT draws the text of a grayed item in a bitmap of one bit, so it is not smoothed.
        internal IntPtr EnsureMenuFont(uint Dpi, bool Bold, bool Smooth)
        {
            const byte NotSmoothed = 3;

            ref IntPtr Font = ref EnsureDefaultText(Dpi).MenuFonts[(Bold ? 1 : 0) + (Smooth ? 2 : 0)];
            if (Font == IntPtr.Zero)
                Font = CreateHostFont(DescribeMessageFont(Dpi, Bold, Smooth ? (byte)0 : NotSmoothed));
            return Font;
        }

        internal ulong EnsureMenuFontHandle(uint Dpi, bool Bold)
        {
            ref ulong Handle = ref EnsureDefaultText(Dpi).MenuFontHandles[Bold ? 1 : 0];
            if (Handle == 0)
                Handle = Win32kHelper.CreatePublicFont(Emulator, DescribeMessageFont(Dpi, Bold), 0, Stock: false);
            return Handle;
        }

        internal bool IsMenuFont(ulong Handle)
        {
            foreach (DefaultText Text in DefaultTexts.Values)
            {
                if (Array.IndexOf(Text.MenuFontHandles, Handle) >= 0)
                    return true;
            }

            return false;
        }

        // gdi32 answers GetCurrentObject from the attributes.
        internal ulong SelectDcFont(ulong Hdc, ulong Font)
        {
            ulong Previous = Win32kHelper.SelectFont(Emulator, Hdc, Font);
            ulong DcAttr = GetDcAttributeAddress(Hdc);
            if (DcAttr != 0)
                Emulator._emulator.WriteMemory(DcAttr + DcAttrSelectedFontOffset, Font, 8);
            return Previous;
        }

        private const int BoldFontWeight = 700;

        private FontDescription DescribeMessageFont(uint Dpi, bool Bold, byte Quality = 0) => new(GetSystemFontHeight(Dpi), 0, Bold ? BoldFontWeight : MessageFontWeight, false, false, false,
            MessageFontCharSet, 0, MessageFontFace, OutPrecision: 0, Quality: Quality);

        public string DefaultFaceName => MessageFontFace;

        public IntPtr CreateHostFont(in FontDescription Description)
        {
            return DesktopDisplay is GuiThreadManager guiManager ? guiManager.CreateFont(Description) : IntPtr.Zero;
        }

        public IntPtr CreateScaledHostFont(IntPtr Font, in DcMapping Mapping)
        {
            return DesktopDisplay is GuiThreadManager guiManager ? guiManager.CreateScaledFont(Font, Mapping) : IntPtr.Zero;
        }

        public void DeleteHostFont(IntPtr Font)
        {
            if (Font == IntPtr.Zero || DesktopDisplay is not GuiThreadManager guiManager)
                return;

            Win32kHelper.DropFontRealizations(Emulator, Font);
            guiManager.DeleteFont(Font);
        }

        public IReadOnlyList<FontFamilyData> EnumerateFontFamilies(string FaceName, byte CharSet)
        {
            EnsureDesktopDisplay();
            return DesktopDisplay is GuiThreadManager guiManager
                ? guiManager.EnumerateFontFamilies(FaceName, CharSet)
                : Array.Empty<FontFamilyData>();
        }

        private void WriteUserMessageFont(ulong Address, uint Dpi)
        {
            Span<byte> Font = stackalloc byte[LogFontSize];
            WriteSystemLogFont(Font, -GetMessageFontPixels(Dpi));
            Emulator.WriteMemory(Address, Font);
        }

        private static int GetMessageFontPixels(uint Dpi)
        {
            return (int)((MessageFontPointSize * Dpi) / 72);
        }

        // NT scales message fonts from the system DPI.
        internal int GetSystemFontHeight(uint Dpi)
        {
            uint SystemDpi = HostDisplayMetrics.SystemDpi;
            long Pixels = GetMessageFontPixels(SystemDpi);
            return -(int)(Dpi == SystemDpi ? Pixels : (Pixels * Dpi + SystemDpi / 2) / SystemDpi);
        }

        internal static void WriteSystemLogFont(Span<byte> Font, int Height)
        {
            // NT: a system font drops the precisions and the quality that the registry gives it.
            FontDescription Description = new FontDescription(Height, 0, MessageFontWeight, false, false, false,
                MessageFontCharSet, 0, MessageFontFace, OutPrecision: 0, Quality: 0);
            WriteLogFont(Font, Description, ClipPrecision: 0);
        }

        internal static void WriteLogFont(Span<byte> Font, in FontDescription Description, byte ClipPrecision)
        {
            Font = Font.Slice(0, LogFontSize);
            Font.Clear();

            BinaryPrimitives.WriteInt32LittleEndian(Font, Description.Height);
            BinaryPrimitives.WriteInt32LittleEndian(Font.Slice(4), Description.Width);
            BinaryPrimitives.WriteInt32LittleEndian(Font.Slice(16), Description.Weight);
            Font[20] = Description.Italic ? (byte)1 : (byte)0;
            Font[21] = Description.Underline ? (byte)1 : (byte)0;
            Font[22] = Description.StrikeOut ? (byte)1 : (byte)0;
            Font[23] = Description.CharSet;
            Font[24] = Description.OutPrecision;
            Font[25] = ClipPrecision;
            Font[26] = Description.Quality;
            Font[27] = Description.PitchAndFamily;
            Encoding.Unicode.GetBytes(Description.FaceName, Font.Slice(LogFontFaceNameOffset, LogFontFaceNameChars * sizeof(char)));
        }

        internal void WriteNonClientMetrics(Span<byte> Metrics, uint Dpi)
        {
            BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(NonClientBorderWidthOffset), ScaleMetric(WindowBorderWidth, Dpi));

            foreach ((int Offset, int Slot) in NonClientMetricSlots)
                BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(Offset), GetDpiDependentMetric(Slot, Dpi));

            int FontHeight = GetSystemFontHeight(Dpi);
            foreach (int Offset in NonClientFontOffsets)
                WriteSystemLogFont(Metrics.Slice(Offset), FontHeight);
        }

        internal void WriteIconMetrics(Span<byte> Metrics, uint Dpi)
        {
            foreach ((int Offset, int Slot) in IconMetricSlots)
                BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(Offset), GetDpiDependentMetric(Slot, Dpi));

            BinaryPrimitives.WriteInt32LittleEndian(Metrics.Slice(IconMetricsTitleWrapOffset), IconTitleWrap);
            WriteSystemLogFont(Metrics.Slice(IconMetricsFontOffset), GetSystemFontHeight(Dpi));
        }

        // DPI values outside SERVERINFO's table scale from 96 DPI.
        private int GetDpiDependentMetric(int Slot, uint Dpi)
        {
            bool HasPlateau = Dpi == HostDisplayMetrics.SystemDpi
                || (Dpi >= HostDisplayMetrics.DefaultDpi && Dpi % DpiPlateauStep == 0
                    && (Dpi - DpiPlateauBase) / DpiPlateauStep < UserServerInfoDpiBlockCount);

            return HasPlateau ? ScaleDpiMetric(Slot, Dpi) : ScaleMetric(ScaleDpiMetric(Slot, HostDisplayMetrics.DefaultDpi), Dpi);
        }

        private ulong PublishedFocusHwnd;
        private ulong PublishedActiveHwnd;

        // user32 answers GetFocus and GetActiveWindow from the calling thread's own copy.
        public void PublishFocusState(ulong FocusHwnd, ulong ActiveHwnd)
        {
            PublishedFocusHwnd = FocusHwnd;
            PublishedActiveHwnd = ActiveHwnd;

            foreach (EmulatedThread Thread in Emulator.LiveThreads)
                PublishThreadFocusState(Thread, FocusHwnd, ActiveHwnd);
        }

        public void PublishThreadFocusState(EmulatedThread Thread, ulong FocusHwnd, ulong ActiveHwnd)
        {
            if (Thread == null)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.Teb == 0)
                return;

            if (!EnsureClientFocusInfo(State))
                return;

            Emulator._emulator.WriteMemory(State.ClientFocusInfo + ClientFocusInfoFocusOffset, FocusHwnd, 8);
            Emulator._emulator.WriteMemory(State.ClientFocusInfo + ClientFocusInfoActiveOffset, ActiveHwnd, 8);
        }

        private bool EnsureClientFocusInfo(WindowsThreadState State)
        {
            if (State.ClientFocusInfo != 0)
                return true;

            ulong Block = Emulator.MapUniqueAddress(ClientFocusInfoSize, MemoryProtection.ReadWrite);
            if (Block == 0 || !WriteZeroMemory(Block, ClientFocusInfoSize))
                return false;

            // GetInputState answers no by itself while the bits of a key and of a button are clear, and asks the kernel otherwise.
            Emulator._emulator.WriteMemory(Block + ClientFocusInfoNewInputOffset, Win32kHelper.QS_KEY | Win32kHelper.QS_MOUSEBUTTON, 4);
            State.ClientFocusInfo = Block;
            WriteWin32ClientInfoSlot(State, Win32ClientInfoFocusInfoSlot, Block);
            return true;
        }

        // A message pump reads these bits without a syscall.
        public void PublishThreadWakeBit(EmulatedThread Thread, uint Bit, bool Set)
        {
            if (Thread == null)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.Teb == 0 || !EnsureClientFocusInfo(State))
                return;

            ulong Address = State.ClientFocusInfo + ClientFocusInfoWakeBitsOffset;
            uint Bits = Emulator.ReadMemoryUInt(Address);
            uint Updated = Set ? Bits | Bit : Bits & ~Bit;
            if (Updated != Bits)
                Emulator._emulator.WriteMemory(Address, Updated, 4);
        }

        public void EnsureUserClientThreadInfo(EmulatedThread Thread)
        {
            if (Thread == null)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.Teb == 0)
                return;

            ulong DesktopInfo = EnsureUserDesktopInfo();
            if (DesktopInfo == 0)
                return;

            uint ExpWinVer = GetImageExpWinVer();
            WriteWin32ClientInfoDword(State, Win32ClientInfoX64ExpWinVerOffset, Win32ClientInfoX86ExpWinVerOffset, ExpWinVer);
            WriteWin32ClientInfoDword(State, Win32ClientInfoX64CompatFlags2Offset, Win32ClientInfoX86CompatFlags2Offset,
                UsesOldFrameMetrics ? CompatFlags2OldFrameMetrics : 0);
            WriteWin32ClientInfoSlot(State, Win32ClientInfoDesktopSlot, EnsureUserClientDesktop());

            // The wake bits a message pump reads without a syscall. Windows fills this from a client callback
            // the first time a thread enters USER. The block is the thread's either way, so it is published
            // with the rest of CLIENTINFO instead.
            if (State.ClientThreadInfo == 0)
            {
                ulong Block = Emulator.MapUniqueAddress(ClientThreadInfoSize, MemoryProtection.ReadWrite);
                if (Block == 0 || !WriteZeroMemory(Block, ClientThreadInfoSize))
                    return;

                State.ClientThreadInfo = Block;
            }

            WriteWin32ClientInfo(State, (ulong)Win32ClientInfoThreadInfoSlot * 8UL, 8, (ulong)Win32ClientInfoThreadInfoSlot * 4UL, 4, State.ClientThreadInfo,
                Win32ClientInfoWow64ThreadInfoOffset);

            // A thread that starts after the activation still has to see it.
            if (State.ClientFocusInfo == 0 && (PublishedFocusHwnd != 0 || PublishedActiveHwnd != 0))
                PublishThreadFocusState(Thread, PublishedFocusHwnd, PublishedActiveHwnd);
        }

        public void SetThreadWindowContext(WinWindow Window)
        {
            if (Window == null)
                return;

            EmulatedThread Thread = Emulator.CurrentThread;
            if (Thread == null)
                return;

            ulong ClientWindow = Window.ClientWindowAddress != 0 ? Window.ClientWindowAddress : GetUserWindowClientAddress(Window);
            if (ClientWindow == 0)
                return;

            SetThreadWindowContext(Thread, Window.Hwnd, ClientWindow);
        }

        public void SetThreadWindowContext(EmulatedThread Thread, ulong ActiveHandle, ulong ActiveWindowPointer)
        {
            if (Thread == null)
                return;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.Teb == 0)
                return;

            EnsureUserClientThreadInfo(Thread);
            WriteWin32ClientInfoSlot(State, Win32ClientInfoActiveWindowSlot, ActiveHandle);
            WriteWin32ClientInfoSlot(State, Win32ClientInfoActiveWindowPointerSlot, ActiveWindowPointer);
        }

        // user32 IsWindow checks these slots before the handle table.
        private void ForgetThreadWindowContext(ulong Hwnd)
        {
            foreach (EmulatedThread Thread in Emulator.Threads.Values)
            {
                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State == null || State.Teb == 0)
                    continue;

                ulong NativeTeb = State.NativeTeb != 0 ? State.NativeTeb : State.Teb;
                if (Emulator.ReadMemoryULong(NativeTeb + Win32ClientInfoX64Base + (ulong)Win32ClientInfoActiveWindowSlot * 8UL) != Hwnd)
                    continue;

                WriteWin32ClientInfoSlot(State, Win32ClientInfoActiveWindowSlot, 0);
                WriteWin32ClientInfoSlot(State, Win32ClientInfoActiveWindowPointerSlot, 0);
            }
        }

        // NT: fsHooks of the thread and of its desktop. user32 enters the kernel for a hook only when one of them has its bit.
        internal void PublishThreadHooks(WindowsThreadState State, uint Flags)
        {
            WriteWin32ClientInfoDword(State, (ulong)Win32ClientInfoHookFlagsSlot * 8UL, (ulong)Win32ClientInfoHookFlagsSlot * 4UL, Flags);
        }

        internal void PublishDesktopHooks(uint Flags)
        {
            ulong Desktop = EnsureUserClientDesktop();
            if (Desktop != 0)
                Emulator._emulator.WriteMemory(Desktop + UserDeskInfoHooksOffset, Flags, 4);
        }

        // CallNextHookEx asks the kernel only while this names a hook.
        internal void PublishRunningHook(WindowsThreadState State, ulong Next)
        {
            WriteWin32ClientInfoSlot(State, Win32ClientInfoNextHookSlot, Next);
        }

        internal void PublishSendHook(WindowsThreadState State, bool FromOtherThread, ulong Result)
        {
            uint Flags = Emulator.ReadMemoryUInt(NativeClientInfo(State)) & ~ClientInfoFromOtherThread;
            WriteWin32ClientInfoDword(State, 0, 0, FromOtherThread ? Flags | ClientInfoFromOtherThread : Flags);
            WriteWin32ClientInfoSlot(State, Win32ClientInfoSendResultSlot, Result);
        }

        internal void ReadSendHook(WindowsThreadState State, out bool FromOtherThread, out ulong Result)
        {
            ulong ClientInfo = NativeClientInfo(State);
            FromOtherThread = (Emulator.ReadMemoryUInt(ClientInfo) & ClientInfoFromOtherThread) != 0;
            Result = Emulator.ReadMemoryULong(ClientInfo + (ulong)Win32ClientInfoSendResultSlot * 8UL);
        }

        private static ulong NativeClientInfo(WindowsThreadState State) => (State.NativeTeb != 0 ? State.NativeTeb : State.Teb) + Win32ClientInfoX64Base;

        // NT: CoreMessaging keeps its tagCoreMessagingTebEntry block in this CLIENTINFO slot of the x64 TEB.
        internal ulong ReadCoreMessagingTebEntry(WindowsThreadState State)
        {
            return State.Teb == 0 ? 0 : Emulator.ReadMemoryULong(State.Teb + Win32ClientInfoX64Base + (ulong)Win32ClientInfoCoreMessagingSlot * 8UL);
        }

        private void WriteWin32ClientInfoSlot(WindowsThreadState State, int Slot, ulong Value)
        {
            WriteWin32ClientInfo(State, (ulong)Slot * 8UL, 8, (ulong)Slot * 4UL, 4, Value);
        }

        private void WriteWin32ClientInfoDword(WindowsThreadState State, ulong X64Offset, ulong X86Offset, uint Value)
        {
            WriteWin32ClientInfo(State, X64Offset, 4, X86Offset, 4, Value);
        }

        private void WriteWin32ClientInfo(WindowsThreadState State, ulong X64Offset, uint X64Size, ulong X86Offset, uint X86Size, ulong Value,
            ulong? Wow64Offset = null)
        {
            if (State == null || State.Teb == 0)
                return;

            if (Emulator._binary.Architecture == BinaryArchitecture.x64)
            {
                Emulator._emulator.WriteMemory(State.Teb + Win32ClientInfoX64Base + X64Offset, Value, X64Size);
                return;
            }

            Emulator._emulator.WriteMemory(State.Teb + Win32ClientInfoX86Base + X86Offset, Value, X86Size);

            // The SysWOW64 user32 reads CLIENTINFO out of the native TEB, where the 32-bit one keeps its OpenGL dispatch table.
            ulong NativeTeb = State.NativeTeb != 0 ? State.NativeTeb : State.Teb;
            // A field that the SysWOW64 user32 moves keeps its 32-bit size.
            Emulator._emulator.WriteMemory(NativeTeb + Win32ClientInfoX64Base + (Wow64Offset ?? X64Offset), Value, Wow64Offset.HasValue ? X86Size : X64Size);
        }

        internal bool UsesOldFrameMetrics => GetImageExpWinVer() < 0x600;

        // NT: RtlGetExpWinVer on the process image. A subsystem version of 1.x reads as 3.10.
        private uint GetImageExpWinVer()
        {
            bool Wide = Emulator._binary.Architecture == BinaryArchitecture.x64;
            uint Major = Wide ? Emulator._binary.PE.OptionalHeader64.MajorSubsystemVersion : Emulator._binary.PE.OptionalHeader32.MajorSubsystemVersion;
            uint Minor = Wide ? Emulator._binary.PE.OptionalHeader64.MinorSubsystemVersion : Emulator._binary.PE.OptionalHeader32.MinorSubsystemVersion;

            if (Major == 1)
                return 0x30A;

            return ((Major & 0xFF) << 8) | (Minor & 0xFF);
        }

        private ulong ComputeUserSharedDelta(ulong ServerInfo, ulong HandleTable, ulong DisplayInfo)
        {
            ulong Delta = 0;

            if (ServerInfo != 0 && HandleTable != 0)
            {
                Delta = HandleTable > ServerInfo ? HandleTable - ServerInfo : ServerInfo - HandleTable;
            }

            if (Delta == 0 && ServerInfo != 0 && DisplayInfo != 0)
            {
                Delta = DisplayInfo > ServerInfo ? DisplayInfo - ServerInfo : ServerInfo - DisplayInfo;
            }

            if (Delta == 0 && HandleTable != 0 && DisplayInfo != 0)
            {
                Delta = HandleTable > DisplayInfo ? HandleTable - DisplayInfo : DisplayInfo - HandleTable;
            }

            return Delta;
        }

        private ulong EnsureUserPrimaryMonitor()
        {
            if (UserPrimaryMonitorAddress != 0 && Emulator.IsRegionMapped(UserPrimaryMonitorAddress, UserPrimaryMonitorSize))
                return UserPrimaryMonitorAddress;

            ulong Monitor = Emulator.MapUniqueAddress(UserPrimaryMonitorSize, MemoryProtection.ReadWrite);
            if (Monitor == 0)
                return 0;

            if (!WriteZeroMemory(Monitor, (uint)UserPrimaryMonitorSize))
                return 0;

            UserPrimaryMonitorAddress = Monitor;
            RegisterUserPrimaryMonitorHandle(Monitor);
            WriteUserPrimaryMonitorInfo(Monitor);
            PublishDesktopArea();

            return UserPrimaryMonitorAddress;
        }

        private const uint MonitorVisible = 1;

        // NT: tagMONITOR is in real pixels, and user32 scales it for the thread that asks.
        private bool WriteUserPrimaryMonitorInfo(ulong Monitor)
        {
            GdiClipRect Screen = Win32kDpi.GetScreenRect(Win32kDpi.ContextPerMonitor);
            GdiClipRect Work = Win32kDpi.GetWorkArea(Win32kDpi.ContextPerMonitor);
            ushort Dpi = (ushort)Win32kDpi.GetPublishedMonitorDpi(Emulator);

            UserPrimaryMonitorInfo MonitorInfo = new UserPrimaryMonitorInfo
            {
                Header = UserPrimaryMonitorHandle,
                Flags = MonitorVisible,
                MonitorRight = Screen.Right,
                MonitorBottom = Screen.Bottom,
                WorkLeft = Work.Left,
                WorkTop = Work.Top,
                WorkRight = Work.Right,
                WorkBottom = Work.Bottom,
                DpiX = Dpi,
                DpiY = Dpi
            };

            Span<byte> Buffer = MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref MonitorInfo, 1));
            return Emulator._emulator.WriteMemory(Monitor, Buffer);
        }

        public void RefreshDisplayDependentState()
        {
            if (UserPrimaryMonitorAddress != 0 && Emulator.IsRegionMapped(UserPrimaryMonitorAddress, UserPrimaryMonitorSize))
                WriteUserPrimaryMonitorInfo(UserPrimaryMonitorAddress);

            if (UserDesktopInfoAddress != 0 && Emulator.IsRegionMapped(UserDesktopInfoAddress, UserDesktopInfoSize))
                WriteUserDisplayInfo(UserDesktopInfoAddress, UserPrimaryMonitorAddress);

            PublishDesktopArea();
            PublishUserDisplayDpi();
            if (UserServerInfoAddress != 0)
                PublishDpiServerInfo();
            RefreshWindowDpi();
        }

        internal void ApplyProcessDpiContext(uint Context)
        {
            if (UserPrimaryMonitorAddress != 0)
                WriteUserPrimaryMonitorInfo(UserPrimaryMonitorAddress);

            foreach (WinWindow Window in WinWindows.Values)
                Window.DpiContext = Context;

            RefreshWindowDpi();
            if (TopLevelWindows.Count == 0)
                return;

            // The host makes its windows again, so it is told their order again.
            PresentedStacking = Array.Empty<ulong>();
            PresentDesktop();
        }

        // The frame insets and the menu bar follow the DPI.
        private void RefreshWindowDpi()
        {
            WindowLayoutGeneration++;
            foreach (WinWindow Window in WinWindows.Values)
            {
                Window.MenuBarStale = true;
                if (Window.ClientWindowAddress != 0)
                    MaterializeUserWindow(Window);
            }

            PresentChildSurfaces();
        }

        public ulong EnsureDpiChangeRect()
        {
            if (DpiChangeRectAddress != 0 && Emulator.IsRegionMapped(DpiChangeRectAddress, DpiChangeRectSize))
                return DpiChangeRectAddress;

            ulong Address = Emulator.MapUniqueAddress(DpiChangeRectSize, MemoryProtection.ReadWrite);
            if (Address == 0 || !WriteZeroMemory(Address, DpiChangeRectSize))
                return 0;

            DpiChangeRectAddress = Address;
            return DpiChangeRectAddress;
        }

        public long GetDisplayRefreshPeriod() => KuserSharedDataManager.QpcFrequency / Math.Max(GetPrimaryDisplayFrequency(), 1u);

        public void GetVerticalBlankClock(out long Now, out long Period, out long LastVerticalBlank)
        {
            Period = GetDisplayRefreshPeriod();
            Now = (long)Emulator.GetEmulatedPerformanceCounter();
            LastVerticalBlank = GetLastVerticalBlank(Now, Period);
        }

        public long GetNextVerticalBlankTick()
        {
            const long CountsPerTick = KuserSharedDataManager.QpcFrequency / 1000;
            GetVerticalBlankClock(out long Now, out long Period, out long LastVerticalBlank);
            return (Emulator.ElapsedPerformanceCounts + LastVerticalBlank + Period - Now + CountsPerTick - 1) / CountsPerTick;
        }

        internal static long GetLastVerticalBlank(long Now, long Period) => Now - Now % Period;

        public unsafe uint GetPrimaryDisplayFrequency()
        {
            if (PrimaryDisplayFrequency != 0)
                return PrimaryDisplayFrequency;

            PrimaryDisplayFrequency = DefaultDisplayFrequency;

            try
            {
                if (GeneralHelper.IsWindows)
                {
                    Span<byte> DevMode = stackalloc byte[DevModeSize];
                    DevMode.Clear();
                    BinaryPrimitives.WriteUInt16LittleEndian(DevMode.Slice(DevModeOffsetSize), DevModeSize);

                    fixed (byte* Buffer = DevMode)
                    {
                        if (NativeWinImports.EnumDisplaySettingsW(null, EnumCurrentSettings, Buffer))
                        {
                            uint Frequency = BinaryPrimitives.ReadUInt32LittleEndian(DevMode.Slice(DevModeOffsetDisplayFrequency));
                            if (Frequency > 1)
                                PrimaryDisplayFrequency = Frequency;
                        }
                    }
                }
            }
            catch
            {
            }

            return PrimaryDisplayFrequency;
        }

        private ulong UserClientDesktopAddress;

        private ulong EnsureUserClientDesktop()
        {
            if (UserClientDesktopAddress != 0 && Emulator.IsRegionMapped(UserClientDesktopAddress, 8))
                return UserClientDesktopAddress;

            if (EnsureUserDesktopInfo() == 0)
                return 0;

            ulong Address = Emulator.MapUniqueAddress(0x1000, MemoryProtection.ReadWrite);
            if (Address == 0 || !WriteZeroMemory(Address, 0x1000))
                return 0;

            Emulator._emulator.WriteMemory(Address, UserDesktopTag, 8);
            Emulator._emulator.WriteMemory(Address + UserDeskInfoWindowOffset, EnsureUserDesktopWindowObject(), 8);
            Emulator._emulator.WriteMemory(Address + UserDeskInfoFlagsOffset, DeskInfoComposited, 4);
            UserClientDesktopAddress = Address;
            return UserClientDesktopAddress;
        }

        public ulong EnsureUserDesktopInfo()
        {
            if (UserDesktopInfoAddress != 0 && Emulator.IsRegionMapped(UserDesktopInfoAddress, UserDesktopInfoSize))
                return UserDesktopInfoAddress;

            ulong PrimaryMonitor = EnsureUserPrimaryMonitor();
            if (PrimaryMonitor == 0)
                return 0;

            ulong DesktopInfo = Emulator.MapUniqueAddress(0x1000, MemoryProtection.ReadWrite);
            if (DesktopInfo == 0)
                return 0;

            if (!WriteZeroMemory(DesktopInfo, 0x1000))
                return 0;

            if (!WriteUserDisplayInfo(DesktopInfo, PrimaryMonitor))
                return 0;

            UserDesktopInfoAddress = DesktopInfo;
            return UserDesktopInfoAddress;
        }

        private bool WriteUserDisplayInfo(ulong Address, ulong PrimaryMonitor)
        {
            UserSharedDisplayInfo DisplayInfo = new UserSharedDisplayInfo
            {
                Type = 1u,
                PrimaryMonitor = PrimaryMonitor,
                FirstMonitor = PrimaryMonitor,
                ScreenRight = HostDisplayMetrics.ScreenWidth,
                ScreenBottom = HostDisplayMetrics.ScreenHeight,
                CompositionFlags = 1u
            };

            Span<byte> Buffer = MemoryMarshal.AsBytes(MemoryMarshal.CreateSpan(ref DisplayInfo, 1));
            return Emulator._emulator.WriteMemory(Address, Buffer);
        }

        /// <summary>
        /// Creates or refreshes the shared handle-table entry and minimal client-side tagWND memory for a window.
        /// </summary>
        public bool MaterializeUserWindow(WinWindow Window)
        {
            if (Window == null || Window.Hwnd == 0)
                return false;

            Win32kMenu.UpdateBar(Emulator, Window);
            NoteWindowLayout(Window);

            ulong ClientWindow = EnsureUserWindowObject(Window);
            ulong DesktopInfo = EnsureUserDesktopInfo();
            if (ClientWindow == 0 || DesktopInfo == 0)
                return false;

            // NT: user32 reads the window itself only when the owner here is its own TEB->Win32ThreadInfo.
            ulong ThreadInfo = 0;
            if (Emulator.Threads.TryGetValue(Window.OwnerThreadId, out EmulatedThread Owner))
            {
                ThreadInfo = EnsureUserThreadInfo(Owner);
                if (ThreadInfo == 0)
                    return false;
            }

            return PublishUserHandle(Window.Hwnd, ClientWindow, ThreadInfo);
        }

        private uint LastUserThread;

        // NT: a kernel address, which user32 only compares. GetWindowThreadProcessId compares the owner of an entry with the ID
        // of the calling thread, so a value is above every ID. A 32-bit user32 extends the low half with its sign.
        private ulong NewUserThreadTag() => 1UL << 30 | (ulong)(byte)GuestSession.OwnIncarnation.Slot << 22 | (++LastUserThread & 0x3FFFFF);

        internal ulong EnsureUserThreadInfo(EmulatedThread Thread)
        {
            if (Thread == null)
                return 0;

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            if (State.Teb == 0)
                return 0;

            if (State.Win32ThreadInfo == 0)
            {
                State.LastQueueRead = Emulator.EmulatedTickCount64;
                State.Win32ThreadInfo = NewUserThreadTag();
                ulong NativeTeb = State.NativeTeb != 0 ? State.NativeTeb : State.Teb;
                Emulator._emulator.WriteMemory(NativeTeb + 0x78, State.Win32ThreadInfo, 8);
                if (Emulator._binary.Architecture != BinaryArchitecture.x64)
                    Emulator._emulator.WriteMemory(State.Teb + 0x40, (uint)State.Win32ThreadInfo, 4);
            }

            EnsureUserClientThreadInfo(Thread);
            return State.Win32ThreadInfo;
        }

        // NT: PtiFromThreadId.
        internal bool IsUserThread(uint ThreadId)
            => Emulator.TryGetThread(ThreadId, out EmulatedThread Thread) && WinEmulatedThread.TryGetState(Thread) is { Win32ThreadInfo: not 0 };

        /// <summary>
        /// Returns the client-side tagWND address for a tracked window.
        /// </summary>
        public ulong GetUserWindowClientAddress(WinWindow Window)
        {
            if (Window == null)
                return 0;

            ulong Address = EnsureUserWindowObject(Window);
            MaterializeUserWindow(Window);
            return Address;
        }

        private ulong EnsureUserWindowObject(WinWindow Window)
        {
            ulong TotalSize = UserWindowObjectSize + WindowExtraByteCount(Window) + UserScrollInfoSize;

            if (Window.ClientWindowAddress != 0 && Emulator.IsRegionMapped(Window.ClientWindowAddress, TotalSize))
            {
                RefreshUserWindowObject(Window);
                return Window.ClientWindowAddress;
            }

            ulong Address = Emulator.MapUniqueAddress(TotalSize, MemoryProtection.ReadWrite);
            if (Address == 0)
                return 0;

            if (!WriteZeroMemory(Address, (uint)TotalSize))
                return 0;

            Window.ClientWindowAddress = Address;
            RefreshUserWindowObject(Window);
            return Window.ClientWindowAddress;
        }

        private void WriteWindowLinks(WinWindow Window, ulong FirstChild, ulong Previous, ulong Next, ulong Owner)
        {
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowChildOffset, FirstChild, 8);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowNextOffset, Next, 8);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowPreviousOffset, Previous, 8);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowOwnerOffset, Owner, 8);
        }

        // The page of a window object of another process has its class and its text too.
        private const ulong ForeignClassOffset = UserWindowObjectSize;
        private const ulong ForeignTextOffset = 0x600;
        private const int ForeignClassNameBytes = (int)(ForeignTextOffset - ForeignClassOffset - UserClassObjectSize);
        private readonly Queue<WinWindow> ForeignObjects = new();

        // The objects of one call link to each other, so none of them gives its page to another one.
        private uint ForeignCall;
        private uint ForeignPagesMoved;
        private readonly List<ulong> RelativesRow = new();
        private (ulong Parent, ulong Order) RelativesKey = (0, ulong.MaxValue);

        // user32 asks for the object of a window it does not own, and follows the links of that object without another call.
        internal ulong MapSessionWindow(ulong Hwnd)
        {
            WinWindow Window = GetSessionWindow(Hwnd);
            if (Window?.Foreign == null)
                return GetUserWindowClientAddress(Window);

            ForeignCall++;
            RefreshForeignParents(Window, 0);
            if (!RefreshForeignWindowObject(Window))
                return 0;

            ulong Order = SessionWindows.Order;
            if (Window.Foreign.Links == (Order, ForeignPagesMoved))
                return Window.ClientWindowAddress;

            List<ulong> Children = new();
            GetSessionRow(Window.Hwnd, Children);
            ulong FirstChild = Children.Count != 0 ? RelatedObject(Children[0]) : 0;

            if (RelativesKey != (Window.ParentHwnd, Order))
            {
                RelativesRow.Clear();
                GetSessionRow(Window.ParentHwnd, RelativesRow);
                RelativesKey = (Window.ParentHwnd, Order);
            }

            int At = RelativesRow.IndexOf(Window.Hwnd);
            ulong Previous = At > 0 ? RelatedObject(RelativesRow[At - 1]) : 0;
            ulong Next = At >= 0 && At + 1 < RelativesRow.Count ? RelatedObject(RelativesRow[At + 1]) : 0;
            WriteWindowLinks(Window, FirstChild, Previous, Next, RelatedObject(Window.OwnerHwnd));
            Window.Foreign.Links = (Order, ForeignPagesMoved);
            return Window.ClientWindowAddress;
        }

        // The outermost one first, because the place of a child is on the screen.
        private void RefreshForeignParents(WinWindow Window, int Depth)
        {
            if (GetSessionWindow(Window.ParentHwnd) is not { Foreign: not null } Parent || Depth >= MaxWindowAncestorDepth)
                return;

            RefreshForeignParents(Parent, Depth + 1);
            RefreshForeignWindowObject(Parent);
        }

        private ulong RelatedObject(ulong Hwnd)
        {
            WinWindow Window = GetSessionWindow(Hwnd);
            return Window == null || (Window.Foreign != null && !RefreshForeignWindowObject(Window)) ? 0 : Window.ClientWindowAddress;
        }

        private bool RefreshForeignWindowObject(WinWindow Window)
        {
            ForeignWindowCopy Copy = Window.Foreign;
            Copy.Call = ForeignCall;

            WinWindow Parent = GetSessionWindow(Window.ParentHwnd);
            ulong Shown = BinaryHelpers.FnvOffsetBasis;
            BinaryHelpers.FnvMixNumber(ref Shown, Copy.Number);
            BinaryHelpers.FnvMixNumber(ref Shown, Parent?.Foreign?.Shown ?? 0);
            if (Parent is { Foreign: null })
            {
                Win32kHelper.GetScreenRects(Emulator, Parent, out _, out GdiClipRect Around);
                BinaryHelpers.FnvMixNumber(ref Shown, (ulong)(uint)Around.Left << 32 | (uint)Around.Top);
                BinaryHelpers.FnvMixNumber(ref Shown, Parent.ClientWindowAddress);
            }

            if (Window.ClientWindowAddress != 0 && Copy.Shown == Shown)
                return true;

            if (Window.ClientWindowAddress == 0)
            {
                ulong Address = 0;
                for (int i = ForeignObjects.Count; i >= Settings.MemoryBudget.ForeignWindowObjects && Address == 0; i--)
                {
                    WinWindow Oldest = ForeignObjects.Dequeue();
                    if (Oldest.Foreign.Call == ForeignCall || LinkedForeignWindows().Contains(Oldest.Hwnd))
                    {
                        ForeignObjects.Enqueue(Oldest);
                        continue;
                    }

                    (Address, Oldest.ClientWindowAddress) = (Oldest.ClientWindowAddress, 0);
                    ForeignPagesMoved++;
                }

                if (Address == 0)
                    Address = Emulator.MapUniqueAddress(PageSize, MemoryProtection.ReadWrite);
                if (Address == 0 || !WriteZeroMemory(Address, (uint)PageSize))
                    return false;

                Window.ClientWindowAddress = Address;
                Window.ClientClassAddress = Address + ForeignClassOffset;
                Window.ClientTextAddress = Address + ForeignTextOffset;
                Window.ClientTextCapacity = (uint)(PageSize - ForeignTextOffset);
                ForeignObjects.Enqueue(Window);
            }

            Copy.Shown = Shown;
            Span<byte> Name = stackalloc byte[ForeignClassNameBytes];
            Name.Clear();
            ReadOnlySpan<byte> Ansi = ToAnsiBytes(Window.ClassName ?? string.Empty);
            Ansi.Slice(0, Math.Min(Ansi.Length, Name.Length - 1)).CopyTo(Name);
            ulong NameAddress = Window.ClientClassAddress + UserClassObjectSize;
            Emulator.WriteMemory(NameAddress, Name);
            Emulator._emulator.WriteMemory(Window.ClientClassAddress + UserClassAnsiNameOffset, NameAddress, 8);
            RefreshUserWindowObject(Window);
            return true;
        }

        // For a link from a window object of this process, which user32 follows without a call.
        private ulong HeldObject(ulong Hwnd)
        {
            WinWindow Window = GetSessionWindow(Hwnd);
            if (Window?.Foreign == null)
                return Window?.ClientWindowAddress ?? 0;

            ForeignCall++;
            RefreshForeignParents(Window, 0);
            return RefreshForeignWindowObject(Window) ? Window.ClientWindowAddress : 0;
        }

        private readonly HashSet<ulong> LinkedForeign = new();
        private (ulong Order, ulong Layout) LinkedForeignKey;

        // The windows of other processes that an object of this process links to, with all parents above them. Their pages stay.
        private HashSet<ulong> LinkedForeignWindows()
        {
            (ulong, ulong) Key = (SessionWindows.Order, (ulong)WindowLayoutGeneration);
            if (Key == LinkedForeignKey)
                return LinkedForeign;

            LinkedForeignKey = Key;
            LinkedForeign.Clear();
            List<ulong> Row = new();
            foreach (ulong ParentHwnd in ForeignParents.Keys.Concat(AdoptingParents))
            {
                GetSessionRow(ParentHwnd, Row);
                WinWindow Above = GetSessionWindow(ParentHwnd);
                for (int Depth = 0; Above?.Foreign != null && Depth < MaxWindowNesting; Depth++)
                {
                    LinkedForeign.Add(Above.Hwnd);
                    Above = GetSessionWindow(Above.ParentHwnd);
                }
            }

            LinkedForeign.UnionWith(Row);
            return LinkedForeign;
        }

        private ulong FirstChildObject(WinWindow Window)
        {
            if (AdoptingParents.Contains(Window.Hwnd))
            {
                List<ulong> Row = new();
                GetSessionRow(Window.Hwnd, Row);
                return Row.Count != 0 ? HeldObject(Row[0]) : 0;
            }

            for (int i = 0; i < Window.Children.Count; i++)
            {
                if (WinWindows.TryGetValue(Window.Children[i], out WinWindow Child) && Child.ClientWindowAddress != 0)
                    return Child.ClientWindowAddress;
            }

            return 0;
        }

        private void GetSiblingObjects(WinWindow Window, out ulong Previous, out ulong Next)
        {
            Previous = 0;
            Next = 0;

            int At;
            if (Window.ParentHwnd != 0 && HasMixedRow(Window.ParentHwnd))
            {
                List<ulong> Row = new();
                GetSessionRow(Window.ParentHwnd, Row);
                At = Row.IndexOf(Window.Hwnd);
                Previous = At > 0 ? HeldObject(Row[At - 1]) : 0;
                Next = At >= 0 && At + 1 < Row.Count ? HeldObject(Row[At + 1]) : 0;
                return;
            }

            int Down = Window.ParentHwnd == 0 ? -1 : 1;
            List<ulong> Siblings = Window.ParentHwnd == 0 ? TopLevelWindows : OwnChildrenOf(Window.ParentHwnd);
            At = Siblings?.IndexOf(Window.Hwnd) ?? -1;
            if (At < 0)
                return;

            Previous = FindSiblingObject(Siblings, At, -Down);
            Next = FindSiblingObject(Siblings, At, Down);
        }

        private ulong FindSiblingObject(List<ulong> Siblings, int At, int Step)
        {
            for (int i = At + Step; i >= 0 && i < Siblings.Count; i += Step)
            {
                if (WinWindows.TryGetValue(Siblings[i], out WinWindow Sibling) && Sibling.ClientWindowAddress != 0)
                    return Sibling.ClientWindowAddress;
            }

            return 0;
        }

        private static ulong WindowExtraByteCount(WinWindow Window)
        {
            int Requested = Window.WindowExtraBytes;
            if (Requested <= 0)
                return 0;

            return ((ulong)Requested + 7) & ~7UL;
        }

        // user32 reaches this through the pointer at pwnd+0x128 for every non-negative GetWindowLongPtr index.
        public ulong GetWindowExtraBytesAddress(WinWindow Window)
        {
            if (Window == null || Window.ClientWindowAddress == 0 || Window.WindowExtraBytes <= 0)
                return 0;

            return Window.ClientWindowAddress + UserWindowObjectSize;
        }

        private const int UserWindowExStyleOffset = 0x18;
        private const int UserWindowStyleOffset = 0x1C;
        private const int UserWindowFnidOffset = 0x2A;
        private const int UserWindowParentOffset = 0x30;
        private const int UserWindowExtraBytesOffset = 0xC8;
        private const int UserWindowExtraPointerOffset = 0x128;
        private const int UserWindowChildOffset = 0x38;
        private const int UserWindowOwnerOffset = 0x40;
        private const int UserWindowNextOffset = 0x48;
        private const int UserWindowPreviousOffset = 0x50;
        // GetWindow skips a window outside the desktop band in a desktop process.
        private const int UserWindowBandOffset = 0xEC;
        private const uint UserWindowBandDesktop = 1;
        private const int UserWindowIdOffset = 0x140;
        // GetWindowThreadProcessId answers another thread's window out of these.
        private const int UserWindowThreadIdOffset = 0x148;
        private const int UserWindowProcessIdOffset = 0x14C;
        private const int UserWindowUserDataOffset = 0xD8;
        // user32 activates this context before calling the window procedure.
        private const int UserWindowActivationContextOffset = 0xE0;
        private const int UserWindowStateOffset = 0x12;
        private const byte UserWindowStateDialog = 0x01;
        private const byte UserWindowStateAnsi = 0x08;

        // In the next byte.
        private const byte UserWindowStateAnsiCreator = 0x20;
        internal const uint UserWindowStateVisible = 0x800;

        private ulong UserDesktopWindowAddress;

        // NT: the desktop window belongs to csrss, and the taskbar to explorer. GetWindow does not give them, so a call
        // refuses them unless it asks for them.
        private WinWindow DesktopRoot;
        internal WinWindow TaskbarWindow { get; private set; }
        internal readonly Win32k.Taskbar Taskbar;

        internal ulong DesktopWindowHandle => EnsureUserDesktopWindowObject() != 0 ? DesktopRoot.Hwnd : 0;

        internal bool IsDesktopWindow(ulong Hwnd) => Hwnd != 0 && Hwnd == DesktopRoot?.Hwnd;

        // A thread that the guest can name and that runs in no thread of this process.
        internal bool IsForeignThread(uint ThreadId)
        {
            if (IsTaskbarThread(ThreadId) || ThreadId == DesktopRoot?.OwnerThreadId || RemoteThreads.Knows(ThreadId))
                return true;

            foreach (WinProcess Process in WinProcesses)
            {
                if (Process.MainThreadId == ThreadId && !IsOwnProcess(Process))
                    return true;
            }

            foreach ((_, MemberProcess Member) in GetSessionMembers())
            {
                if (Member.MainThreadId == ThreadId)
                    return true;
            }

            return false;
        }

        internal bool IsTaskbarThread(uint ThreadId) => ThreadId != 0 && ThreadId == TaskbarWindow?.OwnerThreadId;

        internal bool IsTaskbarWindow(ulong Hwnd) => Hwnd != 0 && Hwnd == TaskbarWindow?.Hwnd;

        internal WinWindow GetWindowOrDesktop(ulong Hwnd) => IsDesktopWindow(Hwnd) ? DesktopRoot : GetWindow(Hwnd);

        internal WinWindow GetWindowOrSystemWindow(ulong Hwnd) => IsTaskbarWindow(Hwnd) ? TaskbarWindow : GetWindowOrDesktop(Hwnd);

        // Also one of another guest process. That one is a copy, for reading.
        internal WinWindow GetSessionWindow(ulong Hwnd) => Hwnd == 0 ? null : GetWindow(Hwnd) ?? SessionWindows?.Find(Hwnd);

        internal WinWindow GetSessionOrSystemWindow(ulong Hwnd) => Hwnd == 0 ? null : GetWindowOrSystemWindow(Hwnd) ?? SessionWindows?.Find(Hwnd);

        private readonly List<SessionWindowPlace> ForeignRow = new();

        // The top one first. The parent 0 is the desktop.
        internal void GetSessionRow(ulong ParentHwnd, List<ulong> Into)
        {
            ForeignRow.Clear();
            SessionWindows?.AddRow(ParentHwnd, ForeignRow);

            List<ulong> Own = ParentHwnd == 0 ? TopLevelWindows : OwnChildrenOf(ParentHwnd);
            int Foreign = 0;
            for (int i = 0; Own != null && i < Own.Count; i++)
            {
                ulong Hwnd = Own[ParentHwnd == 0 ? Own.Count - 1 - i : i];
                if (Foreign < ForeignRow.Count && WinWindows.TryGetValue(Hwnd, out WinWindow Window))
                {
                    SessionWindowPlace Place = new SessionWindowPlace(ParentHwnd == 0 && IsTopmost(Window), Window.Rank, (uint)Hwnd);
                    while (Foreign < ForeignRow.Count && ForeignRow[Foreign].IsAbove(Place))
                        Into.Add(ForeignRow[Foreign++].Hwnd);
                }

                Into.Add(Hwnd);
            }

            while (Foreign < ForeignRow.Count)
                Into.Add(ForeignRow[Foreign++].Hwnd);
        }

        // Null when the host shows no notification area to this process, or the process has no visible window station.
        internal WinWindow FindTaskbarWindow()
        {
            if (!EnsureProcessWindowStation().Interactive || !HostTray.TryGetArea(out int Left, out int Top, out int Right, out int Bottom))
                return null;

            TaskbarWindow ??= new WinWindow
            {
                Hwnd = UserHandles.ReserveCommon(UserHandles.TaskbarIndex, UserHandleTypeWindow),
                ClassAtom = RegisterWindowMessageAtom(Win32k.Taskbar.ClassName),
                ClassName = Win32k.Taskbar.ClassName,
                Title = string.Empty,
                Style = Win32kHelper.WindowStylePopup | Win32kHelper.WindowStyleVisible | Win32kHelper.WindowStyleClipSiblings | Win32kHelper.WindowStyleClipChildren,
                Visible = true,
                DpiContext = Win32kDpi.ContextPerMonitor,
            };

            if (!EnsureSystemWindowObject(TaskbarWindow, "explorer.exe", 0))
                return null;

            PublishSystemWindowArea(TaskbarWindow, Left, Top, Right, Bottom);
            return TaskbarWindow;
        }

        internal ulong DesktopAsNull(ulong Hwnd) => IsDesktopWindow(Hwnd) ? 0 : Hwnd;

        private ulong EnsureUserDesktopWindowObject()
        {
            if (UserDesktopWindowAddress != 0 && Emulator.IsRegionMapped(UserDesktopWindowAddress, UserWindowObjectSize))
                return UserDesktopWindowAddress;

            DesktopRoot ??= new WinWindow
            {
                Hwnd = UserHandles.ReserveCommon(UserHandles.DesktopIndex, UserHandleTypeWindow),
                ClassAtom = Win32kHelper.DesktopClassAtom,
                ClassName = "#32769",
                Title = string.Empty,
                Style = Win32kHelper.WindowStylePopup | Win32kHelper.WindowStyleVisible | Win32kHelper.WindowStyleClipSiblings | Win32kHelper.WindowStyleClipChildren,
                Visible = true,
                DpiContext = Win32kDpi.ContextPerMonitor,
            };

            if (!EnsureSystemWindowObject(DesktopRoot, "csrss.exe", Win32kHelper.FnidDesktop))
                return 0;

            UserDesktopWindowAddress = DesktopRoot.ClientWindowAddress;
            PublishDesktopArea();
            return UserDesktopWindowAddress;
        }

        private bool EnsureSystemWindowObject(WinWindow Window, string ProcessName, ushort FunctionId)
        {
            if (Window.ClientWindowAddress != 0 && Emulator.IsRegionMapped(Window.ClientWindowAddress, UserWindowObjectSize))
                return true;

            ulong Address = Emulator.MapUniqueAddress(UserWindowObjectSize, MemoryProtection.ReadWrite);
            if (Address == 0 || !WriteZeroMemory(Address, (uint)UserWindowObjectSize))
                return false;

            Window.ClientWindowAddress = Address;
            Window.SystemProcess = WinProcesses.Find(Process => Process.Name == ProcessName);
            if (Window.SystemProcess != null)
            {
                if (Window.SystemProcess.MainThreadId == 0)
                    Window.SystemProcess.MainThreadId = GenerateRandomPID();
                Window.OwnerThreadId = Window.SystemProcess.MainThreadId;
            }

            ulong Class = EnsureUserClassObject(Window);
            Emulator._emulator.WriteMemory(Class + UserClassAtomOffset, Window.ClassAtom, 2);

            Emulator._emulator.WriteMemory(Address, Window.Hwnd, 8);
            Emulator._emulator.WriteMemory(Address + 0x08, Address, 8);
            Emulator._emulator.WriteMemory(Address + UserWindowExStyleOffset, UserWindowStateVisible, 4);
            Emulator._emulator.WriteMemory(Address + UserWindowStyleOffset, Window.Style, 4);
            Emulator._emulator.WriteMemory(Address + (ulong)UserWindowFnidOffset, FunctionId, 2);
            Emulator._emulator.WriteMemory(Address + 0x80, Class, 8);
            Emulator._emulator.WriteMemory(Address + (ulong)UserWindowBandOffset, UserWindowBandDesktop, 4);
            Emulator._emulator.WriteMemory(Address + (ulong)UserWindowThreadIdOffset, Window.OwnerThreadId, 4);
            Emulator._emulator.WriteMemory(Address + (ulong)UserWindowProcessIdOffset, Window.SystemProcess?.PID ?? 0, 4);
            PublishUserHandle(Window.Hwnd, Address, NewUserThreadTag());
            return true;
        }

        private void PublishDesktopArea()
        {
            if (DesktopRoot != null)
                PublishSystemWindowArea(DesktopRoot, 0, 0, HostDisplayMetrics.ScreenWidth, HostDisplayMetrics.ScreenHeight);
        }

        private void PublishSystemWindowArea(WinWindow Window, int Left, int Top, int Right, int Bottom)
        {
            Window.X = Left;
            Window.Y = Top;
            Window.Width = (uint)(Right - Left);
            Window.Height = (uint)(Bottom - Top);
            foreach (int Field in (ReadOnlySpan<int>)[UserWindowRectOffset, UserClientRectOffset])
            {
                ulong Rect = Window.ClientWindowAddress + (ulong)Field;
                Emulator._emulator.WriteMemory(Rect + 0x00, (uint)Left, 4);
                Emulator._emulator.WriteMemory(Rect + 0x04, (uint)Top, 4);
                Emulator._emulator.WriteMemory(Rect + 0x08, (uint)Right, 4);
                Emulator._emulator.WriteMemory(Rect + 0x0C, (uint)Bottom, 4);
            }

            Win32kDpi.ApplyWindowContext(Emulator, Window);
        }

        // user32 answers UpdateWindow and GetUpdateRect out of the window object, with no syscall.
        // WNDS_INTERNALPAINT is a paint owed with no update region.
        private const int UserWindowPaintStateOffset = 0x10;
        private const uint UserWindowStateInternalPaint = 0x00001000;
        private const uint UserWindowStateUpdateDirty = 0x00002000;

        // user32 takes a message for such a window to win32k, which has its procedure.
        private const uint UserWindowStateServerSide = 0x00040000;

        public void PublishWindowPaintState(WinWindow Window)
        {
            if (Window == null || Window.ClientWindowAddress == 0)
                return;

            const uint PaintBits = UserWindowStateInternalPaint | UserWindowStateUpdateDirty;
            uint State = Emulator.ReadMemoryUInt(Window.ClientWindowAddress + UserWindowPaintStateOffset);
            State = Window.PaintPending ? State | PaintBits : State & ~PaintBits;
            State = (State & ~Win32kHelper.FramePartBits) | Win32kHelper.GetFrameParts(Emulator, Window);
            State = Window.WndProc == 0 ? State | UserWindowStateServerSide : State & ~UserWindowStateServerSide;

            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowPaintStateOffset, State, 4);
        }

        private void RefreshUserWindowObject(WinWindow Window)
        {
            ulong ClassObject = EnsureUserClassObject(Window);
            ulong TextObject = EnsureUserWindowText(Window);

            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + 0x00, Window.Hwnd, 8);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + 0x08, Window.ClientWindowAddress, 8);

            uint Style = Window.Visible ? Window.Style | Win32kHelper.WindowStyleVisible : Window.Style & ~Win32kHelper.WindowStyleVisible;
            uint ExStyleWithState = Window.ExStyle | (Window.Visible ? UserWindowStateVisible : 0u);

            bool Foreign = Window.Foreign != null;
            ulong ParentObject = Foreign ? GetSessionWindow(Window.ParentHwnd)?.ClientWindowAddress ?? 0 : HeldObject(Window.ParentHwnd);
            if (ParentObject == 0)
                ParentObject = EnsureUserDesktopWindowObject();

            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + UserWindowExStyleOffset, ExStyleWithState, 4);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + UserWindowStyleOffset, Style, 4);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowFnidOffset, Window.Fnid, 2);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowParentOffset, ParentObject, 8);

            // GetDlgItem, EnumChildWindows and the dialog tab order walk this list client-side.
            if (!Foreign)
            {
                GetSiblingObjects(Window, out ulong PreviousObject, out ulong NextObject);
                ulong OwnerObject = 0;
                if (Window.OwnerHwnd != 0 && WinWindows.TryGetValue(Window.OwnerHwnd, out WinWindow OwnerWindow))
                    OwnerObject = OwnerWindow.ClientWindowAddress;

                WriteWindowLinks(Window, FirstChildObject(Window), PreviousObject, NextObject, OwnerObject);
            }

            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowBandOffset, UserWindowBandDesktop, 4);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowIdOffset, (uint)Window.MenuHandle, 4);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + UserWindowMenuOffset, Win32kMenu.GetClientAddress(Window.BarMenu), 8);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + UserWindowSystemMenuOffset, Win32kMenu.GetClientAddress(Window.SystemMenu), 8);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowThreadIdOffset, Window.OwnerThreadId, 4);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowProcessIdOffset, Window.OtherProcessId ?? PID, 4);

            PublishWindowRects(Window, 0);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + UserWindowRegionOffset, Window.ShapeRegion, 8);

            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + 0x78, Window.WndProc, 8);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + 0x80, ClassObject, 8);
            // user32 re-runs its own dialog setup while this bit reads clear, throwing away what EndDialog
            // recorded.
            ulong StateAddress = Window.ClientWindowAddress + (ulong)UserWindowStateOffset;
            byte State = (byte)Emulator.ReadMemoryUInt(StateAddress);
            State = (byte)(State & ~(UserWindowStateDialog | UserWindowStateAnsi));
            State |= (byte)((Window.IsDialog ? UserWindowStateDialog : 0) | (Window.Ansi ? UserWindowStateAnsi : 0));
            Emulator._emulator.WriteMemory(StateAddress + 1, Window.CreatedByAnsi ? UserWindowStateAnsiCreator : (byte)0, 1);
            Emulator._emulator.WriteMemory(StateAddress, State, 1);

            ulong ExtraBytes = GetWindowExtraBytesAddress(Window);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowExtraBytesOffset, (uint)Window.WindowExtraBytes, 4);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowExtraPointerOffset, ExtraBytes, 8);

            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowUserDataOffset, Window.UserData, 8);

            // user32 on another thread can read between the two, and only the new text has the new length.
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + 0xC0, TextObject, 8);
            Interlocked.MemoryBarrier();
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + 0xB8, Window.ClientTextBytes, 4);
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowActivationContextOffset, Window.ActivationContext, 8);

            PublishWindowPaintState(Window);
            PublishScrollInfo(Window);

            Win32kDpi.ApplyWindowContext(Emulator, Window);
        }

        private const int UserWindowScrollInfoOffset = 0x90;
        private const ulong UserWindowMenuOffset = 0x98;
        private const ulong UserWindowSystemMenuOffset = 0xA0;
        private const ulong UserWindowRegionOffset = 0xA8;
        private const ulong UserScrollInfoSize = 40;

        // NT: pSBInfo is a desktop heap SBINFO. user32 answers GetScrollInfo, GetScrollPos and GetScrollRange from it.
        public void PublishScrollInfo(WinWindow Window)
        {
            if (Window == null || Window.ClientWindowAddress == 0)
                return;

            ulong Address = Window.HasScrollInfo ? Window.ClientWindowAddress + UserWindowObjectSize + WindowExtraByteCount(Window) : 0;
            Emulator._emulator.WriteMemory(Window.ClientWindowAddress + UserWindowScrollInfoOffset, Address, 8);
            if (Address == 0)
                return;

            Span<byte> Info = stackalloc byte[36];
            BinaryPrimitives.WriteUInt32LittleEndian(Info, Window.ScrollDisableFlags);
            WriteScrollData(Info.Slice(4), Window.HorizontalScroll);
            WriteScrollData(Info.Slice(20), Window.VerticalScroll);
            Emulator._emulator.WriteMemory(Address, Info);
        }

        private static void WriteScrollData(Span<byte> Data, in WinScrollBarInfo Bar)
        {
            BinaryPrimitives.WriteInt32LittleEndian(Data, Bar.Minimum);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(4), Bar.Maximum);
            BinaryPrimitives.WriteUInt32LittleEndian(Data.Slice(8), Bar.Page);
            BinaryPrimitives.WriteInt32LittleEndian(Data.Slice(12), Bar.Position);
        }

        private const int UserWindowRectOffset = 0x58;
        private const int UserClientRectOffset = 0x68;

        // user32 answers GetWindowRect, GetClientRect, ClientToScreen and MapWindowPoints from these with no syscall.
        // Both are in screen coordinates, so a move updates the descendants too.
        private void PublishWindowRects(WinWindow Window, int Depth)
        {
            if (Depth == 0)
                PublishSessionWindow(Window);

            ulong Address = Window.ClientWindowAddress;
            if (Address == 0)
                return;

            Win32kHelper.GetScreenRects(Emulator, Window, out GdiClipRect Outer, out GdiClipRect Client);

            // win32k leaves rcClient empty while a window is iconic. Renderers test it to stop drawing at a size
            // their surface no longer has.
            if (Window.Minimized)
            {
                Client.Right = Client.Left;
                Client.Bottom = Client.Top;
            }

            ulong ClientRect = Address + UserClientRectOffset;
            bool OriginMoved = unchecked((int)Emulator.ReadMemoryUInt(ClientRect)) != Client.Left
                || unchecked((int)Emulator.ReadMemoryUInt(ClientRect + 4)) != Client.Top;

            Span<byte> Rects = stackalloc byte[2 * Win32kHelper.GuestRectSize];
            Win32kHelper.WriteGuestRect(Rects, Outer);
            Win32kHelper.WriteGuestRect(Rects.Slice(Win32kHelper.GuestRectSize), Client);
            Emulator._emulator.WriteMemory(Address + UserWindowRectOffset, Rects);
            if (Window.Shape != null && Window.ShapeCorner != (Outer.Left, Outer.Top))
                Win32kHelper.PlaceShapeRegion(Emulator, Window, Outer.Left, Outer.Top);

            if (!OriginMoved || Depth >= MaxWindowAncestorDepth)
                return;

            foreach (ulong ChildHwnd in Window.Children)
            {
                if (WinWindows.TryGetValue(ChildHwnd, out WinWindow Child))
                    PublishWindowRects(Child, Depth + 1);
            }
        }

        internal static void WriteWindowPos(Span<byte> Data, bool Is64, in Win32kHelper.Win32kDeferredWindowPos Position)
        {
            if (Is64)
            {
                WriteU64(Data, 0x00, Position.Hwnd);
                WriteU64(Data, 0x08, Position.InsertAfter);
                WriteU32(Data, 0x10, (uint)Position.X);
                WriteU32(Data, 0x14, (uint)Position.Y);
                WriteU32(Data, 0x18, (uint)Position.Width);
                WriteU32(Data, 0x1C, (uint)Position.Height);
                WriteU32(Data, 0x20, Position.Flags);
            }
            else
            {
                WriteU32(Data, 0x00, (uint)Position.Hwnd);
                WriteU32(Data, 0x04, (uint)Position.InsertAfter);
                WriteU32(Data, 0x08, (uint)Position.X);
                WriteU32(Data, 0x0C, (uint)Position.Y);
                WriteU32(Data, 0x10, (uint)Position.Width);
                WriteU32(Data, 0x14, (uint)Position.Height);
                WriteU32(Data, 0x18, Position.Flags);
            }
        }

        private ulong EnsureUserClassObject(WinWindow Window)
        {
            if (Window.ClientClassAddress != 0 && Emulator.IsRegionMapped(Window.ClientClassAddress, UserClassObjectSize))
                return Window.ClientClassAddress;

            byte[] Name = ToAnsiBytes(Window.ClassName ?? string.Empty);
            uint Size = (uint)UserClassObjectSize + (uint)Name.Length + 1;
            ulong Address = Emulator.MapUniqueAddress(Size, MemoryProtection.ReadWrite);
            if (Address == 0)
                return 0;

            if (!WriteZeroMemory(Address, Size))
                return 0;

            Window.ClientClassAddress = Address;
            Emulator.WriteMemory(Address + UserClassObjectSize, Name);
            Emulator._emulator.WriteMemory(Address + UserClassAnsiNameOffset, Address + UserClassObjectSize, 8);
            Emulator._emulator.WriteMemory(Address + 0x00, Window.ClassAtom, 2);
            PublishUserClass(Window);
            return Window.ClientClassAddress;
        }

        // user32!_GetClassData answers GetClassLongPtr from these offsets of the client class object.
        private const ulong UserClassAtomOffset = 0x02;
        private const ulong UserClassFnidOffset = 0x04;
        private const ulong UserClassFlagsOffset = 0x06;
        private const ushort UserClassFlagAnsi = 0x02;
        private const ulong UserClassStyleOffset = 0x08;
        private const ulong UserClassExtraOffset = 0x0C;
        private const ulong UserClassProcedureOffset = 0x20;
        private const ulong UserClassAnsiNameOffset = 0x30;
        private const ulong UserClassSmallIconOffset = 0x38;
        private const ulong UserClassModuleOffset = 0x40;
        private const ulong UserClassBackgroundOffset = 0x48;
        private const ulong UserClassWindowExtraOffset = 0x50;

        public void PublishUserClass(ushort Atom)
        {
            foreach (WinWindow Window in WinWindows.Values)
            {
                if (Window.ClassAtom == Atom)
                    PublishUserClass(Window);
            }
        }

        private void PublishUserClass(WinWindow Window)
        {
            ulong Address = Window.ClientClassAddress;
            WinWindowClass Class = Window.ClassAtom == 0 ? null : GetWindowClass(Window.ClassAtom);
            if (Address == 0 || Class == null)
                return;

            Emulator._emulator.WriteMemory(Address + UserClassAtomOffset, Class.Atom, 2);
            Emulator._emulator.WriteMemory(Address + UserClassFnidOffset, Win32kHelper.MaskFunctionId(Class.FunctionId), 2);
            Emulator._emulator.WriteMemory(Address + UserClassFlagsOffset, Class.Ansi ? UserClassFlagAnsi : (ushort)0, 2);
            Emulator._emulator.WriteMemory(Address + UserClassStyleOffset, Class.Style, 4);
            Emulator._emulator.WriteMemory(Address + UserClassExtraOffset, (uint)Class.ClassExtraBytes, 4);
            Emulator._emulator.WriteMemory(Address + UserClassProcedureOffset, Class.WndProc, 8);
            Emulator._emulator.WriteMemory(Address + UserClassSmallIconOffset, Class.SmallIconHandle, 8);
            Emulator._emulator.WriteMemory(Address + UserClassModuleOffset, Class.InstanceHandle, 8);
            Emulator._emulator.WriteMemory(Address + UserClassBackgroundOffset, Class.BackgroundBrush, 8);
            Emulator._emulator.WriteMemory(Address + UserClassWindowExtraOffset, (uint)Class.WindowExtraBytes, 4);
        }

        private ulong EnsureUserWindowText(WinWindow Window)
        {
            string Title = Window.Title ?? string.Empty;
            int TextBytes = Encoding.Unicode.GetByteCount(Title);
            uint RequiredBytes = checked((uint)TextBytes + 2);

            if (Window.ClientTextCapacity < RequiredBytes || !Emulator.IsRegionMapped(Window.ClientTextAddress, RequiredBytes))
            {
                uint Capacity = (uint)BinaryEmulator.AlignUp(Math.Max((ulong)RequiredBytes, Window.ClientTextCapacity * 2UL), PageSize);
                ulong Address = Emulator.MapUniqueAddress(Capacity, MemoryProtection.ReadWrite);
                if (Address == 0)
                    return 0;

                if (Window.ClientTextAddress != 0)
                    (Window.OutgrownClientTexts ??= new List<ulong>()).Add(Window.ClientTextAddress);

                Window.ClientTextAddress = Address;
                Window.ClientTextCapacity = Capacity;
            }

            Span<byte> Buffer = Shared.GetSpan(RequiredBytes);
            Buffer.Slice(0, (int)RequiredBytes).Clear();
            Encoding.Unicode.GetBytes(Title, Buffer.Slice(0, TextBytes));

            if (!Emulator._emulator.WriteMemory(Window.ClientTextAddress, Buffer.Slice(0, (int)RequiredBytes)))
                return 0;

            Window.ClientTextBytes = (uint)TextBytes;
            return Window.ClientTextAddress;
        }

        public void SetUserCaptureActive(bool Active)
        {
            uint Value = Active ? 1u : 0u;
            ulong ServerInfo = EnsureUserServerInfo();
            WriteUserCaptureActiveFlag(ServerInfo, Value);

            foreach (ulong Mirror in EnumerateUserSharedInfoMirrors())
                WriteUserCaptureActiveFlag(Mirror, Value);
        }

        private void WriteUserCaptureActiveFlag(ulong BaseAddress, uint Value)
        {
            if (BaseAddress != 0 && Emulator.IsRegionMapped(BaseAddress + 0x1B50, 4))
                Emulator._emulator.WriteMemory(BaseAddress + 0x1B50, Value, 4);
        }

        private IEnumerable<ulong> EnumerateUserSharedInfoMirrors()
        {
            if (UserSharedInfoMirrorAddress != 0 && Emulator.IsRegionMapped(UserSharedInfoMirrorAddress, UserSharedInfoMirrorSize))
            {
                yield return UserSharedInfoMirrorAddress;
                yield break;
            }

            if (UserServerInfoAddress == 0)
                yield break;

            WinModule User32 = WinModules.FirstOrDefault(Module =>
                Module != null &&
                Module.MappedBase != 0 &&
                Module.SizeOfImage != 0 &&
                string.Equals(Module.Name, "user32.dll", StringComparison.OrdinalIgnoreCase));

            if (User32 == null)
                yield break;

            ulong End = User32.MappedBase + User32.SizeOfImage;
            for (ulong Address = User32.MappedBase; Address + 8 <= End; Address += 8)
            {
                if (!Emulator.IsRegionMapped(Address, 8))
                    continue;

                if (Emulator.ReadMemoryULong(Address) != UserServerInfoAddress)
                    continue;

                if (!Emulator.IsRegionMapped(Address + 0x1B54, 4))
                    continue;

                UserSharedInfoMirrorAddress = Address;
                yield return Address;
                yield break;
            }
        }

        private static void WriteU16(Span<byte> Data, int Offset, ushort Value)
        {
            Data[Offset + 0] = (byte)Value;
            Data[Offset + 1] = (byte)(Value >> 8);
        }

        internal static void WriteU32(Span<byte> Data, int Offset, uint Value)
        {
            for (int i = 0; i < 4; i++)
                Data[Offset + i] = (byte)(Value >> (i * 8));
        }

        private static void WriteU64(Span<byte> Data, int Offset, ulong Value)
        {
            for (int i = 0; i < 8; i++)
                Data[Offset + i] = (byte)(Value >> (i * 8));
        }

        private readonly Dictionary<string, ushort> RegisteredMessageAtoms = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<ushort, string> RegisteredMessageNames = new();

        public void UnregisterWindowClass(WinWindowClass WindowClass)
        {
            WinWindowClassesByAtom.Remove(WindowClass.Atom);
            WinWindowClassAtomsByKey.Remove(BuildWindowClassKey(WindowClass.InstanceHandle, WindowClass.Name, WindowClass.Version));
            ReleaseCallProcs(WindowClass.Atom);
        }

        public bool ClassHasWindows(ushort Atom)
        {
            foreach (WinWindow Window in WinWindows.Values)
            {
                if (Window.ClassAtom == Atom)
                    return true;
            }

            return false;
        }

        public ushort RegisterWindowMessageAtom(string Name)
        {
            if (string.IsNullOrEmpty(Name))
                return 0;

            if (RegisteredMessageAtoms.TryGetValue(Name, out ushort Existing))
                return Existing;

            if (NextWindowClassAtom < 0xC000)
                NextWindowClassAtom = 0xC000;

            ushort Atom = NextWindowClassAtom++;
            RegisteredMessageAtoms[Name] = Atom;
            RegisteredMessageNames[Atom] = Name;
            return Atom;
        }

        // NT: a clipboard format or a message in this range is an atom of the user atom table.
        internal static bool IsRegisteredAtom(uint Number) => (ushort)Number >= 0xC000;

        internal WinAtomTable GlobalAtoms => EnsureProcessWindowStation().Atoms;

        // NT: a second value for a property keeps what the first one was set with (RealInternalSetProp).
        internal void SetWindowProperty(WinWindow Window, ushort Atom, ulong Value, bool HoldsAtom)
        {
            if (Window.Properties.TryGetValue(Atom, out WinWindowProperty Existing))
                HoldsAtom = Existing.HoldsAtom;
            Window.Properties[Atom] = new WinWindowProperty(Value, HoldsAtom);
        }

        internal NTSTATUS SetWindowProperty(WinWindow Window, ReadOnlySpan<char> Name, ulong Value)
        {
            NTSTATUS Status = GlobalAtoms.Add(Name, out ushort Atom);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                SetWindowProperty(Window, Atom, Value, HoldsAtom: true);
            return Status;
        }

        internal ulong RemoveWindowProperty(WinWindow Window, ushort Atom, bool ByName)
        {
            if (!Window.Properties.Remove(Atom, out WinWindowProperty Property))
                return 0;

            if (Property.HoldsAtom || ByName)
                GlobalAtoms.Delete(Atom);
            return Property.Value;
        }

        private void ReleaseWindowProperties(WinWindow Window)
        {
            foreach ((ushort Atom, WinWindowProperty Property) in Window.Properties)
            {
                if (Property.HoldsAtom)
                    GlobalAtoms.Delete(Atom);
            }

            Window.Properties.Clear();
        }

        public bool TryGetAtomName(ushort Atom, out string Name)
        {
            if (RegisteredMessageNames.TryGetValue(Atom, out Name))
                return true;

            if (WinWindowClassesByAtom.TryGetValue(Atom, out WinWindowClass WindowClass) && !string.IsNullOrEmpty(WindowClass.Name))
            {
                Name = WindowClass.Name;
                return true;
            }

            // win32k owns these atoms from desktop creation, so they answer before user32 registers the class.
            return ReservedSystemClassNames.TryGetValue(Atom, out Name);
        }

        // NT: GetCharDimensions of the system font, the rounded half of the average width of the Latin letters. False
        // while the host font cannot be measured.
        internal bool TryGetDefaultCharDimensions(uint Dpi, out int Width, out int Height)
        {
            DefaultText Text = EnsureDefaultText(Dpi);
            if (Text.CharWidth == 0 && MeasureText(Text.Font, CharDimensionSample, out int SampleWidth, out int SampleHeight)
                && SampleHeight > 0 && (SampleWidth / 26 + 1) / 2 > 0)
            {
                Text.CharWidth = (SampleWidth / 26 + 1) / 2;
                Text.CharHeight = SampleHeight;
            }

            Width = Text.CharWidth;
            Height = Text.CharHeight;
            return Width > 0;
        }

        // The character dimensions user32 converts dialog units with, so they have to describe the font
        // Brovan draws with. False while the host font cannot be measured, leaving it for a later try.
        public bool PublishDpiServerInfo()
        {
            ulong ServerInfo = EnsureUserServerInfo();
            if (ServerInfo == 0)
                return false;

            // user32 indexes the blocks by the DPI of the calling thread. Only an unaware one gets another font than the display.
            return PublishDpiBlocks(ServerInfo, HostDisplayMetrics.SystemDpi, 0, UserServerInfoDpiBlockCount)
                && PublishDpiBlocks(ServerInfo, HostDisplayMetrics.DefaultDpi, UnawareDpiBlock, 1);
        }

        private bool PublishDpiBlocks(ulong ServerInfo, uint Dpi, int First, int Count)
        {
            if (!TryGetDefaultCharDimensions(Dpi, out int CharWidth, out int SampleHeight))
                return false;

            // An edit control takes its font description from here, and reads a zeroed one as no height.
            if (!GetTextMetrics(EnsureDefaultTextFont(Dpi), out TextMetricsData Metrics))
                Metrics = Win32kHelper.DefaultTextMetrics;

            Span<byte> Buffer = Shared.GetSpan(Win32kHelper.TextMetricWSize).Slice(0, Win32kHelper.TextMetricWSize);
            Win32kHelper.WriteTextMetricsW(Buffer, Metrics);
            for (int Index = First; Index < First + Count; Index++)
            {
                ulong Block = ServerInfo + UserServerInfoDpiBlockOffset + (ulong)(Index * UserServerInfoDpiBlockSize);
                Emulator._emulator.WriteMemory(Block + UserServerInfoDpiCharWidthOffset, (uint)CharWidth, 4);
                Emulator._emulator.WriteMemory(Block + UserServerInfoDpiCharHeightOffset, (uint)SampleHeight, 4);
                Emulator.WriteMemory(Block + UserServerInfoDpiTextMetricsOffset, Buffer);
            }

            return true;
        }

        public void PublishSystemClassAtom(int Icls, ushort Atom)
        {
            if (Icls < 0 || Icls >= UserServerInfoSysClassCount)
                return;

            ulong ServerInfo = EnsureUserServerInfo();
            if (ServerInfo == 0)
                return;

            Emulator._emulator.WriteMemory(ServerInfo + UserServerInfoSysClassAtomOffset + (ulong)(Icls * 2), Atom, 2);
        }

        // The brushes need the GDI handle table, which the guest builds on its own schedule.
        public void PublishSystemColors()
        {
            if (SystemColorsPublished)
                return;

            ulong ServerInfo = EnsureUserServerInfo();
            if (ServerInfo == 0)
                return;

            bool Complete = true;

            for (int i = 0; i < UserSystemColors.Length; i++)
            {
                Emulator._emulator.WriteMemory(ServerInfo + UserServerInfoSystemColorOffset + (ulong)(i * 4), UserSystemColors[i], 4);

                if (SystemColorBrushes[i] == 0)
                    SystemColorBrushes[i] = Win32kHelper.CreateSolidBrush(Emulator, UserSystemColors[i]);

                Complete &= SystemColorBrushes[i] != 0;
                Emulator._emulator.WriteMemory(ServerInfo + UserServerInfoSystemBrushOffset + (ulong)(i * 8), SystemColorBrushes[i], 8);
            }

            SystemColorsPublished = Complete;
        }

        public uint GetSystemColor(int Index)
        {
            return Index >= 0 && Index < UserSystemColors.Length ? UserSystemColors[Index] : 0;
        }

        public ulong GetSystemColorBrush(int Index)
        {
            PublishSystemColors();

            if (Index < 0 || Index >= SystemColorBrushes.Length)
                return 0;

            return SystemColorBrushes[Index];
        }

        public WinWindowClass RegisterWindowClass(WinWindowClass WindowClass)
        {
            if (WindowClass == null || string.IsNullOrEmpty(WindowClass.Name))
                return null;

            string Key = BuildWindowClassKey(WindowClass.InstanceHandle, WindowClass.Name, WindowClass.Version);
            if (WinWindowClassAtomsByKey.TryGetValue(Key, out ushort ExistingAtom))
                return WinWindowClassesByAtom.TryGetValue(ExistingAtom, out WinWindowClass ExistingClass) ? ExistingClass : null;

            // A class named "#nnnnn" keeps nnnnn as its atom, which is how a dialog template names the dialog
            // class by the bare atom 32770. An atom another class already answers for is not free.
            if (!TryReserveSystemClassAtom(WindowClass.FunctionId, WindowClass.Name, out ushort Atom) &&
                !TryTakeIntegerAtomName(WindowClass.Name, out Atom))
            {
                Atom = NextWindowClassAtom++;
                if (NextWindowClassAtom < 0xC000)
                    NextWindowClassAtom = 0xC000;
            }

            WindowClass.Atom = Atom;
            WinWindowClassesByAtom[Atom] = WindowClass;
            WinWindowClassAtomsByKey[Key] = Atom;

            if (Win32kHelper.TryGetSystemClassIndex(WindowClass.FunctionId, out int SystemClassIndex))
                PublishSystemClassAtom(SystemClassIndex, Atom);

            return WindowClass;
        }

        // Lands the registration on the value the ICLS slot has been answering with.
        private bool TryReserveSystemClassAtom(uint FunctionId, string Name, out ushort Atom)
        {
            Atom = 0;

            ushort Fnid = Win32kHelper.MaskFunctionId(FunctionId);
            if (!ReservedSystemClassAtoms.TryGetValue(Fnid, out ushort Reserved) && !NamedSystemClassAtoms.TryGetValue(Name, out Reserved))
                return false;

            if (WinWindowClassesByAtom.ContainsKey(Reserved))
                return false;

            Atom = Reserved;
            return true;
        }

        private bool TryTakeIntegerAtomName(string Name, out ushort Atom)
        {
            return TryParseIntegerAtomName(Name, out Atom) && !WinWindowClassesByAtom.ContainsKey(Atom);
        }

        private static bool TryParseIntegerAtomName(string Name, out ushort Atom)
        {
            Atom = 0;

            if (Name == null || Name.Length < 2 || Name[0] != '#')
                return false;

            if (!uint.TryParse(Name.AsSpan(1), out uint Value) || Value == 0 || Value > 0xBFFF)
                return false;

            Atom = (ushort)Value;
            return true;
        }

        public WinWindowClass GetWindowClass(ulong InstanceHandle, string Name, string Version)
        {
            if (string.IsNullOrEmpty(Name))
                return null;

            string Key = BuildWindowClassKey(InstanceHandle, Name, Version);
            if (WinWindowClassAtomsByKey.TryGetValue(Key, out ushort Atom) && WinWindowClassesByAtom.TryGetValue(Atom, out WinWindowClass WindowClass))
                return WindowClass;

            Key = BuildWindowClassKey(0, Name, Version);
            if (WinWindowClassAtomsByKey.TryGetValue(Key, out Atom) && WinWindowClassesByAtom.TryGetValue(Atom, out WindowClass))
                return WindowClass;

            string Identity = string.IsNullOrEmpty(Version) ? Name : Version;
            foreach (WinWindowClass Candidate in WinWindowClassesByAtom.Values)
            {
                string CandidateIdentity = string.IsNullOrEmpty(Candidate.Version) ? Candidate.Name : Candidate.Version;
                if (string.Equals(CandidateIdentity, Identity, StringComparison.OrdinalIgnoreCase))
                    return Candidate;
            }

            return null;
        }

        public WinWindowClass GetWindowClass(ushort Atom)
        {
            return WinWindowClassesByAtom.TryGetValue(Atom, out WinWindowClass WindowClass) ? WindowClass : null;
        }

        // NT: hModuleWin, the module _GetClassInfoEx looks in for a NULL module.
        public ulong GetUserModuleHandle()
        {
            foreach (WinModule Module in WinModules)
            {
                if (Module != null && string.Equals(Module.Name, "user32.dll", StringComparison.OrdinalIgnoreCase))
                    return Module.MappedBase;
            }

            return 0;
        }

        private static string BuildWindowClassKey(ulong InstanceHandle, string Name, string Version)
        {
            return $"{InstanceHandle:X}:{Name ?? string.Empty}:{Version ?? string.Empty}";
        }

        /// <param name="Busy">Another process holds the session lock. Nothing changed, and the call is made again.</param>
        /// <returns>False also when the new parent is under the window.</returns>
        internal bool TryReparentWindow(WinWindow Window, ulong NewParentHwnd, out bool Busy)
        {
            ulong OldParentHwnd = Window.ParentHwnd;
            bool WasElsewhere = HasForeignRoot(Window);
            bool WasTopLevel;

            // Another process can close the rest of a circle at the same moment. It writes the parent of its own window under the same lock.
            bool Shared = HasForeignAncestor(NewParentHwnd);
            using (SessionLock Lock = Shared ? GuestSession.TryAcquire() : default)
            {
                Busy = Shared && !Lock.Held;
                if (Busy || IsWindowUnder(Window, NewParentHwnd))
                    return false;

                WindowLayoutGeneration++;

                // NT: SetParent hides the window while the old parent is invalidated, then shows it in the new one.
                if (Window.Visible)
                {
                    Win32kHelper.ClearUpdateTree(Emulator, Window);
                    Window.Visible = false;
                    Win32kHelper.InvalidateParentArea(Emulator, Window);
                    Window.Visible = true;
                }

                WasTopLevel = OldParentHwnd == 0 && TopLevelWindows.Remove(Window.Hwnd);
                if (WasTopLevel)
                    RelinkTopLevelWindows();
                else
                    RemoveFromRow(Window);

                Window.ParentHwnd = NewParentHwnd;
                if (NewParentHwnd != 0)
                {
                    // NT: on top of its new siblings.
                    if (OwnChildrenOf(NewParentHwnd) is not { } Row)
                        Row = (ForeignParents[NewParentHwnd] = new ForeignParent()).Children;
                    Row.Insert(0, Window.Hwnd);
                    PlaceChild(Window, WindowPlacing.Top);
                }
            }

            WindowLayoutGeneration++;
            if (Adoptions.Count != 0)
                FindAdoptionSlots();

            if (NewParentHwnd != 0)
                RefreshRow(NewParentHwnd);
            MaterializeUserWindow(Window);
            if (NewParentHwnd == 0)
                LinkTopLevelWindow(Window);

            // Its owner hears of the new parent only from the record.
            if (OldParentHwnd != 0 && GetWindow(OldParentHwnd) == null && SessionWindows != null)
                SessionPump.Ring(SessionWindows.SlotOf(OldParentHwnd));

            // The same parent again changes only the place among the siblings.
            ChangeWindowLayout(Window);
            ForeignFrames.HearRoots();
            if (WasElsewhere != HasForeignRoot(Window))
                ShowFramesAgain(Window);

            if (Win32kHelper.GetTopLevelWindow(Emulator, Window) != Window)
                Win32k.ReferencedNtObject.Hold(Emulator, ref Window.RedirectionSurface, null);

            if (Window.Visible)
            {
                Win32kHelper.InvalidateWholeWindow(Emulator, Window);
                Win32kHelper.InvalidateParentArea(Emulator, Window);
            }

            if (WasTopLevel || NewParentHwnd == 0)
                PresentDesktop();

            return true;
        }

        private void RemoveFromRow(WinWindow Window)
        {
            if (Window.ParentHwnd == 0 || OwnChildrenOf(Window.ParentHwnd) is not { } Row || !Row.Remove(Window.Hwnd))
                return;

            if (Row.Count == 0)
                ForeignParents.Remove(Window.ParentHwnd);
            RefreshRow(Window.ParentHwnd);
        }

        private bool HasForeignAncestor(ulong Hwnd)
        {
            WinWindow Window = GetSessionWindow(Hwnd);
            for (int Depth = 0; Window != null && Depth < MaxWindowNesting; Depth++)
            {
                if (Window.Foreign != null)
                    return true;

                Window = GetSessionWindow(Window.ParentHwnd);
            }

            return false;
        }

        // A window inside of Other lies above it.
        internal bool IsWindowAbove(ulong Hwnd, ulong Other)
        {
            ulong Branch = Hwnd;
            WinWindow Above = GetSessionWindow(Hwnd);
            for (int Depth = 0; Above != null && Depth < MaxWindowNesting; Depth++)
            {
                if (Above.Hwnd == Other)
                    return true;

                // The first parent of both. The branch that comes first in its row is on top.
                Above = GetSessionWindow(Above.ParentHwnd);
                if (Above != null && Above.Hwnd != Other && IsWindowUnder(Above, Other))
                {
                    foreach (ulong Child in SessionChildrenOf(Above))
                    {
                        if (Child == Branch)
                            return !IsWindowUnder(GetSessionWindow(Branch), Other);
                        if (IsWindowUnder(GetSessionWindow(Child), Other))
                            return false;
                    }

                    return false;
                }

                Branch = Above?.Hwnd ?? 0;
            }

            return false;
        }

        // Reparenting onto one of its own descendants would close the window tree into a cycle.
        private bool IsWindowUnder(WinWindow Root, ulong Hwnd)
        {
            WinWindow Candidate = GetSessionWindow(Hwnd);
            for (int Depth = 0; Candidate != null && Depth < MaxWindowNesting; Depth++)
            {
                if (Candidate == Root)
                    return true;

                Candidate = GetSessionWindow(Candidate.ParentHwnd);
            }

            return false;
        }

        private void RefreshRow(ulong ParentHwnd)
        {
            if (GetWindow(ParentHwnd) is { } Parent)
            {
                RefreshWindowFamily(Parent);
                return;
            }

            foreach (ulong Hwnd in OwnChildrenOf(ParentHwnd) ?? new List<ulong>())
                MaterializeUserWindow(GetWindow(Hwnd));
        }

        private void RefreshWindowFamily(WinWindow Parent)
        {
            MaterializeUserWindow(Parent);
            if (AdoptingParents.Contains(Parent.Hwnd))
            {
                foreach (ulong Hwnd in Parent.Children)
                    MaterializeUserWindow(GetWindow(Hwnd));
                return;
            }

            ulong PreviousObject = 0;
            for (int i = 0; i < Parent.Children.Count; i++)
            {
                if (!WinWindows.TryGetValue(Parent.Children[i], out WinWindow Child) || Child.ClientWindowAddress == 0)
                    continue;

                Emulator._emulator.WriteMemory(Child.ClientWindowAddress + (ulong)UserWindowPreviousOffset, PreviousObject, 8);
                Emulator._emulator.WriteMemory(Child.ClientWindowAddress + (ulong)UserWindowChildOffset, FirstChildObject(Child), 8);
                Emulator._emulator.WriteMemory(Child.ClientWindowAddress + (ulong)UserWindowNextOffset, 0UL, 8);

                if (PreviousObject != 0)
                    Emulator._emulator.WriteMemory(PreviousObject + (ulong)UserWindowNextOffset, Child.ClientWindowAddress, 8);

                PreviousObject = Child.ClientWindowAddress;
            }
        }

        private const uint HWND_TOP = 0;
        private const uint HWND_BOTTOM = 1;
        private const uint HWND_TOPMOST = 0xFFFFFFFF;
        private const uint HWND_NOTOPMOST = 0xFFFFFFFE;

        public int GetZOrderIndex(WinWindow Window)
        {
            if (Window.ParentHwnd == 0)
                return TopLevelWindows.IndexOf(Window.Hwnd);

            return OwnChildrenOf(Window.ParentHwnd)?.IndexOf(Window.Hwnd) ?? -1;
        }

        // True when the window changed place.
        public bool UpdateWindowZOrder(ulong Hwnd, ulong InsertAfter)
        {
            if (!WinWindows.TryGetValue(Hwnd, out WinWindow Window) || InsertAfter == Hwnd)
                return false;

            // HWND_TOPMOST and HWND_NOTOPMOST from an x86 guest arrive zero extended.
            uint Special = (uint)InsertAfter;

            if (Window.ParentHwnd == 0)
            {
                WindowLayoutGeneration++;
                return UpdateTopLevelWindowZOrder(Window, InsertAfter);
            }

            if (Special >= HWND_NOTOPMOST)
                InsertAfter = HWND_TOP;

            List<ulong> Siblings = OwnChildrenOf(Window.ParentHwnd);
            int Previous = Siblings?.IndexOf(Hwnd) ?? -1;
            if (Previous < 0)
                return false;

            Siblings.RemoveAt(Previous);

            int Index;
            long? Ceiling = null;
            WindowPlacing Placing = WindowPlacing.Below;
            if (InsertAfter == HWND_BOTTOM)
            {
                Index = Siblings.Count;
                Placing = WindowPlacing.Bottom;
            }
            else if (InsertAfter == HWND_TOP)
            {
                Index = 0;
                Placing = WindowPlacing.Top;
            }
            else
            {
                int Anchor = Siblings.IndexOf(InsertAfter);
                Index = Anchor < 0 ? Previous : Anchor + 1;
                if (Anchor < 0 && FindForeignSibling(Window, InsertAfter) is { } Other)
                {
                    Ceiling = Other.Rank;
                    Index = Siblings.TakeWhile(Each => WinWindows[Each].Rank > Other.Rank).Count();
                }
            }

            Siblings.Insert(Index, Hwnd);
            if (Index != Previous || Placing != WindowPlacing.Below || Ceiling != null)
                PlaceChild(Window, Placing, Ceiling);
            if (Index == Previous && Ceiling == null)
                return false;

            ChangeWindowLayout(Window);
            RefreshRow(Window.ParentHwnd);
            return true;
        }

        private WinWindow FindForeignSibling(WinWindow Window, ulong Hwnd)
            => GetSessionWindow(Hwnd) is { Foreign: not null } Other && Other.ParentHwnd == Window.ParentHwnd ? Other : null;

        private bool UpdateTopLevelWindowZOrder(WinWindow Window, ulong InsertAfter)
        {
            uint Special = (uint)InsertAfter;
            int Previous = TopLevelWindows.IndexOf(Window.Hwnd);
            if (Previous < 0)
                return false;

            uint ExStyle = Window.ExStyle;
            WindowPlacing Placing = WindowPlacing.Top;
            long? Ceiling = null;
            Moved.Clear();
            Moved.Add(Window);

            if (Special == HWND_TOPMOST)
            {
                Window.ExStyle |= Win32kHelper.WindowExStyleTopmost;
                MoveToTopOfBand(Window);
            }
            else if (Special == HWND_NOTOPMOST)
            {
                if (IsTopmost(Window))
                {
                    Window.ExStyle &= ~Win32kHelper.WindowExStyleTopmost;
                    MoveToTopOfBand(Window);
                }
                else
                {
                    Moved.Clear();
                    Placing = WindowPlacing.Above;
                }
            }
            else if (InsertAfter == HWND_TOP)
            {
                Placing = RaiseInBand(Window, false, out Ceiling);
            }
            else if (InsertAfter == HWND_BOTTOM)
            {
                Placing = WindowPlacing.Bottom;
                Window.ExStyle &= ~Win32kHelper.WindowExStyleTopmost;
                TopLevelWindows.RemoveAt(Previous);
                TopLevelWindows.Insert(0, Window.Hwnd);
            }
            else
            {
                TopLevelWindows.RemoveAt(Previous);
                int Anchor = TopLevelWindows.IndexOf(InsertAfter);
                int Index = Anchor < 0 ? Previous : Anchor;
                int BandStart = LowestTopmostIndex();
                Placing = Anchor < 0 ? WindowPlacing.Above : WindowPlacing.Below;
                if (Anchor < 0 && FindForeignSibling(Window, InsertAfter) is { } Other)
                    Index = FindIndexBehind(Window, Other, BandStart, out Placing, out Ceiling);
                else if (Anchor < 0)
                    Moved.Clear();
                Index = IsTopmost(Window) ? Math.Max(Index, BandStart) : Math.Min(Index, BandStart);
                TopLevelWindows.Insert(Index, Window.Hwnd);
            }

            LiftOwnedWindows(Window, 0);
            PlaceMoved(Placing, Ceiling);
            RelinkTopLevelWindows();

            if (Window.ExStyle != ExStyle)
                MaterializeUserWindow(Window);

            return TopLevelWindows.IndexOf(Window.Hwnd) != Previous;
        }

        // A window goes to the near end of its own row when the other one stands in the other row.
        private int FindIndexBehind(WinWindow Window, WinWindow Other, int BandStart, out WindowPlacing Placing, out long? Ceiling)
        {
            Ceiling = null;
            Placing = IsTopmost(Window) ? WindowPlacing.Bottom : WindowPlacing.Top;
            if (IsTopmost(Other) != IsTopmost(Window))
                return BandStart;

            Placing = WindowPlacing.Below;
            Ceiling = Other.Rank;
            int Index = IsTopmost(Window) ? BandStart : 0;
            int End = IsTopmost(Window) ? TopLevelWindows.Count : BandStart;
            while (Index < End && WinWindows[TopLevelWindows[Index]].Rank < Other.Rank)
                Index++;

            return Index;
        }

        private static bool IsTopmost(WinWindow Window) => (Window.ExStyle & Win32kHelper.WindowExStyleTopmost) != 0;

        private int LowestTopmostIndex()
        {
            for (int i = 0; i < TopLevelWindows.Count; i++)
            {
                if (WinWindows.TryGetValue(TopLevelWindows[i], out WinWindow Window) && IsTopmost(Window))
                    return i;
            }

            return TopLevelWindows.Count;
        }

        private void MoveToTopOfBand(WinWindow Window)
        {
            if (!TopLevelWindows.Remove(Window.Hwnd))
                return;

            TopLevelWindows.Insert(IsTopmost(Window) ? TopLevelWindows.Count : LowestTopmostIndex(), Window.Hwnd);
        }

        // NT: CalcForegroundInsertAfter. A thread without the right to the foreground does not come over the program that has it. Its window goes above the
        // highest visible one it has, or behind those of the foreground thread.
        private WindowPlacing RaiseInBand(WinWindow Window, bool TakesForeground, out long? Ceiling)
        {
            Ceiling = null;
            ulong Foreground = TakesForeground || SessionWindows == null || IsTopmost(Window) ? 0 : SessionWindows.Foreground;
            if (Foreground == 0 || Win32kHelper.MayTakeForeground(Emulator))
            {
                MoveToTopOfBand(Window);
                return WindowPlacing.Top;
            }

            WinWindow Highest = null;
            for (int i = LowestTopmostIndex() - 1; i >= 0 && Highest == null; i--)
            {
                if (WinWindows.TryGetValue(TopLevelWindows[i], out WinWindow Other) && Other.Visible && !Other.Destroyed && (Other != Window || Window.Linked))
                    Highest = Other;
            }

            if (Highest != null && IsOwnedBy(Highest, Window))
            {
                Moved.Clear();
                return WindowPlacing.Above;
            }

            TopLevelWindows.Remove(Window.Hwnd);
            if (Highest != null)
            {
                TopLevelWindows.Insert(TopLevelWindows.IndexOf(Highest.Hwnd) + 1, Window.Hwnd);
                return WindowPlacing.Above;
            }

            int Index = LowestTopmostIndex();
            Ceiling = SessionWindows.RankBehindForeground(Foreground);
            while (Ceiling != null && Index > 0 && WinWindows.TryGetValue(TopLevelWindows[Index - 1], out WinWindow Hidden) && Hidden.Rank > Ceiling)
                Index--;

            TopLevelWindows.Insert(Index, Window.Hwnd);
            return Ceiling == null ? WindowPlacing.Top : WindowPlacing.Below;
        }

        private bool IsOwnedBy(WinWindow Window, WinWindow Owner)
        {
            for (int Depth = 0; Window != null && Depth < MaxWindowAncestorDepth; Depth++)
            {
                if (Window == Owner)
                    return true;

                Window = GetWindow(Window.OwnerHwnd);
            }

            return false;
        }

        private readonly HashSet<WinWindow> Moved = new();
        private readonly List<WinWindow> PlacedRow = new();

        private void PlaceMoved(WindowPlacing Placing, long? Ceiling = null)
        {
            if (SessionWindows == null || Moved.Count == 0)
                return;

            PlaceMoved(false, Placing, Ceiling);
            PlaceMoved(true, Ceiling == null ? Placing : WindowPlacing.Top, null);
        }

        private void PlaceMoved(bool Topmost, WindowPlacing Placing, long? Ceiling)
        {
            PlacedRow.Clear();
            for (int i = TopLevelWindows.Count - 1; i >= 0; i--)
            {
                if (WinWindows.TryGetValue(TopLevelWindows[i], out WinWindow Window) && IsTopmost(Window) == Topmost)
                    PlacedRow.Add(Window);
            }

            // The lowest first, because each group that goes to the top comes above the one before.
            for (int End = PlacedRow.Count; End > 0; End--)
            {
                int First = End;
                while (First > 0 && Moved.Contains(PlacedRow[First - 1]))
                    First--;

                if (First == End)
                    continue;

                PlaceRow(First, End - First, Placing, Ceiling);
                End = First + 1;
            }
        }

        private void PlaceChild(WinWindow Window, WindowPlacing Placing, long? Ceiling = null)
        {
            if (SessionWindows == null)
                return;

            PlacedRow.Clear();
            foreach (ulong Hwnd in OwnChildrenOf(Window.ParentHwnd))
            {
                if (WinWindows.TryGetValue(Hwnd, out WinWindow Child))
                    PlacedRow.Add(Child);
            }

            int At = PlacedRow.IndexOf(Window);
            if (At >= 0)
                PlaceRow(At, 1, Placing, Ceiling);
        }

        private void PlaceRow(int First, int Count, WindowPlacing Placing, long? Ceiling)
        {
            foreach (WinWindow Window in CollectionsMarshal.AsSpan(PlacedRow)[SessionWindows.PlaceAt(PlacedRow, First, Count, Placing, Ceiling)])
                PublishSessionWindow(Window);
        }

        private void LiftOwnedWindows(WinWindow Owner, int Depth)
        {
            if (Depth >= MaxWindowAncestorDepth || !TopLevelWindows.Contains(Owner.Hwnd))
                return;

            List<WinWindow> Owned = null;
            for (int i = 0; i < TopLevelWindows.Count; i++)
            {
                if (WinWindows.TryGetValue(TopLevelWindows[i], out WinWindow Candidate) && Candidate != Owner
                    && Candidate.OwnerHwnd == Owner.Hwnd && IsTopmost(Candidate) == IsTopmost(Owner))
                {
                    (Owned ??= new List<WinWindow>()).Add(Candidate);
                }
            }

            if (Owned == null)
                return;

            foreach (WinWindow Window in Owned)
                TopLevelWindows.Remove(Window.Hwnd);

            int Above = TopLevelWindows.IndexOf(Owner.Hwnd) + 1;
            foreach (WinWindow Window in Owned)
                TopLevelWindows.Insert(Above++, Window.Hwnd);

            foreach (WinWindow Window in Owned)
            {
                Moved.Add(Window);
                LiftOwnedWindows(Window, Depth + 1);
            }
        }

        public void LinkTopLevelWindow(WinWindow Window)
        {
            if (!TopLevelWindows.Contains(Window.Hwnd))
            {
                TopLevelWindows.Add(Window.Hwnd);
                Moved.Clear();
                Moved.Add(Window);
                WindowPlacing Placing = RaiseInBand(Window, false, out long? Ceiling);
                PlaceMoved(Placing, Ceiling);
                RelinkTopLevelWindows();
            }
        }

        public void RaiseActivatedWindow(WinWindow Window, bool TakesForeground)
        {
            WinWindow Root = Window;
            for (int Depth = 0; Root.OwnerHwnd != 0 && Depth < MaxWindowAncestorDepth; Depth++)
            {
                if (!WinWindows.TryGetValue(Root.OwnerHwnd, out WinWindow Owner) || Owner.Destroyed || !TopLevelWindows.Contains(Owner.Hwnd))
                    break;

                Root = Owner;
            }

            RaiseGroup(Root, TakesForeground);
            if (Root != Window)
                RaiseGroup(Window, TakesForeground);

            RelinkTopLevelWindows();
        }

        private void RaiseGroup(WinWindow Window, bool TakesForeground)
        {
            // A window that is not linked yet has no place.
            if (!TopLevelWindows.Contains(Window.Hwnd))
                return;

            Moved.Clear();
            Moved.Add(Window);
            WindowPlacing Placing = RaiseInBand(Window, TakesForeground, out long? Ceiling);
            LiftOwnedWindows(Window, 0);
            PlaceMoved(Placing, Ceiling);
        }

        // GetWindow walks these links in the client window objects without a syscall.
        private void RelinkTopLevelWindows()
        {
            ulong Above = 0;
            for (int i = TopLevelWindows.Count - 1; i >= 0; i--)
            {
                if (!WinWindows.TryGetValue(TopLevelWindows[i], out WinWindow Window) || Window.ClientWindowAddress == 0)
                    continue;

                Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowPreviousOffset, Above, 8);
                Emulator._emulator.WriteMemory(Window.ClientWindowAddress + (ulong)UserWindowNextOffset, 0UL, 8);

                if (Above != 0)
                    Emulator._emulator.WriteMemory(Above + (ulong)UserWindowNextOffset, Window.ClientWindowAddress, 8);
                else if (UserDesktopWindowAddress != 0)
                    Emulator._emulator.WriteMemory(UserDesktopWindowAddress + (ulong)UserWindowChildOffset, Window.ClientWindowAddress, 8);

                Above = Window.ClientWindowAddress;
            }

            if (Above == 0 && UserDesktopWindowAddress != 0)
                Emulator._emulator.WriteMemory(UserDesktopWindowAddress + (ulong)UserWindowChildOffset, 0UL, 8);
        }

        private ulong OwnForegroundWindow;

        public ulong ForegroundWindow
        {
            get => OwnForegroundWindow;
            set
            {
                ulong Old = OwnForegroundWindow;
                OwnForegroundWindow = value;
                SessionWindows?.SetForeground(Old, value, HostFocusTick != 0 ? HostFocusTick : Environment.TickCount64);
            }
        }

        // When the host gave the focus that is being applied, or 0.
        internal long HostFocusTick;

        public ulong GetForegroundWindow()
        {
            ulong Hwnd = ForegroundWindow;
            return Hwnd != 0 && WinWindows.TryGetValue(Hwnd, out WinWindow Window) && !Window.Destroyed ? Hwnd : 0;
        }

        internal bool OtherGuestHasForeground => SessionWindows != null && SessionWindows.Foreground != 0;

        internal bool TaskbarHasForeground => GetForegroundWindow() == 0 && TaskbarWindow != null;

        // NT answers with the window of whichever program has the foreground. The taskbar stands for every program of the host.
        internal ulong GetDesktopForegroundWindow()
        {
            ulong Hwnd = SessionWindows?.Foreground ?? 0;
            if (Hwnd == 0)
                Hwnd = GetForegroundWindow();
            return Hwnd != 0 ? Hwnd : TaskbarStandIn;
        }

        private ulong TaskbarStandIn => (TaskbarWindow ?? FindTaskbarWindow())?.Hwnd ?? 0;

        public WinWindow GetForegroundOrTopVisibleWindow() => GetWindow(GetForegroundWindow()) ?? GetWindow(GetTopVisibleWindow());

        public ulong GetTopVisibleWindow()
        {
            for (int i = TopLevelWindows.Count - 1; i >= 0; i--)
            {
                ulong Hwnd = TopLevelWindows[i];

                if (!WinWindows.TryGetValue(Hwnd, out WinWindow Window))
                    continue;

                if (Window.Destroyed)
                    continue;

                if (!Window.Visible)
                    continue;

                return Hwnd;
            }

            return 0;
        }

        public void HideDesktopWindow()
        {
            if (DesktopDisplay is not GuiThreadManager guiManager)
                return;

            if (DesktopWindow == null)
            {
                if (UsesTopLevelHost)
                    guiManager.HideTopLevels();

                return;
            }

            guiManager.EnqueuePresent(DesktopWindowTitle, 0, 0, false, WindowState.Normal);
        }

        /// <summary>
        /// Moves the host pointer to a point in the client area of the guest window, for guests that re-centre
        /// the cursor themselves.
        /// </summary>
        public void WarpHostCursor(ulong Hwnd, int ClientX, int ClientY)
        {
            if (DesktopDisplay is GuiThreadManager GuiManager)
            {
                Win32kHelper.GetContentInsets(Emulator, GetWindow(Hwnd), out int Left, out int Top, out _, out _);
                GuiManager.EnqueueWarpCursor(Hwnd, ClientX + Left, ClientY + Top);
            }
        }

        public void RequestHostActivation(ulong Hwnd, bool Insists)
        {
            if (UsesTopLevelHost)
                ((GuiThreadManager)DesktopDisplay).RequestActivation(Hwnd, Insists);
        }

        public void EnqueueLayeredUpdate(ulong Hwnd, LayeredUpdate Update)
        {
            if (DesktopDisplay is GuiThreadManager GuiManager)
                GuiManager.EnqueueLayered(Hwnd, Update);
        }

        public void SetHostCursorClip(ulong Hwnd, bool Enabled, int ClientLeft, int ClientTop, int ClientRight, int ClientBottom)
        {
            if (DesktopDisplay is GuiThreadManager GuiManager)
            {
                Win32kHelper.GetContentInsets(Emulator, GetWindow(Hwnd), out int Left, out int Top, out _, out _);
                GuiManager.EnqueueSetCursorClip(Hwnd, Enabled, ClientLeft + Left, ClientTop + Top, ClientRight + Left, ClientBottom + Top);
            }
        }

        public void SetHostCursor(HostCursor Cursor) => DesktopDisplay?.SetCursor(Cursor);

        private int UserForegroundWindowOffset = -1;

        private bool TryGetForegroundWindowOffset(out int Offset)
        {
            Offset = UserForegroundWindowOffset;
            if (Offset >= 0)
                return true;

            WinModule Win32u = WinModules.FirstOrDefault(m => m != null && m.Name != null && m.Name.Equals("win32u.dll", StringComparison.OrdinalIgnoreCase));
            if (Win32u == null)
                return false;

            // The x86 export carries its stdcall name. Both load the value with mov eax or rax, [register+disp32].
            Span<byte> Stub = stackalloc byte[32];
            ulong Address = GetExportAddress(Win32u, PointerSize == 8 ? "ABI_Get_ForegroundWindow" : "_ABI_Get_ForegroundWindow@4");
            if (Address == 0 || !Emulator.ReadMemory(Address, Stub))
                return false;

            for (int At = 0; At + 6 <= Stub.Length; At++)
            {
                if (Stub[At] != 0x8B || (Stub[At + 1] & 0xF8) != 0x80 || Stub[At + 1] == 0x84)
                    continue;

                Offset = BinaryPrimitives.ReadInt32LittleEndian(Stub.Slice(At + 2));
                if (Offset < 0 || (ulong)Offset + 8 > UserServerInfoSize)
                    return false;

                UserForegroundWindowOffset = Offset;
                return true;
            }

            return false;
        }

        private ulong PublishedForeground = ulong.MaxValue;

        internal void HearForegroundWindow()
        {
            if (SessionWindows != null)
                Win32kHelper.HearSessionForeground(Emulator, SessionWindows.Foreground != 0);
        }

        public void PublishForegroundWindow()
        {
            ulong ServerInfo = EnsureUserServerInfo();
            if (ServerInfo == 0 || !TryGetForegroundWindowOffset(out int Offset))
                return;

            ulong Foreground = GetForegroundWindow();
            if (Foreground == PublishedForeground)
                return;

            // user32 gives no window whose entry has another desktop, and that is each one of another process.
            PublishedForeground = Foreground;
            Emulator._emulator.WriteMemory(ServerInfo + (ulong)Offset, Foreground != 0 ? Foreground : TaskbarStandIn, 8);
        }

        // Host geometry and host input belong to this window, not always the foreground one.
        public ulong PresentedWindow { get; private set; }

        // A top-level host draws GDI straight into its windows.
        public void PresentInvalidation()
        {
            if (!UsesTopLevelHost)
                PresentDesktop();
        }

        public void PresentDesktop()
        {
            try
            {
                if (UsesTopLevelHost)
                {
                    PublishForegroundWindow();
                    PublishSystemColors();
                    PresentTopLevels((GuiThreadManager)DesktopDisplay);
                    return;
                }

                EnsureDesktopWindow();
                PublishForegroundWindow();
                PublishSystemColors();
                if (DesktopDisplay is not GuiThreadManager guiManager)
                    return;

                WinWindow Window = GetWindow(GetForegroundWindow());
                if (Window == null || IsToolWindow(Window) || !IsShownOnHost(Window) || Window.Destroyed)
                    Window = GetTopLevelWindow();

                string title;
                int width;
                int height;
                bool visible;
                WindowState state;

                if (Window != null)
                {
                    // The host frame carries its own decoration, so it is given the client size and the frame the guest draws.
                    Win32kHelper.GetClientSize(Emulator, Window, out int ClientWidth, out int ClientHeight);
                    Win32kHelper.GetContentInsets(Emulator, Window, out int GuestLeft, out int GuestTop, out int GuestRight, out int GuestBottom);

                    title = string.IsNullOrWhiteSpace(Window.Title) ? DesktopWindowTitle : Window.Title;
                    width = Math.Max(ClientWidth + GuestLeft + GuestRight, 1);
                    height = Math.Max(ClientHeight + GuestTop + GuestBottom, 1);
                    visible = IsShownOnHost(Window) && !Window.Destroyed;
                    state = Window.Minimized ? WindowState.Minimized : Window.Maximized ? WindowState.Maximized : WindowState.Normal;
                }
                else
                {
                    title = DesktopWindowTitle;
                    width = 0;
                    height = 0;
                    visible = false;
                    state = WindowState.Normal;
                }

                PresentedWindow = visible ? (Window?.Hwnd ?? 0) : 0;
                guiManager.EnqueuePresent(title, width, height, visible, state);
            }
            catch
            {
            }
        }

        private bool? TopLevelHost;
        private bool LayeredHost;

        // Fixed once the display exists.
        public bool UsesTopLevelHost
        {
            get
            {
                if (TopLevelHost == null)
                {
                    EnsureDesktopDisplay();
                    if (DesktopDisplay == null)
                        return false;

                    TopLevelHost = DesktopDisplay is GuiThreadManager GuiManager && GuiManager.SupportsTopLevels;
                    LayeredHost = TopLevelHost.Value && ((GuiThreadManager)DesktopDisplay).SupportsLayered;
                }

                return TopLevelHost.Value;
            }
        }

        public bool HostSupportsLayered => UsesTopLevelHost && LayeredHost;

        private HashSet<ulong> PresentedTopLevels = new();
        private HashSet<ulong> PresentingTopLevels = new();
        private readonly List<ulong> StackingScratch = new();
        private ulong[] PresentedStacking = Array.Empty<ulong>();

        private const uint FrameStateStyles = Win32kHelper.WindowStyleVisible | Win32kHelper.WindowStyleMinimize
            | Win32kHelper.WindowStyleMaximize | Win32kHelper.WindowStyleDisabled;

        private static bool IsShownOnHost(WinWindow Window) => Window.Visible || Window.RedrawDisabled;

        private void PresentTopLevels(GuiThreadManager GuiManager)
        {
            StackingScratch.Clear();
            PresentingTopLevels.Clear();

            for (int i = TopLevelWindows.Count - 1; i >= 0; i--)
            {
                ulong Hwnd = TopLevelWindows[i];
                if (Hwnd == Win32kMessageOnlyParent.HwndMessage || !WinWindows.TryGetValue(Hwnd, out WinWindow Window) || Window.Destroyed)
                    continue;

                BuildTopLevelFrame(Window, out TopLevelFrame Frame);
                GuiManager.EnqueueTopLevel(Frame);
                PresentingTopLevels.Add(Hwnd);

                if (Frame.Visible)
                    StackingScratch.Add(Hwnd);
            }

            foreach (ulong Gone in PresentedTopLevels)
            {
                if (!PresentingTopLevels.Contains(Gone))
                    GuiManager.EnqueueTopLevelDestroyed(Gone);
            }

            (PresentedTopLevels, PresentingTopLevels) = (PresentingTopLevels, PresentedTopLevels);

            if (!PresentedStacking.AsSpan().SequenceEqual(CollectionsMarshal.AsSpan(StackingScratch)))
            {
                PresentedStacking = StackingScratch.ToArray();
                GuiManager.EnqueueStacking(PresentedStacking);
            }
        }

        private void BuildTopLevelFrame(WinWindow Window, out TopLevelFrame Frame)
        {
            Win32kHelper.GetClientRect(Emulator, Window, out int ClientLeft, out int ClientTop, out int ClientWidth, out int ClientHeight);
            Win32kHelper.GetContentInsets(Emulator, Window, out int GuestLeft, out int GuestTop, out int GuestRight, out int GuestBottom);
            (int ShapeX, int ShapeY) = Window.Shape == null ? default : GetTopLevelCorner(Window);

            Frame = new TopLevelFrame
            {
                Shape = Window.Shape,
                ShapeX = ShapeX,
                ShapeY = ShapeY,
                Window = Window.Hwnd,
                Owner = Window.OwnerHwnd,
                Title = Window.Title ?? string.Empty,
                ClientX = ClientLeft,
                ClientY = ClientTop,
                ClientWidth = ClientWidth,
                ClientHeight = ClientHeight,
                GuestInsetLeft = GuestLeft,
                GuestInsetTop = GuestTop,
                GuestInsetRight = GuestRight,
                GuestInsetBottom = GuestBottom,
                Style = Win32kHelper.GetHostStyle(Emulator, Window) & ~FrameStateStyles,
                GuestStyle = Window.Style & ~FrameStateStyles,
                ExStyle = Window.Popup != null
                    ? (Window.ExStyle & ~(Win32kHelper.WindowExStyleDlgModalFrame | Win32kHelper.WindowExStyleWindowEdge)) | Win32kHelper.WindowExStyleNoActivate
                    : Window.ExStyle & ~Win32kHelper.WindowExStyleClientEdge,

                // A host frame would still show around a window with no area.
                Visible = IsShownOnHost(Window) && Window.Width != 0 && Window.Height != 0,
                Enabled = (Window.Style & Win32kHelper.WindowStyleDisabled) == 0,
                State = Window.Minimized ? WindowState.Minimized : Window.Maximized ? WindowState.Maximized : WindowState.Normal,
                PlaceRevision = Window.PlaceRevision,
                StateRevision = Window.StateRevision,
                MoveRevision = Window.MoveRevision,
                SizeRevision = Window.SizeRevision,
                DpiAwareness = Win32kDpi.GetHostAwareness(Window.DpiContext),
                LayeredByAttributes = Window.LayeredByAttributes,
                LayeredFlags = Window.LayeredFlags,
                LayeredColorKey = Window.LayeredColorKey,
                LayeredAlpha = Window.LayeredAlpha,
                ChildSurfaces = GetChildSurfacePlaces(Window),
            };
        }

        private ChildSurfacePlace[] GetChildSurfacePlaces(WinWindow Root)
        {
            ReadOnlySpan<(ulong Root, ulong Window)> Presenters = GuiManager.ChildPresenters;
            if (Presenters.IsEmpty)
                return null;

            List<ChildSurfacePlace> Places = null;
            foreach ((ulong PresenterRoot, ulong Hwnd) in Presenters)
            {
                if (PresenterRoot != Root.Hwnd || GetWindow(Hwnd) is not { Destroyed: false } Child || GetRootWindow(Child) != Root)
                    continue;

                GetSurfaceOrigin(Hwnd, out int X, out int Y, out _);
                Win32kHelper.GetClientRect(Emulator, Child, out _, out _, out int Width, out int Height);
                (Places ??= new List<ChildSurfacePlace>(Presenters.Length)).Add(new ChildSurfacePlace
                {
                    Window = Hwnd,
                    X = X,
                    Y = Y,
                    Width = Width,
                    Height = Height,
                    Depth = GetWindowDepth(Child),
                    Visible = IsRedrawHeldBack(Child) ? null : GetWindowClip(Hwnd),
                });
            }

            return Places?.ToArray();
        }

        private int GetWindowDepth(WinWindow Window)
        {
            int Depth = 0;
            for (; Window != null && Window.ParentHwnd != 0 && Depth < MaxWindowAncestorDepth; Depth++)
                Window = GetWindow(Window.ParentHwnd);

            return Depth;
        }

        private bool IsRedrawHeldBack(WinWindow Window)
        {
            for (int Depth = 0; Window != null && Depth < MaxWindowAncestorDepth; Depth++)
            {
                if (Window.RedrawDisabled)
                    return true;

                Window = Window.ParentHwnd == 0 ? null : GetWindow(Window.ParentHwnd);
            }

            return false;
        }

        private void PresentChildSurfaces()
        {
            if (DesktopDisplay is not GuiThreadManager Manager)
                return;

            ulong Sent = 0;
            foreach ((ulong Root, _) in Manager.ChildPresenters)
            {
                // The host window of a root that left the list is gone, and a frame would make another.
                if (Root == Sent || !PresentedTopLevels.Contains(Root) || GetWindow(Root) is not { Destroyed: false, ParentHwnd: 0 } Window)
                    continue;

                Sent = Root;
                BuildTopLevelFrame(Window, out TopLevelFrame Frame);
                Manager.EnqueueTopLevel(Frame);
            }
        }

        private IntPtr EnsureTopLevelHostHandle(GuiThreadManager GuiManager, ulong GuestHwnd, out object Hold)
        {
            Hold = null;
            WinWindow Presenter = GetWindow(GuestHwnd);
            if (HasForeignRoot(Presenter))
                return IntPtr.Zero;

            WinWindow Root = GetRootWindow(Presenter);
            if (Root == null)
                Presenter = Root = GetForegroundOrTopVisibleWindow();

            if (Root == null)
                return IntPtr.Zero;

            // The host shows no child window over the pixels of an update.
            if ((Root.ExStyle & Win32kHelper.WindowExStyleLayered) != 0 || !GuiManager.SupportsChildSurfaces)
                Presenter = Root;

            if (Presenter != Root && !GuiManager.TryReserveChildSurface(Root.Hwnd, Presenter.Hwnd))
                return IntPtr.Zero;

            BuildTopLevelFrame(Root, out TopLevelFrame Frame);
            GuiManager.EnqueueTopLevel(Frame);
            return GuiManager.EnsurePresentationHandle(Root.Hwnd, Presenter.Hwnd, out Hold);
        }

        public WinWindow GetRootWindow(WinWindow Window)
        {
            for (int Depth = 0; Window != null && Window.ParentHwnd != 0 && Depth < MaxWindowAncestorDepth; Depth++)
                Window = GetWindow(Window.ParentHwnd);

            return Window == null || Window.Hwnd == Win32kMessageOnlyParent.HwndMessage ? null : Window;
        }

        private void EnsureDesktopDisplay()
        {
            if (DesktopDisplay != null)
                return;

            try
            {
                DesktopDisplay = WindowManagerFactory.Create(Emulator.Frames);
                HostEventQueue.Reset();
            }
            catch
            {
            }
        }

        private void EnsureDesktopWindow()
        {
            if (DesktopWindow != null)
                return;

            EnsureDesktopDisplay();
            if (DesktopDisplay == null)
                return;

            HostEventQueue.Reset();
            DesktopWindow = DesktopDisplay.CreateWindow(new WindowOptions
            {
                Title = DesktopWindowTitle,
                AppId = "Brovan",
                Width = 1280,
                Height = 720,
                Visible = true,
                Resizable = true,
                Decorated = true,
                Center = true,
                State = WindowState.Normal,
                DpiAwareness = Win32kDpi.GetHostAwareness(Win32kDpi.GetProcessContext(Emulator)),
            });
        }

        /// <summary>
        /// Returns the native handle (an HWND on Windows) of the host window a Vulkan surface for the guest window
        /// presents to, or IntPtr.Zero if no host window backend is available. A zero guest window means the
        /// foreground one.
        /// </summary>
        public IntPtr EnsureHostWindowHandle(ulong GuestHwnd, out object Hold)
        {
            Hold = null;
            if (UsesTopLevelHost)
                return EnsureTopLevelHostHandle((GuiThreadManager)DesktopDisplay, GuestHwnd, out Hold);

            EnsureDesktopWindow();
            return DesktopWindow?.NativeHandle ?? IntPtr.Zero;
        }

        public void BeginHostPresentation(object Hold)
        {
            if (Hold != null && DesktopDisplay is GuiThreadManager GuiManager)
                GuiManager.BeginPresentation(Hold);
        }

        public void ReleaseHostWindowHold(object Hold)
        {
            if (Hold != null && DesktopDisplay is GuiThreadManager GuiManager)
                GuiManager.ReleaseTopLevelHold(Hold);
        }

        public IntPtr HostXcbConnection()
        {
            if (!GeneralHelper.IsLinux)
                return IntPtr.Zero;

            EnsureDesktopDisplay();
            return DesktopDisplay == null ? IntPtr.Zero : BrovVulkLinuxWsi.XGetXCBConnection(DesktopDisplay.NativeHandle);
        }

        private WinWindow GetTopLevelWindow()
        {
            WinWindow Hidden = null;

            for (int i = TopLevelWindows.Count - 1; i >= 0; i--)
            {
                ulong Hwnd = TopLevelWindows[i];
                if (!WinWindows.TryGetValue(Hwnd, out WinWindow Window) || Window == null || Window.Destroyed || IsToolWindow(Window))
                    continue;

                if (Window.Visible)
                    return Window;

                Hidden ??= Window;
            }

            return Hidden;
        }

        private static bool IsToolWindow(WinWindow Window)
        {
            return (Window.ExStyle & Win32kHelper.WindowExStyleToolWindow) != 0;
        }

        public WinWindow GetWindow(ulong Hwnd)
        {
            if (Hwnd == 0)
                return null;

            if (WinWindows.TryGetValue(Hwnd, out WinWindow Window))
                return Window;

            return null;
        }

        // A window of win32k's own. No procedure of the program runs for it.
        internal WinWindow CreateSystemWindow(string ClassName, uint Style)
        {
            ulong Hwnd = ReserveUserHandle(UserHandleTypeWindow);
            if (Hwnd == 0)
                return null;

            WinWindow Window = new WinWindow
            {
                Hwnd = Hwnd,
                ClassAtom = NamedSystemClassAtoms.GetValueOrDefault(ClassName),
                ClassName = ClassName,
                Title = string.Empty,
                Style = Style,
                OwnerThreadId = Emulator.CurrentThread?.ThreadId ?? 0,
                DpiContext = Win32kDpi.GetCreationContext(Emulator, null),
                Dirty = false,
            };
            RegisterWindow(Window);
            LinkTopLevelWindow(Window);
            return Window;
        }

        public void RegisterWindow(WinWindow Window)
        {
            MaterializeUserWindow(Window);
            WinWindows[Window.Hwnd] = Window;
            Window.CountPaintCandidateIn(PaintCandidates);
        }

        // NT: xxxCreateWindowEx links the window after WM_NCCREATE.
        private void LinkNewWindow(WinWindow Window, WinWindowCreation Creation)
        {
            if (Window.ParentHwnd != 0 && OwnChildrenOf(Window.ParentHwnd) is { } Row)
            {
                // SetParent can have put it on top.
                Row.Remove(Window.Hwnd);
                Row.Add(Window.Hwnd);
                PlaceChild(Window, WindowPlacing.Bottom);
                RefreshRow(Window.ParentHwnd);
                return;
            }

            LinkTopLevelWindow(Window);

            // NT: a child goes below its siblings, whatever the hook asked for.
            if (Creation.Question is { InsertAfter: not 0 } Answer && Window.ParentHwnd == 0)
                UpdateWindowZOrder(Window.Hwnd, Answer.InsertAfter);
        }

        // When Deferred, the syscall returns Result after the last message is delivered.
        public bool DestroyWindow(ulong Hwnd, ulong Result, out bool Deferred)
        {
            Deferred = false;

            if (Hwnd == Win32kMessageOnlyParent.HwndMessage || GetSessionWindow(Hwnd) is not { } Window)
            {
                Emulator.SetLastWinError(Win32kHelper.ERROR_INVALID_WINDOW_HANDLE);
                return false;
            }

            if (Window.Foreign != null || !OwnedByCurrentThread(Window))
            {
                Emulator.SetLastWinError(Win32kHelper.ERROR_ACCESS_DENIED);
                return false;
            }

            Deferred = BeginWindowDestruction(Window, Result);
            return true;
        }

        private bool OwnedByCurrentThread(WinWindow Window)
        {
            return Win32kHelper.OwnedByThread(Window, Emulator.CurrentThread?.ThreadId ?? 0);
        }

        public bool BeginWindowDestruction(WinWindow Window, ulong Result)
        {
            WinWindowDestruction Destruction = new WinWindowDestruction { Result = Result };
            PlanWindowDestruction(Destruction, Window, 0);
            return RunWindowDestruction(Destruction);
        }

        // NT frees windows with WM_NCDESTROY only, children first.
        private bool BeginWindowFree(WinWindow Window)
        {
            WinWindowDestruction Destruction = new WinWindowDestruction();
            PlanTreeNonClientDestroyMessages(Destruction, Window, 0);
            return RunWindowDestruction(Destruction);
        }

        // NT: xxxDestroyThreadInfo destroys the thread's windows from the highest handle index down.
        private List<ulong> DestroyThreadWindows(uint ThreadId)
        {
            List<ulong> Owned = null;
            foreach (WinWindow Window in WinWindows.Values)
            {
                if (Window.OwnerThreadId == ThreadId)
                    (Owned ??= new List<ulong>()).Add(Window.Hwnd);
            }

            if (Owned == null)
                return null;

            Owned.Sort((Left, Right) => ((ushort)Right).CompareTo((ushort)Left));
            foreach (ulong Hwnd in Owned)
            {
                if (!WinWindows.TryGetValue(Hwnd, out WinWindow Window))
                    continue;

                WinWindowDestruction Destruction = new WinWindowDestruction { ExitingThreadId = ThreadId };
                PlanWindowDestruction(Destruction, Window, 0);
                RunWindowDestruction(Destruction);
            }

            return Owned;
        }

        // xxxDestroyWindow: owned windows first, then WM_DESTROY top down and WM_NCDESTROY bottom up.
        private void PlanWindowDestruction(WinWindowDestruction Destruction, WinWindow Window, int Depth)
        {
            if (Depth >= MaxWindowAncestorDepth || !Destruction.Planned.Add(Window.Hwnd))
                return;

            if (Destruction.ExitingThreadId == 0 && Hooks.Watches(WindowHookKind.Cbt))
                Destruction.Steps.Add(new WinWindowDestructionStep(Window.Hwnd, 0, false, Depth));
            else
                PlanAcceptedDestruction(Destruction, Window, Depth);
        }

        private void PlanAcceptedDestruction(WinWindowDestruction Destruction, WinWindow Window, int Depth)
        {
            // NT: a window that goes with its parent sends no WM_PARENTNOTIFY.
            if ((Window.Style & Win32kHelper.WindowStyleChild) != 0)
            {
                if (Destruction.ExitingThreadId == 0)
                    Destruction.Steps.Add(new WinWindowDestructionStep(Window.Hwnd, Win32kHelper.WM_PARENTNOTIFY, false));
            }
            else
            {
                uint ThreadId = Destruction.ExitingThreadId != 0 ? Destruction.ExitingThreadId : Emulator.CurrentThread?.ThreadId ?? 0;

                // NT starts at the top of the z-order, the end of the list.
                for (int i = TopLevelWindows.Count - 1; i >= 0; i--)
                {
                    if (!WinWindows.TryGetValue(TopLevelWindows[i], out WinWindow Owned) || Owned.OwnerHwnd != Window.Hwnd)
                        continue;

                    // NT keeps another thread's window alive and clears its owner.
                    if (Win32kHelper.OwnedByThread(Owned, ThreadId))
                        PlanWindowDestruction(Destruction, Owned, Depth + 1);
                    else
                        ClearOwner(Owned);
                }
            }

            Destruction.Steps.Add(new WinWindowDestructionStep(Window.Hwnd, Win32kHelper.WM_DESTROY, true));
            PlanTreeDestroyMessages(Destruction, Window, Depth);
            PlanTreeNonClientDestroyMessages(Destruction, Window, Depth);
        }

        private void ClearOwner(WinWindow Window)
        {
            Window.OwnerHwnd = 0;
            MaterializeUserWindow(Window);
        }

        // NT: a refused DestroyWindow returns FALSE. An owned window that a hook keeps loses its owner.
        internal void TakeDestructionAnswer(WinWindowDestruction Destruction, ulong Answer)
        {
            if (!Destruction.Asks)
                return;

            Destruction.Asks = false;
            WinWindowDestructionStep Step = Destruction.Steps[Destruction.Next - 1];
            if (!WinWindows.TryGetValue(Step.Hwnd, out WinWindow Window))
                return;

            if (Answer == 0)
                AcceptDestruction(Destruction, Window, Step.Depth);
            else if (Step.Depth == 0)
                Destruction.Result = 0;
            else
                ClearOwner(Window);
        }

        // The hook can have given the window children and owned windows, so its own steps are planned here.
        private void AcceptDestruction(WinWindowDestruction Destruction, WinWindow Window, int Depth)
        {
            List<WinWindowDestructionStep> Later = Destruction.Steps.GetRange(Destruction.Next, Destruction.Steps.Count - Destruction.Next);
            Destruction.Steps.RemoveRange(Destruction.Next, Later.Count);
            PlanAcceptedDestruction(Destruction, Window, Depth);
            Destruction.Steps.AddRange(Later);
        }

        private void PlanTreeDestroyMessages(WinWindowDestruction Destruction, WinWindow Window, int Depth)
        {
            if (Depth >= MaxWindowAncestorDepth)
                return;

            foreach (ulong ChildHwnd in Window.Children)
            {
                if (!WinWindows.TryGetValue(ChildHwnd, out WinWindow Child) || !Destruction.Planned.Add(ChildHwnd))
                    continue;

                Destruction.Steps.Add(new WinWindowDestructionStep(ChildHwnd, Win32kHelper.WM_DESTROY, false));
                PlanTreeDestroyMessages(Destruction, Child, Depth + 1);
            }
        }

        private void PlanTreeNonClientDestroyMessages(WinWindowDestruction Destruction, WinWindow Window, int Depth)
        {
            if (Depth < MaxWindowAncestorDepth)
            {
                foreach (ulong ChildHwnd in Window.Children)
                {
                    if (WinWindows.TryGetValue(ChildHwnd, out WinWindow Child))
                        PlanTreeNonClientDestroyMessages(Destruction, Child, Depth + 1);
                }
            }

            Destruction.Steps.Add(new WinWindowDestructionStep(Window.Hwnd, Win32kHelper.WM_NCDESTROY, false));
        }

        internal bool RunWindowDestruction(WinWindowDestruction Destruction)
        {
            if (Destruction.PendingRelease != 0)
            {
                if (WinWindows.TryGetValue(Destruction.PendingRelease, out WinWindow Returned))
                    ReleaseDestroyedWindow(Returned);

                Destruction.PendingRelease = 0;
            }

            while (Destruction.Next < Destruction.Steps.Count)
            {
                WinWindowDestructionStep Step = Destruction.Steps[Destruction.Next++];
                if (!WinWindows.TryGetValue(Step.Hwnd, out WinWindow Window))
                    continue;

                if (Step.Message == 0)
                {
                    Destruction.Asks = true;
                    if (Hooks.Ask(WindowHooks.HcbtDestroyWindow, Step.Hwnd, 0, Destruction))
                        return true;

                    Destruction.Asks = false;
                    AcceptDestruction(Destruction, Window, Step.Depth);
                    continue;
                }

                if (Step.Message == Win32kHelper.WM_PARENTNOTIFY)
                {
                    if (Win32kHelper.NotifyParent(Emulator, Window, Win32kHelper.WM_DESTROY, Destruction))
                        return true;

                    continue;
                }

                if (Step.Message == Win32kHelper.WM_DESTROY)
                {
                    if (Clipboard != null && Clipboard.Disown(Window, Destruction))
                    {
                        Destruction.Next--;
                        return true;
                    }

                    if (Step.Root)
                        HideDestroyedWindow(Window);

                    if (ActiveWindow == Window.Hwnd)
                        ActiveWindow = 0;

                    if (FocusWindow == Window.Hwnd)
                        FocusWindow = 0;
                }
                else
                {
                    UnlinkDestroyedWindow(Window);
                }

                // Another thread's procedure cannot run in this frame. A thread that ends runs no window procedure, and
                // NT drops what it sends to other threads.
                bool Sent = false;
                if (Destruction.ExitingThreadId == 0)
                {
                    Sent = OwnedByCurrentThread(Window) && Win32kHelper.SendWindowDestroyMessage(Emulator, Window, Step.Message, Destruction);
                    if (!Sent)
                        Win32kHelper.PostMessage(Emulator, Window.Hwnd, Step.Message, 0, 0);
                }

                if (Step.Message == Win32kHelper.WM_NCDESTROY)
                {
                    if (Sent)
                    {
                        Destruction.PendingRelease = Window.Hwnd;
                        return true;
                    }

                    ReleaseDestroyedWindow(Window);
                    continue;
                }

                if (Sent)
                    return true;
            }

            return false;
        }

        private void HideDestroyedWindow(WinWindow Window)
        {
            Window.RedrawDisabled = false;
            if (!Window.Visible && (Window.Style & Win32kHelper.WindowStyleVisible) == 0)
                return;

            Win32kHelper.SetVisible(Window, false);
            MaterializeUserWindow(Window);
            Win32kHelper.ClearUpdateTree(Emulator, Window);
            Win32kHelper.InvalidateParentArea(Emulator, Window);

            // The steps after this one read the new state, so a hook hears of the activation and cannot refuse it.
            if (Window.Hwnd == ActiveWindow)
                Win32kHelper.ActivateNextWindow(Emulator, Window, WinHookConsent.Tell);

            PresentDesktop();
        }

        // NT unlinks the window before WM_NCDESTROY but keeps ParentHwnd until it is freed.
        private void UnlinkDestroyedWindow(WinWindow Window)
        {
            WindowLayoutGeneration++;
            WindowClips.Remove(Window.Hwnd);
            Window.Linked = false;
            PublishSessionWindow(Window);

            if (Window.ParentHwnd != 0 && OwnChildrenOf(Window.ParentHwnd) != null)
            {
                RemoveFromRow(Window);
            }
            else if (TopLevelWindows.Remove(Window.Hwnd))
            {
                RelinkTopLevelWindows();

                PresentDesktop();
            }
        }

        private void ReleaseDestroyedWindow(WinWindow Window)
        {
            ulong Hwnd = Window.Hwnd;

            UnlinkDestroyedWindow(Window);
            Win32kHelper.ClearSendMessages(Emulator, Hwnd);
            Win32kHelper.ReleaseWindowPosts(Emulator, Window, OwnedByCurrentThread(Window));
            Clipboard?.WindowReleased(Hwnd);
            Taskbar.WindowReleased(Hwnd);
            Win32kHelper.ForgetInputWindow(Emulator, Hwnd);

            if (ActiveWindow == Hwnd)
                ActiveWindow = 0;

            if (FocusWindow == Hwnd)
                FocusWindow = 0;

            if (ForegroundWindow == Hwnd)
                ForegroundWindow = 0;

            Window.Destroyed = true;
            ReleaseWindowProperties(Window);
            Win32kMenu.ReleaseWindowMenus(Emulator, Window);
            Window.Popup?.Release(Emulator);
            Win32kHelper.FreeOwnDc(Emulator, Window);
            Win32kHelper.FreeShape(Emulator, Window);
            Window.PublishedLayout = default;
            Win32k.ReferencedNtObject.Hold(Emulator, ref Window.SwapChainSurface, null);
            Window.SwapChainReplaceable = false;
            Win32k.ReferencedNtObject.Hold(Emulator, ref Window.RedirectionSurface, null);
            Window.BltEvent = null;
            ForgetThreadWindowContext(Hwnd);
            Win32kQueuePort.ForgetWindow(Emulator, Window);
            Composition.Compositor.WindowDestroyed(Emulator, Hwnd);
            ForeignFrames.WindowDestroyed(Hwnd);
            (DesktopDisplay as GuiThreadManager)?.ReleaseFrameSlot(Hwnd);
            WinWindows.Remove(Hwnd);

            RememberDestroyedWindow(Window);
            ReleaseUserHandle(Hwnd);

            // The owners of adopted children look for the handle, so they hear of it after its release.
            if (AdoptionSlots.Remove(Hwnd, out ulong Slots))
                RingSlots(Slots);
            PresentDesktop();
        }

        private void RememberDestroyedWindow(WinWindow Window)
        {
            if (Window.WndProc == 0)
            {
                ReleaseUserWindowObject(Window);
                return;
            }

            while (DestroyedWindowOrder.Count >= MaxDestroyedWindows)
            {
                ulong Evicted = DestroyedWindowOrder.Dequeue();
                if (DestroyedWindows.Remove(Evicted, out WinWindow Gone))
                    ReleaseUserWindowObject(Gone);
            }

            DestroyedWindows[Window.Hwnd] = Window;
            DestroyedWindowOrder.Enqueue(Window.Hwnd);
        }

        // The mapping outlives the window while the handle can still be asked about, so user32 reading one
        // it has not noticed is gone still lands on mapped memory.
        private void ReleaseUserWindowObject(WinWindow Window)
        {
            if (Window == null)
                return;

            ReleaseClientPages(ref Window.ClientWindowAddress);
            ReleaseClientPages(ref Window.ClientClassAddress);
            ReleaseClientPages(ref Window.ClientTextAddress);
            Window.ClientTextCapacity = 0;
            foreach (ulong Outgrown in Window.OutgrownClientTexts ?? [])
                Emulator.UnmapMemoryRegion(Outgrown);

            Window.OutgrownClientTexts = null;
        }

        private void ReleaseClientPages(ref ulong Address)
        {
            if (Address != 0)
                Emulator.UnmapMemoryRegion(Address);

            Address = 0;
        }

        public WinWindow GetDestroyedWindow(ulong Hwnd)
        {
            if (Hwnd == 0)
                return null;

            return DestroyedWindows.TryGetValue(Hwnd, out WinWindow Window) && !Window.TornDown ? Window : null;
        }

        public void ForgetDestroyedWindow(ulong Hwnd)
        {
            if (DestroyedWindows.TryGetValue(Hwnd, out WinWindow Window))
                Window.TornDown = true;
        }

        /// <summary>
        /// Drops the cached host file handles for a guest path so the host name can be renamed or removed.
        /// </summary>
        public void ReleaseFileStreams(string GuestPath, bool IncludeChildren)
        {
            if (string.IsNullOrEmpty(GuestPath))
                return;

            RankedLock.AssertMayTake(RankedLock.FileObjectRank, "A path-wide stream release");
            string Prefix = null;
            if (IncludeChildren)
                Prefix = GuestPath.EndsWith("\\", StringComparison.Ordinal) ? GuestPath : GuestPath + "\\";

            KernelFiles?.ReleasePath(GuestPath, Prefix);

            foreach (WinFile FileObj in WinFiles)
            {
                if (FileObj is { Unlinked: false } && MatchesGuestPath(FileObj.Path, GuestPath, Prefix))
                    FileObj.ReleaseFileStream();
            }

            foreach (WinSection Section in WinSections)
            {
                if (Section == null || !MatchesGuestPath(Section.Path, GuestPath, Prefix))
                    continue;

                if (Section.Fill != null)
                {
                    SectionFill.Complete(Emulator, Section, SectionFill.Stats.Event.CompletedForRename);
                    Section.Fill.CloseFile();
                }

                Section.ReleaseFileStream();
            }

            GeneralHelper.IO.FlushPendingCloses();
        }

        internal static bool MatchesGuestPath(string Path, string GuestPath, string ChildPrefix)
            => !string.IsNullOrEmpty(Path) && (string.Equals(Path, GuestPath, StringComparison.OrdinalIgnoreCase)
               || (ChildPrefix != null && Path.StartsWith(ChildPrefix, StringComparison.OrdinalIgnoreCase)));

        internal const uint FILE_SHARE_READ = 0x00000001;
        internal const uint FILE_SHARE_WRITE = 0x00000002;
        internal const uint FILE_SHARE_DELETE = 0x00000004;

        private static uint AccessToShareBits(AccessMask Access)
        {
            uint Bits = 0;

            if ((Access & AccessMask.FileReadData) != 0 || (Access & AccessMask.FileExecute) != 0
                || (Access & AccessMask.GenericRead) != 0 || (Access & AccessMask.GenericExecute) != 0
                || (Access & AccessMask.GenericAll) != 0 || (Access & AccessMask.FileAllAccess) == AccessMask.FileAllAccess)
                Bits |= FILE_SHARE_READ;

            if ((Access & AccessMask.FileWriteData) != 0 || (Access & AccessMask.FileAppendData) != 0
                || (Access & AccessMask.GenericWrite) != 0
                || (Access & AccessMask.GenericAll) != 0 || (Access & AccessMask.FileAllAccess) == AccessMask.FileAllAccess)
                Bits |= FILE_SHARE_WRITE;

            if ((Access & AccessMask.Delete) != 0
                || (Access & AccessMask.GenericAll) != 0 || (Access & AccessMask.FileAllAccess) == AccessMask.FileAllAccess)
                Bits |= FILE_SHARE_DELETE;

            return Bits;
        }

        // NT skips share checks for opens without read, write or delete access.
        public bool ShareAccessAllows(string Path, AccessMask DesiredAccess, uint ShareAccess)
        {
            uint Wanted = AccessToShareBits(DesiredAccess);
            if (Wanted == 0 || string.IsNullOrEmpty(Path))
                return true;

            if ((ShareAccess & FILE_SHARE_WRITE) == 0 && HasWritableSection(Path))
                return false;

            if (!OpenFilesByPath.TryGetValue(Path, out List<WinFile> Opens))
                return true;

            for (int Index = 0; Index < Opens.Count; Index++)
            {
                WinFile Existing = Opens[Index];
                uint Taken = AccessToShareBits(Existing.GrantedAccess);
                if (Taken == 0)
                    continue;

                if ((Wanted & ~Existing.ShareAccess) != 0)
                    return false;

                if ((Taken & ~ShareAccess) != 0)
                    return false;
            }

            return true;
        }

        // NT counts a writable section with a handle, and a writable view without one, as a writer (MmDoesFileHaveUserWritableReferences).
        private bool HasWritableSection(string Path)
        {
            foreach (WinSection Section in WinSections)
            {
                if (Section?.File is not { Writable: true } || Section.FileUnlinked || !MatchesGuestPath(Section.Path, Path, null))
                    continue;

                if (HandleManager.CountHandlesByObjectId(Section.ObjectId) != 0)
                    return true;

                using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
                if (Section.Views?.Exists(View => Emulator.TryFindMemoryRegion(View.Base, out MemoryRegion Region)
                    && (Region.AllocationProtect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) != 0) == true)
                    return true;
            }

            return false;
        }

        internal WinHandle InsertFileHandle(WinFile File, AccessMask Access, bool Inherit)
        {
            if (!File.Directory && File.AllowsWrite(Access))
                File.FileStream?.HoldFile();

            WinFiles.Add(File);
            RegisterOpenFile(File);
            WinHandle Handle = HandleManager.AddHandle(File, Access, Inherit ? ObjectHandleFlags.Inherit : ObjectHandleFlags.None);

            // The create let KernelLock go for the host file, and the process ran down meanwhile.
            if (FilesRanDown)
                ReleaseFileObject(File);
            return Handle;
        }

        public void RegisterOpenFile(WinFile File)
        {
            string Path = File == null || File.Device ? null : File.Path;
            if (string.IsNullOrEmpty(Path))
                return;

            if (!OpenFilesByPath.TryGetValue(Path, out List<WinFile> Opens))
            {
                Opens = new List<WinFile>(1);
                OpenFilesByPath[Path] = Opens;
            }
            else if (Opens.Count != 0)
            {
                File.Fcb = Opens[0].Fcb;
            }

            Opens.Add(File);
            File.RegisteredPath = Path;
        }

        // The names that a delete holds until the last open of the file closes. Changed under KernelLock and read without it.
        private readonly System.Collections.Concurrent.ConcurrentDictionary<string, bool> DeletePendingNames = new(StringComparer.OrdinalIgnoreCase);
        private int DeletePendingNameCount;

        internal bool IsNameDeletePending(string Path) => Volatile.Read(ref DeletePendingNameCount) != 0 && DeletePendingNames.ContainsKey(Path);

        private void NoteDeletePending(string Path)
        {
            if (string.IsNullOrEmpty(Path))
                return;

            bool Pending = false;
            if (OpenFilesByPath.TryGetValue(Path, out List<WinFile> Opens))
            {
                foreach (WinFile File in Opens)
                    Pending |= File.DeletePending || File.Fcb.DeletePending;
            }

            if (Pending ? DeletePendingNames.TryAdd(Path, true) : DeletePendingNames.TryRemove(Path, out _))
                Volatile.Write(ref DeletePendingNameCount, DeletePendingNames.Count);
        }

        internal bool IsFileDeletePending(WinFile File)
        {
            if (File.DeletePending || File.Unlinked || File.Fcb.DeletePending)
                return true;
            if (File.Path == null || !OpenFilesByPath.TryGetValue(File.Path, out List<WinFile> Opens))
                return false;
            for (int i = 0; i < Opens.Count; i++)
            {
                if (Opens[i].DeletePending)
                    return true;
            }
            return false;
        }

        internal void SetFileDeletePending(WinFile File, bool Pending)
        {
            if (File.DeletePending == Pending)
                return;
            RankedLock.AssertMayTake(RankedLock.FileObjectRank, "A delete pending change");
            KernelFiles?.ReleasePath(File.Path, null);
            File.DeletePending = Pending;
            NoteDeletePending(File.RegisteredPath);
        }

        private void UnregisterOpenFile(WinFile File)
        {
            string Path = File?.RegisteredPath;
            if (string.IsNullOrEmpty(Path) || !OpenFilesByPath.TryGetValue(Path, out List<WinFile> Opens))
                return;

            Opens.Remove(File);
            if (Opens.Count == 0)
                OpenFilesByPath.Remove(Path);
        }

        public void RetargetOpenFile(WinFile File)
        {
            string OldPath = File?.RegisteredPath;
            if (string.IsNullOrEmpty(OldPath) || !OpenFilesByPath.TryGetValue(OldPath, out List<WinFile> Opens) || !Opens.Remove(File))
                return;

            if (Opens.Count == 0)
                OpenFilesByPath.Remove(OldPath);

            string NewPath = File.Path;
            File.RegisteredPath = NewPath;

            // The file control block belongs to the file, so it moves with it.
            if (!OpenFilesByPath.TryGetValue(NewPath, out List<WinFile> Moved))
            {
                Moved = new List<WinFile>(1);
                OpenFilesByPath[NewPath] = Moved;
            }

            for (int i = 0; i < Moved.Count; i++)
            {
                if (Moved[i].Fcb == File.Fcb)
                    continue;

                Moved[i].Fcb.MarkPathShared();
                File.Fcb.MarkPathShared();
            }

            Moved.Add(File);
        }

        public WinFile? GetFileByHandle(ulong Handle, AccessMask Purpose)
        {
            if (!HandleManager.TryGetHandle(Handle, out HandleEntry Entry))
                return null;
            if (Entry.Object == null || Entry.Object.ObjectType != HandleType.FileHandle)
                return null;
            if (Purpose != AccessMask.GiveTemp)
            {
                AccessMask Granted = Entry.Permissions;
                if ((Granted & AccessMask.MaximumAllowed) == 0 && (Granted & AccessMask.GenericAll) == 0)
                {
                    if ((Granted & Purpose) != Purpose)
                        return null;
                }
            }
            return Entry.Object as WinFile;
        }

        // The documented way to lock a whole file is a length of -1, so only the offset is signed.
        public bool IsValidFileLockRange(long Offset, ulong Length)
        {
            if (Offset < 0 || Length == 0)
                return false;

            ulong End = (ulong)Offset + Length - 1;
            return !(End < (ulong)Offset);
        }

        // NT: NtLockFile and NtUnlockFile capture the range before the event reset, and the file system checks it.
        public NTSTATUS ReadFileLockRange(ulong ByteOffsetPtr, ulong LengthPtr, out long Offset, out ulong Length)
        {
            Offset = 0;
            Length = 0;

            if ((ByteOffsetPtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            if (!TryReadUInt64(ByteOffsetPtr, out ulong RawOffset))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if ((LengthPtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            if (!TryReadUInt64(LengthPtr, out Length))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Offset = unchecked((long)RawOffset);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: IopReadFile and IopWriteFile capture the offset before the event reset, and IopExceptionFilter
        // reports a misaligned one as STATUS_DATATYPE_MISALIGNMENT_ERROR.
        public NTSTATUS ReadFileByteOffset(ulong ByteOffsetPtr, out long? Offset)
        {
            Offset = null;
            if (ByteOffsetPtr == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if ((ByteOffsetPtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT_ERROR;

            if (!TryReadUInt64(ByteOffsetPtr, out ulong RawOffset))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Offset = unchecked((long)RawOffset);
            return NTSTATUS.STATUS_SUCCESS;
        }

        public NTSTATUS ReadFileKey(ulong KeyPtr, out uint Key)
        {
            Key = 0;
            return KeyPtr == 0 || TryReadUInt32(KeyPtr, out Key) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        public WinHandle CreateMutexHandle(string? Name, AccessMask Permissions, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            WinMutex Mutex = new WinMutex { Name = string.IsNullOrEmpty(Name) ? GenerateAnonymousObjectName("Mutant_") : Name, Signaled = true };
            WinMutexes.Add(Mutex);
            if (!string.IsNullOrEmpty(Name))
                AddNamedObject(Mutex);

            return OpenObjectHandle(Mutex, Permissions, Flags);
        }

        public void AbandonMutexesOwnedByThread(uint ThreadId)
        {
            if (ThreadId == 0)
                return;

            foreach (WinMutex Mutex in WinMutexes)
            {
                using RankedLock.Scope StateScope = Mutex.EnterStateScope();
                if (Mutex.OwnerThreadId != ThreadId || Mutex.RecursionCount <= 0)
                    continue;

                Mutex.OwnerThreadId = 0;
                Mutex.RecursionCount = 0;
                Mutex.Signaled = true;
                Mutex.Abandoned = true;
            }
        }

        private Hive GetHiveByNtPath(string NtPath)
        {
            return RegManager.GetHiveByNtPath(NtPath);
        }

        private string FixupNtRegistryPath(string NtPath)
        {
            if (string.IsNullOrEmpty(NtPath))
                return NtPath;

            NtPath = NtPath.TrimEnd('\0');
            if (NtPath.Length == 0)
                return NtPath;

            while (NtPath.Contains("\\\\", StringComparison.Ordinal))
                NtPath = NtPath.Replace("\\\\", "\\", StringComparison.Ordinal);

            if (!NtPath.StartsWith("\\", StringComparison.Ordinal))
                NtPath = "\\" + NtPath;

            if (NtPath.Equals("\\HKEY_LOCAL_MACHINE", StringComparison.OrdinalIgnoreCase) || NtPath.Equals("\\HKLM", StringComparison.OrdinalIgnoreCase))
                NtPath = "\\Registry\\Machine";

            if (NtPath.StartsWith("\\HKEY_LOCAL_MACHINE\\", StringComparison.OrdinalIgnoreCase))
                NtPath = "\\Registry\\Machine\\" + NtPath.Substring("\\HKEY_LOCAL_MACHINE\\".Length);

            if (NtPath.StartsWith("\\HKLM\\", StringComparison.OrdinalIgnoreCase))
                NtPath = "\\Registry\\Machine\\" + NtPath.Substring("\\HKLM\\".Length);

            if (NtPath.Equals("\\HKEY_CURRENT_USER", StringComparison.OrdinalIgnoreCase) || NtPath.Equals("\\HKCU", StringComparison.OrdinalIgnoreCase))
                NtPath = $"\\Registry\\User\\{CurrentUserSid}";

            if (NtPath.StartsWith("\\HKEY_CURRENT_USER\\", StringComparison.OrdinalIgnoreCase))
                NtPath = $"\\Registry\\User\\{CurrentUserSid}\\" + NtPath.Substring("\\HKEY_CURRENT_USER\\".Length);

            if (NtPath.StartsWith("\\HKCU\\", StringComparison.OrdinalIgnoreCase))
                NtPath = $"\\Registry\\User\\{CurrentUserSid}\\" + NtPath.Substring("\\HKCU\\".Length);

            if (NtPath.StartsWith("\\Registry\\Machine\\", StringComparison.OrdinalIgnoreCase))
            {
                string Rest = NtPath.Substring("\\Registry\\Machine\\".Length);

                if (Rest.Length == 0)
                    return NtPath;

                int Sep = Rest.IndexOf('\\');
                string First = Sep == -1 ? Rest : Rest.Substring(0, Sep);

                if (First.Equals("SOFTWARE", StringComparison.OrdinalIgnoreCase) || First.Equals("SYSTEM", StringComparison.OrdinalIgnoreCase) || First.Equals("SAM", StringComparison.OrdinalIgnoreCase) || First.Equals("SECURITY", StringComparison.OrdinalIgnoreCase) || First.Equals("HARDWARE", StringComparison.OrdinalIgnoreCase))
                {
                    return NtPath;
                }

                return "\\Registry\\Machine\\SOFTWARE\\" + Rest;
            }

            if (NtPath.Equals("\\Registry\\User", StringComparison.OrdinalIgnoreCase))
                return "\\Registry\\User";

            if (NtPath.StartsWith("\\Registry\\User\\", StringComparison.OrdinalIgnoreCase))
            {
                string Rest = NtPath.Substring("\\Registry\\User\\".Length);
                if (Rest.Length == 0)
                    return $"\\Registry\\User\\{CurrentUserSid}";

                int Sep = Rest.IndexOf('\\');
                string First = Sep == -1 ? Rest : Rest.Substring(0, Sep);
                string Tail = Sep == -1 ? string.Empty : Rest.Substring(Sep);

                if (First.Equals(".DEFAULT", StringComparison.OrdinalIgnoreCase))
                    return "\\Registry\\User\\.DEFAULT" + Tail;

                if (First.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase))
                    return "\\Registry\\Machine\\SOFTWARE\\Classes" + Tail;

                if (First.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase))
                    return $"\\Registry\\User\\{CurrentUserSid}{Tail}";

                return $"\\Registry\\User\\{CurrentUserSid}\\{Rest}";
            }

            if (NtPath.StartsWith("\\SOFTWARE\\", StringComparison.OrdinalIgnoreCase))
                return "\\Registry\\Machine" + NtPath;

            if (NtPath.Equals("\\SOFTWARE", StringComparison.OrdinalIgnoreCase))
                return "\\Registry\\Machine\\SOFTWARE";

            return NtPath;
        }

        private static string NormalizeKeyPath(string Path)
        {
            return RegistryManager.NormalizeKeyPath(Path);
        }

        public string NormalizeNtRegistryPath(string NtPath)
        {
            if (string.IsNullOrEmpty(NtPath))
                return null;

            if (_normalizedPathCache.TryGetValue(NtPath, out LinkedListNode<(string Input, string Normalized)> Cached))
            {
                _normalizedPathOrder.Remove(Cached);
                _normalizedPathOrder.AddFirst(Cached);
                return Cached.Value.Normalized;
            }

            string Normalized = NormalizeKeyPath(FixupNtRegistryPath(NtPath));
            LinkedListNode<(string Input, string Normalized)>? Node = _normalizedPathOrder.Last;

            if (Node != null && _normalizedPathCache.Count >= Settings.MemoryBudget.RegistryPathCacheEntries)
            {
                _normalizedPathOrder.RemoveLast();
                _normalizedPathCache.Remove(Node.Value.Input);
                Node.Value = (NtPath, Normalized);
            }
            else
            {
                Node = new LinkedListNode<(string Input, string Normalized)>((NtPath, Normalized));
            }

            _normalizedPathOrder.AddFirst(Node);
            _normalizedPathCache.Add(NtPath, Node);
            return Normalized;
        }

        private bool IsVirtualRegistryRoot(string NtPath)
        {
            if (string.IsNullOrEmpty(NtPath))
                return false;

            NtPath = NormalizeKeyPath(NtPath);
            return NtPath.Equals("\\Registry\\Machine", StringComparison.OrdinalIgnoreCase) ||
                   NtPath.Equals("\\Registry\\User", StringComparison.OrdinalIgnoreCase);
        }

        private void AddVirtualRegistrySubKeys(string NtPath, List<string> Names)
        {
            if (string.IsNullOrEmpty(NtPath) || Names == null)
                return;

            NtPath = NormalizeKeyPath(NtPath);

            if (NtPath.Equals("\\Registry\\Machine", StringComparison.OrdinalIgnoreCase))
            {
                Names.Add("HARDWARE");
                Names.Add("SAM");
                Names.Add("SECURITY");
                Names.Add("SOFTWARE");
                Names.Add("SYSTEM");
                return;
            }

            if (NtPath.Equals("\\Registry\\User", StringComparison.OrdinalIgnoreCase))
            {
                Names.Add(CurrentUserSid);
                Names.Add(".DEFAULT");
                return;
            }
        }

        private void InitializeSyntheticRegistryDefaults()
        {
            string UserProfile = CurrentUserProfile;
            string UserRoot = "\\Registry\\User\\" + CurrentUserSid;
            string ExplorerRoot = UserRoot + "\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";
            string VolatileEnvironment = UserRoot + "\\Volatile Environment";

            AddSyntheticRegistryKey("\\Registry\\User");
            AddSyntheticRegistryKey(UserRoot);
            AddSyntheticRegistryKey("\\Registry\\User\\.DEFAULT");
            AddVolatileRegistryKey(UserRoot + "\\" + CurrentUserSid);
            AddVolatileRegistryKey(ExplorerRoot + "\\SessionInfo\\0");
            SetVolatileRegistryString(VolatileEnvironment, "USERPROFILE", 2, UserProfile);
            SetVolatileRegistryString(VolatileEnvironment, "HOMEDRIVE", 1, "C:");
            SetVolatileRegistryString(VolatileEnvironment, "HOMEPATH", 1, "\\Users\\" + CurrentUserName);
            SetVolatileRegistryString(VolatileEnvironment, "APPDATA", 2, "%USERPROFILE%\\AppData\\Roaming");
            SetVolatileRegistryString(VolatileEnvironment, "LOCALAPPDATA", 2, "%USERPROFILE%\\AppData\\Local");

            // The hive of a new profile has these.
            string UserEnvironment = UserRoot + "\\Environment";
            if (ResolveRegistryKey(UserEnvironment, false) == null)
            {
                SetSyntheticRegistryString(UserEnvironment, "Path", 2, "%USERPROFILE%\\AppData\\Local\\Microsoft\\WindowsApps;");
                SetSyntheticRegistryString(UserEnvironment, "TEMP", 2, "%USERPROFILE%\\AppData\\Local\\Temp");
                SetSyntheticRegistryString(UserEnvironment, "TMP", 2, "%USERPROFILE%\\AppData\\Local\\Temp");
            }

            SetSyntheticRegistryString(UserRoot + "\\Keyboard Layout\\Preload", "1", 1, "00000409");

            string ProfileListKey = "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + CurrentUserSid;
            AddSyntheticRegistryKey(ProfileListKey);
            SetSyntheticRegistryString(ProfileListKey, "ProfileImagePath", 2, "%SystemDrive%\\Users\\" + CurrentUserName);
            SetSyntheticRegistryDword(ProfileListKey, "Flags", 0);
            SetSyntheticRegistryDword(ProfileListKey, "State", 0);
            SetSyntheticRegistryDword(ProfileListKey, "RefCount", 0);

            InitializeSyntheticWindowsVersionRegistryDefaults();
            PublishHostName();
            Win32kDxgk.PublishDriverKey(this);
            RPC.Ports.AudioSrvPortHandler.PublishEndpoints(this);
            Win32kDxgk.StartDisplayIdentity(this, Emulator);
            InitializeSyntheticKnownFolderDescriptions();
            InitializeSyntheticSteamRegistry();

            // clbcatq uses its built-in catalog only at version one. Later versions route class activation
            // to the COM+ catalog server, which is not there.
            SetSyntheticRegistryValue("\\Registry\\Machine\\Software\\Microsoft\\COM3", "REGDBVersion", 3,
                new byte[] { 1, 0, 0, 0, 0, 0, 0, 0 });

            string KnownFolderSettings = "\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\KnownFolderSettings";
            AddSyntheticRegistryKey(KnownFolderSettings);
            SetSyntheticRegistryDword(KnownFolderSettings, "CacheTimeout", 0);
            SetSyntheticRegistryDword(KnownFolderSettings, "BackgroundRetryInterval", 0);

            AddSyntheticDirectory(UserProfile);
            AddSyntheticDirectory(UserProfile + "\\AppData");
            AddSyntheticDirectory(UserProfile + "\\AppData\\Local");
            AddSyntheticDirectory(UserProfile + "\\AppData\\LocalLow");
            AddSyntheticDirectory(UserProfile + "\\AppData\\Local\\Temp");
            AddSyntheticDirectory(UserProfile + "\\AppData\\Roaming");
            AddSyntheticDirectory(UserProfile + "\\Desktop");
            AddSyntheticDirectory(UserProfile + "\\Documents");
            AddSyntheticDirectory(UserProfile + "\\Downloads");
            AddSyntheticDirectory(UserProfile + "\\Saved Games");
            AddSyntheticDirectory("C:\\ProgramData");
            AddSyntheticDirectory("C:\\Users\\Public");
            AddSyntheticDirectory("C:\\Users\\Public\\Desktop");
            AddSyntheticDirectory("C:\\Users\\Public\\Documents");

            string UserShellFolders = ExplorerRoot + "\\User Shell Folders";
            string ShellFolders = ExplorerRoot + "\\Shell Folders";

            AddSyntheticRegistryKey(UserShellFolders);
            AddSyntheticRegistryKey(ShellFolders);

            (string Name, string ExpandValue, string ResolvedValue)[] Folders =
            {
                ("AppData", "%USERPROFILE%\\AppData\\Roaming", UserProfile + "\\AppData\\Roaming"),
                ("Local AppData", "%USERPROFILE%\\AppData\\Local", UserProfile + "\\AppData\\Local"),
                ("Desktop", "%USERPROFILE%\\Desktop", UserProfile + "\\Desktop"),
                ("Personal", "%USERPROFILE%\\Documents", UserProfile + "\\Documents"),
                ("My Pictures", "%USERPROFILE%\\Pictures", UserProfile + "\\Pictures"),
                ("My Music", "%USERPROFILE%\\Music", UserProfile + "\\Music"),
                ("My Video", "%USERPROFILE%\\Videos", UserProfile + "\\Videos"),
                ("Favorites", "%USERPROFILE%\\Favorites", UserProfile + "\\Favorites"),
                ("Start Menu", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu", UserProfile + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu"),
                ("Programs", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs", UserProfile + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs"),
                ("Startup", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup", UserProfile + "\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"),
                ("Recent", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Recent", UserProfile + "\\AppData\\Roaming\\Microsoft\\Windows\\Recent"),
                ("SendTo", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\SendTo", UserProfile + "\\AppData\\Roaming\\Microsoft\\Windows\\SendTo"),
                ("Templates", "%USERPROFILE%\\AppData\\Roaming\\Microsoft\\Windows\\Templates", UserProfile + "\\AppData\\Roaming\\Microsoft\\Windows\\Templates"),
                ("Cache", "%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\INetCache", UserProfile + "\\AppData\\Local\\Microsoft\\Windows\\INetCache"),
                ("Cookies", "%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\INetCookies", UserProfile + "\\AppData\\Local\\Microsoft\\Windows\\INetCookies"),
                ("History", "%USERPROFILE%\\AppData\\Local\\Microsoft\\Windows\\History", UserProfile + "\\AppData\\Local\\Microsoft\\Windows\\History")
            };

            foreach ((string Name, string ExpandValue, string ResolvedValue) in Folders)
            {
                SetSyntheticRegistryString(UserShellFolders, Name, 2, ExpandValue);
                SetSyntheticRegistryString(ShellFolders, Name, 1, ResolvedValue);
                AddSyntheticDirectory(ResolvedValue);
            }

            string MachineExplorerRoot = "\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer";
            string CommonUserShellFolders = MachineExplorerRoot + "\\User Shell Folders";
            string CommonShellFolders = MachineExplorerRoot + "\\Shell Folders";
            AddSyntheticRegistryKey(CommonUserShellFolders);
            AddSyntheticRegistryKey(CommonShellFolders);

            SetSyntheticRegistryString(CommonUserShellFolders, "Common AppData", 2, "%ProgramData%");
            SetSyntheticRegistryString(CommonShellFolders, "Common AppData", 1, "C:\\ProgramData");
            SetSyntheticRegistryString(CommonUserShellFolders, "Common Desktop", 2, "%PUBLIC%\\Desktop");
            SetSyntheticRegistryString(CommonShellFolders, "Common Desktop", 1, "C:\\Users\\Public\\Desktop");
            SetSyntheticRegistryString(CommonUserShellFolders, "Common Documents", 2, "%PUBLIC%\\Documents");
            SetSyntheticRegistryString(CommonShellFolders, "Common Documents", 1, "C:\\Users\\Public\\Documents");
            SetSyntheticRegistryString(CommonUserShellFolders, "Common Programs", 2, "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs");
            SetSyntheticRegistryString(CommonShellFolders, "Common Programs", 1, "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs");
            SetSyntheticRegistryString(CommonUserShellFolders, "Common Start Menu", 2, "%ProgramData%\\Microsoft\\Windows\\Start Menu");
            SetSyntheticRegistryString(CommonShellFolders, "Common Start Menu", 1, "C:\\ProgramData\\Microsoft\\Windows\\Start Menu");
            SetSyntheticRegistryString(CommonUserShellFolders, "Common Startup", 2, "%ProgramData%\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
            SetSyntheticRegistryString(CommonShellFolders, "Common Startup", 1, "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\Startup");
            SetSyntheticRegistryString(CommonUserShellFolders, "Common Templates", 2, "%ProgramData%\\Microsoft\\Windows\\Templates");
            SetSyntheticRegistryString(CommonShellFolders, "Common Templates", 1, "C:\\ProgramData\\Microsoft\\Windows\\Templates");

            WindowsFileStream.InvalidateGuestPathCache();
        }

        private void InitializeSyntheticSteamRegistry()
        {
            if (Steam == null || !Steam.Enabled)
                return;

            string SteamRoot = "\\Registry\\User\\" + CurrentUserSid + "\\Software\\Valve\\Steam";
            string ActiveProcess = SteamRoot + "\\ActiveProcess";

            // The client writes SteamPath and SteamExe lower case with forward slashes.
            SetSyntheticRegistryString(SteamRoot, "SteamPath", 1, "c:/program files (x86)/steam");
            SetSyntheticRegistryString(SteamRoot, "SteamExe", 1, "c:/program files (x86)/steam/steam.exe");
            SetSyntheticRegistryString(SteamRoot, "Language", 1, "english");

            string Apps = SteamRoot + "\\Apps\\" + Steam.AppId.ToString();
            SetSyntheticRegistryDword(Apps, "Installed", 1);

            SetSyntheticRegistryString("\\Registry\\Machine\\Software\\Valve\\Steam", "InstallPath", 1, SteamAppContext.GuestDirectory);

            SetVolatileRegistryDword(SteamRoot, "RunningAppID", Steam.AppId);
            SetVolatileRegistryDword(Apps, "Running", 1);
            SetVolatileRegistryDword(ActiveProcess, "pid", Steam.ClientPid);
            // Only the 64 bit client is built, so SteamClientDll stays absent rather than dangling.
            SetVolatileRegistryString(ActiveProcess, "SteamClientDll64", 1, SteamAppContext.GuestClientDll64);
            SetVolatileRegistryString(ActiveProcess, "Universe", 1, "Public");
            SetVolatileRegistryDword(ActiveProcess, "ActiveUser", (uint)(Steam.SteamId & 0xFFFFFFFF));
        }

        private void InitializeSyntheticWindowsVersionRegistryDefaults()
        {
            const string CurrentVersionKey = "\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion";
            AddSyntheticRegistryKey(CurrentVersionKey);
            SetSyntheticRegistryString(CurrentVersionKey, "ProductName", 1, WindowsVersionInfo.ProductName);
            SetSyntheticRegistryString(CurrentVersionKey, "EditionID", 1, WindowsVersionInfo.EditionId);
            SetSyntheticRegistryString(CurrentVersionKey, "CompositionEditionID", 1, WindowsVersionInfo.EditionId);
            SetSyntheticRegistryString(CurrentVersionKey, "InstallationType", 1, WindowsVersionInfo.InstallationType);
            SetSyntheticRegistryString(CurrentVersionKey, "DisplayVersion", 1, WindowsVersionInfo.DisplayVersion);
            SetSyntheticRegistryString(CurrentVersionKey, "ReleaseId", 1, WindowsVersionInfo.DisplayVersion);

            SetKernelVersionData(CurrentVersionKey);
            SetKernelVersionData("\\Registry\\Machine\\Software\\Wow6432Node\\Microsoft\\Windows NT\\CurrentVersion");

            const string ProductOptionsKey = "\\Registry\\Machine\\System\\CurrentControlSet\\Control\\ProductOptions";
            AddSyntheticRegistryKey(ProductOptionsKey);
            SetSyntheticRegistryString(ProductOptionsKey, "ProductType", 1, WindowsVersionInfo.RegistryProductType);
        }

        // NT: wininit copies the stored names over the live ones at every boot (UpdateTcpIpParameters). Setup stores the computer name.
        private void PublishHostName()
        {
            if (ProcessInheritance.IsLaunched)
                return;

            const string TcpipParameters = "\\Registry\\Machine\\System\\CurrentControlSet\\Services\\Tcpip\\Parameters";
            if (!TryReadRegistryValue(TcpipParameters, "NV Hostname", false, out _))
                SetSyntheticRegistryString(TcpipParameters, "NV Hostname", 1, RPC.Ports.LsaLookupPortHandler.ReadComputerName(this), Native: true);

            foreach (string Name in new[] { "Hostname", "Domain" })
            {
                if (TryReadRegistryValue(TcpipParameters, "NV " + Name, false, out ValueNode Stored))
                    SetSyntheticRegistryValue(TcpipParameters, Name, Stored.Type, Stored.Data, Native: true);
            }
        }

        // NT: CmpSetVersionData writes this set under both roots at every boot.
        private void SetKernelVersionData(string CurrentVersionKey)
        {
            string BuildNumber = WindowsVersionInfo.BuildNumber.ToString();
            AddSyntheticRegistryKey(CurrentVersionKey, Native: true);
            SetSyntheticRegistryString(CurrentVersionKey, "CurrentVersion", 1, WindowsVersionInfo.CurrentVersion, Native: true);
            SetSyntheticRegistryDword(CurrentVersionKey, "CurrentMajorVersionNumber", WindowsVersionInfo.MajorVersion, Native: true);
            SetSyntheticRegistryDword(CurrentVersionKey, "CurrentMinorVersionNumber", WindowsVersionInfo.MinorVersion, Native: true);
            SetSyntheticRegistryString(CurrentVersionKey, "CurrentType", 1, "Multiprocessor Free", Native: true);
            DeleteRegistryValue(CurrentVersionKey, "CSDVersion", Wow64View: false);
            DeleteRegistryValue(CurrentVersionKey, "CSDBuildNumber", Wow64View: false);
            SetSyntheticRegistryString(CurrentVersionKey, "CurrentBuild", 1, BuildNumber, Native: true);
            SetSyntheticRegistryString(CurrentVersionKey, "CurrentBuildNumber", 1, BuildNumber, Native: true);
            SetSyntheticRegistryDword(CurrentVersionKey, "UBR", WindowsVersionInfo.UpdateBuildRevision, Native: true);
            SetSyntheticRegistryString(CurrentVersionKey, "BuildBranch", 1, WindowsVersionInfo.BuildBranch, Native: true);
            SetSyntheticRegistryString(CurrentVersionKey, "BuildLab", 1, WindowsVersionInfo.BuildLab, Native: true);
            SetSyntheticRegistryString(CurrentVersionKey, "BuildLabEx", 1, WindowsVersionInfo.BuildLabEx, Native: true);
            SetSyntheticRegistryString(CurrentVersionKey, "SystemRoot", 1, WindowsVersionInfo.SystemRoot, Native: true);
        }

        private void AddSyntheticRegistryKey(string NtPath, bool Native = false)
        {
            CreateRegistryKeyPath(NtPath, false, !Native && Emulator.IsX86Guest, out _);
        }

        // Only the named key is volatile. A volatile parent would hold every stable key under it in memory.
        private void AddVolatileRegistryKey(string NtPath)
        {
            string Parent = GetRegistryParentPath(NormalizeNtRegistryPath(NtPath));
            if (!string.IsNullOrEmpty(Parent))
                CreateRegistryKeyPath(Parent, false, out _);

            CreateRegistryKeyPath(NtPath, true, out _);
        }

        private void SetSyntheticRegistryString(string NtPath, string ValueName, int Type, string Value, bool Native = false)
        {
            SetSyntheticRegistryValue(NtPath, ValueName, Type, Encoding.Unicode.GetBytes((Value ?? string.Empty) + "\0"), Native);
        }

        private void SetSyntheticRegistryDword(string NtPath, string ValueName, uint Value, bool Native = false)
        {
            SetSyntheticRegistryValue(NtPath, ValueName, 4, BitConverter.GetBytes(Value), Native);
        }

        // Rewriting an unchanged value would churn the hive on every start.
        private void SetSyntheticRegistryValue(string NtPath, string ValueName, int Type, byte[] Data, bool Native = false)
        {
            bool Wow64View = !Native && Emulator.IsX86Guest;
            AddSyntheticRegistryKey(NtPath, Native);

            NtPath = NormalizeNtRegistryPath(NtPath);
            if (string.IsNullOrEmpty(NtPath))
                return;

            ValueName ??= string.Empty;
            Data ??= Array.Empty<byte>();

            if (TryReadRegistryValue(NtPath, ValueName, Wow64View, out ValueNode Existing)
                && Existing.Type == Type
                && (Existing.Data ?? Array.Empty<byte>()).AsSpan().SequenceEqual(Data))
                return;

            SetRegistryValue(NtPath, ValueName, Type, Data, Wow64View);
        }

        private void SetVolatileRegistryString(string NtPath, string ValueName, int Type, string Value)
        {
            AddVolatileRegistryKey(NtPath);
            SetRegistryValue(NtPath, ValueName, Type, Encoding.Unicode.GetBytes((Value ?? string.Empty) + "\0"));
        }

        private void SetVolatileRegistryDword(string NtPath, string ValueName, uint Value)
        {
            AddVolatileRegistryKey(NtPath);
            SetRegistryValue(NtPath, ValueName, 4, BitConverter.GetBytes(Value));
        }

        private void AddSyntheticDirectory(string Path)
        {
            if (string.IsNullOrWhiteSpace(Path))
                return;

            string Normalized = Path.Replace('/', '\\').TrimEnd('\\');
            if (Normalized.Length == 2 && Normalized[1] == ':')
                Normalized += "\\";

            SyntheticDirectories.Add(Normalized);

            // The first process of the session made it, and a folder that the guest removed since stays gone.
            if (ProcessInheritance.IsLaunched)
                return;

            // Answering a query is not enough, creating a file under one of these needs the directory to exist.
            string HostPath = GeneralHelper.IO.ResolveVirtualHostPath(Normalized, BinaryFormat.PE);
            if (string.IsNullOrEmpty(HostPath))
                return;

            try
            {
                Directory.CreateDirectory(HostPath);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[WinSysHelper] Failed to create the profile directory {Normalized}: {Error.Message}");
            }
        }

        public bool IsSyntheticDirectory(string Path)
        {
            if (string.IsNullOrWhiteSpace(Path))
                return false;

            string Normalized = Path.Replace('/', '\\').TrimEnd('\\');
            if (Normalized.Length == 2 && Normalized[1] == ':')
                Normalized += "\\";

            if (SyntheticDirectories.Contains(Normalized))
                return true;

            return false;
        }

        private void InitializeSyntheticKnownFolderDescriptions()
        {
            const string Root = "\\Registry\\Machine\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\FolderDescriptions";
            AddSyntheticRegistryKey(Root);

            AddSyntheticKnownFolder(Root, "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "Profile", string.Empty, string.Empty, 2);
            AddSyntheticKnownFolder(Root, "{F1B32785-6FBA-4FCF-9D55-7B8E7F157091}", "Local AppData", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "AppData\\Local", 4);
            AddSyntheticKnownFolder(Root, "{3EB685DB-65F9-4CF6-A03A-E3EF65729F3D}", "Roaming AppData", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "AppData\\Roaming", 4);
            AddSyntheticKnownFolder(Root, "{FDD39AD0-238F-46AF-ADB4-6C85480369C7}", "Documents", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "Documents", 4);
            AddSyntheticKnownFolder(Root, "{B4BFCC3A-DB2C-424C-B029-7FE99A87C641}", "Desktop", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "Desktop", 4);
            AddSyntheticKnownFolder(Root, "{374DE290-123F-4565-9164-39C4925E467B}", "Downloads", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "Downloads", 4);
            AddSyntheticKnownFolder(Root, "{33E28130-4E1E-4676-835A-98395C3BC3BB}", "Pictures", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "Pictures", 4);
            AddSyntheticKnownFolder(Root, "{4BD8D571-6D19-48D3-BE97-422220080E43}", "Music", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "Music", 4);
            AddSyntheticKnownFolder(Root, "{18989B1D-99B5-455B-841C-AB7C74E4DDFC}", "Videos", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "Videos", 4);
            AddSyntheticKnownFolder(Root, "{4C5C32FF-BB9D-43B0-B5B4-2D72E54EAAA4}", "SavedGames", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "Saved Games", 4);
            AddSyntheticKnownFolder(Root, "{A520A1A4-1780-4FF6-BD18-167343C5AF16}", "LocalAppDataLow", "{5E6C858F-0E22-4760-9AFE-EA3317B67173}", "AppData\\LocalLow", 4);
        }

        private void AddSyntheticKnownFolder(string Root, string Guid, string Name, string ParentFolder, string RelativePath, uint Category)
        {
            string Key = Root + "\\" + Guid;
            AddSyntheticRegistryKey(Key);
            SetSyntheticRegistryString(Key, "Name", 1, Name);
            SetSyntheticRegistryDword(Key, "Category", Category);
            SetSyntheticRegistryDword(Key, "Attributes", 0x10);
            SetSyntheticRegistryDword(Key, "DefinitionFlags", 0);
            SetSyntheticRegistryString(Key, "LocalizedName", 2, Name);
            SetSyntheticRegistryString(Key, "Tooltip", 2, Name);
            SetSyntheticRegistryString(Key, "Icon", 2, "%SystemRoot%\\system32\\imageres.dll,-3");
            SetSyntheticRegistryString(Key, "Security", 1, string.Empty);

            if (!string.IsNullOrEmpty(ParentFolder))
                SetSyntheticRegistryString(Key, "ParentFolder", 1, ParentFolder);

            if (!string.IsNullOrEmpty(RelativePath))
                SetSyntheticRegistryString(Key, "RelativePath", 1, RelativePath);

            string PropertyBag = Key + "\\PropertyBag";
            AddSyntheticRegistryKey(PropertyBag);
            SetSyntheticRegistryString(PropertyBag, "ThisPCPolicy", 1, "Show");
        }

        // Activating these classes needs CoreMessagingRegistrar calls that Brovan does not serve, so their keys read as absent.
        private const string UnclaimedActivatableClassNamespace = "\\WindowsRuntime\\ActivatableClassId\\Windows.Gaming.Input.";

        private bool IsRegistryPathDeleted(string NtPath)
        {
            if (string.IsNullOrEmpty(NtPath))
                return true;

            return NtPath.Contains(UnclaimedActivatableClassNamespace, StringComparison.OrdinalIgnoreCase);
        }

        public bool RegistryKeyExists(string NtPath, out Hive Hive, out RegistryHiveReader.HiveKey Key, out bool TempOnly)
        {
            return RegistryKeyExists(NtPath, out Hive, out Key, out TempOnly, out _);
        }

        // ResolvedPath is the spelling a write has to target, which the Wow64 redirect can change.
        public bool RegistryKeyExists(string NtPath, out Hive Hive, out RegistryHiveReader.HiveKey Key, out bool TempOnly, out string ResolvedPath)
        {
            return RegistryKeyExists(NtPath, Emulator.IsX86Guest, out Hive, out Key, out TempOnly, out ResolvedPath);
        }

        private const uint KeyWow64_64Key = 0x0100;
        private const uint KeyWow64_32Key = 0x0200;

        // NT: a relative name under a key that is already past the SOFTWARE redirection point keeps that key's view.
        internal bool OpensInWow64View(AccessMask DesiredAccess, WinRegKey Parent)
        {
            // kernelbase, not the kernel, serves KEY_WOW64_32KEY to a 64-bit program.
            if (!Emulator.IsX86Guest)
                return false;

            uint Access = (uint)DesiredAccess;
            if ((Access & KeyWow64_64Key) != 0)
                return false;

            if ((Access & KeyWow64_32Key) != 0)
                return true;

            return Parent == null || !Parent.NativeView && !TryApplyWow64RegistryRedirect(NormalizeNtRegistryPath(Parent.FullPath), out _, out _);
        }

        internal bool RegistryKeyExists(string NtPath, bool Wow64View, out Hive Hive, out RegistryHiveReader.HiveKey Key, out bool TempOnly, out string ResolvedPath)
        {
            string Normalized = RegistryLinks.Follow(NormalizeNtRegistryPath(NtPath));

            if (Wow64View && TryApplyWow64RegistryRedirect(Normalized, out string Redirected, out bool Strict))
            {
                bool Exists = RegistryKeyExistsExact(Redirected, out Hive, out Key, out TempOnly);
                if (Exists || Strict)
                {
                    ResolvedPath = Redirected;
                    return Exists;
                }
            }

            ResolvedPath = Normalized;
            return RegistryKeyExistsExact(Normalized, out Hive, out Key, out TempOnly);
        }

        // NT shares SOFTWARE\Classes between the views, but not these keys in it.
        private static readonly string[] Wow64ClassKeys = { "CLSID", "DirectShow", "Interface", "Media Type", "MediaFoundation" };

        // Strict is false where the key of the 64-bit view serves when the 32-bit view has none.
        private bool TryApplyWow64RegistryRedirect(string NtPath, out string Redirected, out bool Strict)
        {
            Redirected = null;
            Strict = false;
            if (string.IsNullOrEmpty(NtPath))
                return false;

            // NT shares HKCU\Software between the 32-bit and 64-bit views.
            const string SoftwareRoot = "\\Registry\\Machine\\SOFTWARE";
            if (!NtPath.StartsWith(SoftwareRoot, StringComparison.OrdinalIgnoreCase))
                return false;

            int SoftwareEnd = SoftwareRoot.Length;
            if (NtPath.Length != SoftwareEnd && (NtPath.Length <= SoftwareEnd || NtPath[SoftwareEnd] != '\\'))
                return false;

            string Tail = NtPath.Length > SoftwareEnd ? NtPath.Substring(SoftwareEnd + 1) : string.Empty;
            if (Tail.Length == 0)
                return false;

            int Separator = Tail.IndexOf('\\');
            string FirstSegment = Separator < 0 ? Tail : Tail.Substring(0, Separator);
            if (FirstSegment.Equals("Wow6432Node", StringComparison.OrdinalIgnoreCase))
                return false;

            if (FirstSegment.Equals("Classes", StringComparison.OrdinalIgnoreCase))
            {
                string ClassKey = Separator < 0 ? string.Empty : Tail.Substring(Separator + 1).Split('\\', 2)[0];
                Strict = Array.Exists(Wow64ClassKeys, Name => Name.Equals(ClassKey, StringComparison.OrdinalIgnoreCase));
                if (Strict)
                    Redirected = NtPath.Insert(SoftwareEnd + 1 + Separator, "\\WOW6432Node");
                return Strict;
            }

            Redirected = RegistryLinks.Follow(NtPath.Substring(0, SoftwareEnd) + "\\Wow6432Node\\" + Tail);
            return true;
        }

        private bool RegistryKeyExistsExact(string NtPath, out Hive Hive, out RegistryHiveReader.HiveKey Key, out bool TempOnly)
        {
            Hive = null;
            Key = default;
            TempOnly = false;

            NtPath = NormalizeNtRegistryPath(NtPath);
            if (string.IsNullOrEmpty(NtPath))
                return false;

            if (IsRegistryPathDeleted(NtPath))
                return false;

            if (IsVirtualRegistryRoot(NtPath))
            {
                TempOnly = true;
                return true;
            }

            bool IsVolatile = VolatileRegistryKeys.TryGetValue(NtPath, out WinVolatileRegKey Volatile);
            Hive = GetHiveByNtPath(NtPath);

            if (Hive == null)
            {
                if (RegistryManager.IsAppHivePath(NtPath))
                    return false;

                if (!IsVolatile)
                    return false;

                TempOnly = true;
                Hive = Volatile.Hive ?? RegManager.DefaultHive;
                return true;
            }

            Hive.SyncFromDisk();

            if (IsVolatile)
            {
                TempOnly = true;
                if (Volatile.Hive != null)
                    Hive = Volatile.Hive;
            }

            if (Hive.Reader != null)
            {
                string KeyPath = RegManager.NormalizeNtRegistryPath(Hive, NtPath);
                if (string.IsNullOrEmpty(KeyPath))
                    KeyPath = "\\";

                if (Hive.Reader.TryOpenPath(KeyPath, out Key))
                {
                    TempOnly = false;
                    return true;
                }

                // Another process deleted the key under it.
                if (IsVolatile && Volatile.Shadow)
                {
                    VolatileRegistryKeys.Remove(NtPath);
                    TempOnly = false;
                }
            }

            return TempOnly;
        }

        private string GetRegistryParentPath(string NtPath)
        {
            if (string.IsNullOrEmpty(NtPath))
                return null;

            NtPath = NormalizeKeyPath(NtPath);
            int Index = NtPath.LastIndexOf('\\');
            if (Index <= 0)
                return null;

            return NtPath.Substring(0, Index);
        }

        private bool TryGetRegistryValues(WinRegKey RegKey, out List<ValueNode> Values)
        {
            Values = new List<ValueNode>();

            if (RegKey == null)
                return false;

            DropStaleRegistryCache(RegKey);

            if (RegKey.CachedValues != null)
            {
                Values = RegKey.CachedValues;
                return true;
            }

            string NtPath = NormalizeNtRegistryPath(RegKey.FullPath);
            if (string.IsNullOrEmpty(NtPath) || IsRegistryPathDeleted(NtPath))
                return false;

            OrderedDictionary<string, ValueNode> Merged = new(StringComparer.OrdinalIgnoreCase);

            if (RegKey.Hive != null && RegKey.Hive.Reader != null && RegKey.HasParsedKey)
            {
                List<ValueNode> Stored = RegKey.Hive.Read(RegKey.ParsedKey, static (Reader, Key) =>
                {
                    List<ValueNode> Found = new();
                    for (int i = 0; Reader.TryEnumerateValueFull(Key, i, out string Name, out int Type, out byte[] Data); i++)
                        Found.Add(new ValueNode { Name = Name ?? string.Empty, Type = Type, Data = Data ?? Array.Empty<byte>() });
                    return Found;
                });

                foreach (ValueNode Node in Stored)
                    Merged[Node.Name] = Node;
            }

            if (VolatileRegistryKeys.TryGetValue(NtPath, out WinVolatileRegKey Volatile))
            {
                if (Volatile.DeletedValues != null)
                {
                    foreach (string Deleted in Volatile.DeletedValues)
                        Merged.Remove(Deleted);
                }

                foreach (var Pair in Volatile.Values)
                {
                    ValueNode Value = Pair.Value;
                    Merged[Pair.Key] = new ValueNode { Name = Value.Name, Type = Value.Type, Data = Value.Data == null ? Array.Empty<byte>() : (byte[])Value.Data.Clone() };
                }
            }

            Values = new List<ValueNode>(Merged.Values);
            RegKey.CachedValues = Values;
            return true;
        }

        // Nothing in memory adds to what the hive holds or hides it, so a listing reads the hive in place and keeps no copy.
        private bool HiveHoldsValues(WinRegKey RegKey) => RegKey.HasParsedKey && VolatileRegistryKeys.Find(NormalizeNtRegistryPath(RegKey.FullPath)) == null;

        private bool HiveHoldsSubKeys(WinRegKey RegKey)
        {
            if (!RegKey.HasParsedKey)
                return false;

            string NtPath = NormalizeNtRegistryPath(RegKey.FullPath);
            return VolatileRegistryKeys.ChildrenOf(NtPath).Count == 0 && RegistryLinks.ChildrenOf(NtPath).Count == 0;
        }

        public bool TryCollectRegistrySubKeyNames(WinRegKey RegKey, out List<string> Names)
        {
            Names = null;

            if (RegKey == null)
                return false;

            DropStaleRegistryCache(RegKey);

            if (RegKey.CachedSubKeyNames != null)
            {
                Names = RegKey.CachedSubKeyNames;
                return true;
            }

            string NtPath = NormalizeNtRegistryPath(RegKey.FullPath);
            if (string.IsNullOrEmpty(NtPath) || IsRegistryPathDeleted(NtPath))
                return false;

            Names = new List<string>(RegKey.HasParsedKey && RegKey.ParsedKey != null ? Math.Max(0, RegKey.ParsedKey.SubKeyCount) : 0);
            AddVirtualRegistrySubKeys(NtPath, Names);

            if (RegKey.Hive != null && RegKey.Hive.Reader != null && RegKey.HasParsedKey)
            {
                Dictionary<string, int> SubKeyNames = RegKey.Hive.Read(RegKey.ParsedKey,
                    static (Reader, Key) => Reader.TryGetSubKeyNames(ref Key, out Dictionary<string, int> Found) ? Found : null);

                if (SubKeyNames != null)
                {
                    foreach (string SubKeyName in SubKeyNames.Keys)
                        Names.Add(SubKeyName);
                }
            }

            Names.AddRange(VolatileRegistryKeys.ChildrenOf(NtPath));
            Names.AddRange(RegistryLinks.ChildrenOf(NtPath));

            Names.Sort(StringComparer.OrdinalIgnoreCase);

            for (int i = Names.Count - 1; i > 0; i--)
            {
                if (string.Equals(Names[i], Names[i - 1], StringComparison.OrdinalIgnoreCase))
                    Names.RemoveAt(i);
            }

            RegKey.CachedSubKeyNames = Names;
            return true;
        }

        // Another emulator process moves the hive reader's generation, not this counter, so both are watched.
        private void DropStaleRegistryCache(WinRegKey RegKey)
        {
            Hive Hive = RegKey.Hive;
            Hive?.SyncFromDisk();

            uint HiveGeneration = Hive != null ? Hive.ReaderGeneration : 0;

            if (RegKey.CachedGeneration == RegistryGeneration && RegKey.CachedHiveGeneration == HiveGeneration)
                return;

            RegKey.CachedGeneration = RegistryGeneration;
            RegKey.CachedHiveGeneration = HiveGeneration;
            RegKey.CachedSubKeyNames = null;
            RegKey.CachedValues = null;
        }

        public bool TryEnumerateRegistrySubKey(WinRegKey RegKey, int Index, out string Name)
        {
            Name = null;

            if (RegKey != null && HiveHoldsSubKeys(RegKey))
            {
                Name = RegKey.Hive.Read((RegKey.ParsedKey, Index),
                    static (Reader, Asked) => Reader.TryGetSubKeyNameAt(Asked.ParsedKey, Asked.Index, out string Found) ? Found : null);
                return Name != null;
            }

            if (Index < 0 || !TryCollectRegistrySubKeyNames(RegKey, out List<string> Names) || Index >= Names.Count)
                return false;

            Name = Names[Index];
            return true;
        }

        private bool HasRegistrySubKeys(WinRegKey RegKey, string NtPath)
        {
            if (IsVirtualRegistryRoot(NtPath))
                return true;

            if (RegKey.Hive != null && RegKey.Hive.Reader != null && RegKey.HasParsedKey
                && RegKey.Hive.Reader.TryQueryKeyHeader(RegKey.ParsedKey, out int SubKeyCount, out _, out _)
                && SubKeyCount > 0)
                return true;

            return VolatileRegistryKeys.ChildrenOf(NtPath).Count != 0;
        }

        private string GetRegistryKeyNameFromPath(string NtPath)
        {
            if (string.IsNullOrEmpty(NtPath))
                return string.Empty;

            NtPath = NormalizeKeyPath(NtPath);
            int Index = NtPath.LastIndexOf('\\');
            if (Index < 0 || Index == NtPath.Length - 1)
                return NtPath.Trim('\\');

            return NtPath.Substring(Index + 1);
        }

        public bool TryQueryRegistryKeyFullInfo(WinRegKey RegKey, out int SubKeyCount, out int ValueCount, out int MaxSubKeyNameChars, out int MaxValueNameChars, out int MaxValueDataBytes)
        {
            return TryQueryRegistryKeyFullInfo(RegKey, out SubKeyCount, out ValueCount, out MaxSubKeyNameChars, out MaxValueNameChars, out MaxValueDataBytes, out _);
        }

        public bool TryQueryRegistryKeyFullInfo(WinRegKey RegKey, out int SubKeyCount, out int ValueCount, out int MaxSubKeyNameChars, out int MaxValueNameChars, out int MaxValueDataBytes, out string Name)
        {
            SubKeyCount = 0;
            ValueCount = 0;
            MaxSubKeyNameChars = 0;
            MaxValueNameChars = 0;
            MaxValueDataBytes = 0;
            Name = null;

            if (!TryGetRegistryKeyName(RegKey, out Name))
                return false;

            RegistryHiveReader.HiveKeySizes Sizes = !RegKey.HasParsedKey ? default : RegKey.Hive.Read(RegKey.ParsedKey,
                static (Reader, Key) => Reader.TryGetKeySizes(Key, out RegistryHiveReader.HiveKeySizes Found) ? Found : default);
            SubKeyCount = Sizes.SubKeys;
            ValueCount = Sizes.Values;
            MaxSubKeyNameChars = Sizes.LongestSubKeyName / 2;
            MaxValueNameChars = Sizes.LongestValueName / 2;
            MaxValueDataBytes = Sizes.LargestValue;

            if (!HiveHoldsSubKeys(RegKey) && TryCollectRegistrySubKeyNames(RegKey, out List<string> SubKeyNames))
            {
                SubKeyCount = SubKeyNames.Count;
                foreach (string SubKeyName in SubKeyNames)
                {
                    if (!string.IsNullOrEmpty(SubKeyName) && SubKeyName.Length > MaxSubKeyNameChars)
                        MaxSubKeyNameChars = SubKeyName.Length;
                }
            }

            if (!HiveHoldsValues(RegKey) && TryGetRegistryValues(RegKey, out List<ValueNode> Values))
            {
                ValueCount = Values.Count;
                foreach (ValueNode Value in Values)
                {
                    string ValueName = Value.Name ?? string.Empty;
                    int DataLength = Value.Data == null ? 0 : Value.Data.Length;
                    if (ValueName.Length > MaxValueNameChars)
                        MaxValueNameChars = ValueName.Length;
                    if (DataLength > MaxValueDataBytes)
                        MaxValueDataBytes = DataLength;
                }
            }

            return true;
        }

        public bool TryGetRegistryValue(WinRegKey RegKey, string ValueName, out ValueNode Value)
        {
            Value = null;

            if (RegKey == null)
                return false;

            string NtPath = NormalizeNtRegistryPath(RegKey.FullPath);
            if (string.IsNullOrEmpty(NtPath) || IsRegistryPathDeleted(NtPath))
                return false;

            if (ValueName == null)
                ValueName = string.Empty;

            if (VolatileRegistryKeys.TryGetValue(NtPath, out WinVolatileRegKey Volatile))
            {
                if (Volatile.Values.TryGetValue(ValueName, out ValueNode VolatileValue))
                {
                    Value = new ValueNode { Name = VolatileValue.Name, Type = VolatileValue.Type, Data = VolatileValue.Data == null ? Array.Empty<byte>() : (byte[])VolatileValue.Data.Clone() };
                    return true;
                }

                if (Volatile.DeletedValues != null && Volatile.DeletedValues.Contains(ValueName))
                    return false;
            }

            if (RegKey.Hive != null && RegKey.Hive.Reader != null && RegKey.HasParsedKey)
                Value = RegKey.Hive.Read((RegKey.ParsedKey, ValueName),
                    static (Reader, Asked) => Reader.TryGetValue(Asked.ParsedKey, Asked.ValueName, out ValueNode Found) ? Found : null);

            return Value != null;
        }

        public bool TryReadRegistryValue(string NtPath, string ValueName, out ValueNode Value)
        {
            return TryReadRegistryValue(NtPath, ValueName, Emulator.IsX86Guest, out Value);
        }

        internal bool TryReadNativeRegistryValue(string NtPath, string ValueName, out ValueNode Value)
        {
            return TryReadRegistryValue(NtPath, ValueName, false, out Value);
        }

        private bool TryReadRegistryValue(string NtPath, string ValueName, bool Wow64View, out ValueNode Value)
        {
            Value = null;

            WinRegKey RegKey = ResolveRegistryKey(NtPath, Wow64View);
            return RegKey != null && TryGetRegistryValue(RegKey, ValueName, out Value);
        }

        internal List<ValueNode> ReadRegistryValues(string NtPath)
        {
            TryGetRegistryValues(ResolveRegistryKey(NtPath, false), out List<ValueNode> Values);
            return Values;
        }

        public bool TryReadRegistryString(string NtPath, string ValueName, out string Text)
        {
            Text = null;
            if (!TryReadRegistryValue(NtPath, ValueName, out ValueNode Value) || Value.Type != RegSz)
                return false;

            Text = DecodeRegistryString(Value.Data);
            return true;
        }

        internal uint ReadRegistryDword(WinRegKey RegKey, string ValueName)
        {
            return TryGetRegistryValue(RegKey, ValueName, out ValueNode Value) && Value.Type == RegDword
                && Value.Data != null && Value.Data.Length >= sizeof(uint)
                ? BinaryPrimitives.ReadUInt32LittleEndian(Value.Data)
                : 0;
        }

        internal static string DecodeRegistryString(byte[] Data)
        {
            if (Data == null)
                return string.Empty;

            ReadOnlySpan<char> Text = MemoryMarshal.Cast<byte, char>(Data.AsSpan(0, Data.Length & ~1));
            int End = Text.IndexOf('\0');
            return (End >= 0 ? Text.Slice(0, End) : Text).ToString();
        }

        public bool TryGetRegistryKeyName(WinRegKey RegKey, out string Name)
        {
            Name = null;

            if (RegKey == null)
                return false;

            string NtPath = NormalizeNtRegistryPath(RegKey.FullPath);
            if (string.IsNullOrEmpty(NtPath) || IsRegistryPathDeleted(NtPath))
                return false;

            Name = GetRegistryKeyNameFromPath(NtPath);
            if (string.IsNullOrEmpty(Name) && RegKey.Hive != null && RegKey.Hive.Reader != null && RegKey.HasParsedKey)
                RegKey.Hive.Reader.TryQueryKeyHeader(RegKey.ParsedKey, out _, out _, out Name);

            return true;
        }

        public bool TryEnumerateRegistryValueBasic(WinRegKey RegKey, int Index, out string ValueName, out int ValueType, out int DataLength)
        {
            ValueName = null;
            ValueType = 0;
            DataLength = 0;

            if (RegKey != null && HiveHoldsValues(RegKey))
            {
                RegistryHiveReader.RawHiveValue Raw = RegKey.Hive.Read((RegKey.ParsedKey, Index),
                    static (Reader, Asked) => Reader.TryGetValueAt(Asked.ParsedKey, Asked.Index, out RegistryHiveReader.RawHiveValue Found) ? Found : default);
                ValueName = Raw.Name;
                ValueType = Raw.Type;
                DataLength = Raw.DataLength;
                return ValueName != null;
            }

            if (!TryGetRegistryValues(RegKey, out List<ValueNode> Values) || Index < 0 || Index >= Values.Count)
                return false;

            ValueNode Value = Values[Index];
            ValueName = Value.Name ?? string.Empty;
            ValueType = Value.Type;
            DataLength = Value.Data == null ? 0 : Value.Data.Length;
            return true;
        }

        public bool TryEnumerateRegistryValueFull(WinRegKey RegKey, int Index, out string ValueName, out int ValueType, out byte[] Data)
        {
            ValueName = null;
            ValueType = 0;
            Data = null;

            if (RegKey != null && HiveHoldsValues(RegKey))
            {
                (ValueName, ValueType, Data) = RegKey.Hive.Read((RegKey.ParsedKey, Index),
                    static (Reader, Asked) => Reader.TryEnumerateValueFull(Asked.ParsedKey, Asked.Index, out string Name, out int Type, out byte[] Found) ? (Name, Type, Found) : default);
                return ValueName != null;
            }

            if (!TryGetRegistryValues(RegKey, out List<ValueNode> Values) || Index < 0 || Index >= Values.Count)
                return false;

            ValueNode Value = Values[Index];
            ValueName = Value.Name ?? string.Empty;
            ValueType = Value.Type;
            Data = Value.Data == null ? Array.Empty<byte>() : (byte[])Value.Data.Clone();
            return true;
        }

        internal bool IsX86Guest => Emulator.IsX86Guest;

        public bool CreateRegistryKeyPath(string NtPath, bool Volatile, out bool CreatedNew)
        {
            return CreateRegistryKeyPath(NtPath, Volatile, Emulator.IsX86Guest, out CreatedNew);
        }

        internal bool CreateNativeRegistryKeyPath(string NtPath, bool Volatile, out bool CreatedNew)
        {
            return CreateRegistryKeyPath(NtPath, Volatile, false, out CreatedNew);
        }

        // NT has no stable key under a volatile one.
        internal bool CreateRegistryKeyPath(string NtPath, bool Volatile, bool Wow64View, out bool CreatedNew)
        {
            CreatedNew = false;

            NtPath = NormalizeNtRegistryPath(NtPath);
            if (string.IsNullOrEmpty(NtPath))
                return false;

            NtPath = RegistryLinks.Follow(NtPath);

            // NT creates a key of the 32-bit view under Wow6432Node, even when the 64-bit view has it.
            if (Wow64View && TryApplyWow64RegistryRedirect(NtPath, out string Redirected, out _))
            {
                NtPath = Redirected;
                Wow64View = false;
            }

            if (RegistryKeyExists(NtPath, Wow64View, out Hive Existing, out _, out _, out string ResolvedPath))
            {
                // A key on disk still needs its memory side, or a volatile write would reach the hive.
                if (Volatile)
                    GetOrAddVolatileRegistryKey(ResolvedPath, Existing);

                return true;
            }

            string ParentPath = GetRegistryParentPath(NtPath);
            if (string.IsNullOrEmpty(ParentPath))
                return false;

            // A parent that is there keeps its own values where they are.
            if (!RegistryKeyExists(ParentPath, Wow64View, out _, out _, out _, out _) && !CreateRegistryKeyPath(ParentPath, Volatile, Wow64View, out _))
                return false;

            Hive Hive = GetHiveByNtPath(NtPath);
            if (Hive == null && RegistryManager.IsAppHivePath(NtPath))
                return false;

            bool ParentVolatile = VolatileRegistryKeys.TryGetValue(ParentPath, out WinVolatileRegKey ParentEntry) && !ParentEntry.Shadow;

            if (Volatile || Hive == null || !Hive.Writable || ParentVolatile)
            {
                VolatileRegistryKeys.Set(NtPath, new WinVolatileRegKey { Hive = Hive });
            }
            else
            {
                string Relative = RegManager.NormalizeNtRegistryPath(Hive, NtPath);
                if (string.IsNullOrEmpty(Relative) || !Hive.CreateKey(Relative, out _))
                    return false;
            }

            CreatedNew = true;
            RegistryGeneration++;
            CompleteRegistryNotifications(ParentPath, 0x00000001);
            return true;
        }

        internal bool DeleteRegistryKey(WinRegKey Key, out RegistryDeleteStatus Status)
        {
            Status = RegistryDeleteStatus.NotFound;

            WinRegKey RegKey = ResolveNativeRegistryKey(Key.FullPath);
            if (RegKey == null)
                return false;

            string NtPath = RegKey.FullPath;

            if (HasRegistrySubKeys(RegKey, NtPath))
            {
                Status = RegistryDeleteStatus.HasSubKeys;
                return false;
            }

            bool Removed = VolatileRegistryKeys.Remove(NtPath);

            Hive Hive = RegKey.Hive;
            if (Hive != null && Hive.Writable)
            {
                string Relative = RegManager.NormalizeNtRegistryPath(Hive, NtPath);
                if (!string.IsNullOrEmpty(Relative) && Hive.DeleteKey(Relative))
                    Removed = true;
            }

            if (!Removed)
            {
                Status = Hive != null && !Hive.Writable ? RegistryDeleteStatus.NotWritable : RegistryDeleteStatus.NotFound;
                return false;
            }

            Status = RegistryDeleteStatus.Deleted;
            RegistryGeneration++;

            string ParentPath = GetRegistryParentPath(NtPath);
            CompleteRegistryNotifications(!string.IsNullOrEmpty(ParentPath) ? ParentPath : NtPath, 0x00000001);
            return true;
        }

        private WinVolatileRegKey GetOrAddVolatileRegistryKey(string NtPath, Hive Hive)
        {
            if (!VolatileRegistryKeys.TryGetValue(NtPath, out WinVolatileRegKey Volatile))
            {
                Volatile = new WinVolatileRegKey { Hive = Hive, Shadow = true };
                VolatileRegistryKeys.Set(NtPath, Volatile);
            }

            return Volatile;
        }

        public bool SetRegistryValue(string NtPath, string ValueName, int Type, byte[] Data)
        {
            return SetRegistryValue(NtPath, ValueName, Type, Data, Emulator.IsX86Guest);
        }

        internal bool SetNativeRegistryValue(string NtPath, string ValueName, int Type, byte[] Data)
        {
            return SetRegistryValue(NtPath, ValueName, Type, Data, false);
        }

        internal bool SetRegistryValue(WinRegKey Key, string ValueName, int Type, byte[] Data)
        {
            // A key handle's path is already in its caller's view.
            return SetRegistryValue(Key.FullPath, ValueName, Type, Data, false, FromGuest: true);
        }

        private bool SetRegistryValue(string NtPath, string ValueName, int Type, byte[] Data, bool Wow64View, bool FromGuest = false)
        {
            NtPath = NormalizeNtRegistryPath(NtPath);
            if (string.IsNullOrEmpty(NtPath))
                return false;

            if (!RegistryKeyExists(NtPath, Wow64View, out Hive Hive, out _, out _, out string ResolvedPath))
                return false;

            ValueName ??= string.Empty;
            Data ??= Array.Empty<byte>();

            // Over a key on disk, memory holds only the values that Brovan put there. The guest's own go to the disk.
            if (VolatileRegistryKeys.TryGetValue(ResolvedPath, out WinVolatileRegKey Volatile)
                && !(FromGuest && Volatile.Shadow && Hive is { Writable: true } && !Volatile.Values.ContainsKey(ValueName)))
            {
                Volatile.Values[ValueName] = new ValueNode { Name = ValueName, Type = Type, Data = Data };
                Volatile.DeletedValues?.Remove(ValueName);
            }
            else if (Hive != null && Hive.Writable)
            {
                string Relative = RegManager.NormalizeNtRegistryPath(Hive, ResolvedPath);
                if (string.IsNullOrEmpty(Relative) || !Hive.SetValue(Relative, ValueName, Type, Data))
                    return false;
            }
            else
            {
                WinVolatileRegKey Shadow = GetOrAddVolatileRegistryKey(ResolvedPath, Hive);
                Shadow.Values[ValueName] = new ValueNode { Name = ValueName, Type = Type, Data = Data };
                Shadow.DeletedValues?.Remove(ValueName);
            }

            RegistryGeneration++;
            CompleteRegistryNotifications(NtPath, 0x00000004);
            return true;
        }

        // Update must take no other lock and make no registry call through this helper, so no two hive locks nest.
        internal bool TryUpdateHive(Hive Hive, Func<HiveUpdate, bool> Update)
        {
            if (Hive == null || !Hive.Writable)
                return false;

            List<HiveChange> Changes = new List<HiveChange>();
            bool Updated = Hive.TryUpdate(Update, Changes);
            NoteHiveChanges(Hive.NtMountPoint, Changes);
            return Updated;
        }

        // Under KernelLock, for changes another view of the hive made, also when that update failed part way.
        internal void NoteHiveChanges(string MountPoint, List<HiveChange> Changes)
        {
            if (Changes.Count == 0)
                return;

            RegistryGeneration++;
            foreach ((string RelativePath, uint Filter) in Changes)
                CompleteRegistryNotifications(RelativePath == "\\" ? MountPoint : MountPoint + RelativePath, Filter);
        }

        public bool DeleteRegistryValue(string NtPath, string ValueName)
        {
            return DeleteRegistryValue(NtPath, ValueName, Emulator.IsX86Guest);
        }

        internal bool DeleteRegistryValue(WinRegKey Key, string ValueName)
        {
            return DeleteRegistryValue(Key.FullPath, ValueName, false);
        }

        private bool DeleteRegistryValue(string NtPath, string ValueName, bool Wow64View)
        {
            NtPath = NormalizeNtRegistryPath(NtPath);
            if (string.IsNullOrEmpty(NtPath))
                return false;

            if (!RegistryKeyExists(NtPath, Wow64View, out Hive Hive, out RegistryHiveReader.HiveKey Key, out _, out string ResolvedPath))
                return false;

            ValueName ??= string.Empty;

            bool Removed = false;

            if (VolatileRegistryKeys.TryGetValue(ResolvedPath, out WinVolatileRegKey Volatile))
                Removed = Volatile.Values.Remove(ValueName);

            if (Hive != null && Hive.Writable)
            {
                string Relative = RegManager.NormalizeNtRegistryPath(Hive, ResolvedPath);
                Removed |= !string.IsNullOrEmpty(Relative) && Hive.DeleteValue(Relative, ValueName);
            }
            else if (Hive != null && Key != null && Hive.Reader != null && Hive.Reader.TryGetValue(Key, ValueName, out _))
            {
                WinVolatileRegKey Shadow = GetOrAddVolatileRegistryKey(ResolvedPath, Hive);
                Shadow.DeletedValues ??= new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                Removed |= Shadow.DeletedValues.Add(ValueName);
            }

            if (!Removed)
                return false;

            RegistryGeneration++;
            CompleteRegistryNotifications(NtPath, 0x00000004);
            return true;
        }

        public void RegisterRegistryNotification(WinRegistryNotification Notification)
        {
            if (Notification == null || string.IsNullOrEmpty(Notification.KeyPath))
                return;

            Notification.KeyPath = NormalizeNtRegistryPath(Notification.KeyPath);
            Notification.Event?.MarkKept();
            RegistryNotifications.Add(Notification);
        }

        private bool RegistryNotificationMatches(WinRegistryNotification Notification, string ChangedPath, uint ChangeFilter)
        {
            if (Notification == null || string.IsNullOrEmpty(Notification.KeyPath) || string.IsNullOrEmpty(ChangedPath))
                return false;

            if ((Notification.CompletionFilter & ChangeFilter) == 0)
                return false;

            string NotifyPath = NormalizeNtRegistryPath(Notification.KeyPath);
            ChangedPath = NormalizeNtRegistryPath(ChangedPath);

            if (ChangedPath.Equals(NotifyPath, StringComparison.OrdinalIgnoreCase))
                return true;

            return Notification.WatchTree && ChangedPath.StartsWith(NotifyPath + "\\", StringComparison.OrdinalIgnoreCase);
        }

        public void CompleteRegistryNotifications(string ChangedPath, uint ChangeFilter)
        {
            NlsUserInfo?.RegistryChanged(Emulator, ChangedPath, ChangeFilter);

            if (RegistryNotifications.Count == 0)
                return;

            List<WinRegistryNotification> Completed = RegistryNotifications
                .Where(Notification => RegistryNotificationMatches(Notification, ChangedPath, ChangeFilter))
                .ToList();

            foreach (WinRegistryNotification Notification in Completed)
            {
                if (Notification.IoStatusBlock != 0 && Emulator.IsRegionMapped(Notification.IoStatusBlock, 0x10))
                    WriteIoStatusBlock(Emulator, Notification.IoStatusBlock, NTSTATUS.STATUS_SUCCESS, 0);

                if (Notification.Event != null)
                {
                    Notification.Event.SetState(true);
                    Notification.Event.ReleaseKept();
                }
                else if (Notification.KeyHandle != 0)
                {
                    WinRegKey Key = HandleManager.GetObjectByHandle<WinRegKey>(Notification.KeyHandle);
                    if (Key != null)
                    {
                        using RankedLock.Scope StateScope = Key.EnterStateScope();
                        Key.NotifySignaled = true;
                    }
                }

                RegistryNotifications.Remove(Notification);
            }
        }

        public WinRegKey ResolveRegistryKey(string NtPath) => ResolveRegistryKey(NtPath, Emulator.IsX86Guest);

        // The 64-bit view, which a 64-bit Windows service reads for a guest of either width.
        internal WinRegKey ResolveNativeRegistryKey(string NtPath) => ResolveRegistryKey(NtPath, false);

        private WinRegKey ResolveRegistryKey(string NtPath, bool Wow64View)
        {
            NtPath = NormalizeNtRegistryPath(NtPath);
            if (string.IsNullOrEmpty(NtPath))
                return null;

            NtPath = RegistryLinks.Follow(NtPath);

            if (Wow64View && TryApplyWow64RegistryRedirect(NtPath, out string Redirected, out bool Strict))
            {
                WinRegKey RedirectedKey = ResolveExactRegistryKey(Redirected);
                if (RedirectedKey != null || Strict)
                    return RedirectedKey;
            }

            return ResolveExactRegistryKey(NtPath);
        }

        private WinRegKey ResolveExactRegistryKey(string NtPath)
        {
            if (!RegistryKeyExistsExact(NtPath, out Hive Hive, out RegistryHiveReader.HiveKey Key, out bool TempOnly))
                return null;

            return new WinRegKey
            {
                FullPath = NtPath,
                Hive = Hive,
                ParsedKey = Key,
                HasParsedKey = !TempOnly && Hive != null && Hive.Reader != null,
                MemoryKey = TempOnly ? VolatileRegistryKeys.Find(NtPath) : null
            };
        }

        // NT answers every use of such a handle with STATUS_KEY_DELETED, also when a new key has the name.
        internal bool IsRegistryKeyDeleted(WinRegKey Key)
        {
            if (Key.HasParsedKey)
                return !Key.Hive.Read(Key.ParsedKey, static (Reader, Parsed) => Reader.IsLive(Parsed));

            return Key.MemoryKey != null && !ReferenceEquals(VolatileRegistryKeys.Find(Key.FullPath), Key.MemoryKey);
        }

        public WinHandle OpenRegistryKey(string NtPath, AccessMask Permissions)
        {
            return OpenRegistryKey(NtPath, Permissions, Emulator.IsX86Guest);
        }

        internal WinHandle OpenRegistryKey(string NtPath, AccessMask Permissions, bool Wow64View, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            WinRegKey RegKey = ResolveRegistryKey(NtPath, Wow64View);
            if (RegKey == null)
                return null;

            // A key open grants every right it asks for, with the generic rights mapped to key rights.
            TryGrantObjectAccess(Permissions, ObjectAccessKind.Key, AccessMask.KeyAllAccess, out AccessMask Granted);
            WinHandle Handle = HandleManager.AddHandle(RegKey, Granted, Flags);

            RegKey.NativeView = Emulator.IsX86Guest && !Wow64View;
            RegKey.AppHive = RegKey.Hive?.App;
            if (RegKey.AppHive != null)
                RegKey.AppHive.LiveKeys++;

            return Handle;
        }

        internal NTSTATUS LoadAppHive(string FilePath, string MountName, bool ReadOnly, bool Private, AccessMask DesiredAccess, out WinHandle Root)
        {
            Root = null;
            FilePath = FilePath.Replace('/', '\\').TrimEnd('\0');

            AppHive Existing = RegManager.FindAppHiveByFile(FilePath);
            if (Existing != null)
            {
                if (Existing.Private || Private || (!ReadOnly && Existing.ReadOnly))
                    return NTSTATUS.STATUS_SHARING_VIOLATION;

                Root = OpenRegistryKey(Existing.MountName, DesiredAccess);
                return Root != null ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_REGISTRY_IO_FAILED;
            }

            if (RegManager.IsAppHiveMounted(MountName))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            AccessMask FileAccess = NtCreateFile.MapGenericAccess((uint)(ReadOnly ? AccessMask.GenericRead : AccessMask.GenericRead | AccessMask.GenericWrite));
            NTSTATUS Status = NtOpenFile.PrepareExisting(Emulator, ref FilePath, ref FileAccess, 0, NtOpenFile.FILE_NON_DIRECTORY_FILE,
                out WindowsFileStream Stream, out _);

            bool Created = false;
            if (Status == NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND && !ReadOnly && Stream != null)
            {
                try
                {
                    Stream.WriteAllBytes(RegistryManager.BuildAppHive(GeneralHelper.IO.GetWindowsFileName(FilePath), MountName));
                    Created = true;
                    Status = NTSTATUS.STATUS_SUCCESS;
                }
                catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
                {
                    Utils.LogError($"[-] Could not create the application hive \"{FilePath}\": {Error.Message}");
                    Status = NTSTATUS.STATUS_ACCESS_DENIED;
                }
            }

            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Stream?.Dispose();
                return Status;
            }

            // A file this load created goes away again unless the load completes.
            WinFile Record = new WinFile
            {
                Path = FilePath,
                Real = true,
                FileStream = Stream,
                GrantedAccess = FileAccess,
                ShareAccess = 0,
                DeleteOnClose = Created
            };
            RegisterOpenFile(Record);

            string HostPath;
            try
            {
                if (!ReadOnly)
                    Stream.MaterializeWriteStore();

                HostPath = ReadOnly ? Stream.EffectiveReadHostPath : Stream.WriteHostPath;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[-] Could not copy the application hive \"{FilePath}\" up: {Error.Message}");
                ReleaseFileObject(Record);
                return NTSTATUS.STATUS_ACCESS_DENIED;
            }

            if (!RegManager.TryMount(HostPath, MountName, FilePath, ReadOnly, Private, out AppHive Entry, out bool Full))
            {
                ReleaseFileObject(Record);
                return Full ? NTSTATUS.STATUS_INSUFFICIENT_RESOURCES : NTSTATUS.STATUS_REGISTRY_IO_FAILED;
            }

            Entry.FileRecord = Record;
            RegistryGeneration++;

            Root = OpenRegistryKey(MountName, DesiredAccess);
            if (Root == null)
            {
                UnloadAppHive(Entry);
                return NTSTATUS.STATUS_REGISTRY_IO_FAILED;
            }

            Record.DeleteOnClose = false;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal void UnloadAppHives()
        {
            foreach (AppHive Entry in RegManager.MountedAppHives)
                UnloadAppHive(Entry);
        }

        private void ReleaseAppHiveKey(WinRegKey Key)
        {
            AppHive Entry = Key.AppHive;
            if (Entry == null)
                return;

            Key.AppHive = null;
            if (--Entry.LiveKeys == 0)
                UnloadAppHive(Entry);
        }

        private void UnloadAppHive(AppHive Entry)
        {
            string MountName = Entry.MountName;
            if (!RegManager.Unmount(Entry))
                return;

            if (Entry.FileRecord is WinFile Record)
                ReleaseFileObject(Record);

            VolatileRegistryKeys.RemoveUnder(MountName);

            for (int Index = RegistryNotifications.Count - 1; Index >= 0; Index--)
            {
                if (RegistryManager.IsUnderKey(RegistryNotifications[Index].KeyPath, MountName))
                {
                    RegistryNotifications[Index].Event?.ReleaseKept();
                    RegistryNotifications.RemoveAt(Index);
                }
            }

            RegistryGeneration++;
        }

        public WinHandle CreateEventHandle(string? Name, uint EventType, bool InitialState, AccessMask Permissions, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            WinEvent Ev = new WinEvent { Name = string.IsNullOrEmpty(Name) ? GenerateAnonymousObjectName("Event_") : Name, Signaled = InitialState, EventType = EventType };
            if (!string.IsNullOrEmpty(Name))
                AddNamedObject(Ev);

            return OpenObjectHandle(Ev, Permissions, Flags);
        }

        public WinHandle CreateTimerHandle(string? Name, TIMER_TYPE TimerType, AccessMask Permissions, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            WinTimer Timer = new WinTimer
            {
                Name = string.IsNullOrEmpty(Name) ? GenerateAnonymousObjectName("Timer_") : Name,
                TimerType = TimerType,
                Signaled = false,
                Active = false
            };

            if (!string.IsNullOrEmpty(Name))
                AddNamedObject(Timer);

            return OpenObjectHandle(Timer, Permissions, Flags);
        }

        public WinHandle CreateIRTimerHandle(uint Attributes, AccessMask Permissions)
        {
            WinIRTimer Timer = new WinIRTimer
            {
                Name = GenerateAnonymousObjectName("Timer_"),
                Attributes = Attributes,
                TimerType = (Attributes & WinIRTimer.NotificationAttribute) != 0 ? TIMER_TYPE.NotificationTimer : TIMER_TYPE.SynchronizationTimer,
            };

            return OpenObjectHandle(Timer, Permissions);
        }

        public WinTimer? GetTimerByHandle(ulong Handle, AccessMask Purpose)
        {
            return HandleManager.GetObjectByHandle<WinTimer>(Handle, HandleType.TimerHandle, Purpose);
        }

        public WinEvent? GetEventByHandle(ulong Handle, AccessMask Purpose)
        {
            return ReferenceObjectByHandle(Handle, Purpose, out WinEvent Event) == NTSTATUS.STATUS_SUCCESS ? Event : null;
        }

        public WinHandle CreateJobHandle(string? Name, AccessMask Permissions, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            WinJob Job = new WinJob { Name = string.IsNullOrEmpty(Name) ? GenerateAnonymousObjectName("Job_") : Name };
            if (!string.IsNullOrEmpty(Name))
                AddNamedObject(Job);

            return OpenObjectHandle(Job, Permissions, Flags);
        }

        public WinJob? GetJobByHandle(ulong Handle, AccessMask Purpose)
        {
            return HandleManager.GetObjectByHandle<WinJob>(Handle, HandleType.JobHandle, Purpose);
        }

        public NTSTATUS QueryProcessInJob(ulong ProcessHandle, ulong JobHandle)
        {
            NTSTATUS Status = ResolveProcessHandle(ProcessHandle, AccessMask.ProcessQueryLimitedInformation, out WinProcess Process);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            WinJob Job = null;
            if (JobHandle != 0)
            {
                IHandleObject Object = HandleManager.GetObjectByHandle(JobHandle);
                if (Object == null)
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                Job = Object as WinJob;
                if (Job == null)
                    return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;
            }

            if (Process.Job == null || (Job != null && !Process.Job.IsWithin(Job)))
                return NTSTATUS.STATUS_PROCESS_NOT_IN_JOB;

            return NTSTATUS.STATUS_PROCESS_IN_JOB;
        }

        public NTSTATUS AssignProcessToJobHandle(ulong JobHandle, ulong ProcessHandle)
        {
            NTSTATUS Status = ReferenceObjectByHandle(JobHandle, AccessMask.JobObjectAssignProcess, out WinJob Job);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = ResolveProcessHandle(ProcessHandle, AccessMask.ProcessSetQuota | AccessMask.ProcessTerminate, out WinProcess Process);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!IsProcessAlive(Process))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Status = Job.Assign(Process);
            PublishJobMembers();
            return Status;
        }

        private bool JobMembersPublished;

        internal void PublishJobMembers()
        {
            List<MemberIncarnation> Members = new List<MemberIncarnation>();
            foreach (WinProcess Process in WinProcesses)
            {
                if (Process.Remote is { EndLatched: false } Remote && Process.Job != null && Process.Job.EndsMembersOnClose())
                    Members.Add(Remote.Incarnation);
            }

            if (Members.Count == 0 && !JobMembersPublished)
                return;

            JobMembersPublished = Members.Count != 0;
            GuestSession.PublishJobMembers(Members.ToArray());
        }

        // Statuses follow ObReferenceObjectByHandle.
        internal NTSTATUS ReferenceObjectByHandle<T>(ulong Handle, AccessMask RequiredAccess, out T Object) where T : class, IHandleObject
        {
            return ReferenceObjectByHandle(Handle, RequiredAccess, out Object, out _, out _);
        }

        internal NTSTATUS ReferenceOptionalObjectByHandle<T>(ulong Handle, AccessMask RequiredAccess, out T Object) where T : class, IHandleObject
        {
            Object = null;
            return Handle == 0 ? NTSTATUS.STATUS_SUCCESS : ReferenceObjectByHandle(Handle, RequiredAccess, out Object);
        }

        internal NTSTATUS ReferenceObjectByHandle<T>(ulong Handle, AccessMask RequiredAccess, out T Object, out AccessMask GrantedAccess) where T : class, IHandleObject
        {
            return ReferenceObjectByHandle(Handle, RequiredAccess, out Object, out _, out GrantedAccess);
        }

        internal IHandleObject GetPseudoHandleObject(ulong Handle)
        {
            if (Handle == HandleManager.CurrentProcess || (Handle == HandleManager.CurrentProcess32 && PointerSize == 4))
                return OwnProcess;

            if (Handle == HandleManager.CurrentThread || (Handle == HandleManager.CurrentThread32 && PointerSize == 4))
                return Emulator.CurrentThread;

            return null;
        }

        internal NTSTATUS ReferenceObjectByHandle<T>(ulong Handle, AccessMask RequiredAccess, out T Object, out ulong Key, out AccessMask GrantedAccess) where T : class, IHandleObject
        {
            Object = null;
            GrantedAccess = AccessMask.None;

            if (Handle >= HandleManager.CurrentThread32 && GetPseudoHandleObject(Handle) is IHandleObject Own)
            {
                Key = 0;
                if (Own is not T Named)
                    return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

                Object = Named;
                GrantedAccess = Own is WinProcess ? AccessMask.ProcessAllAccess : AccessMask.ThreadAllAccess;
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (!HandleManager.TryGetHandle(Handle, out Key, out HandleEntry Entry) || Entry.Object == null || Entry.Object is WinUncarriedHandle)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            GrantedAccess = Entry.Permissions;

            if (Entry.Object is not T Referenced)
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

            if (!HandleManager.Grants(Entry.Permissions, RequiredAccess))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Object = Referenced;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // Statuses follow ObReferenceObjectByHandle.
        internal NTSTATUS ResolveProcessHandle(ulong ProcessHandle, AccessMask RequiredAccess, out WinProcess Process)
        {
            Process = null;

            if (HandleManager.IsCurrentProcessPseudoHandle(ProcessHandle))
            {
                Process = OwnProcess;
                return Process != null ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_HANDLE;
            }

            IHandleObject Object = HandleManager.GetObjectByHandle(ProcessHandle);
            if (Object == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Object is not WinProcess Target)
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

            // NT grants the limited query right with the full one.
            bool Granted = HandleManager.GetPermissionsByHandle(ProcessHandle) == AccessMask.GiveTemp ||
                HandleManager.CheckAccess(ProcessHandle, RequiredAccess) ||
                (RequiredAccess == AccessMask.ProcessQueryLimitedInformation && HandleManager.CheckAccess(ProcessHandle, AccessMask.ProcessQueryInformation));

            if (!Granted)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Process = Target;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // A call on this process's address space runs without KernelLock, on the process resolved here.
        internal WinSyscallDomain ResolveAddressSpaceCall(ulong ProcessHandle, AccessMask RequiredAccess)
        {
            if (ResolveProcessHandle(ProcessHandle, RequiredAccess, out WinProcess Process) != NTSTATUS.STATUS_SUCCESS || !IsOwnProcess(Process))
                return WinSyscallDomain.KernelLock;

            KeepResolvedProcess(ProcessHandle, Process);
            return WinSyscallDomain.Self;
        }

        // The process slot is apart from the object slot, so a call can resolve a process and an object.
        internal void KeepResolvedProcess(ulong ProcessHandle, WinProcess Process)
        {
            CallState State = Call;
            State.ResolvedProcessHandle = ProcessHandle;
            State.ResolvedProcess = Process;
        }

        internal WinProcess? TakeResolvedProcess(ulong ProcessHandle)
        {
            CallState State = Call;
            WinProcess? Process = State.ResolvedProcess;
            State.ResolvedProcess = null;
            return State.ResolvedProcessHandle == ProcessHandle ? Process : null;
        }

        internal NTSTATUS TakeOrResolveProcess(ulong ProcessHandle, AccessMask RequiredAccess, out WinProcess Process)
        {
            WinProcess? Resolved = TakeResolvedProcess(ProcessHandle);
            if (Resolved == null)
                return ResolveProcessHandle(ProcessHandle, RequiredAccess, out Process);

            Process = Resolved;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static bool IsProcessAlive(WinProcess Process)
        {
            if (Process == null)
                return false;

            return Process.Remote != null ? !Process.Remote.HasExited : Process.ExitTime == 0;
        }

        public WinHandle CreateSemaphoreHandle(string? Name, int InitialCount, int MaximumCount, AccessMask Permissions, ObjectHandleFlags Flags = ObjectHandleFlags.None)
        {
            WinSemaphore Semaphore = new WinSemaphore
            {
                Name = string.IsNullOrEmpty(Name) ? GenerateAnonymousObjectName("Semaphore_") : Name,
                CurrentCount = InitialCount,
                MaximumCount = MaximumCount
            };

            if (!string.IsNullOrEmpty(Name))
                AddNamedObject(Semaphore);

            return OpenObjectHandle(Semaphore, Permissions, Flags);
        }

        public WinSemaphore? GetSemaphoreByHandle(ulong Handle, AccessMask Purpose)
        {
            return HandleManager.GetObjectByHandle<WinSemaphore>(Handle, HandleType.SemaphoreHandle, Purpose);
        }

        public WinHandle CreateSectionHandle(string? Name, ulong Size, uint Protection, uint Attributes, string Path, ulong BackingAddress, AccessMask Permissions, IntPtr Storage = default,
            string SharedMemoryPath = null)
            => CreateSectionHandle(Name, Size, Protection, Attributes, Path, BackingAddress, Permissions, Storage, SharedMemoryPath, null);

        internal WinHandle CreateSectionHandle(string? Name, ulong Size, uint Protection, uint Attributes, string Path, ulong BackingAddress, AccessMask Permissions, IntPtr Storage,
            string SharedMemoryPath, SectionFill Fill)
            => OpenSectionHandle(CreateUnopenedSection(Name, Size, Protection, Attributes, Path, BackingAddress, Storage, SharedMemoryPath, Fill), Name, Permissions);

        internal WinSection CreateUnopenedSection(string? Name, ulong Size, uint Protection, uint Attributes, string Path, ulong BackingAddress, IntPtr Storage,
            string SharedMemoryPath, SectionFill Fill)
        {
            WinSection Sec = CreateSection(Name, Size, Protection, Attributes, Path, BackingAddress, Storage, SharedMemoryPath);
            Sec.Fill = Fill;
            return Sec;
        }

        internal WinHandle OpenSectionHandle(WinSection Sec, string? Name, AccessMask Permissions)
        {
            if (!string.IsNullOrEmpty(Name))
                AddNamedObject(Sec);

            return OpenObjectHandle(Sec, Permissions);
        }

        // Lasting memory opens by its location after its maker ended, which the memory of a named section needs.
        internal IntPtr AllocateSessionStorage(ulong Size, out string Location, bool Lasting = false)
        {
            GuestSharedMemory Memory = GuestSharedMemory.Create(Size, Lasting);
            Location = Memory?.Location;
            IntPtr Storage = AdoptSessionMemory(Memory, Size);
            if (Storage == IntPtr.Zero)
                Location = null;

            return Storage;
        }

        // Owns Memory, even when the backend refuses it.
        internal IntPtr AdoptSessionMemory(GuestSharedMemory Memory, ulong Size)
        {
            if (Memory == null)
                return IntPtr.Zero;

            IntPtr Storage = Memory.BackingFile != null
                ? Emulator._emulator.AdoptSharedStorage(Memory.Pointer, Size, Memory, Memory.BackingFile, Memory.FileOffset)
                : Emulator._emulator.AdoptSharedStorage(Memory.Pointer, Size, Memory);
            if (Storage == IntPtr.Zero)
                Memory.Dispose();

            return Storage;
        }

        // Session memory of a section is a file of its size that every member maps whole.
        internal const ulong MaxSessionSectionBytes = uint.MaxValue;

        // Moves Storage, so host code must not keep a pointer into it.
        // A section that reads its file as views map it is filled first (HandleTransfer.TryWrite).
        internal unsafe bool TryShareSectionStorage(WinSection Section)
        {
            if (Section.Fill?.IsComplete == false)
                return false;

            using RankedLock.Scope AddressHold = Emulator.AddressSpace.Hold();
            if (Section.SharedMemoryPath != null)
                return true;

            if (Section.Storage == IntPtr.Zero || Section.BackingAddress != 0 || Section.IsImage || Section.Size > MaxSessionSectionBytes)
                return false;

            ulong StorageSize = Emulator.AlignToPageSize(Section.Size);
            IntPtr Shared = AllocateSessionStorage(StorageSize, out string Location);
            if (Shared == IntPtr.Zero)
                return false;

            using ProcessorHold Hold = Emulator._emulator.HoldProcessorsOutOfGuest();
            Buffer.MemoryCopy((void*)Section.Storage, (void*)Shared, StorageSize, StorageSize);

            List<WinSectionView> Views = Section.Views;
            int Moved = 0;
            while (Views != null && Moved < Views.Count && Emulator.RebackRangeWithHostMemory(Views[Moved].Base, Views[Moved].Size, Shared + (nint)Views[Moved].Offset))
                Moved++;

            if (Views != null && Moved < Views.Count)
            {
                // The failed view goes back too.
                for (int Index = 0; Index <= Moved; Index++)
                {
                    WinSectionView View = Views[Index];
                    if (!Emulator.RebackRangeWithHostMemory(View.Base, View.Size, Section.Storage + (nint)View.Offset))
                        Utils.LogError($"[WinSysHelper] The view at 0x{View.Base:X} lost its section storage.");
                }

                Emulator._emulator.ReleaseSharedStorage(Shared);
                Utils.LogError($"[WinSysHelper] The view at 0x{Views[Moved].Base:X} could not move to shared memory.");
                return false;
            }

            Emulator._emulator.ReleaseSharedStorage(Section.Storage);
            Section.Storage = Shared;
            Section.SharedMemoryPath = Location;
            return true;
        }

        internal WinSection CreateTransferredSection(ulong Size, uint Protection, uint Attributes, string? Path, IntPtr Storage, string SharedMemoryPath)
            => CreateSection(null, Size, Protection, Attributes, Path, 0, Storage, SharedMemoryPath);

        // The proxy of a named section record, in the name table before its first handle.
        internal WinSection CreateSharedSection(string Name, ulong Size, uint Protection, uint Attributes, IntPtr Storage, string SharedMemoryPath, SharedEventKey Key)
        {
            WinSection Section = CreateSection(Name, Size, Protection, Attributes, null, 0, Storage, SharedMemoryPath);
            Section.Shared = Key;
            AddNamedObject(Section);
            return Section;
        }

        // The section has no handle, so unmapping the view frees it.
        public ulong MapUnnamedSectionView(ReadOnlySpan<byte> Data, MemoryProtection Protection) => MapUnnamedSectionView((ulong)Data.Length, Data, Protection, out _);

        internal ulong MapUnnamedSectionView(ulong Size, ReadOnlySpan<byte> Data, MemoryProtection Protection, out WinSection? Section)
        {
            Section = null;
            ulong Base = Emulator.MapUniqueAddress(Size, Protection);
            if (Base == 0)
                return 0;

            if (!Data.IsEmpty && !Emulator._emulator.WriteMemory(Base, Data))
            {
                Emulator.UnmapMemoryRegion(Base);
                return 0;
            }

            Section = CreateSection(null, Size, (uint)ConvertInternalToWinProtect(Protection), 0, null, Base, IntPtr.Zero, MappedViews: 1, BackingViews: 1);
            return Base;
        }

        // The guest may have unmapped the view and put another one at its address.
        internal void UnmapUnnamedSectionView(ulong Base, WinSection Section)
        {
            UnmapTail Tail = default;
            using (Emulator.AddressSpace.Hold())
            {
                if (IsSectionViewAt(Base, Section, out int Index))
                    UnmapIndexedView(Base, Index, out Tail);
            }

            FinishUnmap(Tail);
        }

        internal bool IsSectionViewAt(ulong Base, WinSection Section)
        {
            using (Emulator.AddressSpace.Hold())
                return IsSectionViewAt(Base, Section, out _);
        }

        private bool IsSectionViewAt(ulong Base, WinSection Section, out int Index)
        {
            Index = FindSectionRangeIndex(Base);
            return Index >= 0 && SectionRanges[Index].Base == Base && SectionRanges[Index].Section == Section;
        }

        // The counts are set before the section is published, so no writer changes them outside the address space lock.
        private WinSection CreateSection(string? Name, ulong Size, uint Protection, uint Attributes, string Path, ulong BackingAddress, IntPtr Storage,
            string SharedMemoryPath = null, int MappedViews = 0, int BackingViews = 0)
        {
            if (string.IsNullOrEmpty(Name))
                Name = GenerateAnonymousObjectName("Section_");

            WinSection Sec = new WinSection
            {
                Name = Name,
                Size = Size,
                Protection = Protection,
                Attributes = Attributes,
                Path = Path,
                FileStream = string.IsNullOrEmpty(Path) ? null : WindowsFileStream.FromGuestPath(Path),
                BackingAddress = BackingAddress,
                Storage = Storage,
                SharedMemoryPath = SharedMemoryPath,
                MappedViewCount = MappedViews,
                BackingViewCount = BackingViews,
            };

            if (Sec.IsImage && !string.IsNullOrEmpty(Path))
            {
                AttachImageSectionIdentity(Sec, Path);
                Sec.ImageHostPath = ImageHostPathOf(Sec.FileStream!);
            }

            WinSections.Add(Sec);
            if (BackingAddress != 0)
                TrackSectionRange(BackingAddress, Size, SectionRangeKind.Backing, Sec);

            return Sec;
        }

        private WinSection NlsLocaleSection;

        // A null name selects the unnamed locale.nls section.
        internal WinSection GetNlsSection(string Name, string GuestPath, out NTSTATUS Status)
        {
            const uint SEC_COMMIT = 0x08000000;

            WinSection Section = Name != null ? FindSectionByName(Name, null) : NlsLocaleSection;
            if (Section != null)
            {
                Status = NTSTATUS.STATUS_SUCCESS;
                return Section;
            }

            // NT: native system directory, no WOW64 redirection.
            using WindowsFileStream Stream = WindowsFileStream.FromGuestPath(GuestPath, false, true);
            ulong Size = Stream.ExistsAsFile ? (ulong)Stream.Length : 0;
            if (Size == 0 || Size > uint.MaxValue)
            {
                Status = NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
                return null;
            }

            IntPtr Storage = Emulator._emulator.AllocateSharedStorage(Emulator.AlignToPageSize(Size));
            if (Storage == IntPtr.Zero)
            {
                Status = NTSTATUS.STATUS_COMMITMENT_LIMIT;
                return null;
            }

            if (!NtCreateSection.CopyToStorage(Stream, Storage, Size))
            {
                Emulator._emulator.ReleaseSharedStorage(Storage);
                Status = NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
                return null;
            }

            // NT keeps these sections for the life of the system.
            Section = CreateSection(Name, Size, PAGE_READONLY, SEC_COMMIT, null, 0, Storage, MappedViews: 1);

            if (Name == null)
                NlsLocaleSection = Section;

            Status = NTSTATUS.STATUS_SUCCESS;
            return Section;
        }

        internal WinSection GetCodePageNlsSection(uint CodePage, out NTSTATUS Status)
        {
            return GetNlsSection($@"\NLS\NlsSectionCP{CodePage}", $@"C:\Windows\System32\C_{CodePage}.NLS", out Status);
        }

        private unsafe bool TryGetSingleByteCodePage(uint CodePage, out SingleByteCodePage Table)
        {
            Table = default;

            WinSection Section = GetCodePageNlsSection(CodePage, out _);
            if (Section == null || Section.Storage == IntPtr.Zero || Section.Size > int.MaxValue || Section.Fill?.IsComplete == false)
                return false;

            return SingleByteCodePage.TryParse(new ReadOnlySpan<byte>((void*)Section.Storage, (int)Section.Size), out Table);
        }

        // NT: CPTABLEINFO, RtlInitCodePageTable over a C_*.NLS file.
        private readonly ref struct SingleByteCodePage
        {
            private const int HeaderWords = 13;
            private const int TableBytes = OemTranslationTableSize * 2;
            private const int WideCharTableBytes = 0x10000;

            private readonly ReadOnlySpan<byte> MultiByteTable;
            private readonly ReadOnlySpan<byte> GlyphTable;
            private readonly ReadOnlySpan<byte> WideCharTable;
            private readonly byte DefaultChar;
            private readonly char TransDefaultChar;

            private SingleByteCodePage(ReadOnlySpan<byte> MultiByteTable, ReadOnlySpan<byte> GlyphTable, ReadOnlySpan<byte> WideCharTable,
                byte DefaultChar, char TransDefaultChar)
            {
                this.MultiByteTable = MultiByteTable;
                this.GlyphTable = GlyphTable;
                this.WideCharTable = WideCharTable;
                this.DefaultChar = DefaultChar;
                this.TransDefaultChar = TransDefaultChar;
            }

            public static bool TryParse(ReadOnlySpan<byte> File, out SingleByteCodePage Table)
            {
                Table = default;

                if (File.Length < HeaderWords * 2)
                    return false;

                int HeaderBytes = BinaryPrimitives.ReadUInt16LittleEndian(File) * 2;
                ushort MaximumCharacterSize = BinaryPrimitives.ReadUInt16LittleEndian(File.Slice(4));
                if (HeaderBytes < HeaderWords * 2 || MaximumCharacterSize != 1)
                    return false;

                int MultiByteOffset = HeaderBytes + 2;
                int GlyphFlagOffset = MultiByteOffset + TableBytes;
                if (GlyphFlagOffset + 2 > File.Length)
                    return false;

                int WideCharOffset = MultiByteOffset + BinaryPrimitives.ReadUInt16LittleEndian(File.Slice(HeaderBytes)) * 2;
                if (WideCharOffset > File.Length - WideCharTableBytes)
                    return false;

                ReadOnlySpan<byte> Glyphs = default;
                if (BinaryPrimitives.ReadUInt16LittleEndian(File.Slice(GlyphFlagOffset)) != 0)
                {
                    if (GlyphFlagOffset + 2 + TableBytes > File.Length)
                        return false;

                    Glyphs = File.Slice(GlyphFlagOffset + 2, TableBytes);
                }

                Table = new SingleByteCodePage(File.Slice(MultiByteOffset, TableBytes), Glyphs, File.Slice(WideCharOffset, WideCharTableBytes),
                    (byte)BinaryPrimitives.ReadUInt16LittleEndian(File.Slice(6)), (char)BinaryPrimitives.ReadUInt16LittleEndian(File.Slice(10)));
                return true;
            }

            public char ToUnicode(byte Value, bool UseGlyphs)
            {
                ReadOnlySpan<byte> Source = UseGlyphs && !GlyphTable.IsEmpty ? GlyphTable : MultiByteTable;
                return (char)BinaryPrimitives.ReadUInt16LittleEndian(Source.Slice(Value * 2));
            }

            public byte ToMultiByte(char Value) => WideCharTable[Value];

            // NT: kernelbase GetMBDefault.
            public byte FromUnicode(char Value, byte Replacement)
            {
                byte Result = WideCharTable[Value];
                return Result == DefaultChar && Value != TransDefaultChar ? Replacement : Result;
            }
        }

        public WinSection FindSectionByName(string FullName, string ShortName)
        {
            for (int Index = 0; Index < WinSections.Count; Index++)
            {
                // The proxy of a named section record is found through the name table, and only while it has a handle.
                WinSection Section = WinSections[Index];
                if (Section == null || string.IsNullOrEmpty(Section.Name) || Section.Shared != null)
                    continue;

                if (!string.IsNullOrEmpty(FullName) && string.Equals(Section.Name, FullName, StringComparison.OrdinalIgnoreCase))
                    return Section;

                if (!string.IsNullOrEmpty(ShortName) && string.Equals(Section.Name, ShortName, StringComparison.OrdinalIgnoreCase))
                    return Section;
            }

            return null;
        }

        public WinSection? GetSectionByHandle(ulong Handle, AccessMask Purpose)
        {
            return HandleManager.GetObjectByHandle<WinSection>(Handle, HandleType.SectionHandle, Purpose);
        }

        internal enum CloseTail
        {
            None,
            KernelLock,
        }

        // What the last close of an object runs. The type and IsNamed do not change once the object is published. An event
        // can become shared after this answer, so a close that used the answer reads IsShared again after its removal.
        internal static CloseTail ClassifyClose(IHandleObject Object) => Object switch
        {
            WinEvent { IsNamed: false, IsShared: false } or WinSemaphore { IsNamed: false, IsShared: false } => CloseTail.None,
            _ => CloseTail.KernelLock,
        };

        // False when the handle now names another object, which the caller closes under KernelLock.
        internal bool TryCloseResolved(ulong Handle, IHandleObject Expected, out NTSTATUS Status, out bool LastHandle)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            switch (HandleManager.TryRemoveHandle(Handle, Expected, out LastHandle))
            {
                case HandleManager.Removal.Removed:
                    if (LastHandle)
                        (Expected as WaitableHandleObject)?.LeaveRing0();
                    return true;
                case HandleManager.Removal.Protected:
                    Status = NTSTATUS.STATUS_HANDLE_NOT_CLOSABLE;
                    return true;
                case HandleManager.Removal.Missing:
                    Status = NTSTATUS.STATUS_INVALID_HANDLE;
                    return true;
                default:
                    return false;
            }
        }

        public void CloseHandle(ulong Handle)
        {
            WinSection? ClosingSection = null;
            IHandleObject? ClosingSyncObject = null;

            if (HandleManager.TryGetHandle(Handle, out ulong Key, out HandleEntry Entry))
            {
                if (Entry.Object != null && Entry.Object.ObjectType == HandleType.FileHandle)
                {
                    WinFile Closing = Entry.Object as WinFile;
                    if (Closing?.Handler?.Target is IWinDeviceFile DeviceFile && HandleManager.CountHandlesByObjectId(Closing.ObjectId) <= 1)
                        DeviceFile.Closed(Emulator, Closing);

                    if (Closing == null)
                        ClosingSyncObject = Entry.Object;

                    if (Closing != null && !Closing.Device && !string.IsNullOrEmpty(Closing.Path))
                    {
                        if (HandleManager.CountHandlesByObjectId(Closing.ObjectId) <= 1)
                            ReleaseFileObject(Closing);
                    }
                }
                else if (Entry.Object != null && Entry.Object.ObjectType == HandleType.SectionHandle)
                {
                    ClosingSection = Entry.Object as WinSection;
                }
                else
                {
                    ClosingSyncObject = Entry.Object;
                    if (Entry.Object is WinPort Served)
                        AlpcMessaging.ReleaseServedClient(Emulator, Served, Key);
                }
            }

            HandleManager.TryRemoveHandle(Handle, out _, out bool LastHandle);
            if (LastHandle)
                (Entry.Object as WaitableHandleObject)?.LeaveRing0();
            if (Entry.Object == null || ClassifyClose(Entry.Object) == CloseTail.None)
                return;

            if (LastHandle)
            {
                RemoveNamedObject(Entry.Object);
                if (Entry.Object is WinFile ClosedFile)
                    WinFiles.Remove(ClosedFile);
                else if (Entry.Object is WinRegKey ClosedKey)
                    ReleaseAppHiveKey(ClosedKey);
            }

            if (ClosingSyncObject is WinJob ClosingJob && (ClosingJob.LimitFlags & NtTerminateJobObject.JobLimitKillOnJobClose) != 0 && !HandleManager.HasHandleToObject(ClosingJob))
                NtTerminateJobObject.TerminateMembers(Emulator, ClosingJob, 0, true);

            if (LastHandle)
                ForgetLastHandleObject(ClosingSyncObject);

            if (ClosingSection != null)
            {
                // NT: the name went with the last handle, and the views keep the section. A later section of the same name
                // is another object, and handles are counted by the object's name, so this one gives its name up.
                if (LastHandle && ClosingSection.Shared != null)
                {
                    SharedObjectClient.ClosedNamed(Emulator, ClosingSection);
                    ClosingSection.Name = GenerateAnonymousObjectName("Section_");
                }

                ReleaseSectionIfUnreferenced(ClosingSection);
            }
        }

        // NT: IopCloseFile runs the cleanup under the file object lock. A delete on close reaches every open of the path,
        // each under its own lock, so it runs after.
        internal void ReleaseFileObject(WinFile Closing, bool Passing = false)
        {
            bool Delete;
            GeneralHelper.IO.HostFileStamp HostFile;
            using (Closing.ObjectLock.EnterScope())
            {
                if (Closing.CleanedUp)
                    return;

                KernelFiles?.ReleaseFile(Closing);
                Closing.Fcb.ReleaseLocksOf(Closing);
                Delete = Closing.EndDeleteState(Passing, out HostFile) && !Closing.Unlinked;
                if (!Delete)
                    Closing.ReleaseFileStream();

                Closing.CleanedUp = true;
            }

            if (Closing.Watch != null)
                PendingIo.CompleteFile(Emulator, Closing, NTSTATUS.STATUS_NOTIFY_CLEANUP);
            Closing.EndWatch();

            UnregisterOpenFile(Closing);
            if (Closing.Unlinked)
                return;

            // NT: only a POSIX delete frees the name now. Any other goes with the last open of the file.
            string Name = Closing.RegisteredPath;
            bool Others = !string.IsNullOrEmpty(Name) && OpenFilesByPath.ContainsKey(Name);
            if (Delete && Others && !Closing.PosixDelete)
            {
                Closing.Fcb.DeletePending = true;
                Closing.ReleaseFileStream();
                Delete = false;
            }

            if (Delete || (!Others && Closing.Fcb.DeletePending))
                ApplyDeleteOnClose(Closing, HostFile);
            NoteDeletePending(Name);
        }

        internal bool FilesRanDown { get; private set; }

        internal void EndDirectoryWatches()
        {
            foreach (WinFile File in WinFiles)
                File.EndWatch();
        }

        // The watcher of a Linux host does not hear that its own folder goes.
        internal void EndWatchesOfRemoved(string Path)
        {
            if (string.IsNullOrEmpty(Path) || !OpenFilesByPath.TryGetValue(Path, out List<WinFile> Opens))
                return;

            foreach (WinFile File in Opens)
                File.Watch?.EndRemoved();
        }

        // Under KernelLock. NT closes the handles of a process before its exit can be seen. A held file is on its way to
        // another process.
        internal void RunDownFiles()
        {
            if (FilesRanDown)
                return;

            FilesRanDown = true;
            foreach (WinFile File in WinFiles)
            {
                File.EndWatch();
                if (File.Shared != null || File.DeleteOnClose || File.DeletePending)
                    ReleaseFileObject(File, HandleManager.IsHeld(File));
                else if (File.Pipe != null && !HandleManager.IsHeld(File))
                    File.Pipe.Dispose();
            }

            foreach (WinFile File in WinFiles)
            {
                if (File.Fcb.DeletePending)
                    ReleaseFileObject(File, HandleManager.IsHeld(File));
            }

            AfdRequests.ReleaseAll(Emulator);
        }

        private void ForgetLastHandleObject(IHandleObject? Object)
        {
            if (Object == null)
                return;

            switch (Object)
            {
                case WinSharedMutex Proxy:
                    WinMutexes.Remove(Proxy);
                    SharedObjectClient.Closed(Emulator, Proxy);
                    break;

                case WinMutex Mutex:
                    WinMutexes.Remove(Mutex);
                    break;

                case WinEvent { IsShared: true } Event:
                    SharedObjectClient.Closed(Emulator, Event);
                    break;

                case WinSemaphore { IsShared: true } Semaphore:
                    SharedObjectClient.Closed(Emulator, Semaphore);
                    break;

                case WinObjectDirectory or WinSymbolicLink:
                    SharedObjectClient.ClosedNamed(Emulator, Object);
                    break;

                case WinPort Port:
                    if (Port.IsServer)
                        WinPorts.Remove(Port);
                    AlpcMessaging.PortClosed(Emulator, Port);
                    break;

                case WinPrivateNamespace Namespace:
                    PrivateNamespaces.Remove(Namespace);
                    break;

                case WinDesktop Desktop:
                    Desktop.Station.DesktopClosed(Desktop);
                    break;

                // NT: a process object ends at its last reference, and a job holds one.
                case WinProcess { Adopted: true, Job: null } Sibling:
                    DropSessionProcess(Sibling);
                    break;

                case EmulatedThread Thread:
                    ForgetThreadIfUnreferenced(Thread);
                    break;

                // NT: ExpCloseWorkerFactory shuts the factory down at its last handle, which ends the workers' waits.
                case WinWorkerFactory Factory:
                    WorkerFactoryHelper.Shutdown(Factory);
                    break;

                case WinTimer Timer:
                    NtTimerHelpers.CloseLastTimerHandle(Emulator, Timer);
                    break;

                // NT: IopCloseWaitCompletionPacket cancels a packet that still waits. A queued completion stays queued.
                case WinWaitCompletionPacket Packet:
                {
                    ulong Shared;
                    using (Packet.EnterStateScope())
                    {
                        Shared = Packet.QueuedCompletion ? 0 : Packet.SharedSequence;
                        if (Shared == 0 && Packet.Associated && !Packet.QueuedCompletion)
                            Packet.Disassociate();
                    }

                    if (Shared != 0)
                        SharedObjectClient.DropPacket(Emulator, Packet, Shared);
                    break;
                }

                case ReferencedNtObject Referenced:
                    Referenced.CloseLastHandle(Emulator);
                    break;
            }
        }

        internal bool IsNameOpen(string Path) => OpenFilesByPath.ContainsKey(Path);

        // Under KernelLock, before another file takes the name. UnlinkOpens follows when it has, and ReleaseFileStreams when not.
        internal bool HoldOpens(string Path)
        {
            if (!OpenFilesByPath.TryGetValue(Path, out List<WinFile> Opens))
                return true;

            bool Writes = Opens.Exists(static Open => Open.CanChangeFile);
            foreach (WinFile Open in Opens)
            {
                if (!Open.HoldFile(Writes))
                    return false;
            }

            return true;
        }

        // NT: the file stays with the handles that have it open, and a new file of the name is another one.
        internal void UnlinkOpens(string RegisteredPath, string Path)
        {
            if (string.IsNullOrEmpty(RegisteredPath) || !OpenFilesByPath.Remove(RegisteredPath, out List<WinFile> Opens))
                return;

            KernelFiles?.ReleasePath(Path, null);
            foreach (WinFile Open in Opens)
                Open.Unlink();
            NoteDeletePending(RegisteredPath);
        }

        private void ApplyDeleteOnClose(WinFile Target, in GeneralHelper.IO.HostFileStamp HostFile)
        {
            try
            {
                WindowsFileStream TargetStream = Target.FileStream;
                Target.ReleaseFileStream();
                string VirtualPath = GeneralHelper.IO.ResolveVirtualHostPath(Target.Path, BinaryFormat.PE);
                if (string.IsNullOrEmpty(VirtualPath))
                    return;

                if (!WindowsFileStream.TryGetStoreAttributes(TargetStream, VirtualPath, out FileAttributes Attributes)
                    || ((Attributes & FileAttributes.Directory) != 0) != Target.Directory)
                    return;

                if (HostFile.IsKnown && GeneralHelper.IO.TryGetHostFileStamp(VirtualPath, out GeneralHelper.IO.HostFileStamp Current) && !Current.IsSameFile(HostFile))
                    return;

                if (!Target.Directory)
                    UnlinkOpens(Target.RegisteredPath, Target.Path);
                ReleaseFileStreams(Target.Path, Target.Directory);

                if ((Attributes & FileAttributes.ReadOnly) != 0)
                    File.SetAttributes(VirtualPath, Attributes & ~FileAttributes.ReadOnly);

                if (Target.Directory)
                {
                    Directory.Delete(VirtualPath, false);
                    EndWatchesOfRemoved(Target.Path);
                }
                else
                {
                    File.Delete(VirtualPath);
                }

                UnlinkSectionPaths(Target.Path, Target.Directory);
                WindowsFileStream.InvalidateRemovedEntry(Attributes);

                if ((Emulator.Settings.Flags & LogFlags.Syscall) != 0)
                    Emulator.TriggerEventMessage($"[+] delete-on-close removed \"{Target.Path}\".", LogFlags.Syscall);
            }
            catch (Exception Ex)
            {
                if ((Emulator.Settings.Flags & LogFlags.Syscall) != 0)
                    Emulator.TriggerEventMessage($"[!] delete-on-close failed for \"{Target.Path}\": {Ex.Message}", LogFlags.Syscall);
            }
        }
    }
}
