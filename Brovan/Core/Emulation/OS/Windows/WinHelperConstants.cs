using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Linq;
using System.Text;
using System.Threading.Tasks;
using System.Runtime.InteropServices;
using Brovan.Core.Helpers;
using Brovan.Core.Emulation.OS.SharedHelpers;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    public struct DeviceData
    {
        public byte[] InputBuffer;
        public byte[] OutputBuffer;
        public uint InputLength;
        public uint OutputLength;
        public ulong Information;
        public WinFile File;
        public ulong FileHandle;
        public WinEvent? Event;
        public ulong ApcRoutine;
        public ulong ApcContext;
        public ulong IoStatusBlock;
        public ulong UserBuffer;
        public ulong InputPointer;

        // The handler keeps InputBuffer past the call.
        public bool InputTaken;
    }

    public readonly struct WinPendingIo
    {
        public readonly WinFile File;
        public readonly int ThreadId;
        public readonly WinEvent? Event;
        public readonly ulong ApcRoutine;
        public readonly ulong ApcContext;
        public readonly ulong IoStatusBlock;

        // An IRP with no cancel routine.
        public readonly bool NotCancellable;

        internal static WinPendingIo Start(in DeviceData Data, int ThreadId)
        {
            Data.File?.StartRequest();
            return new WinPendingIo(in Data, ThreadId);
        }

        public WinPendingIo(in DeviceData Data, int ThreadId)
        {
            File = Data.File;
            this.ThreadId = ThreadId;
            Event = Data.Event;
            ApcRoutine = Data.ApcRoutine;
            ApcContext = Data.ApcContext;
            IoStatusBlock = Data.IoStatusBlock;
        }

        public WinPendingIo(WinFile File, int ThreadId, WinEvent? Event, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, bool NotCancellable = false)
        {
            this.File = File;
            this.ThreadId = ThreadId;
            this.Event = Event;
            this.ApcRoutine = ApcRoutine;
            this.ApcContext = ApcContext;
            this.IoStatusBlock = IoStatusBlock;
            this.NotCancellable = NotCancellable;
        }
    }

    internal abstract class ParkedIoRequest
    {
        internal bool Completed;
        internal NTSTATUS Status;

        internal EmulatedThread Thread;

        internal abstract WinFile File { get; }

        internal abstract string WaitLabel { get; }

        internal bool IsLive => !Completed && Thread != null && Thread.State != EmulatedThreadState.Terminated
            && WinEmulatedThread.TryGetState(Thread)?.IoRequest == this;

        // The caller bumps WakeSignal once after all the requests it ends.
        internal void Finish(NTSTATUS Result)
        {
            Status = Result;
            Completed = true;
        }

        internal void Complete(BinaryEmulator Instance, NTSTATUS Result)
        {
            Finish(Result);
            Instance.WakeSignal.Bump();
        }

        // The deadline ended the request. Runs in the wake scan, under the scheduler lock, so it only notes work.
        internal virtual void Expired()
        {
        }
    }

    public enum ConsoleObjectKind : byte
    {
        None = 0,
        Connect,
        Input,
        Output,
        Reference
    }

    // The emulator's own redirected stdin, stdout or stderr.
    public enum HostStreamKind : byte
    {
        None = 0,
        Input,
        Output,
        Error
    }

    [StructLayout(LayoutKind.Explicit, Pack = 1)]
    public struct UserSharedDisplayInfo
    {
        // MonitorFromWindow takes its fast path only while this reads 1.
        [FieldOffset(0x00)]
        public uint Type;

        [FieldOffset(0x08)]
        public ulong PrimaryMonitor;

        [FieldOffset(0x10)]
        public ulong FirstMonitor;

        [FieldOffset(0x18)]
        public int ScreenLeft;

        [FieldOffset(0x1C)]
        public int ScreenTop;

        [FieldOffset(0x20)]
        public int ScreenRight;

        [FieldOffset(0x24)]
        public int ScreenBottom;

        [FieldOffset(0x40)]
        public uint CompositionFlags;
    }

    [StructLayout(LayoutKind.Explicit, Pack = 1)]
    public struct UserPrimaryMonitorInfo
    {
        public const int Size = 0x40;

        [FieldOffset(0x00)]
        public ulong Header;

        [FieldOffset(0x08)]
        public ulong Reserved1;

        [FieldOffset(0x10)]
        public ulong Reserved2;

        [FieldOffset(0x18)]
        public uint Flags;

        [FieldOffset(0x1C)]
        public int MonitorLeft;

        [FieldOffset(0x20)]
        public int MonitorTop;

        [FieldOffset(0x24)]
        public int MonitorRight;

        [FieldOffset(0x28)]
        public int MonitorBottom;

        [FieldOffset(0x2C)]
        public int WorkLeft;

        [FieldOffset(0x30)]
        public int WorkTop;

        [FieldOffset(0x34)]
        public int WorkRight;

        [FieldOffset(0x38)]
        public int WorkBottom;

        [FieldOffset(0x3C)]
        public ushort DpiX;

        [FieldOffset(0x3E)]
        public ushort DpiY;
    }

    public class WinModule
    {
        public BinaryArchitecture Architecture;
        public ulong MappedBase;
        public ulong EntryPoint;
        public ulong OriginalBase;
        public ulong SizeOfImage;
        public string Name;
        public string Path;
        public string CanonicalImagePath;
        public ulong ImageSectionId;
        public ulong CopyAllowanceTaken;
        internal bool KeepsLinkedBase;
        public bool IsSectionView;
        public bool Initialized;
        public Dictionary<ulong, PortableBinarySection> Sections = new Dictionary<ulong, PortableBinarySection>();
        private Dictionary<ulong, string> ExportNames = new Dictionary<ulong, string>();
        private Dictionary<string, ulong> ExportAddresses = new Dictionary<string, ulong>(StringComparer.OrdinalIgnoreCase);

        private sealed record ExportSource(string Path, uint CheckSum, ulong SizeOfImage);

        // The host image whose exports are still to be read into the two tables.
        private ExportSource UnreadExports;

        public Dictionary<ulong, string> Exports
        {
            get
            {
                ReadExports();
                return ExportNames;
            }
        }

        public Dictionary<string, ulong> ExportsByName
        {
            get
            {
                ReadExports();
                return ExportAddresses;
            }
        }

        internal void SetExports(BinaryFile Image)
        {
            if (Image.HeadersOnly)
                UnreadExports = new ExportSource(Image.Location, Image.PE.CheckSum, Image.PE.SizeOfImage);
            else
                ModuleExports.Fill(Image.ExportFunctions, ExportNames, ExportAddresses);
        }

        internal void ShareExports(WinModule Other)
        {
            ExportNames = Other.ExportNames;
            ExportAddresses = Other.ExportAddresses;
            UnreadExports = Other.UnreadExports;
        }

        private void ReadExports()
        {
            if (Volatile.Read(ref UnreadExports) == null)
                return;

            lock (ExportNames)
            {
                ExportSource Source = UnreadExports;
                if (Source == null)
                    return;

                try
                {
                    // The file at the path can be another one by now.
                    using BinaryFile Image = new BinaryFile(Source.Path, true);
                    if (Image.PE.CheckSum == Source.CheckSum && Image.PE.SizeOfImage == Source.SizeOfImage)
                        ModuleExports.Fill(Image.ExportFunctions, ExportNames, ExportAddresses);
                    else
                        Utils.LogError($"[WinModule] {Source.Path} is no longer the file that was mapped, so its exports have no names.");
                }
                catch (Exception Error)
                {
                    Utils.LogError($"[WinModule] The exports of {Source.Path} were not read: {Error.Message}");
                }

                Volatile.Write(ref UnreadExports, null);
            }
        }
    }

    // The tracker rewrites Module from the guest's loader list, so only KernelLock callers read it.
    internal sealed record WinImageView(ulong Base, ulong Size, ulong ImageSectionId, string CanonicalPath, string GuestPath, WinModule Module);

    internal readonly struct MappedImage : IImageReader
    {
        private readonly BinaryEmulator Instance;
        private readonly ulong Base;

        public MappedImage(BinaryEmulator Instance, ulong Base)
        {
            this.Instance = Instance;
            this.Base = Base;
        }

        public bool TryRead(uint Rva, Span<byte> Destination) => Instance._emulator.ReadMemory(Base + Rva, Destination);
    }

    public enum NTSTATUS : uint
    {
        STATUS_SUCCESS = 0x00000000,
        STATUS_WAIT_1 = 0x00000001,
        STATUS_WAIT_2 = 0x00000002,
        STATUS_WAIT_3 = 0x00000003,
        STATUS_WAIT_63 = 0x0000003F,
        STATUS_ABANDONED = 0x00000080,
        STATUS_ABANDONED_WAIT_0 = 0x00000080,
        STATUS_USER_APC = 0x000000C0,
        STATUS_KERNEL_APC = 0x00000100,
        STATUS_ALERTED = 0x00000101,
        STATUS_TIMEOUT = 0x00000102,
        STATUS_PENDING = 0x00000103,
        STATUS_REPARSE = 0x00000104,
        STATUS_MORE_ENTRIES = 0x00000105,
        STATUS_NOT_ALL_ASSIGNED = 0x00000106,
        STATUS_SOME_NOT_MAPPED = 0x00000107,
        STATUS_OPLOCK_BREAK_IN_PROGRESS = 0x00000108,
        STATUS_OBJECT_NAME_EXISTS = 0x40000000,
        STATUS_INFO_LENGTH_MISMATCH = 0xC0000004,
        STATUS_INVALID_INFO_CLASS = 0xC0000003,
        STATUS_NOT_IMPLEMENTED = 0xC0000002,
        STATUS_UNSUCCESSFUL = 0xC0000001,
        STATUS_ACCESS_VIOLATION = 0xC0000005,
        STATUS_IN_PAGE_ERROR = 0xC0000006,
        STATUS_INVALID_HANDLE = 0xC0000008,
        STATUS_INVALID_PARAMETER = 0xC000000D,
        STATUS_NO_SUCH_DEVICE = 0xC000000E,
        STATUS_INVALID_DEVICE_REQUEST = 0xC0000010,
        STATUS_FILE_CORRUPT_ERROR = 0xC0000102,
        STATUS_INVALID_MESSAGE = 0xC0000702,
        STATUS_MESSAGE_LOST = 0xC0000701,
        STATUS_REQUEST_CANCELED = 0xC0000703,
        STATUS_LPC_REQUESTS_NOT_ALLOWED = 0xC0000707,
        STATUS_ALREADY_REGISTERED = 0xC0000718,
        STATUS_END_OF_FILE = 0xC0000011,
        STATUS_NO_MEMORY = 0xC0000017,
        STATUS_COMMITMENT_LIMIT = 0xC000012D,
        STATUS_CONFLICTING_ADDRESSES = 0xC0000018,
        STATUS_NOT_MAPPED_VIEW = 0xC0000019,
        STATUS_UNABLE_TO_FREE_VM = 0xC000001A,
        STATUS_UNABLE_TO_DELETE_SECTION = 0xC000001B,
        STATUS_ILLEGAL_INSTRUCTION = 0xC000001D,
        STATUS_INVALID_LOCK_SEQUENCE = 0xC000001E,
        STATUS_INVALID_VIEW_SIZE = 0xC000001F,
        STATUS_INVALID_FILE_FOR_SECTION = 0xC0000020,
        STATUS_ACCESS_DENIED = 0xC0000022,
        STATUS_REGISTRY_CORRUPT = 0xC000014C,
        STATUS_BUFFER_TOO_SMALL = 0xC0000023,
        STATUS_OBJECT_TYPE_MISMATCH = 0xC0000024,
        STATUS_NONCONTINUABLE_EXCEPTION = 0xC0000025,
        STATUS_INVALID_DISPOSITION = 0xC0000026,
        STATUS_UNWIND = 0xC0000027,
        STATUS_BAD_STACK = 0xC0000028,
        STATUS_INVALID_UNWIND_TARGET = 0xC0000029,
        STATUS_NOT_LOCKED = 0xC000002A,
        STATUS_PARITY_ERROR = 0xC000002B,
        STATUS_UNABLE_TO_DECOMMIT_VM = 0xC000002C,
        STATUS_NOT_COMMITTED = 0xC000002D,
        STATUS_INVALID_PORT_ATTRIBUTES = 0xC000002E,
        STATUS_PORT_MESSAGE_TOO_LONG = 0xC000002F,
        STATUS_INVALID_PARAMETER_MIX = 0xC0000030,
        STATUS_OBJECT_NAME_INVALID = 0xC0000033,
        STATUS_OBJECT_NAME_NOT_FOUND = 0xC0000034,
        STATUS_OBJECT_NAME_COLLISION = 0xC0000035,
        STATUS_PORT_DISCONNECTED = 0xC0000037,
        STATUS_OBJECT_PATH_INVALID = 0xC0000039,
        STATUS_OBJECT_PATH_NOT_FOUND = 0xC000003A,
        STATUS_OBJECT_PATH_SYNTAX_BAD = 0xC000003B,
        STATUS_DATA_OVERRUN = 0xC000003C,
        STATUS_DATA_LATE_ERROR = 0xC000003D,
        STATUS_DATA_ERROR = 0xC000003E,
        STATUS_CRC_ERROR = 0xC000003F,
        STATUS_SECTION_TOO_BIG = 0xC0000040,
        STATUS_PORT_CONNECTION_REFUSED = 0xC0000041,
        STATUS_INVALID_PORT_HANDLE = 0xC0000042,
        STATUS_QUOTA_EXCEEDED = 0xC0000044,
        STATUS_INVALID_PAGE_PROTECTION = 0xC0000045,
        STATUS_PORT_ALREADY_SET = 0xC0000048,
        STATUS_SECTION_NOT_IMAGE = 0xC0000049,
        STATUS_SUSPEND_COUNT_EXCEEDED = 0xC000004A,
        STATUS_THREAD_IS_TERMINATING = 0xC000004B,
        STATUS_SECTION_PROTECTION = 0xC000004E,
        STATUS_PRIVILEGE_NOT_HELD = 0xC0000061,
        STATUS_UNKNOWN_REVISION = 0xC0000058,
        STATUS_NO_IMPERSONATION_TOKEN = 0xC000005C,
        STATUS_CANT_DISABLE_MANDATORY = 0xC000005D,
        STATUS_NO_SUCH_LOGON_SESSION = 0xC000005F,
        STATUS_NONE_MAPPED = 0xC0000073,
        STATUS_INVALID_ACL = 0xC0000077,
        STATUS_INVALID_SID = 0xC0000078,
        STATUS_INVALID_SECURITY_DESCR = 0xC0000079,
        STATUS_BAD_IMPERSONATION_LEVEL = 0xC00000A5,
        STATUS_BAD_TOKEN_TYPE = 0xC00000A8,
        STATUS_CANT_OPEN_ANONYMOUS = 0xC00000A6,
        STATUS_GENERIC_NOT_MAPPED = 0xC00000E6,
        STATUS_INVALID_USER_BUFFER = 0xC00000E8,
        STATUS_FREE_VM_NOT_AT_BASE = 0xC000009F,
        STATUS_INVALID_PARAMETER_1 = 0xC00000EF,
        STATUS_INVALID_PARAMETER_2 = 0xC00000F0,
        STATUS_INVALID_PARAMETER_3 = 0xC00000F1,
        STATUS_INVALID_PARAMETER_4 = 0xC00000F2,
        STATUS_INVALID_PARAMETER_5 = 0xC00000F3,
        STATUS_INVALID_PARAMETER_6 = 0xC00000F4,
        STATUS_INVALID_PARAMETER_7 = 0xC00000F5,
        STATUS_REGISTRY_IO_FAILED = 0xC000014D,
        STATUS_BAD_WORKING_SET_LIMIT = 0xC000004C,
        STATUS_INSUFFICIENT_RESOURCES = 0xC000009A,
        STATUS_INVALID_IMAGE_FORMAT = 0xC000007B,
        STATUS_NO_TOKEN = 0xC000007C,
        STATUS_DLL_NOT_FOUND = 0xC0000135,
        STATUS_ORDINAL_NOT_FOUND = 0xC0000138,
        STATUS_ENTRYPOINT_NOT_FOUND = 0xC0000139,
        STATUS_STACK_OVERFLOW = 0xC00000FD,
        STATUS_CONTROL_C_EXIT = 0xC000013A,
        STATUS_INVALID_ADDRESS = 0xC0000141,
        STATUS_DLL_INIT_FAILED = 0xC0000142,
        STATUS_HEAP_CORRUPTION = 0xC0000374,
        STATUS_STACK_BUFFER_OVERRUN = 0xC0000409,
        STATUS_MAPPED_FILE_SIZE_ZERO = 0xC000011E,
        STATUS_USER_MAPPED_FILE = 0xC0000243,
        STATUS_INTERNAL_ERROR = 0xC00000E5,
        STATUS_TOO_MANY_OPENED_FILES = 0xC000011F,
        STATUS_FILE_CLOSED = 0xC0000128,
        STATUS_TOO_MANY_THREADS = 0xC0000129,
        STATUS_FILE_INVALID = 0xC0000098,
        STATUS_PRIVILEGED_INSTRUCTION = 0xC0000096,
        STATUS_INTEGER_DIVIDE_BY_ZERO = 0xC0000094,
        STATUS_INTEGER_OVERFLOW = 0xC0000095,
        STATUS_ARRAY_BOUNDS_EXCEEDED = 0xC000008C,
        STATUS_FLOAT_DIVIDE_BY_ZERO = 0xC000008E,
        STATUS_FLOAT_INEXACT_RESULT = 0xC000008F,
        STATUS_FLOAT_INVALID_OPERATION = 0xC0000090,
        STATUS_FLOAT_OVERFLOW = 0xC0000091,
        STATUS_FLOAT_STACK_CHECK = 0xC0000092,
        STATUS_FLOAT_UNDERFLOW = 0xC0000093,
        STATUS_CANT_ENABLE_DENY_ONLY = 0xC00002B3,
        STATUS_FLOAT_MULTIPLE_TRAPS = 0xC00002B5,
        STATUS_ASSERTION_FAILURE = 0xC0000420,
        STATUS_MEMORY_NOT_ALLOCATED = 0xC00000A0,
        STATUS_PTE_CHANGED = 0xC0000434,
        STATUS_WORKING_SET_QUOTA = 0xC00000A1,
        STATUS_DEVICE_NOT_CONNECTED = 0xC000009D,
        STATUS_DEVICE_NOT_READY = 0xC00000A3,
        STATUS_ILLEGAL_FUNCTION = 0xC00000AF,
        STATUS_CANT_TERMINATE_SELF = 0xC00000DB,
        STATUS_DEBUGGER_INACTIVE = 0xC0000354,
        STATUS_DATATYPE_MISALIGNMENT = 0x80000002,
        STATUS_NOTIFY_CLEANUP = 0x0000010B,
        STATUS_NOTIFY_ENUM_DIR = 0x0000010C,
        STATUS_DATATYPE_MISALIGNMENT_ERROR = 0xC00002C5,
        STATUS_BREAKPOINT = 0x80000003,
        STATUS_SINGLE_STEP = 0x80000004,
        STATUS_BUFFER_OVERFLOW = 0x80000005,
        STATUS_PARTIAL_COPY = 0x8000000D,
        STATUS_NO_MORE_ENTRIES = 0x8000001A,
        STATUS_NOT_SUPPORTED = 0xC00000BB,
        STATUS_DUPLICATE_NAME = 0xC00000BD,
        STATUS_TOO_MANY_NAMES = 0xC00000CD,
        STATUS_DUPLICATE_OBJECTID = 0xC000022A,
        STATUS_APP_INIT_FAILURE = 0xC0000145,
        STATUS_MAPPED_ALIGNMENT = 0xC0000220,
        STATUS_NOT_FOUND = 0xC0000225,
        STATUS_PROPSET_NOT_FOUND = 0xC0000230,
        STATUS_NO_MATCH = 0xC0000272,
        STATUS_INVALID_IMAGE_HASH = 0xC0000428,
        STATUS_INVALID_LABEL = 0xC0000446,
        STATUS_INVALID_TASK_NAME = 0xC0000500,
        STATUS_INVALID_TASK_INDEX = 0xC0000501,
        STATUS_THREAD_ALREADY_IN_TASK = 0xC0000502,
        STATUS_ALREADY_INITIALIZED = 0xC0000510,
        STATUS_SXS_CANT_GEN_ACTCTX = 0xC0150002,
        STATUS_GRAPHICS_PRESENT_REDIRECTION_DISABLED = 0xC01E000B,
        STATUS_GRAPHICS_PRESENT_INVALID_WINDOW = 0xC01E000F,
        STATUS_GRAPHICS_PRESENT_BUFFER_NOT_BOUND = 0xC01E0010,
        STATUS_GRAPHICS_TRY_AGAIN_LATER = 0xC01E0104,
        STATUS_GRAPHICS_GPU_EXCEPTION_ON_DEVICE = 0xC01E0200,
        STATUS_WMI_GUID_NOT_FOUND = 0xC0000295,
        STATUS_NO_MORE_FILES = 0x80000006,
        STATUS_INVALID_CID = 0xC000000B,
        STATUS_NETWORK_UNREACHABLE = 0xC000023C,
        STATUS_HOST_UNREACHABLE = 0xC000023D,
        STATUS_CONNECTION_REFUSED = 0xC0000236,
        STATUS_CONNECTION_RESET = 0xC000020D,
        STATUS_CONNECTION_ABORTED = 0xC0000241,
        STATUS_LOCAL_DISCONNECT = 0xC000013B,
        STATUS_ADDRESS_ALREADY_EXISTS = 0xC000020A,
        STATUS_ADDRESS_ALREADY_ASSOCIATED = 0xC0000238,
        STATUS_CONNECTION_ACTIVE = 0xC000023B,
        STATUS_INVALID_CONNECTION = 0xC0000140,
        STATUS_INVALID_ADDRESS_COMPONENT = 0xC0000207,
        STATUS_INVALID_BUFFER_SIZE = 0xC0000206,
        STATUS_HOST_DOWN = 0xC0000350,
        STATUS_CANCELLED = 0xC0000120,
        STATUS_HANDLE_NOT_CLOSABLE = 0xC0000235,
        STATUS_GUARD_PAGE_VIOLATION = 0x80000001,
        STATUS_IMAGE_NOT_AT_BASE = 0x40000003,
        STATUS_WAS_LOCKED = 0x40000019,
        STATUS_IMAGE_MACHINE_TYPE_MISMATCH = 0x4000000E,
        STATUS_NO_YIELD_PERFORMED = 0x40000024,
        STATUS_IMAGE_AT_DIFFERENT_BASE = 0x40000036,
        STATUS_FILE_LOCK_CONFLICT = 0xC0000054,
        STATUS_LOCK_NOT_GRANTED = 0xC0000055,
        STATUS_DELETE_PENDING = 0xC0000056,
        STATUS_NOT_SAME_OBJECT = 0xC00001AC,
        STATUS_PORT_NOT_SET = 0xC0000353,
        STATUS_RANGE_NOT_LOCKED = 0xC000007E,
        STATUS_DISK_FULL = 0xC000007F,
        STATUS_IO_DEVICE_ERROR = 0xC0000185,
        STATUS_FILE_IS_A_DIRECTORY = 0xC00000BA,
        STATUS_NOT_SAME_DEVICE = 0xC00000D4,
        STATUS_NOT_A_DIRECTORY = 0xC0000103,
        STATUS_DIRECTORY_NOT_EMPTY = 0xC0000101,
        STATUS_NO_SUCH_FILE = 0xC000000F,
        STATUS_SHARING_VIOLATION = 0xC0000043,
        STATUS_CANNOT_DELETE = 0xC0000121,
        STATUS_KEY_DELETED = 0xC000017C,
        STATUS_INVALID_LOCK_RANGE = 0xC00001A1,
        STATUS_MUTANT_NOT_OWNED = 0xC0000046,
        STATUS_MUTANT_LIMIT_EXCEEDED = 0xC0000191,
        STATUS_RETRY = 0xC000022D,
        STATUS_SEMAPHORE_LIMIT_EXCEEDED = 0xC0000047,
        STATUS_NOT_A_REPARSE_POINT = 0xC0000275,
        STATUS_PROCESS_NOT_IN_JOB = 0x00000123,
        STATUS_PROCESS_IS_TERMINATING = 0xC000010A,
        STATUS_PROCESS_IN_JOB = 0x00000124,
        STATUS_INSTANCE_NOT_AVAILABLE = 0xC00000AB,
        STATUS_PIPE_NOT_AVAILABLE = 0xC00000AC,
        STATUS_INVALID_PIPE_STATE = 0xC00000AD,
        STATUS_PIPE_BUSY = 0xC00000AE,
        STATUS_PIPE_DISCONNECTED = 0xC00000B0,
        STATUS_PIPE_CLOSING = 0xC00000B1,
        STATUS_PIPE_CONNECTED = 0xC00000B2,
        STATUS_PIPE_LISTENING = 0xC00000B3,
        STATUS_PIPE_EMPTY = 0xC00000D9,
        STATUS_IO_TIMEOUT = 0xC00000B5,
        STATUS_PIPE_BROKEN = 0xC000014B,
        STATUS_EA_LIST_INCONSISTENT = 0x80000014,
        STATUS_SERVER_DISABLED = 0xC0000080,
        STATUS_INVALID_DEVICE_STATE = 0xC0000184,
    }

    public enum THREADINFOCLASS : int
    {
        ThreadBasicInformation = 0,
        ThreadTimes = 1,
        ThreadPriority = 2,
        ThreadBasePriority = 3,
        ThreadAffinityMask = 4,
        ThreadImpersonationToken = 5,
        ThreadDescriptorTableEntry = 6,
        ThreadEnableAlignmentFaultFixup = 7,
        ThreadEventPair = 8,
        ThreadQuerySetWin32StartAddress = 9,
        ThreadZeroTlsCell = 10,
        ThreadPerformanceCount = 11,
        ThreadAmILastThread = 12,
        ThreadIdealProcessor = 13,
        ThreadPriorityBoost = 14,
        ThreadSetTlsArrayAddress = 15,
        ThreadIsIoPending = 16,
        ThreadHideFromDebugger = 17,
        ThreadBreakOnTermination = 18,
        ThreadSwitchLegacyState = 19,
        ThreadIsTerminated = 20,
        ThreadLastSystemCall = 21,
        ThreadIoPriority = 22,
        ThreadCycleTime = 23,
        ThreadPagePriority = 24,
        ThreadActualBasePriority = 25,
        ThreadTebInformation = 26,
        ThreadCSwitchMon = 27,
        ThreadCSwitchPmu = 28,
        ThreadWow64Context = 29,
        ThreadGroupInformation = 30,
        ThreadUmsInformation = 31,
        ThreadCounterProfiling = 32,
        ThreadIdealProcessorEx = 33,
        ThreadCpuAccountingInformation = 34,
        ThreadSuspendCount = 35,
        ThreadHeterogeneousCpuPolicy = 36,
        ThreadContainerId = 37,
        ThreadNameInformation = 38,
        ThreadSelectedCpuSets = 39,
        ThreadSystemThreadInformation = 40,
        ThreadActualGroupAffinity = 41,
        ThreadDynamicCodePolicyInfo = 42,
        ThreadExplicitCaseSensitivity = 43,
        ThreadWorkOnBehalfTicket = 44,
        ThreadSubsystemInformation = 45,
        ThreadDbgkWerReportActive = 46,
        ThreadAttachContainer = 47,
        ThreadManageWritesToExecutableMemory = 48,
        ThreadPowerThrottlingState = 49,
        ThreadWorkloadClass = 50,
        ThreadCreateStateChange = 51,
        ThreadApplyStateChange = 52,
        ThreadStrongerBadHandleChecks = 53,
        ThreadEffectiveIoPriority = 54,
        ThreadEffectivePagePriority = 55,
        ThreadUpdateLockOwnership = 56,
        ThreadSchedulerSharedDataSlot = 57,
        ThreadTebInformationAtomic = 58,
        ThreadIndexInformation = 59,
        MaxThreadInfoClass = 60
    }

    public enum OBJECT_INFORMATION_CLASS
    {
        ObjectBasicInformation = 0,
        ObjectNameInformation = 1,
        ObjectTypeInformation = 2,
        ObjectTypesInformation = 3,
        ObjectHandleFlagInformation = 4,
        ObjectSessionInformation = 5,
        ObjectSessionObjectInformation = 6,
        MaxObjectInfoClass = 7
    }

    internal enum FILE_INFORMATION_CLASS : uint
    {
        FileDirectoryInformation = 1,
        FileFullDirectoryInformation = 2,
        FileBothDirectoryInformation = 3,
        FileBasicInformation = 4,
        FileStandardInformation = 5,
        FileInternalInformation = 6,
        FileEaInformation = 7,
        FileAccessInformation = 8,
        FileNameInformation = 9,
        FileRenameInformation = 10,
        FileNamesInformation = 12,
        FileDispositionInformation = 13,
        FilePositionInformation = 14,
        FileModeInformation = 16,
        FilePipeInformation = 23,
        FilePipeLocalInformation = 24,
        FileAlignmentInformation = 17,
        FileAllInformation = 18,
        FileAllocationInformation = 19,
        FileEndOfFileInformation = 20,
        FileAlternateNameInformation = 21,
        FileStreamInformation = 22,
        FileCompressionInformation = 28,
        FileCompletionInformation = 30,
        FileNetworkOpenInformation = 34,
        FileAttributeTagInformation = 35,
        FileIdBothDirectoryInformation = 37,
        FileIoCompletionNotificationInformation = 41,
        FileIdFullDirectoryInformation = 38,
        FileNormalizedNameInformation = 48,
        FileIsRemoteDeviceInformation = 51,
        FileIdInformation = 59,
        FileDispositionInformationEx = 64,
        FileRenameInformationEx = 65,
        FileStatInformation = 68
    }

    public enum TOKEN_INFORMATION_CLASS : uint
    {
        TokenUser = 1,
        TokenGroups = 2,
        TokenPrivileges = 3,
        TokenOwner = 4,
        TokenPrimaryGroup = 5,
        TokenDefaultDacl = 6,
        TokenSource = 7,
        TokenType = 8,
        TokenImpersonationLevel = 9,
        TokenStatistics = 10,
        TokenRestrictedSids = 11,
        TokenSessionId = 12,
        TokenGroupsAndPrivileges = 13,
        TokenSessionReference = 14,
        TokenSandBoxInert = 15,
        TokenAuditPolicy = 16,
        TokenOrigin = 17,
        TokenElevationType = 18,
        TokenLinkedToken = 19,
        TokenElevation = 20,
        TokenHasRestrictions = 21,
        TokenAccessInformation = 22,
        TokenVirtualizationAllowed = 23,
        TokenVirtualizationEnabled = 24,
        TokenIntegrityLevel = 25,
        TokenUIAccess = 26,
        TokenMandatoryPolicy = 27,
        TokenLogonSid = 28,
        TokenIsAppContainer = 29,
        TokenCapabilities = 30,
        TokenAppContainerSid = 31,
        TokenAppContainerNumber = 32,
        TokenUserClaimAttributes = 33,
        TokenDeviceClaimAttributes = 34,
        TokenRestrictedUserClaimAttributes = 35,
        TokenRestrictedDeviceClaimAttributes = 36,
        TokenDeviceGroups = 37,
        TokenRestrictedDeviceGroups = 38,
        TokenSecurityAttributes = 39,
        TokenIsRestricted = 40,
        TokenProcessTrustLevel = 41,
        TokenPrivateNameSpace = 42,
        TokenSingletonAttributes = 43,
        TokenBnoIsolation = 44,
        TokenChildProcessFlags = 45,
        TokenIsLessPrivilegedAppContainer = 46,
        TokenIsSandboxed = 47,
        TokenIsAppSilo = 48,
        TokenLoggingInformation = 49
    }

    public enum SecurityImpersonationLevel : uint
    {
        SecurityAnonymous = 0,
        SecurityIdentification = 1,
        SecurityImpersonation = 2,
        SecurityDelegation = 3
    }

    public enum MEMORY_INFORMATION_CLASS
    {
        MemoryBasicInformation,
        MemoryWorkingSetInformation,
        MemoryMappedFilenameInformation,
        MemoryRegionInformation,
        MemoryWorkingSetExInformation,
        MemorySharedCommitInformation,
        MemoryImageInformation,
        MemoryRegionInformationEx,
        MemoryPrivilegedBasicInformation,
        MemoryEnclaveImageInformation,
        MemoryBasicInformationCapped,
        MemoryPhysicalContiguityInformation,
        MemoryBadInformation,
        MemoryBadInformationAllProcesses,
        MemoryImageExtensionInformation,
        MaxMemoryInfoClass
    }

    public enum SYSTEM_INFORMATION_CLASS
    {
        SystemBasicInformation,
        SystemProcessorInformation,
        SystemPerformanceInformation,
        SystemTimeOfDayInformation,
        SystemPathInformation,
        SystemProcessInformation,
        SystemCallCountInformation,
        SystemDeviceInformation,
        SystemProcessorPerformanceInformation,
        SystemFlagsInformation,
        SystemCallTimeInformation,
        SystemModuleInformation,
        SystemLocksInformation,
        SystemStackTraceInformation,
        SystemPagedPoolInformation,
        SystemNonPagedPoolInformation,
        SystemHandleInformation,
        SystemObjectInformation,
        SystemPageFileInformation,
        SystemVdmInstemulInformation,
        SystemVdmBopInformation,
        SystemFileCacheInformation,
        SystemPoolTagInformation,
        SystemInterruptInformation,
        SystemDpcBehaviorInformation,
        SystemFullMemoryInformation,
        SystemLoadGdiDriverInformation,
        SystemUnloadGdiDriverInformation,
        SystemTimeAdjustmentInformation,
        SystemSummaryMemoryInformation,
        SystemMirrorMemoryInformation,
        SystemPerformanceTraceInformation,
        SystemObsolete0,
        SystemExceptionInformation,
        SystemCrashDumpStateInformation,
        SystemKernelDebuggerInformation,
        SystemContextSwitchInformation,
        SystemRegistryQuotaInformation,
        SystemExtendServiceTableInformation,
        SystemPrioritySeparation,
        SystemVerifierAddDriverInformation,
        SystemVerifierRemoveDriverInformation,
        SystemProcessorIdleInformation,
        SystemLegacyDriverInformation,
        SystemCurrentTimeZoneInformation,
        SystemLookasideInformation,
        SystemTimeSlipNotification,
        SystemSessionCreate,
        SystemSessionDetach,
        SystemSessionInformation,
        SystemRangeStartInformation,
        SystemVerifierInformation,
        SystemVerifierThunkExtend,
        SystemSessionProcessInformation,
        SystemLoadGdiDriverInSystemSpace,
        SystemNumaProcessorMap,
        SystemPrefetcherInformation,
        SystemExtendedProcessInformation,
        SystemRecommendedSharedDataAlignment,
        SystemComPlusPackage,
        SystemNumaAvailableMemory,
        SystemProcessorPowerInformation,
        SystemEmulationBasicInformation,
        SystemEmulationProcessorInformation,
        SystemExtendedHandleInformation,
        SystemLostDelayedWriteInformation,
        SystemBigPoolInformation,
        SystemSessionPoolTagInformation,
        SystemSessionMappedViewInformation,
        SystemHotpatchInformation,
        SystemObjectSecurityMode,
        SystemWatchdogTimerHandler,
        SystemWatchdogTimerInformation,
        SystemLogicalProcessorInformation,
        SystemWow64SharedInformationObsolete,
        SystemRegisterFirmwareTableInformationHandler,
        SystemFirmwareTableInformation,
        SystemModuleInformationEx,
        SystemVerifierTriageInformation,
        SystemSuperfetchInformation,
        SystemMemoryListInformation,
        SystemFileCacheInformationEx,
        SystemThreadPriorityClientIdInformation,
        SystemProcessorIdleCycleTimeInformation,
        SystemVerifierCancellationInformation,
        SystemProcessorPowerInformationEx,
        SystemRefTraceInformation,
        SystemSpecialPoolInformation,
        SystemProcessIdInformation,
        SystemErrorPortInformation,
        SystemBootEnvironmentInformation,
        SystemHypervisorInformation,
        SystemVerifierInformationEx,
        SystemTimeZoneInformation,
        SystemImageFileExecutionOptionsInformation,
        SystemCoverageInformation,
        SystemPrefetchPatchInformation,
        SystemVerifierFaultsInformation,
        SystemSystemPartitionInformation,
        SystemSystemDiskInformation,
        SystemProcessorPerformanceDistribution,
        SystemNumaProximityNodeInformation,
        SystemDynamicTimeZoneInformation,
        SystemCodeIntegrityInformation,
        SystemProcessorMicrocodeUpdateInformation,
        SystemProcessorBrandString,
        SystemVirtualAddressInformation,
        SystemLogicalProcessorAndGroupInformation,
        SystemProcessorCycleTimeInformation,
        SystemStoreInformation,
        SystemRegistryAppendString,
        SystemAitSamplingValue,
        SystemVhdBootInformation,
        SystemCpuQuotaInformation,
        SystemNativeBasicInformation,
        SystemErrorPortTimeouts,
        SystemLowPriorityIoInformation,
        SystemTpmBootEntropyInformation,
        SystemVerifierCountersInformation,
        SystemPagedPoolInformationEx,
        SystemSystemPtesInformationEx,
        SystemNodeDistanceInformation,
        SystemAcpiAuditInformation,
        SystemBasicPerformanceInformation,
        SystemQueryPerformanceCounterInformation,
        SystemSessionBigPoolInformation,
        SystemBootGraphicsInformation,
        SystemScrubPhysicalMemoryInformation,
        SystemBadPageInformation,
        SystemProcessorProfileControlArea,
        SystemCombinePhysicalMemoryInformation,
        SystemEntropyInterruptTimingInformation,
        SystemConsoleInformation,
        SystemPlatformBinaryInformation,
        SystemPolicyInformation,
        SystemHypervisorProcessorCountInformation,
        SystemDeviceDataInformation,
        SystemDeviceDataEnumerationInformation,
        SystemMemoryTopologyInformation,
        SystemMemoryChannelInformation,
        SystemBootLogoInformation,
        SystemProcessorPerformanceInformationEx,
        SystemCriticalProcessErrorLogInformation,
        SystemSecureBootPolicyInformation,
        SystemPageFileInformationEx,
        SystemSecureBootInformation,
        SystemEntropyInterruptTimingRawInformation,
        SystemPortableWorkspaceEfiLauncherInformation,
        SystemFullProcessInformation,
        SystemKernelDebuggerInformationEx,
        SystemBootMetadataInformation,
        SystemSoftRebootInformation,
        SystemElamCertificateInformation,
        SystemOfflineDumpConfigInformation,
        SystemProcessorFeaturesInformation,
        SystemRegistryReconciliationInformation,
        SystemEdidInformation,
        SystemManufacturingInformation,
        SystemEnergyEstimationConfigInformation,
        SystemHypervisorDetailInformation,
        SystemProcessorCycleStatsInformation,
        SystemVmGenerationCountInformation,
        SystemTrustedPlatformModuleInformation,
        SystemKernelDebuggerFlags,
        SystemCodeIntegrityPolicyInformation,
        SystemIsolatedUserModeInformation,
        SystemHardwareSecurityTestInterfaceResultsInformation,
        SystemSingleModuleInformation,
        SystemAllowedCpuSetsInformation,
        SystemVsmProtectionInformation,
        SystemInterruptCpuSetsInformation,
        SystemSecureBootPolicyFullInformation,
        SystemCodeIntegrityPolicyFullInformation,
        SystemAffinitizedInterruptProcessorInformation,
        SystemRootSiloInformation,
        SystemCpuSetInformation,
        SystemCpuSetTagInformation,
        SystemWin32WerStartCallout,
        SystemSecureKernelProfileInformation,
        SystemCodeIntegrityPlatformManifestInformation,
        SystemInterruptSteeringInformation,
        SystemSupportedProcessorArchitectures,
        SystemMemoryUsageInformation,
        SystemCodeIntegrityCertificateInformation,
        SystemPhysicalMemoryInformation,
        SystemControlFlowTransition,
        SystemKernelDebuggingAllowed,
        SystemActivityModerationExeState,
        SystemActivityModerationUserSettings,
        SystemCodeIntegrityPoliciesFullInformation,
        SystemCodeIntegrityUnlockInformation,
        SystemIntegrityQuotaInformation,
        SystemFlushInformation,
        SystemProcessorIdleMaskInformation,
        SystemSecureDumpEncryptionInformation,
        SystemWriteConstraintInformation,
        SystemKernelVaShadowInformation,
        SystemHypervisorSharedPageInformation,
        SystemFirmwareBootPerformanceInformation,
        SystemCodeIntegrityVerificationInformation,
        SystemFirmwarePartitionInformation,
        SystemSpeculationControlInformation,
        SystemDmaGuardPolicyInformation,
        SystemEnclaveLaunchControlInformation,
        SystemWorkloadAllowedCpuSetsInformation,
        SystemCodeIntegrityUnlockModeInformation,
        SystemLeapSecondInformation,
        SystemFlags2Information,
        SystemSecurityModelInformation,
        SystemCodeIntegritySyntheticCacheInformation,
        SystemFeatureConfigurationInformation,
        SystemFeatureConfigurationSectionInformation,
        SystemFeatureUsageSubscriptionInformation,
        SystemSecureSpeculationControlInformation,
        SystemSpacesBootInformation,
        SystemFwRamdiskInformation,
        SystemWheaIpmiHardwareInformation,
        SystemDifSetRuleClassInformation,
        SystemDifClearRuleClassInformation,
        SystemDifApplyPluginVerificationOnDriver,
        SystemDifRemovePluginVerificationOnDriver,
        SystemShadowStackInformation,
        SystemBuildVersionInformation,
        SystemPoolLimitInformation,
        SystemCodeIntegrityAddDynamicStore,
        SystemCodeIntegrityClearDynamicStores,
        SystemDifPoolTrackingInformation,
        SystemPoolZeroingInformation,
        SystemDpcWatchdogInformation,
        SystemDpcWatchdogInformation2,
        SystemSupportedProcessorArchitectures2,
        SystemSingleProcessorRelationshipInformation,
        SystemXfgCheckFailureInformation,
        SystemIommuStateInformation,
        SystemHypervisorMinrootInformation,
        SystemHypervisorBootPagesInformation,
        SystemPointerAuthInformation,
        SystemSecureKernelDebuggerInformation,
        SystemOriginalImageFeatureInformation,
        SystemMemoryNumaInformation,
        SystemMemoryNumaPerformanceInformation,
        SystemCodeIntegritySignedPoliciesFullInformation,
        SystemSecureCoreInformation,
        SystemTrustedAppsRuntimeInformation,
        SystemBadPageInformationEx,
        SystemResourceDeadlockTimeout,
        SystemBreakOnContextUnwindFailureInformation,
        SystemOslRamdiskInformation,
        SystemCodeIntegrityPolicyManagementInformation,
        SystemMemoryNumaCacheInformation,
        SystemProcessorFeaturesBitMapInformation,
        SystemRefTraceInformationEx,
        SystemBasicProcessInformation,
        SystemHandleCountInformation,
        SystemRuntimeAttestationReport,
        SystemPoolTagInformation2,
        MaxSystemInfoClass
    }

    public enum PROCESSINFOCLASS
    {
        ProcessBasicInformation,
        ProcessQuotaLimits,
        ProcessIoCounters,
        ProcessVmCounters,
        ProcessTimes,
        ProcessBasePriority,
        ProcessRaisePriority,
        ProcessDebugPort,
        ProcessExceptionPort,
        ProcessAccessToken,
        ProcessLdtInformation,
        ProcessLdtSize,
        ProcessDefaultHardErrorMode,
        ProcessIoPortHandlers,
        ProcessPooledUsageAndLimits,
        ProcessWorkingSetWatch,
        ProcessUserModeIOPL,
        ProcessEnableAlignmentFaultFixup,
        ProcessPriorityClass,
        ProcessWx86Information,
        ProcessHandleCount,
        ProcessAffinityMask,
        ProcessPriorityBoost,
        ProcessDeviceMap,
        ProcessSessionInformation,
        ProcessForegroundInformation,
        ProcessWow64Information,
        ProcessImageFileName,
        ProcessLUIDDeviceMapsEnabled,
        ProcessBreakOnTermination,
        ProcessDebugObjectHandle,
        ProcessDebugFlags,
        ProcessHandleTracing,
        ProcessIoPriority,
        ProcessExecuteFlags,
        ProcessTlsInformation,
        ProcessCookie,
        ProcessImageInformation,
        ProcessCycleTime,
        ProcessPagePriority,
        ProcessInstrumentationCallback,
        ProcessThreadStackAllocation,
        ProcessWorkingSetWatchEx,
        ProcessImageFileNameWin32,
        ProcessImageFileMapping,
        ProcessAffinityUpdateMode,
        ProcessMemoryAllocationMode,
        ProcessGroupInformation,
        ProcessTokenVirtualizationEnabled,
        ProcessConsoleHostProcess,
        ProcessWindowInformation,
        ProcessHandleInformation,
        ProcessMitigationPolicy,
        ProcessDynamicFunctionTableInformation,
        ProcessHandleCheckingMode,
        ProcessKeepAliveCount,
        ProcessRevokeFileHandles,
        ProcessWorkingSetControl,
        ProcessHandleTable,
        ProcessCheckStackExtentsMode,
        ProcessCommandLineInformation,
        ProcessProtectionInformation,
        ProcessMemoryExhaustion,
        ProcessFaultInformation,
        ProcessTelemetryIdInformation,
        ProcessCommitReleaseInformation,
        ProcessDefaultCpuSetsInformation,
        ProcessAllowedCpuSetsInformation,
        ProcessSubsystemProcess,
        ProcessJobMemoryInformation,
        ProcessInPrivate,
        ProcessRaiseUMExceptionOnInvalidHandleClose,
        ProcessIumChallengeResponse,
        ProcessChildProcessInformation,
        ProcessHighGraphicsPriorityInformation,
        ProcessSubsystemInformation,
        ProcessEnergyValues,
        ProcessPowerThrottlingState,
        ProcessActivityThrottlePolicy,
        ProcessWin32kSyscallFilterInformation,
        ProcessDisableSystemAllowedCpuSets,
        ProcessWakeInformation,
        ProcessEnergyTrackingState,
        ProcessManageWritesToExecutableMemory,
        ProcessCaptureTrustletLiveDump,
        ProcessTelemetryCoverage,
        ProcessEnclaveInformation,
        ProcessEnableReadWriteVmLogging,
        ProcessUptimeInformation,
        ProcessImageSection,
        ProcessDebugAuthInformation,
        ProcessSystemResourceManagement,
        ProcessSequenceNumber,
        ProcessLoaderDetour,
        ProcessSecurityDomainInformation,
        ProcessCombineSecurityDomainsInformation,
        ProcessEnableLogging,
        ProcessLeapSecondInformation,
        ProcessFiberShadowStackAllocation,
        ProcessFreeFiberShadowStackAllocation,
        ProcessAltSystemCallInformation,
        ProcessDynamicEHContinuationTargets,
        ProcessDynamicEnforcedCetCompatibleRanges,
        ProcessCreateStateChange,
        ProcessApplyStateChange,
        ProcessEnableOptionalXStateFeatures,
        ProcessAltPrefetchParam,
        ProcessAssignCpuPartitions,
        ProcessPriorityClassEx,
        ProcessMembershipInformation,
        ProcessEffectiveIoPriority,
        ProcessEffectivePagePriority,
        ProcessSchedulerSharedData,
        ProcessSlistRollbackInformation,
        ProcessNetworkIoCounters,
        ProcessFindFirstThreadByTebValue,
        ProcessEnclaveAddressSpaceRestriction,
        ProcessAvailableCpus,
        MaxProcessInfoClass
    }

    public enum KEY_INFORMATION_CLASS : int
    {
        KeyBasicInformation = 0,
        KeyNodeInformation = 1,
        KeyFullInformation = 2,
        KeyNameInformation = 3,
        KeyCachedInformation = 4,
        KeyFlagsInformation = 5,
        KeyVirtualizationInformation = 6,
        KeyHandleTagsInformation = 7,
    }

    public enum KEY_SET_INFORMATION_CLASS : int
    {
        KeyWriteTimeInformation = 0,
        KeyWow64FlagsInformation = 1,
        KeyControlFlagsInformation = 2,
        KeySetVirtualizationInformation = 3,
        KeySetDebugInformation = 4,
        KeySetHandleTagsInformation = 5,
    }

    public enum WORKERFACTORYINFOCLASS : int
    {
        WorkerFactoryTimeout = 0,
        WorkerFactoryRetryTimeout = 1,
        WorkerFactoryIdleTimeout = 2,
        WorkerFactoryBindingCount = 3,
        WorkerFactoryThreadMinimum = 4,
        WorkerFactoryThreadMaximum = 5,
        WorkerFactoryPaused = 6,
        WorkerFactoryBasicInformation = 7,
        WorkerFactoryAdjustThreadGoal = 8,
        WorkerFactoryCallbackType = 9,
        WorkerFactoryStackInformation = 10,
        WorkerFactoryThreadBasePriority = 11,
        WorkerFactoryTimeoutWaiters = 12,
        WorkerFactoryFlags = 13,
        WorkerFactoryThreadSoftMaximum = 14,
        WorkerFactoryThreadCpuSets = 15,
        MaxWorkerFactoryInfoClass = 16
    }

    public enum MEMORY_IMAGE_EXTENSION_TYPE : uint
    {
        MemoryImageExtensionCfgScp = 0,
        MemoryImageExtensionCfgEmulatedScp = 1,
        MemoryImageExtensionTypeMax = 2
    }

    public enum KEY_VALUE_INFORMATION_CLASS : uint
    {
        KeyValueBasicInformation = 0,
        KeyValueFullInformation = 1,
        KeyValuePartialInformation = 2,
        KeyValueFullInformationAlign64 = 3,
        KeyValuePartialInformationAlign64 = 4
    }

    public enum JOBOBJECTINFOCLASS : uint
    {
        JobObjectBasicAccountingInformation = 1,
        JobObjectBasicLimitInformation = 2,
        JobObjectBasicProcessIdList = 3,
        JobObjectBasicUIRestrictions = 4,
        JobObjectEndOfJobTimeInformation = 6,
        JobObjectAssociateCompletionPortInformation = 7,
        JobObjectBasicAndIoAccountingInformation = 8,
        JobObjectExtendedLimitInformation = 9,
        JobObjectGroupInformation = 11,
        JobObjectNotificationLimitInformation = 12,
        JobObjectLimitViolationInformation = 13,
        JobObjectGroupInformationEx = 14,
        JobObjectCpuRateControlInformation = 15,
        JobObjectNetRateControlInformation = 32,
        JobObjectNotificationLimitInformation2 = 33,
        JobObjectLimitViolationInformation2 = 34,
        JobObjectReserved1Information = 35
    }

    [Flags]
    public enum AccessMask : uint
    {
        None = 0,
        GenericRead = 0x80000000,
        GenericWrite = 0x40000000,
        GenericExecute = 0x20000000,
        GenericAll = 0x10000000,
        MaximumAllowed = 0x02000000,
        Delete = 0x00010000,
        ReadControl = 0x00020000,
        WriteDAC = 0x00040000,
        WriteOwner = 0x00080000,
        Synchronize = 0x00100000,
        TimerQueryState = 0x00000001,
        TimerModifyState = 0x00000002,
        TimerAllAccess = StandardRightsRequired | Synchronize | TimerQueryState | TimerModifyState,
        EventQueryState = 0x00000001,
        EventModifyState = 0x00000002,
        EventAllAccess = StandardRightsRequired | Synchronize | 0x3,
        IoCompletionQueryState = 0x00000001,
        IoCompletionAllAccess = StandardRightsRequired | Synchronize | 0x3,
        StandardRightsRequired = Delete | ReadControl | WriteDAC | WriteOwner,
        StandardRightsAll = StandardRightsRequired | Synchronize,
        ProcessTerminate = 0x00000001,
        ProcessCreateThread = 0x00000002,
        ProcessSetSessionId = 0x00000004,
        ProcessVMOperation = 0x00000008,
        ProcessVMRead = 0x00000010,
        ProcessVMWrite = 0x00000020,
        ProcessDupHandle = 0x00000040,
        ProcessCreateProcess = 0x00000080,
        ProcessSetQuota = 0x00000100,
        ProcessSetInformation = 0x00000200,
        ProcessQueryInformation = 0x00000400,
        ProcessSuspendResume = 0x00000800,
        ProcessQueryLimitedInformation = 0x00001000,
        ProcessSetLimitedInformation = 0x00002000,
        ProcessAllAccess = StandardRightsRequired | Synchronize | 0xFFFF,
        JobObjectAssignProcess = 0x00000001,
        ThreadTerminate = 0x00000001,
        ThreadSuspendResume = 0x00000002,
        ThreadAlert = 0x00000004,
        ThreadGetContext = 0x00000008,
        ThreadSetContext = 0x00000010,
        ThreadSetInformation = 0x00000020,
        ThreadQueryInformation = 0x00000040,
        ThreadSetThreadToken = 0x00000080,
        ThreadImpersonate = 0x00000100,
        ThreadDirectImpersonation = 0x00000200,
        ThreadSetLimitedInformation = 0x00000400,
        ThreadQueryLimitedInformation = 0x00000800,
        ThreadResume = 0x00001000,
        ThreadAllAccess = StandardRightsRequired | Synchronize | 0xFFFF,
        TokenAssignPrimary = 0x00000001,
        TokenDuplicate = 0x00000002,
        TokenImpersonate = 0x00000004,
        TokenQuery = 0x00000008,
        TokenQuerySource = 0x00000010,
        TokenAdjustPrivileges = 0x00000020,
        TokenAdjustGroups = 0x00000040,
        TokenAdjustDefault = 0x00000080,
        TokenAdjustSessionId = 0x00000100,
        TokenAllAccess = StandardRightsRequired | TokenAssignPrimary | TokenDuplicate | TokenImpersonate | TokenQuery | TokenQuerySource | TokenAdjustPrivileges | TokenAdjustGroups | TokenAdjustDefault | TokenAdjustSessionId,
        KeyQueryValue = 0x00000001,
        KeySetValue = 0x00000002,
        KeyCreateSubKey = 0x00000004,
        KeyEnumerateSubKeys = 0x00000008,
        KeyNotify = 0x00000010,
        KeyCreateLink = 0x00000020,
        KeyAllAccess = StandardRightsRequired | 0x3F,
        KeyRead = ReadControl | KeyQueryValue | KeyEnumerateSubKeys | KeyNotify,
        KeyWrite = ReadControl | KeySetValue | KeyCreateSubKey,
        KeyExecute = KeyRead | KeyCreateLink,
        FileReadData = 0x00000001,
        FileWriteData = 0x00000002,
        FileAppendData = 0x00000004,
        FileReadEA = 0x00000008,
        FileWriteEA = 0x00000010,
        FileExecute = 0x00000020,
        FileDeleteChild = 0x00000040,
        FileReadAttributes = 0x00000080,
        FileWriteAttributes = 0x00000100,
        FileAllAccess = StandardRightsRequired | Synchronize | 0x1FF,
        MutantQueryState = 0x00000001,
        MutantAllAccess = StandardRightsRequired | Synchronize | MutantQueryState,
        MutexModifyState = MutantQueryState,
        MutexAllAccess = MutantAllAccess,
        SemaphoreQueryState = 0x00000001,
        SemaphoreModifyState = 0x00000002,
        SemaphoreAllAccess = StandardRightsRequired | Synchronize | SemaphoreQueryState | SemaphoreModifyState,
        SectionQuery = 0x0001,
        SectionMapWrite = 0x0002,
        SectionMapRead = 0x0004,
        SectionMapExecute = 0x0008,
        SectionExtendSize = 0x0010,
        SectionAllAccess = StandardRightsRequired | SectionQuery | SectionMapWrite | SectionMapRead | SectionMapExecute | SectionExtendSize,
        DirectoryQuery = 0x0001,
        DirectoryTraverse = 0x0002,
        DirectoryCreateObject = 0x0004,
        DirectoryCreateSubdirectory = 0x0008,
        DirectoryAllAccess = StandardRightsRequired | DirectoryQuery | DirectoryTraverse | DirectoryCreateObject | DirectoryCreateSubdirectory,
        SymbolicLinkQuery = 0x0001,
        SymbolicLinkAllAccess = StandardRightsRequired | SymbolicLinkQuery,

        CompositionSurfaceQuery = 0x0001,
        CompositionSurfaceBind = 0x0002,

        /// <summary>
        /// Access check sentinel. As the required access it skips the check. Granted to a handle, it allows
        /// every access.
        /// </summary>
        GiveTemp = 0x12341234,
    }

    [Flags]
    public enum DuplicateFlags : uint
    {
        DUPLICATE_CLOSE_SOURCE = 0x00000001,
        DUPLICATE_SAME_ACCESS = 0x00000002,
        DUPLICATE_SAME_ATTRIBUTES = 0x00000004
    }

    public enum HandleType
    {
        ProcessHandle = 0,
        FileHandle = 1,
        MutexHandle = 2,
        RegistryKeyHandle = 3,
        EventHandle = 4,
        SectionHandle = 5,
        ThreadHandle = 6,
        TimerHandle = 7,
        TokenHandle = 8,
        PortHandle = 9,
        IoCompletionHandle = 10,
        WorkerFactoryHandle = 11,
        WaitCompletionPacketHandle = 12,
        Window = 13,
        EtwRegistrationHandle = 14,
        SemaphoreHandle = 15,
        JobHandle = 16,
        DirectoryHandle = 17,
        ReserveHandle = 19,
        DxgkSharedResourceHandle = 20,
        DxgkSharedSyncObjectHandle = 21,
        DxgkCompositionObjectHandle = 22,
        CompositionObjectHandle = 23,
        WindowStationHandle = 24,
        DesktopHandle = 25,
        UncarriedHandle = 26,
        KeyedEventHandle = 27,
        DxgkSharedKeyedMutexHandle = 28
    }

    public sealed class WinToken : IHandleObject
    {
        public const ulong SystemLogonId = 0x3E7;
        public const ulong AnonymousLogonId = 0x3E6;
        public const ulong LocalServiceLogonId = 0x3E5;
        public const ulong InteractiveLogonId = 0x2F1B4;
        public const ulong InteractiveSourceId = 0x2F0C9;
        public const uint InteractiveSessionId = 1;
        public const uint InteractiveUserId = 0x3F01A;
        public const ulong InteractiveUserContext = 0x2F1D2;
        public static readonly string InteractiveSessionDirectory = $"\\Sessions\\{InteractiveSessionId}";

        public TokenType Type { get; init; }

        // The integrity level and the default DACL follow the user, the package and the service logon, so each of
        // the three fills them again.
        public User User
        {
            get => UserValue;
            init
            {
                UserValue = value;
                FillLogonParts();
            }
        }

        public uint SessionId { get; init; }

        // NT: the SIDs a filter restricts the token to, in the order the filter gave them.
        public ImmutableArray<ImmutableArray<byte>> RestrictedSids { get; init; } = ImmutableArray<ImmutableArray<byte>>.Empty;

        public bool IsRestricted => !RestrictedSids.IsEmpty;

        // NT: SE_GROUP_USE_FOR_DENY_ONLY once a filter denied the user, and 0 otherwise.
        public uint UserAttributes { get; init; }

        // NT: the token flag a filter with WRITE_RESTRICTED sets.
        public bool WriteRestricted { get; init; }

        // NT: a filter denied a group or the user, removed a privilege or added restricting SIDs, here or in a source.
        public bool Filtered { get; init; }

        public bool EffectiveOnly { get; init; }
        public SecurityImpersonationLevel ImpersonationLevel { get; init; } = SecurityImpersonationLevel.SecurityImpersonation;
        public ulong OwningProcessId { get; init; }
        public ulong OwningThreadId { get; init; }
        public ulong TokenId { get; private init; }
        public ulong ModifiedId => Revision.ModifiedId;

        private TokenRevision State;
        private readonly User UserValue;
        private readonly ImmutableArray<byte> AppContainerSidValue;
        private readonly ServiceLogon ServiceLogonValue;

        internal TokenRevision Revision => Volatile.Read(ref State);

        internal PrivilegeMasks InitialPrivileges { init => State = State.WithMasks(value, State.ModifiedId); }

        internal GroupOverlay InitialGroups { init => State = State.WithGroups(value, State.ModifiedId); }

        // These two come after the user, the package and the service logon in an initializer, which fill both again.
        internal uint InitialIntegrityRid { init => State = State.WithIntegrity(value, State.ModifiedId); }

        internal byte[] InitialDefaultDacl { init => State = State.WithDefaultDacl(value, State.ModifiedId); }

        // The creator's copy of a child's primary token. NT shares one object, so this copy only answers queries.
        internal bool IsLaunchSnapshot { get; init; }

        internal ServiceLogon ServiceLogon
        {
            get => ServiceLogonValue;
            init
            {
                ServiceLogonValue = value;
                FillLogonParts();
            }
        }

        public ImmutableArray<byte> AppContainerSid
        {
            get => AppContainerSidValue;
            init
            {
                AppContainerSidValue = value;
                FillLogonParts();
            }
        }

        public uint AppContainerNumber { get; init; }
        public ImmutableArray<ImmutableArray<byte>> CapabilitySids { get; init; } = ImmutableArray<ImmutableArray<byte>>.Empty;
        public ImmutableArray<WinTokenSecurityAttribute> SecurityAttributes { get; init; } = ImmutableArray<WinTokenSecurityAttribute>.Empty;
        public string ObjectId => "Token";
        public HandleType ObjectType => HandleType.TokenHandle;

        public bool IsAnonymous => User == User.Anonymous;

        public bool IsElevated => User == FullHalf;

        // The guest user is a UAC administrator, whose logon has a limited and a full token.
        internal const User LimitedHalf = User.Standard;
        internal const User FullHalf = User.Admin;

        public bool IsAppContainer => !AppContainerSid.IsDefaultOrEmpty;

        // NT: WIN://SYSAPPID holds the package full name, the application id and the package family name.
        public string PackageFamilyName
            => FindAttribute(WinTokenSecurityAttribute.SysAppIdName) is { StringValues.Length: > 2 } AppId ? AppId.StringValues[2] : null;

        public string PackageFullName
            => FindAttribute(WinTokenSecurityAttribute.SysAppIdName) is { StringValues.Length: > 0 } AppId ? AppId.StringValues[0] : null;

        // NT compares attribute names without regard to case.
        public WinTokenSecurityAttribute? FindAttribute(string Name)
        {
            foreach (WinTokenSecurityAttribute Attribute in SecurityAttributes)
            {
                if (string.Equals(Attribute.Name, Name, StringComparison.OrdinalIgnoreCase))
                    return Attribute;
            }

            return null;
        }

        public bool HasCapability(ReadOnlySpan<byte> Sid)
        {
            foreach (ImmutableArray<byte> Capability in CapabilitySids)
            {
                if (Sid.SequenceEqual(Capability.AsSpan()))
                    return true;
            }

            return false;
        }

        public WinToken() : this(NtAllocateLocallyUniqueId.Allocate())
        {
        }

        private WinToken(ulong TokenId) : this(TokenId, TokenId)
        {
        }

        internal WinToken(ulong TokenId, ulong ModifiedId)
        {
            this.TokenId = TokenId;
            State = new TokenRevision(default, ModifiedId, null, 0, null);
            FillLogonParts();
        }

        private void FillLogonParts()
            => State = State.WithLogonParts(NtQueryInformationToken.LogonIntegrityRidOf(this), NtQueryInformationToken.LogonDefaultDaclOf(this));

        // A change made through the creator's copy would never reach the child, so the copy refuses to be used as a token.
        internal static NTSTATUS RefuseSnapshot(string Use)
        {
            Utils.LogError($"[Issues] {Use} used the creator's copy of a child's token, which Brovan does not keep current. It is refused.");
            return NTSTATUS.STATUS_ACCESS_DENIED;
        }

        // Set once a thread holds its own copy of the token, in another process or at a lower level. KernelLock guards it.
        internal bool CopiedToThread;

        // Set once the line about a thread that holds the token at a lower level was written. KernelLock guards it.
        internal bool LoweredOnThread;

        // Callers hold KernelLock and build Next from the revision they read under it.
        internal void Publish(TokenRevision Next)
        {
            if (CopiedToThread)
            {
                CopiedToThread = false;
                Utils.LogError("[Issues] A token changed that a thread holds its own copy of, and Brovan does not carry the change to that copy.");
            }

            Volatile.Write(ref State, Next);
        }

        // NT gives a copy a new TokenId and keeps the ModifiedId.
        private WinToken(WinToken Source)
        {
            TokenId = NtAllocateLocallyUniqueId.Allocate();
            State = Source.Revision;
            Type = Source.Type;
            UserValue = Source.UserValue;
            SessionId = Source.SessionId;
            RestrictedSids = Source.RestrictedSids;
            UserAttributes = Source.UserAttributes;
            WriteRestricted = Source.WriteRestricted;
            Filtered = Source.Filtered;
            EffectiveOnly = Source.EffectiveOnly;
            ImpersonationLevel = Source.ImpersonationLevel;
            OwningProcessId = Source.OwningProcessId;
            OwningThreadId = Source.OwningThreadId;
            AppContainerSidValue = Source.AppContainerSidValue;
            AppContainerNumber = Source.AppContainerNumber;
            CapabilitySids = Source.CapabilitySids;
            SecurityAttributes = Source.SecurityAttributes;
            ServiceLogonValue = Source.ServiceLogonValue;
        }

        // NT: an EffectiveOnly copy keeps only the enabled privileges and groups (SepMakeTokenEffectiveOnly).
        public WinToken Duplicate(TokenType NewType, SecurityImpersonationLevel NewLevel, bool NewEffectiveOnly)
        {
            WinToken Copy = new WinToken(this) { Type = NewType, ImpersonationLevel = NewLevel, EffectiveOnly = NewEffectiveOnly };
            if (NewEffectiveOnly)
            {
                TokenRevision Read = Copy.State;
                GroupOverlay Groups = GroupOverlay.EffectiveOnly(Read.Groups, NtQueryInformationToken.BaseGroupsOf(Copy));
                Copy.State = Read.WithMasks(Read.Masks.EffectiveOnly(), Read.ModifiedId).WithGroups(Groups, Read.ModifiedId);
            }
            return Copy;
        }

        // NT: SepFilterToken, build 26300. A denied SID that is the user or a group leaves it for deny only, and one the
        // token lacks does nothing. The copy keeps the integrity level and the default DACL and gets its own ModifiedId. A
        // restricted token takes of the new restricting SIDs those it already has, and null is the answer when it takes none.
        internal WinToken Filter(ImmutableArray<ImmutableArray<byte>> Denied, ulong KeptPrivileges, ImmutableArray<ImmutableArray<byte>> Restricting,
            bool WriteRestrict)
        {
            ImmutableArray<ImmutableArray<byte>> Kept = Restricting;
            if (IsRestricted)
            {
                Kept = Restricting.RemoveAll(Sid => !Holds(RestrictedSids, Sid.AsSpan()));
                if (Kept.IsEmpty)
                    return null;
            }

            TokenRevision Read = Revision;
            TokenGroup[] Base = NtQueryInformationToken.BaseGroupsOf(this);
            TokenGroup[] Current = NtQueryInformationToken.GroupsOf(this, Read);
            Span<byte> Indexes = stackalloc byte[GroupOverlay.MaxGroups];
            Span<uint> Attributes = stackalloc uint[GroupOverlay.MaxGroups];
            int Count = GroupOverlay.Entries(Read.Groups, Base, Indexes, Attributes);
            bool Changed = !Kept.IsEmpty;
            for (int Entry = 0; Entry < Count; Entry++)
            {
                if (!Holds(Denied, Current[Entry].Sid))
                    continue;

                uint After = GroupOverlay.Denied(Attributes[Entry]);
                Changed |= After != Attributes[Entry];
                Attributes[Entry] = After;
            }

            uint User = Holds(Denied, NtQueryInformationToken.UserSidOf(this)) ? GroupOverlay.Denied(UserAttributes) : UserAttributes;
            PrivilegeMasks Masks = Read.Masks.Keep(KeptPrivileges);
            Changed |= User != UserAttributes || Masks.Present != Read.Masks.Present;
            WinToken Copy = new WinToken(this)
            {
                RestrictedSids = Kept,
                UserAttributes = User,
                WriteRestricted = WriteRestricted || WriteRestrict,
                Filtered = Filtered || Changed,
            };
            Copy.State = new TokenRevision(Masks, NtAllocateLocallyUniqueId.Allocate(),
                GroupOverlay.Create(Base, Indexes.Slice(0, Count), Attributes.Slice(0, Count)), Read.IntegrityRid, Read.DefaultDacl);
            return Copy;
        }

        private static bool Holds(ImmutableArray<ImmutableArray<byte>> List, ReadOnlySpan<byte> Sid)
        {
            foreach (ImmutableArray<byte> Entry in List)
            {
                if (Sid.SequenceEqual(Entry.AsSpan()))
                    return true;
            }

            return false;
        }

        // NT returns the linked token at identification level, with no package identity.
        internal WinToken OtherHalf()
        {
            User Other = User == FullHalf ? LimitedHalf : FullHalf;
            return new WinToken
            {
                User = Other,
                SessionId = SessionId,
                Type = TokenType.Impersonation,
                ImpersonationLevel = SecurityImpersonationLevel.SecurityIdentification,
                EffectiveOnly = false,
                InitialPrivileges = LogonPrivileges.Session.For(Other),
            };
        }

        // NT filters the attributes this way for each new process token (AuthzBasepDuplicateSecurityAttributes).
        public WinToken AssignPrimary(ulong ProcessId)
        {
            ImmutableArray<WinTokenSecurityAttribute>.Builder Passed = ImmutableArray.CreateBuilder<WinTokenSecurityAttribute>(SecurityAttributes.Length);
            foreach (WinTokenSecurityAttribute Attribute in SecurityAttributes)
            {
                if ((Attribute.Flags & WinTokenSecurityAttribute.NonInheritable) != 0)
                    continue;

                Passed.Add((Attribute.Flags & WinTokenSecurityAttribute.InheritOnce) == 0
                    ? Attribute
                    : Attribute.WithFlags((Attribute.Flags & ~WinTokenSecurityAttribute.InheritOnce) | WinTokenSecurityAttribute.NonInheritable));
            }

            return new WinToken(this)
            {
                Type = TokenType.Primary,
                ImpersonationLevel = SecurityImpersonationLevel.SecurityImpersonation,
                EffectiveOnly = false,
                OwningProcessId = ProcessId,
                OwningThreadId = 0,
                SecurityAttributes = Passed.ToImmutable(),
            };
        }

        public static WinToken CreatePrimary(User User, ulong ProcessId) => CreatePrimary(User, ProcessId, LogonPrivileges.Session.For(User));

        internal static WinToken CreatePrimary(User User, ulong ProcessId, PrivilegeMasks Privileges) => new WinToken
        {
            Type = TokenType.Primary,
            User = User,
            SessionId = InteractiveSessionId,
            OwningProcessId = ProcessId,
            InitialPrivileges = Privileges,
        };

        // NT: NtCreateLowBoxToken keeps two privileges, and every new package token gets its own ModifiedId. An AppContainer
        // token takes the integrity level and the default DACL its logon gives one, and any other keeps those of its source.
        public WinToken WithPackageIdentity(ImmutableArray<WinTokenSecurityAttribute> Attributes, ImmutableArray<byte> AppContainer, uint Number,
            ImmutableArray<ImmutableArray<byte>> Capabilities)
        {
            bool Container = !AppContainer.IsDefaultOrEmpty;
            TokenRevision Read = Revision;
            GroupOverlay Groups = Read.Groups?.Rebase(NtQueryInformationToken.BaseGroupsOf(User, Container, ServiceLogon));
            WinToken Package = new WinToken(this)
            {
                SecurityAttributes = Attributes,
                AppContainerSid = AppContainer,
                AppContainerNumber = Container ? Number : 0,
                CapabilitySids = Container ? Capabilities : ImmutableArray<ImmutableArray<byte>>.Empty,
            };

            TokenRevision Parts = Container ? Package.State : Read;
            Package.State = new TokenRevision(Container ? Read.Masks.Keep(PrivilegeMasks.AppContainerKeep) : Read.Masks, NtAllocateLocallyUniqueId.Allocate(),
                Groups, Parts.IntegrityRid, Parts.DefaultDacl);
            return Package;
        }
    }

    public sealed class WinTokenSecurityAttribute
    {
        // NT: TOKEN_SECURITY_ATTRIBUTE_TYPE_*.
        public const ushort TypeUInt64 = 2;
        public const ushort TypeString = 3;

        // NT: TOKEN_SECURITY_ATTRIBUTE_NON_INHERITABLE, and the flag that SeSubProcessToken turns into it.
        public const uint NonInheritable = 0x1;
        public const uint InheritOnce = 0x80;

        public const string SysAppIdName = "WIN://SYSAPPID";
        public const string PackageClaimsName = "WIN://PKG";
        public const string PackageHostIdName = "WIN://PKGHOSTID";

        public string Name { get; init; }
        public ushort ValueType { get; init; }
        public uint Flags { get; init; }
        public ImmutableArray<ulong> UInt64Values { get; init; } = ImmutableArray<ulong>.Empty;
        public ImmutableArray<string> StringValues { get; init; } = ImmutableArray<string>.Empty;

        public int ValueCount => ValueType == TypeString ? StringValues.Length : UInt64Values.Length;

        public WinTokenSecurityAttribute WithFlags(uint NewFlags)
            => new WinTokenSecurityAttribute { Name = Name, ValueType = ValueType, Flags = NewFlags, UInt64Values = UInt64Values, StringValues = StringValues };
    }

    public class WinHandle
    {
        public ulong Handle;
        public HandleType HandleType;
        public AccessMask Permissions;
    }

    [Flags]
    public enum ObjectHandleFlags : uint
    {
        None = 0,
        Inherit = 1,
        ProtectFromClose = 2,
    }

    public enum ProtectionStatus
    {
        None = 0,
        Light = 1,
        LightAM = 2,
        LightTCB = 3,
        LightLSA = 4,
        Full = 5,
        SecureFull = 6,
        Unaccessible = 7,
    }

    public enum TIMER_TYPE
    {
        NotificationTimer = 0,
        SynchronizationTimer = 1,
    }

    public enum TIMER_SET_INFORMATION_CLASS
    {
        TimerSetCoalescableTimer = 0,
        MaxTimerInfoClass = 1,
    }

    public enum User
    {
        Standard = 0,
        Admin = 1,
        System = 2,
        LocalService = 3,
        WindowManager = 4,
        FontManager = 5,
        Anonymous = 6,
    }

    public enum TokenType
    {
        Primary,
        Impersonation
    }

    public delegate NTSTATUS WinDeviceDelegate(uint IOCTL, ref DeviceData Data, BinaryEmulator Instance);

    public interface IWinDevice
    {
        string DeviceName { get; }

        // A self-relative descriptor with generic rights already mapped. Null lets every caller open the device.
        byte[] SecurityDescriptor => null;

        NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler);

        NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler,
            out ulong Information)
        {
            Information = NtCreateFile.FILE_OPENED_INFORMATION;
            return Create(Instance, DevicePath, EaBuffer, out InternalPath, out Handler);
        }
    }

    public interface IWinDeviceFile
    {
        // The last handle of the file object is closing.
        void Closed(BinaryEmulator Instance, WinFile File);
    }

    // NtReadFile calls it under KernelLock, before its zero length and generic device answers.
    public interface IWinDeviceRead
    {
        NTSTATUS Read(BinaryEmulator Instance, WinFile File, WinEvent? Event, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, ulong Buffer, uint Length);
    }

    // Under KernelLock.
    public interface IWinDeviceWrite
    {
        NTSTATUS Write(BinaryEmulator Instance, WinFile File, WinEvent? Event, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, ulong Buffer, uint Length);

        NTSTATUS Flush(BinaryEmulator Instance, WinFile File, ulong IoStatusBlock);
    }

    public interface IHandleObject
    {
        string ObjectId { get; }

        HandleType ObjectType { get; }
    }

    // An inherited value whose object did not cross, kept so the value never names another object.
    internal sealed class WinUncarriedHandle : IHandleObject
    {
        private static long NextSerial;
        private readonly string Serial = $"UNCARRIED_{Interlocked.Increment(ref NextSerial):X}";

        public string ObjectId => Serial;

        public HandleType ObjectType => HandleType.UncarriedHandle;
    }

    public abstract class WaitableHandleObject : IHandleObject
    {
        internal WakeSignal WakeSignal;
        internal SignalledWaitables Signalled;
        internal BinaryEmulator Owner;

        // Epoch of the last signal, so a scan can skip a waiter whose objects have not signalled.
        // Poisoned across a bump, so either store leaves a value above any epoch a scan checked at.
        internal long LastSignalEpoch;

        // Written under the scheduler lock.
        internal FiledWaiter[] FiledWaiters;
        internal int FiledWaiterCount;

        internal WaitableHandleObject NextSignalled;
        internal int SignalQueued;

        // Set by AddNamedObject before the first handle and never cleared, so a closer reads it without KernelLock.
        internal bool IsNamed;

        internal List<WinWaitCompletionPacket> TargetedBy;

        // Guest ring 0, all under the scheduler lock (KernelWaitCells).
        internal KernelWaitCell? KernelCell;
        internal int CallsInHost;
        internal long HostKeepsUntil;

        internal int HostHolds { get; private set; }

        internal bool IsLent => KernelCell is { Lent: true };

        internal void HoldAtHost()
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            HostHolds++;
            BringToHost();
        }

        internal void EndHoldAtHost()
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            HostHolds--;
        }

        internal void BringToHost()
        {
            if (IsLent)
                KernelCell!.Owner.TakeBack(this);
        }

        internal void LeaveRing0() => KernelCell?.Owner.Forget(this);

        internal virtual bool TryGetLendableState(out KernelWaitState State)
        {
            State = default;
            return false;
        }

        internal virtual void TakeStateBack(KernelWaitState State)
        {
        }

        public abstract string ObjectId { get; }

        public abstract HandleType ObjectType { get; }

        internal virtual bool IsPolled => false;

        internal virtual bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread) => false;

        internal virtual bool TryAcquireFor(BinaryEmulator Instance, EmulatedThread Thread, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            return IsSignaledFor(Instance, Thread);
        }

        // NT: a dispatcher object's state changes under the dispatcher lock, which is SchedulerLock here.
        protected void CheckWrite()
        {
            if (RankedLock.OrderChecked)
                Owner?.CheckObjectWrite(this);
        }

        internal RankedLock.Scope EnterStateScope() => Owner != null ? Owner.SchedulerLock.EnterScope() : default;

        protected void Signal()
        {
            if (WakeSignal == null)
            {
                Volatile.Write(ref LastSignalEpoch, long.MaxValue);
                return;
            }

            Volatile.Write(ref LastSignalEpoch, long.MaxValue);

            // Pairs with the barrier in BinaryEmulator.TryFileWait: this read sees the filed waiter or the filing
            // sees the poisoned stamp. Push before the bump, so the scan the bump starts finds the object.
            Interlocked.MemoryBarrier();
            if (Volatile.Read(ref FiledWaiterCount) != 0)
                Signalled.Push(this);

            long Epoch = WakeSignal.Bump();
            Volatile.Write(ref LastSignalEpoch, Epoch);
        }
    }

    internal struct FiledWaiter
    {
        public EmulatedThread Thread;

        // Index into the thread's FiledObjects.
        public int Slot;
    }

    internal struct WaitEntry
    {
        public IHandleObject Object;
        public WaitableHandleObject Waitable;
    }

    // NT: a thread and a process are dispatcher objects signalled when they end.
    internal sealed class ThreadEndObject : WaitableHandleObject
    {
        private readonly EmulatedThread Thread;

        internal ThreadEndObject(EmulatedThread Thread) => this.Thread = Thread;

        internal void SignalEnded() => Signal();

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Waiter) => Thread.State == EmulatedThreadState.Terminated;

        public override string ObjectId => Thread.ObjectId;
        public override HandleType ObjectType => HandleType.ThreadHandle;
    }

    internal sealed class ProcessEndObject : WaitableHandleObject
    {
        private readonly WinProcess Process;

        internal ProcessEndObject(WinProcess Process) => this.Process = Process;

        internal void SignalEnded() => Signal();

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Waiter) => !WinSysHelper.IsProcessAlive(Process);

        public override string ObjectId => Process.ObjectId;
        public override HandleType ObjectType => Process.ObjectType;
    }

    // NT: FILE_OBJECT.Event.
    internal sealed class FileRequestObject : WaitableHandleObject
    {
        private readonly WinFile File;

        internal FileRequestObject(WinFile File) => this.File = File;

        internal void SignalEnded() => Signal();

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Waiter) => File.RequestEnded;

        public override string ObjectId => File.ObjectId;
        public override HandleType ObjectType => HandleType.FileHandle;
    }

    internal sealed class RemoteProcessEndObject : WaitableHandleObject
    {
        private readonly RemoteGuestProcess Process;

        internal RemoteProcessEndObject(RemoteGuestProcess Process) => this.Process = Process;

        internal bool EndLatched => Process.EndLatched;

        // The end of another emulator's process is polled, so a wait on it is checked on every scan.
        internal override bool IsPolled => true;

        // Also called on the session watcher thread, which takes no lock.
        internal void SignalEnded() => Signal();

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Waiter) => Process.HasExited;

        public override string ObjectId => $"REMOTEPROCESS_{Process.ProcessId}";
        public override HandleType ObjectType => HandleType.ProcessHandle;
    }

    internal sealed class SignalledWaitables
    {
        private WaitableHandleObject Head;

        internal bool IsEmpty => Volatile.Read(ref Head) == null;

        internal void Push(WaitableHandleObject Object)
        {
            if (Interlocked.CompareExchange(ref Object.SignalQueued, 1, 0) != 0)
                return;

            WaitableHandleObject Observed;
            do
            {
                Observed = Volatile.Read(ref Head);
                Object.NextSignalled = Observed;
            }
            while (Interlocked.CompareExchange(ref Head, Object, Observed) != Observed);
        }

        internal WaitableHandleObject TakeAll() => Interlocked.Exchange(ref Head, null);
    }

    public class WinProcess : IHandleObject
    {
        public uint PID;
        public uint PPID;
        public string Name;
        public string Path;
        public string HostImagePath;
        public ProtectionStatus Status;

        private User SeedUser;
        public User RunningUser { get => PrimaryToken?.User ?? SeedUser; init => SeedUser = value; }

        // A process whose token differs from the logon of its user, as services.exe's does.
        internal PrivilegeMasks? SeedPrivileges { private get; init; }

        public bool Critical;

        // Set once the line about a query of this process's handle table was written. KernelLock guards it.
        internal bool HandleTableRefused;

        public long CreationTime;
        public long ExitTime { get; private set; }
        internal readonly ProcessEndObject EndObject;

        public WinProcess() => EndObject = new ProcessEndObject(this);

        internal void ClearExitTime() => ExitTime = 0;

        internal void MarkExited(long Time)
        {
            ExitTime = Time;
            EndObject.SignalEnded();
        }
        public uint ExitStatus = (uint)NTSTATUS.STATUS_PENDING;
        // STATUS_PENDING is also a valid exit code.
        public bool Exiting;

        // NT takes the exit status from the last thread, so a threadless process keeps STATUS_PENDING.
        public bool Threadless;
        public long KernelTime;
        public long UserTime;
        public uint ShutdownLevel = 0x280;
        public uint ShutdownFlags;
        public BinaryArchitecture Arch;
        public WinToken PrimaryToken;

        public WinToken GetPrimaryToken() => PrimaryToken ??= WinToken.CreatePrimary(SeedUser, PID, SeedPrivileges ?? LogonPrivileges.Session.For(SeedUser));
        public ulong InstrumentationCallback;
        public WinJob Job;

        // PROCESS_PRIORITY_CLASS_* numbering, not the Win32 *_PRIORITY_CLASS flags.
        public byte PriorityClass = 2;

        public uint MainThreadId;
        public SECTION_IMAGE_INFORMATION? ImageInformation;

        /// <summary>
        /// Null for this emulator's own process and for the ones only made up to answer process enumeration.
        /// </summary>
        public RemoteGuestProcess Remote;

        /// <summary>
        /// Set for a session sibling pulled in on demand, which this instance did not launch and drops again
        /// at the last close of its handles.
        /// </summary>
        public bool Adopted;

        private static long NextObjectSerial;
        private readonly string Serial = $"PROCESS_{Interlocked.Increment(ref NextObjectSerial):X}";

        // Not the PID, which another process can reuse.
        public string ObjectId => Serial;
        public HandleType ObjectType => HandleType.ProcessHandle;
    }

    /// <summary>
    /// A thread of a guest process running in another emulator, which is where it is scheduled and kept.
    /// </summary>
    public sealed class WinRemoteThread : WaitableHandleObject
    {
        private readonly RemoteThreadTable Ends;
        private readonly ThreadTicket Ticket;

        // Written after Last.
        private volatile bool Ended;

        internal WinRemoteThread(RemoteGuestProcess Process, uint ThreadId, RemoteThreadTable Ends, in ThreadTicket Ticket)
        {
            this.Process = Process;
            this.ThreadId = ThreadId;
            this.Ends = Ends;
            this.Ticket = Ticket;
        }

        public readonly RemoteGuestProcess Process;
        public readonly uint ThreadId;
        public int SuspendCount;

        /// <summary>
        /// Set for the thread that the creator of <see cref="Process"/> received with the new process.
        /// </summary>
        public bool Initial;

        // What the thread left. Valid once HasEnded is true.
        internal NtQueryInformationThread.BasicInformation Last { get; private set; }

        internal bool HasEnded
        {
            get
            {
                if (Ended)
                    return true;

                using RankedLock.Scope StateScope = EnterStateScope();
                if (Ended)
                    return true;

                // Read first, because the process leaves the ends of its threads before its own end can be seen.
                bool ProcessEnded = Process.EndLatched;
                if (Ends != null && Ends.TryReadEnd(Ticket, out NtQueryInformationThread.BasicInformation Left))
                    Last = Left;
                else if (ProcessEnded)
                    Last = default(NtQueryInformationThread.BasicInformation) with { ExitStatus = Process.ExitCode };
                else
                    return false;

                Ends?.Free(Ticket);
                Ended = true;
                return true;
            }
        }

        internal void SignalEnded() => Signal();

        // The end is read from the table, so a wait on it is checked on every scan.
        internal override bool IsPolled => true;

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Waiter) => HasEnded;

        public override string ObjectId => $"REMOTETHREAD_{ThreadId}";
        public override HandleType ObjectType => HandleType.ThreadHandle;
    }

    public sealed class WinDirectoryEntry
    {
        public string Name;
        public ulong EndOfFile;
        public ulong AllocationSize;
        public uint FileAttributes;
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public ulong FileId;
    }

    public class WinFile : IHandleObject
    {
        private string OwnPath;
        private uint SharedNameVersion;

        public string Path
        {
            get => Shared == null ? OwnPath : ReadSharedPath();
            set => OwnPath = value;
        }

        // The key of this file in OpenFilesByPath, which a rename in another process does not change.
        internal string RegisteredPath;

        public WindowsFileStream FileStream;
        public bool Device;
        public bool Real;
        public List<WinDirectoryEntry> DirectoryEntries;
        public int DirectoryIndex;
        public string DirectoryMask;
        public bool Directory;
        public uint Mode;

        private long LocalPosition;

        internal SharedFileObject Shared;

        internal KernelFileCell KernelCell;
        internal KernelFileNotes KernelNotes;

        private static readonly RankedLock ObjectLockKind = new RankedLock("FileObject", RankedLock.FileObjectRank);

        // NT's file object lock. A request holds it from the offset claim to the position update, and every change of the
        // stream, the position or the guest kernel cell holds it.
        internal readonly RankedLock ObjectLock = new RankedLock(ObjectLockKind);

        internal static void ReportObjectLocks() => ObjectLockKind.Report();

        // NT: a request that reaches the file after the cleanup of its last handle gets STATUS_FILE_CLOSED. Under the lock.
        internal bool CleanedUp;

        // A regular file's reads and writes take their own locks. Every other kind runs its requests under KernelLock.
        internal WinSyscallDomain Domain
            => !Device && !Directory && Pipe == null && HostStream == HostStreamKind.None && ConsoleKind == ConsoleObjectKind.None
               && !string.IsNullOrEmpty(Path) ? WinSyscallDomain.Self : WinSyscallDomain.KernelLock;

        public long Position
        {
            get => KernelCell != null ? KernelCell.Offset : Shared != null ? Shared.Position : LocalPosition;
            set
            {
                ObjectLock.AssertHeld("A file position store");
                if (KernelCell != null)
                    KernelCell.Offset = value;
                else if (Shared != null)
                    Shared.Position = value;
                else
                    LocalPosition = value;
            }
        }

        // Guest ring 0 cannot move the offset until the new one is stored or ReleasePosition runs.
        internal long ClaimPosition()
        {
            if (KernelCell != null)
                return KernelCell.Claim();

            HoldsSharedPosition = Shared != null && Shared.TryEnterPosition();
            return Position;
        }

        internal void ReleasePosition()
        {
            KernelCell?.Release();
            if (!HoldsSharedPosition)
                return;

            HoldsSharedPosition = false;
            Shared.LeavePosition();
        }

        private bool HoldsSharedPosition;
        private CrossProcessLock AppendLock;

        // NT appends under the lock of the file, which every open of it in every process shares. Null when the host refuses.
        // Under the object lock.
        internal CrossProcessLock EnterAppend(string HostPath)
        {
            if (AppendLock == null)
            {
                string Named = GeneralHelper.IsWindows ? HostPath.ToUpperInvariant() : HostPath;
                string Name = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(MemoryMarshal.AsBytes(Named.AsSpan())), 0, 16);
                AppendLock = CrossProcessLock.Open("BrovanAppend_" + Name, GuestSession.OpenDirectory ?? System.IO.Path.GetTempPath());
            }

            return AppendLock != null && AppendLock.Enter(GuestSession.LockTimeoutMilliseconds).IsAcquired() ? AppendLock : null;
        }

        internal bool TryShare()
        {
            using (ObjectLock.EnterScope())
            {
                if (CleanedUp)
                    return false;

                KernelCell?.Owner.ReleaseFile(this);
                Shared ??= SharedFileObject.Create(Position, OwnPath, DeleteOnClose, LocalDeletePending, HostFileOf(OwnPath));
                return Shared != null;
            }
        }

        // The file in the write store, which is the only one the guest can delete. Default when there is none.
        private static GeneralHelper.IO.HostFileStamp HostFileOf(string GuestPath)
            => GeneralHelper.IO.ResolveVirtualHostPath(GuestPath, BinaryFormat.PE) is { Length: > 0 } HostPath
               && GeneralHelper.IO.TryGetHostFileStamp(HostPath, out GeneralHelper.IO.HostFileStamp Stamp) ? Stamp : default;

        private string ReadSharedPath()
        {
            using (ObjectLock.EnterScope())
            {
                if (Shared != null && Shared.TryReadNewName(ref SharedNameVersion, out string Name))
                    OwnPath = Name;
                return OwnPath;
            }
        }

        internal void Rename(string NewPath)
        {
            using (ObjectLock.EnterScope())
            {
                OwnPath = NewPath;
                Shared?.Rename(NewPath, HostFileOf(NewPath));
            }
        }

        internal void BindCompletionPort(ulong Port, ulong Key)
        {
            using (ObjectLock.EnterScope())
            {
                KernelCell?.Owner.ReleaseFile(this);
                CompletionHandle = Port;
                CompletionKey = Key;
            }
        }

        private bool LocalDeletePending;

        // Under KernelLock.
        public bool DeletePending
        {
            get => Shared != null ? Shared.DeletePending : LocalDeletePending;
            set
            {
                LocalDeletePending = value;
                if (Shared != null)
                    Shared.DeletePending = value;
            }
        }

        public bool DeleteOnClose;

        // NT: a POSIX delete frees the name with the handle that asked for it.
        internal bool PosixDelete;

        // The name of this file was deleted, and only its handles have it.
        internal bool Unlinked { get; private set; }

        internal bool CanChangeFile => AllowsWrite(GrantedAccess) || (GrantedAccess & AccessMask.FileWriteAttributes) != 0;

        internal bool HoldFile(bool Writes)
        {
            using (ObjectLock.EnterScope())
                return CleanedUp || GetFileStream() is not { } Stream || Stream.KeepWithoutName(Writes);
        }

        internal void Unlink()
        {
            using (ObjectLock.EnterScope())
            {
                if (CleanedUp)
                    return;

                GetFileStream()?.KeepWithoutName(false);
                Unlinked = true;
                RegisteredPath = null;
            }
        }
        public AccessMask GrantedAccess;
        public uint ShareAccess;
        public string OpenId = Guid.NewGuid().ToString("N");

        public FileControlBlock Fcb = new FileControlBlock();

        /// <summary>
        /// Completion port bound with FileCompletionInformation. A request with an APC context and no APC routine
        /// queues a packet carrying <see cref="CompletionKey"/> when it finishes.
        /// </summary>
        public ulong CompletionHandle;
        public ulong CompletionKey;

        // NT: FileIoCompletionNotificationInformation only adds bits.
        public uint CompletionNotificationModes;

        public ConsoleObjectKind ConsoleKind;
        public HostStreamKind HostStream;

        internal const uint FILE_WRITE_THROUGH = 0x2;
        internal const uint FILE_SEQUENTIAL_ONLY = 0x4;
        internal const uint FILE_NO_INTERMEDIATE_BUFFERING = 0x8;
        internal const uint FILE_SYNCHRONOUS_IO_ALERT = 0x10;
        internal const uint FILE_SYNCHRONOUS_IO_NONALERT = 0x20;
        internal const uint SynchronousModes = FILE_SYNCHRONOUS_IO_ALERT | FILE_SYNCHRONOUS_IO_NONALERT;

        // NT waits inside every I/O call on a synchronous file.
        public bool Synchronous => (Mode & SynchronousModes) != 0;

        public bool NoIntermediateBuffering => (Mode & FILE_NO_INTERMEDIATE_BUFFERING) != 0;

        public uint AlignmentRequirement => Device ? 0 : WindowsStorageDeviceSupport.AlignmentRequirement;

        // NT: a file bound to a completion port takes no APC routine. Bit 0 of the routine marks a WOW64 caller.
        public bool RefusesApcRoutine(ulong ApcRoutine) => CompletionHandle != 0 && (ApcRoutine & ~1UL) != 0;

        // The guest sees the emulator's own redirected streams as pipes.
        public bool IsNamedPipe => Pipe != null || HostStream != HostStreamKind.None;

        public bool IsNullDevice => Device && Path == NullDevice.ObjectName;

        internal const AccessMask ReadDataAccess = AccessMask.GenericAll | AccessMask.MaximumAllowed | AccessMask.GenericRead | AccessMask.FileReadData;
        internal const AccessMask WriteDataAccess = AccessMask.GenericAll | AccessMask.MaximumAllowed | AccessMask.GenericWrite | AccessMask.FileWriteData;

        public static bool AllowsRead(AccessMask Access) => (Access & ReadDataAccess) != 0;

        // NT: on a named pipe FILE_APPEND_DATA is FILE_CREATE_PIPE_INSTANCE and grants no write.
        public bool AllowsWrite(AccessMask Access) => (Access & WriteDataAccess) != 0 || ((Access & AccessMask.FileAppendData) != 0 && !IsNamedPipe);

        public static bool IsAppendOnly(AccessMask Access) => (Access & AccessMask.FileAppendData) != 0 && (Access & WriteDataAccess) == 0;

        internal GuestNamedPipe Pipe;

        internal DirectoryWatch Watch;
        internal Task<DirectoryWatch> WatchStart;

        internal void EndWatch()
        {
            Watch?.Dispose();
            WatchStart?.ContinueWith(static Start => Start.Result?.Dispose(), TaskScheduler.Default);
            (Watch, WatchStart) = (null, null);
        }

        public WinDeviceDelegate Handler;

        // NT: a file is signalled from its open on, except between the start of a request and its end. On a file that is not
        // synchronous, a request with an event signals that instead.
        private int RequestStarted;
        private FileRequestObject RequestObjectValue;

        internal bool RequestEnded => Volatile.Read(ref RequestStarted) == 0;

        internal FileRequestObject RequestObject =>
            Volatile.Read(ref RequestObjectValue) ?? Interlocked.CompareExchange(ref RequestObjectValue, new FileRequestObject(this), null) ?? RequestObjectValue;

        internal void StartRequest() => Volatile.Write(ref RequestStarted, 1);

        // The exchange orders the state before the read of the object, which a wait makes before it reads the state.
        internal FileRequestObject EndRequest()
        {
            if ((CompletionNotificationModes & WinSysHelper.FILE_SKIP_SET_EVENT_ON_HANDLE) != 0)
                return null;

            FileRequestObject Waited = Interlocked.Exchange(ref RequestStarted, 0) != 0 ? Volatile.Read(ref RequestObjectValue) : null;
            Waited?.SignalEnded();
            return Waited;
        }

        // No inode in the VFS, so the file id comes from the path. Every site that reports one uses this.
        public static ulong MakeFileId(string Path)
        {
            ulong Hash = 14695981039346656037UL;
            if (Path == null)
                return Hash;

            for (int i = 0; i < Path.Length; i++)
            {
                Hash ^= char.ToLowerInvariant(Path[i]);
                Hash *= 1099511628211UL;
            }

            return Hash;
        }

        public WindowsFileStream GetFileStream(bool CreateWriteDirectories = false)
        {
            // Only a KernelLock path or a holder of this lock disposes a stream, after a rename or a release.
            WindowsFileStream Current = Volatile.Read(ref FileStream);
            if (Current != null && string.Equals(Current.GuestPath, Path, StringComparison.OrdinalIgnoreCase))
                return Current;

            using (ObjectLock.EnterScope())
            {
                if (string.IsNullOrEmpty(Path))
                    return null;

                if (StreamNeedsReopen)
                {
                    FileStream?.Dispose();
                    FileStream = WindowsFileStream.FromGuestPath(Path, CreateWriteDirectories);
                }

                return FileStream;
            }
        }

        // Read under the object lock.
        internal bool StreamNeedsReopen => FileStream == null || !string.Equals(FileStream.GuestPath, Path, StringComparison.OrdinalIgnoreCase);

        public void ReleaseFileStream()
        {
            using (ObjectLock.EnterScope())
            {
                FileStream?.Dispose();
                FileStream = null;
                AppendLock?.Dispose();
                AppendLock = null;
            }
        }

        /// <summary>
        /// Ends the delete state with the last handle here. NT deletes a file at the last close of its file object, which
        /// another process can hold. The caller holds the object lock.
        /// </summary>
        /// <param name="Passing">Another process is about to hold the file object.</param>
        /// <param name="File">The host file to delete, or default when it is not known.</param>
        /// <returns>True when the file goes with this close.</returns>
        internal bool EndDeleteState(bool Passing, out GeneralHelper.IO.HostFileStamp File)
        {
            File = default;
            if (Shared == null)
                return LocalDeletePending || DeleteOnClose;

            LocalPosition = Shared.Position;
            SharedFileObject.End End = Shared.Leave(Passing);
            Shared = null;
            OwnPath = End.Name ?? OwnPath;
            File = End.File;
            return End.Deletes;
        }

        private string ObjectIdText;

        public string ObjectId
        {
            get
            {
                string Id = OpenId;
                string Text = ObjectIdText;
                if (Text != null && Id != null && Text.Length == Id.Length + 5 && Text.AsSpan(5).SequenceEqual(Id))
                    return Text;

                Text = $"FILE_{Id}";
                Volatile.Write(ref ObjectIdText, Text);
                return Text;
            }
        }

        public HandleType ObjectType => HandleType.FileHandle;
    }

    // NT's per-file state, shared by every open of a path and kept across a rename: the byte range locks and the
    // gate between changes without KernelLock and the guest kernel table's backings.
    public sealed class FileControlBlock
    {
        private sealed class Range
        {
            public ulong Offset;
            public ulong Length;
            public ulong Key;
            public bool Exclusive;
            public WinFile Owner;
        }

        private readonly List<Range> Ranges = new List<Range>();
        private int UnlockedChanges;

        // A handle that deletes was closed, and the file goes with its last open. Under KernelLock.
        internal bool DeletePending;
        private int KernelBackings;
        private bool PathShared;

        public int LockCount
        {
            get
            {
                lock (Ranges)
                    return Ranges.Count;
            }
        }

        private static bool Overlap(ulong LeftOffset, ulong LeftLength, ulong RightOffset, ulong RightLength)
        {
            if (LeftLength == 0 || RightLength == 0)
                return false;

            ulong LeftEnd = LeftOffset + LeftLength - 1;
            ulong RightEnd = RightOffset + RightLength - 1;
            return LeftOffset <= RightEnd && RightOffset <= LeftEnd;
        }

        public bool TryLock(WinFile Owner, ulong Offset, ulong Length, ulong Key, bool ExclusiveLock)
        {
            lock (Ranges)
            {
                foreach (Range Existing in Ranges)
                {
                    if (!Overlap(Existing.Offset, Existing.Length, Offset, Length))
                        continue;

                    bool SameOwner = Existing.Owner == Owner && Existing.Key == Key;
                    if (Existing.Exclusive ? !SameOwner || ExclusiveLock : ExclusiveLock)
                        return false;
                }

                Ranges.Add(new Range
                {
                    Offset = Offset,
                    Length = Length,
                    Key = Key,
                    Exclusive = ExclusiveLock,
                    Owner = Owner
                });
            }

            return true;
        }

        public bool Unlock(WinFile Owner, ulong Offset, ulong Length, ulong Key)
        {
            lock (Ranges)
            {
                for (int i = 0; i < Ranges.Count; i++)
                {
                    Range Existing = Ranges[i];
                    if (Existing.Owner != Owner || Existing.Offset != Offset || Existing.Length != Length || Existing.Key != Key)
                        continue;

                    Ranges.RemoveAt(i);
                    return true;
                }
            }

            return false;
        }

        // NT drops a file object's locks when the process closes its last handle to it (IopCloseFile).
        public void ReleaseLocksOf(WinFile Owner)
        {
            lock (Ranges)
            {
                int Kept = 0;
                for (int i = 0; i < Ranges.Count; i++)
                {
                    if (Ranges[i].Owner != Owner)
                        Ranges[Kept++] = Ranges[i];
                }

                Ranges.RemoveRange(Kept, Ranges.Count - Kept);
            }
        }

        // NT lets a shared lock block writes through its own file object too (FsRtlFastCheckLockForWrite).
        public bool HasConflictingIo(WinFile Owner, ulong Offset, ulong Length, ulong Key, bool WriteOperation)
        {
            lock (Ranges)
            {
                foreach (Range Existing in Ranges)
                {
                    if (!Overlap(Existing.Offset, Existing.Length, Offset, Length))
                        continue;

                    if (Existing.Exclusive ? Existing.Owner != Owner || Existing.Key != Key : WriteOperation)
                        return true;
                }
            }

            return false;
        }

        // A change without KernelLock cannot release the table's backings, so it runs only while the file has none, and
        // none is made while it runs.
        internal bool TryBeginUnlockedChange()
        {
            lock (Ranges)
            {
                if (KernelBackings != 0 || PathShared)
                    return false;

                UnlockedChanges++;
                return true;
            }
        }

        internal void EndUnlockedChange()
        {
            lock (Ranges)
                UnlockedChanges--;
        }

        // Taken before the table captures the file's bytes or size, and given back when the capture is unmapped.
        internal bool TryAddKernelBacking()
        {
            lock (Ranges)
            {
                if (UnlockedChanges != 0)
                    return false;

                KernelBackings++;
                return true;
            }
        }

        internal void RemoveKernelBacking()
        {
            lock (Ranges)
                KernelBackings--;
        }

        // Another record names the same path, so a backing made through it would not be counted here.
        internal void MarkPathShared()
        {
            lock (Ranges)
                PathShared = true;
        }
    }

    public class WinMutex : WaitableHandleObject
    {
        public string Name;
        public bool Abandoned;
        public int RecursionCount;

        private bool SignaledState;
        private uint OwnerThread;

        public bool Signaled
        {
            get => SignaledState;
            set
            {
                CheckWrite();
                SignaledState = value;
                if (value)
                    Signal();
            }
        }

        // A wait can be satisfied by the mutex going unowned as well as by it being signalled.
        public uint OwnerThreadId
        {
            get => OwnerThread;
            set
            {
                CheckWrite();
                bool Released = OwnerThread != 0 && value == 0;
                OwnerThread = value;
                if (Released)
                    Signal();
            }
        }

        public int SignalState => RecursionCount == 0 ? 1 : 1 - RecursionCount;

        // Set for a wait that cannot start again. Never cleared.
        private bool _staysLocal;

        /// <returns>False for a mutex that moved to the home, which no wait in this process decides.</returns>
        internal bool TryKeepLocal()
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            if (_moved)
                return false;

            _staysLocal = true;
            return true;
        }

        // The home keeps the state from here on, and a proxy stands at every handle. Set once, under the state lock.
        private volatile bool _moved;

        internal bool IsMoved => _moved;

        // Set under KernelLock.
        internal WinSharedMutex MovedTo;

        internal void ReadState(out uint Owner, out int Recursion, out bool WasAbandoned)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            Owner = OwnerThread;
            Recursion = RecursionCount;
            WasAbandoned = Abandoned;
        }

        // NT: a wait packet cannot name a mutant.
        internal bool IsNamedByWait(BinaryEmulator Instance) => _staysLocal || Instance?.IsNamedByWait(this) == true;

        /// <returns>False when a wait names the mutex, when it moved already, or when its state is no longer the one given.</returns>
        internal bool TryMove(BinaryEmulator Instance, uint Owner, int Recursion, bool WasAbandoned)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            if (_moved || OwnerThread != Owner || RecursionCount != Recursion || Abandoned != WasAbandoned || IsNamedByWait(Instance))
                return false;

            _moved = true;
            SignaledState = false;
            return true;
        }

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread)
            => !_moved && (Signaled || (Thread != null && OwnerThread == Thread.ThreadId));

        internal override bool TryAcquireFor(BinaryEmulator Instance, EmulatedThread Thread, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (Thread == null || !IsSignaledFor(Instance, Thread))
                return false;

            bool WasAbandoned = Abandoned;
            Signaled = false;
            Abandoned = false;
            OwnerThreadId = Thread.ThreadId;
            RecursionCount++;
            if (WasAbandoned)
                Status = NTSTATUS.STATUS_ABANDONED_WAIT_0;
            return true;
        }

        public override string ObjectId => Name;
        public override HandleType ObjectType => HandleType.MutexHandle;
    }

    public class WinRegKey : WaitableHandleObject
    {
        public string FullPath;
        public Hive Hive;
        public AppHive AppHive;
        public KeyNode Key;
        public long LastWriteTime;
        public uint Wow64Flags;

        // A 32-bit program opened it in the 64-bit view, which holds for the keys that it opens below.
        internal bool NativeView;
        public uint ControlFlags;
        public uint VirtualizationFlags;
        public uint DebugInformation;
        public uint HandleTags;

        private bool NotifySignaledState;

        public bool NotifySignaled
        {
            get => NotifySignaledState;
            set
            {
                CheckWrite();
                NotifySignaledState = value;
                if (value)
                    Signal();
            }
        }

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread) => NotifySignaled;

        internal override bool TryAcquireFor(BinaryEmulator Instance, EmulatedThread Thread, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (!NotifySignaled)
                return false;

            NotifySignaled = false;
            return true;
        }

        public RegistryHiveReader.HiveKey ParsedKey;
        public bool HasParsedKey;
        internal WinVolatileRegKey MemoryKey;

        public List<string> CachedSubKeyNames;
        public List<ValueNode> CachedValues;
        public uint CachedGeneration;
        public uint CachedHiveGeneration;

        public override string ObjectId => FullPath;
        public override HandleType ObjectType => HandleType.RegistryKeyHandle;
    }

    public enum RegistryDeleteStatus
    {
        Deleted,
        NotFound,
        HasSubKeys,
        NotWritable
    }

    public class WinVolatileRegKey
    {
        public Hive Hive;
        public OrderedDictionary<string, ValueNode> Values = new OrderedDictionary<string, ValueNode>(StringComparer.OrdinalIgnoreCase);

        // Deleted over a hive this process cannot write. They stay on disk but must read as absent.
        public HashSet<string> DeletedValues;

        // The key itself lives in a hive and only its values are held here, so it is not a volatile parent.
        public bool Shadow;
    }

    // Every path is a normalized NT path.
    internal sealed class VolatileRegistryKeyTable
    {
        private readonly Dictionary<string, WinVolatileRegKey> ByPath = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, List<string>> ChildrenByParent = new(StringComparer.OrdinalIgnoreCase);

        internal WinVolatileRegKey Find(string Path) => ByPath.GetValueOrDefault(Path);

        internal bool TryGetValue(string Path, out WinVolatileRegKey Key) => ByPath.TryGetValue(Path, out Key);

        internal IReadOnlyList<string> ChildrenOf(string Path) => ChildrenByParent.TryGetValue(Path, out List<string> Names) ? Names : Array.Empty<string>();

        // A key that only shadows one on disk is no child of its own, because the hive lists it.
        internal void Set(string Path, WinVolatileRegKey Key)
        {
            Remove(Path);
            ByPath.Add(Path, Key);
            int Split = Path.LastIndexOf('\\');
            if (Split <= 0 || Key.Shadow)
                return;

            string Parent = Path.Substring(0, Split);
            if (!ChildrenByParent.TryGetValue(Parent, out List<string> Names))
                ChildrenByParent.Add(Parent, Names = new List<string>());
            Names.Add(Path.Substring(Split + 1));
        }

        internal bool Remove(string Path)
        {
            if (!ByPath.Remove(Path, out WinVolatileRegKey Removed))
                return false;

            int Split = Path.LastIndexOf('\\');
            if (Split > 0 && !Removed.Shadow && ChildrenByParent.TryGetValue(Path.Substring(0, Split), out List<string> Names))
            {
                Names.RemoveAt(Names.FindIndex(Name => Path.AsSpan(Split + 1).Equals(Name, StringComparison.OrdinalIgnoreCase)));
                if (Names.Count == 0)
                    ChildrenByParent.Remove(Path.Substring(0, Split));
            }

            return true;
        }

        internal void RemoveUnder(string Root)
        {
            foreach (string Path in ByPath.Keys)
            {
                if (RegistryManager.IsUnderKey(Path, Root))
                    Remove(Path);
            }
        }
    }

    public class WinRegistryNotification
    {
        public string KeyPath;
        public bool WatchTree;
        public uint CompletionFilter;
        public WinEvent Event;
        public ulong KeyHandle;
        public ulong IoStatusBlock;
        public ulong ApcRoutine;
        public ulong ApcContext;
        public ulong Buffer;
        public uint BufferSize;
        public int ThreadId;
    }

    internal sealed class SharedEventKey
    {
        internal readonly int RecordId;
        internal readonly uint RecordGeneration;
        internal readonly ulong TableEpoch;

        internal SharedEventKey(int RecordId, uint RecordGeneration, ulong TableEpoch)
        {
            this.RecordId = RecordId;
            this.RecordGeneration = RecordGeneration;
            this.TableEpoch = TableEpoch;
        }

        internal bool Names(SharedEventKey Other) => RecordId == Other.RecordId && RecordGeneration == Other.RecordGeneration && TableEpoch == Other.TableEpoch;
    }

    public sealed class WinEvent : WaitableHandleObject
    {
        public string Name;
        public uint EventType;

        private bool SignaledState;

        public bool Signaled
        {
            get => KernelCell is { Lent: true } Cell ? Cell.Owner.CountOf(Cell) != 0 : SignaledState;
            init => Exchange(value);
        }

        internal bool Exchange(bool Value)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            return KernelCell is { Lent: true } Cell ? Cell.Owner.Exchange(Cell, Value ? 1 : 0) != 0 : ExchangeHere(Value);
        }

        private bool ExchangeHere(bool Value)
        {
            bool Previous = SignaledState;
            SignaledState = Value;
            if (Value)
                Signal();
            return Previous;
        }

        // The home keeps the state of a shared event, so a set or a reset of one goes there, behind the earlier ones.
        internal void SetState(bool Value)
        {
            SharedEventKey Key;
            using (EnterStateScope())
            {
                Key = _shared;
                if (Key == null)
                    Exchange(Value);
            }

            if (Key != null)
                SharedObjectClient.QueueEventChange(this, Key, Value);
        }

        internal override bool TryGetLendableState(out KernelWaitState State)
        {
            State = new KernelWaitState(SignaledState ? 1 : 0, 1, KeepsCount: EventType != 1);
            return _everUsedLocally && _shared == null;
        }

        internal override void TakeStateBack(KernelWaitState State) => ExchangeHere(State.Count != 0);

        // Set once a wait, a wait packet or work that sets the event later depends on it in this process, under the state
        // lock, and never cleared. A set or a reset alone does not count. A shared event never gets it.
        private volatile bool _everUsedLocally;

        internal bool EverUsedLocally => _everUsedLocally;

        /// <returns>False for a shared event, which nothing in this process may wait on.</returns>
        internal bool TryMarkUsedLocally()
        {
            if (_everUsedLocally)
                return true;

            using RankedLock.Scope StateScope = EnterStateScope();
            if (_shared != null)
                return false;

            _everUsedLocally = true;
            return true;
        }

        private int Producers;

        internal void MarkKept()
        {
            if (TryMarkUsedLocally())
                return;

            using RankedLock.Scope StateScope = EnterStateScope();
            if (++Producers == 1)
                SharedObjectClient.QueueEventChange(this, _shared, SessionOperation.ObjectKeepEvent);
        }

        internal void ReleaseKept()
        {
            if (_shared == null)
                return;

            using RankedLock.Scope StateScope = EnterStateScope();
            if (--Producers == 0)
                SharedObjectClient.QueueEventChange(this, _shared, SessionOperation.ObjectDropEvent);
        }

        // The record at the home that keeps the state of this event. Set once, under the state lock, and never cleared.
        private volatile SharedEventKey _shared;

        internal SharedEventKey Shared => _shared;

        internal bool IsShared => _shared != null;

        internal bool TryShare(SharedEventKey Key, out bool WasSignaled)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            WasSignaled = SignaledState;
            if (_everUsedLocally || _shared != null)
                return false;

            _shared = Key;
            SignaledState = false;
            return true;
        }

        // Safe from a host thread that holds no guest lock, while something holds the event at the host.
        internal void SetFromHostThread()
        {
            if (_shared is SharedEventKey Key)
            {
                SharedObjectClient.QueueEventChange(this, Key, true);
                return;
            }

            SignaledState = true;
            Signal();
        }

        // The home decides every wait on a shared event, so it is never signalled here.
        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread) => Signaled && _shared == null;

        internal override bool TryAcquireFor(BinaryEmulator Instance, EmulatedThread Thread, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (KernelCell is { Lent: true } Cell)
                return Cell.Owner.TryTake(Cell);

            if (!SignaledState || _shared != null)
                return false;

            if (EventType == 1)
                Exchange(false);
            return true;
        }

        public override string ObjectId => Name;
        public override HandleType ObjectType => HandleType.EventHandle;
    }

    public sealed class WinSemaphore : WaitableHandleObject
    {
        public string Name;
        public int MaximumCount
        {
            get => ReadState().Maximum;
            init => Maximum = value;
        }

        internal int ReservedCount;

        private int Maximum;
        private int Count;

        public int CurrentCount
        {
            get => KernelCell is { Lent: true } Cell ? Cell.Owner.CountOf(Cell) : Count;
            init => SetCount(value);
        }

        // Without the lock the cell can go to another object between two reads.
        internal (int Count, int Maximum) ReadState()
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            return (CurrentCount, KernelCell is { Lent: true } Cell ? Cell.Owner.LimitOf(Cell) : Maximum);
        }

        internal override bool TryGetLendableState(out KernelWaitState State)
        {
            State = new KernelWaitState(Count, Maximum, KeepsCount: false);
            return _shared == null && ReservedCount == 0;
        }

        internal override void TakeStateBack(KernelWaitState State)
        {
            // The field kept the count of the lending, and only a higher one signals.
            Count = 0;
            Maximum = State.Limit;
            SetCount(State.Count);
        }

        private void SetCount(int Value)
        {
            CheckWrite();
            bool Released = Value > Count;
            Count = Value;
            if (Released)
                Signal();
        }

        internal bool TryRelease(int ReleaseCount, out int PreviousCount)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            if (KernelCell is { Lent: true } Cell)
                return Cell.Owner.TryAdd(Cell, ReleaseCount, AllOrNothing: true, out PreviousCount);

            PreviousCount = Count;
            if (Count + ReservedCount > Maximum - ReleaseCount)
                return false;

            SetCount(Count + ReleaseCount);
            return true;
        }

        public void ReleaseUpToMaximum(int ReleaseCount)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            if (KernelCell is { Lent: true } Cell)
                Cell.Owner.TryAdd(Cell, ReleaseCount, AllOrNothing: false, out _);
            else
                SetCount((int)Math.Min((long)Count + ReleaseCount, Maximum - ReservedCount));
        }

        internal void Overwrite(int NewCount, int NewMaximum)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            BringToHost();
            Maximum = NewMaximum;
            SetCount(Math.Clamp(NewCount, 0, NewMaximum));
        }

        internal void ReturnReserved()
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            ReservedCount--;
            SetCount(Count + 1);
        }

        // The record at the home that keeps the count. Set before the first handle for a named semaphore of the session and by
        // the first push or launch for one with no name, under the state lock, and never cleared.
        private volatile SharedEventKey _shared;

        internal SharedEventKey Shared { get => _shared; init => _shared = value; }

        internal bool IsShared => _shared != null;

        // Set for work that releases the semaphore or waits on it here and cannot follow it to the home. Never cleared.
        private bool _staysLocal;

        /// <returns>False for a shared semaphore.</returns>
        internal bool TryKeepLocal()
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            if (_shared != null)
                return false;

            _staysLocal = true;
            return true;
        }

        /// <returns>False while a wait or a wait packet of this process names the semaphore. Moved is the count that the home has to get.</returns>
        internal bool TryShare(BinaryEmulator Instance, SharedEventKey Key, out int Moved)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            BringToHost();
            Moved = Count;
            if (_shared != null || _staysLocal || ReservedCount != 0 || TargetedBy is { Count: > 0 } || Instance.IsNamedByWait(this))
                return false;

            _shared = Key;
            SetCount(0);
            return true;
        }

        // The home decides every wait on a shared semaphore, so it is never signalled here.
        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread) => CurrentCount > 0 && Shared == null;

        internal override bool TryAcquireFor(BinaryEmulator Instance, EmulatedThread Thread, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (KernelCell is { Lent: true } Cell)
                return Cell.Owner.TryTake(Cell);

            if (Count <= 0 || Shared != null)
                return false;

            SetCount(Count - 1);
            return true;
        }

        public override string ObjectId => Name;
        public override HandleType ObjectType => HandleType.SemaphoreHandle;
    }

    public struct WinSectionView
    {
        public ulong Offset;
        public ulong Base;
        public ulong Size;
        public bool FromPlaceholder;

        // Host pages of the view alone, over the whole view. The page's host pointer says which pages are on it.
        internal IntPtr PrivateStorage;
    }

    // Views, the view counts, BackingAddress, Storage, SharedMemoryPath, File and Released change under the address space lock.
    // An image section's Path, ImageHostPath and identity change under KernelLock and the address space lock, its
    // ImageBase and Size under the address space lock, so an image map reads them in one hold.
    public class WinSection : IHandleObject
    {
        public string Name;
        public ulong Size;
        public uint Protection;
        public uint Attributes;
        public string Path;
        public WindowsFileStream FileStream;
        public ulong BackingAddress;
        public int BackingViewCount;

        // Host pages, mapped only through the section's views.
        public IntPtr Storage;

        // What another process maps the same pages by. Null unless Storage is GuestSharedMemory or a mapping of File.
        public string SharedMemoryPath;

        // Owns Storage. Null unless Storage is the file itself.
        internal HostFileMapping File;

        // Null unless Storage reads its file as views map it.
        internal SectionFill Fill;

        // The record at the home that keeps the name of this section for the session. Set before the first handle and never
        // cleared. Null for a section that only this process names.
        internal SharedEventKey Shared;

        // Set when the file was deleted or replaced, so the section no longer keeps a new file at Path from shrinking.
        internal bool FileUnlinked;

        public ulong ImageSectionId;
        public int MappedViewCount;

        // Set when the last view and the last handle are gone. A map that still holds the object maps nothing.
        public bool Released;
        public bool IsImage => ((Attributes & 0x01000000) != 0);
        public ulong ImageBase;
        public bool Initialized;

        /// <summary>
        /// Storage of the ranges that have been mapped, for sections too large or too sparse to keep all of
        /// their storage in one <see cref="BackingAddress"/> range.
        /// </summary>
        public List<WinSectionView> Views;

        // Only ever widened. A stale-wide range costs a walk that finds nothing, narrowing would miss a view
        private ulong ViewLow = ulong.MaxValue;
        private ulong ViewHigh;

        private int FindViewIndex(ulong Address)
        {
            if (Views == null || Address < ViewLow || Address >= ViewHigh)
                return -1;

            for (int Index = 0; Index < Views.Count; Index++)
            {
                WinSectionView View = Views[Index];
                if (Address >= View.Base && Address - View.Base < View.Size)
                    return Index;
            }

            return -1;
        }

        public bool TryFindView(ulong Address, out WinSectionView View)
        {
            int Index = FindViewIndex(Address);
            View = Index >= 0 ? Views[Index] : default;
            return Index >= 0;
        }

        /// <summary>
        /// Returns the address holding the section's storage for [Offset, Offset+Size), or 0 when nothing
        /// backs that range yet.
        /// </summary>
        public ulong FindViewStorage(ulong Offset, ulong Size, out bool Tracked)
        {
            if (Views != null)
            {
                for (int Index = 0; Index < Views.Count; Index++)
                {
                    WinSectionView View = Views[Index];
                    if (Offset >= View.Offset && Offset - View.Offset + Size <= View.Size)
                    {
                        Tracked = true;
                        return View.Base + (Offset - View.Offset);
                    }
                }
            }

            Tracked = false;
            return BackingAddress != 0 ? BackingAddress + Offset : 0;
        }

        internal void SetPrivateStorage(ulong Address, IntPtr Storage)
        {
            int Index = FindViewIndex(Address);
            WinSectionView View = Views[Index];
            View.PrivateStorage = Storage;
            Views[Index] = View;
        }

        public void AddView(ulong Offset, ulong Base, ulong Size, bool FromPlaceholder, IntPtr PrivateStorage = default)
        {
            Views ??= new List<WinSectionView>();
            Views.Add(new WinSectionView { Offset = Offset, Base = Base, Size = Size, FromPlaceholder = FromPlaceholder, PrivateStorage = PrivateStorage });

            if (Base < ViewLow)
                ViewLow = Base;

            if (Base + Size > ViewHigh)
                ViewHigh = Base + Size;
        }

        public bool RemoveViewContaining(ulong Address, out WinSectionView Removed)
        {
            int Index = FindViewIndex(Address);
            if (Index < 0)
            {
                Removed = default;
                return false;
            }

            Removed = Views[Index];
            Views.RemoveAt(Index);
            return true;
        }

        public WindowsFileStream GetFileStream(bool CreateWriteDirectories = false)
        {
            if (string.IsNullOrEmpty(Path))
                return null;

            if (FileStream == null || !string.Equals(FileStream.GuestPath, Path, StringComparison.OrdinalIgnoreCase))
            {
                FileStream?.Dispose();
                FileStream = WindowsFileStream.FromGuestPath(Path, CreateWriteDirectories);
            }

            return FileStream;
        }

        public void ReleaseFileStream()
        {
            FileStream?.Dispose();
            FileStream = null;
        }

        public string MappedImageCanonicalPath;

        public string? ImageHostPath;

        public string ObjectId => Name;
        public HandleType ObjectType => HandleType.SectionHandle;
    }

    public class WinWindowClass
    {
        public ushort Atom;
        public string Name;
        public string Version;
        public string MenuName;
        public ulong ClientMenuName;
        public ulong InstanceHandle;
        public ulong WndProc;
        public uint Style;
        public int ClassExtraBytes;
        public int WindowExtraBytes;
        public ulong IconHandle;
        public ulong CursorHandle;
        public ulong BackgroundBrush;
        public ulong SmallIconHandle;
        public uint FunctionId;
        public uint Flags;
        public bool Ansi;
    }

    internal readonly record struct WindowPlace(int X, int Y, uint Width, uint Height);

    public readonly record struct WinWindowLayout(int X, int Y, uint Width, uint Height, uint Style, uint ExStyle, bool Visible, bool RedrawDisabled, ulong ParentHwnd, int MenuBarHeight,
        WindowInsets? OwnFrame, GdiClipRect[] Shape);

    public readonly record struct WindowInsets(int Left, int Top, int Right, int Bottom);

    // NT: a property that was set by name holds a use of its atom.
    internal readonly record struct WinWindowProperty(ulong Value, bool HoldsAtom);

    internal sealed class ForeignWindowCopy
    {
        internal uint ProcessId;

        // The publication that the copy has, and what the window object in the guest shows of it and of the parents.
        internal ulong Number;
        internal ulong Shown;
        internal (ulong Order, uint Pages) Links;
        internal uint Call;
    }

    public class WinWindow : IHandleObject
    {
        public ulong Hwnd;

        // NT: WFANSIPROC.
        internal bool Ansi;
        internal bool CreatedByAnsi;

        // Of a window that a menu opened.
        internal Win32k.MenuPopup Popup;
        internal bool MenuUnderlines;

        internal bool OwesStateMessage;

        // NT: a property of the window that only the kernel sees.
        internal uint ImeLevel;

        // NT: WFFRAMEON. The last WM_NCACTIVATE that the default procedure got.
        internal bool FrameActive;

        // Set for a window that a process of the system owns.
        internal WinProcess SystemProcess;

        // Set for a window of another guest process. The WinWindow is then a copy of its record in SessionWindows.
        internal ForeignWindowCopy Foreign;

        internal uint? OtherProcessId => Foreign?.ProcessId ?? SystemProcess?.PID;

        // The place among the windows of the session with the same parent, a higher one above. It counts while the window is linked.
        internal long Rank;
        internal bool Linked;

        // NT: the window's own DPI awareness context. The position and size, the frame and the messages of the window are in its pixels.
        internal uint DpiContext;

        // What MaterializeUserWindow last published. The window clip cache is rebuilt only when it changes.
        public WinWindowLayout PublishedLayout;

        // What the program left around its client area in WM_NCCALCSIZE. Null while that is the frame win32k gives.
        internal WindowInsets? OwnFrame;

        // NT: a style change leaves the client area alone. OwnFrame then holds the old frame until win32k asks again.
        internal bool FrameOutdated;

        // NT: the DC of a window whose class has CS_OWNDC.
        internal ulong OwnDc;

        // What SetWindowRgn left of the window, from its corner. Null for the whole window.
        internal GdiClipRect[] Shape;

        // The region object in screen coordinates that user32 answers GetWindowRgn from, and the corner it was placed for.
        internal ulong ShapeRegion;
        internal (int X, int Y) ShapeCorner;

        // NT: the checkpoint. The rectangle a minimized or maximized window goes back to, and WPF_RESTORETOMAXIMIZED.
        internal WindowPlace? NormalPlace;
        internal bool WasMaximized;
        internal bool MaximizedFromMinimized;

        // Counts what the program does to the place or the show state. The host answers a request with its number, and the
        // answer to an older one is out of date. The others are the count at the last change of the state, the position and
        // the size.
        internal uint PlaceRevision = 1;
        internal uint StateRevision = 1;
        internal uint MoveRevision = 1;
        internal uint SizeRevision = 1;

        internal void NotePlaceRequest(bool Moves, bool Sizes)
        {
            if (!Moves && !Sizes)
                return;

            PlaceRevision++;
            if (Moves)
                MoveRevision = PlaceRevision;
            if (Sizes)
                SizeRevision = PlaceRevision;
        }

        // The flags of RegisterTouchWindow. Null for a window that is not registered.
        internal uint? TouchFlags;
        internal bool HearsPointerDevices;

        // NT: WFSENDSIZEMOVE. An overlapped window gets its first WM_SIZE and WM_MOVE when it is first shown.
        internal bool SizeMoveOwed;

        // Dirty is a WM_PAINT owed to the message fetch.
        // PaintPending is the update region user32 reads, cleared only on validation.
        public bool PaintPending => UpdateRegion is { Count: > 0 };

        // Disjoint rectangles in client coordinates.
        public List<GdiClipRect> UpdateRegion;

        // NT: WFSENDNCPAINT, WFSENDERASEBKGND, WFERASEBKGND and WFUPDATEDIRTY.
        public bool SendNcPaint;
        public bool SendEraseBackground;
        public bool BackgroundUnerased;
        public bool UpdateDirty;

        // NT: hidden by WM_SETREDRAW, but the composed desktop keeps showing it.
        public bool RedrawDisabled;
        public ushort ClassAtom;
        public string Title;
        public string ClassName;

        // The visible, live, dirty windows of one emulator.
        internal sealed class PaintCandidateCount
        {
            private int Value;
            private long Added;

            internal int Count => Volatile.Read(ref Value);
            internal bool Any => Count != 0;
            internal long Arrivals => Volatile.Read(ref Added);
            internal void Add()
            {
                Interlocked.Increment(ref Value);
                Interlocked.Increment(ref Added);
            }

            internal void Remove() => Interlocked.Decrement(ref Value);
        }

        private PaintCandidateCount PaintCandidates;

        private bool VisibleValue;
        private bool DestroyedValue;
        private bool DirtyValue = true;

        private bool IsPaintCandidate => DirtyValue && VisibleValue && !DestroyedValue;

        internal void CountPaintCandidateIn(PaintCandidateCount Counter)
        {
            if (PaintCandidates != null)
                return;

            PaintCandidates = Counter;
            if (IsPaintCandidate)
                Counter.Add();
        }

        private void NotePaintCandidate(bool Was)
        {
            PaintCandidateCount Counter = PaintCandidates;
            bool Is = IsPaintCandidate;
            if (Counter == null || Is == Was)
                return;

            if (Is)
                Counter.Add();
            else
                Counter.Remove();
        }

        public bool Visible
        {
            get => VisibleValue;
            set
            {
                bool Was = IsPaintCandidate;
                VisibleValue = value;
                NotePaintCandidate(Was);
            }
        }

        public bool Destroyed
        {
            get => DestroyedValue;
            set
            {
                bool Was = IsPaintCandidate;
                DestroyedValue = value;
                NotePaintCandidate(Was);
            }
        }

        // Holds an object reference, so it changes only through ReferencedNtObject.Hold.
        internal Win32k.DxgkCompositionSurface SwapChainSurface;
        internal bool SwapChainReplaceable;

        // Held on a top-level window, so it changes only through ReferencedNtObject.Hold.
        internal Win32k.DxgkRedirectionSurface RedirectionSurface;

        internal WinEvent BltEvent;
        internal ulong BltEventId;

        public bool Minimized;
        public bool Maximized;

        public uint Style;
        public uint ExStyle;

        public int X;
        public int Y;
        public uint Width;
        public uint Height;

        public uint OwnerThreadId;
        public ulong ParentHwnd;
        public ulong OwnerHwnd;
        public ulong InstanceHandle;
        public ulong MenuHandle;
        internal Win32k.WinMenu BarMenu;
        internal Win32k.WinMenu SystemMenu;
        internal int MenuBarHeight;
        internal bool MenuBarStale = true;
        public ulong CreateParam;
        public ulong UserData;
        public ulong ClientWindowAddress;
        public ulong ClientClassAddress;
        public ulong ClientTextAddress;
        public uint ClientTextBytes;
        public uint ClientTextCapacity;

        // user32 on another thread can still read a text that grew out of its pages, so they stay as long as the window object.
        internal List<ulong> OutgrownClientTexts;

        // The window procedure can still run.
        internal bool TornDown;
        public bool PendingWindowPosChanged;
        public uint PendingWindowPosFlags;

        public bool LayeredByAttributes;
        public bool LayeredByUpdate;
        public uint LayeredFlags;
        public uint LayeredColorKey;
        public byte LayeredAlpha;

        internal readonly Dictionary<ushort, WinWindowProperty> Properties = new();

        // Top of the z-order first.
        public List<ulong> Children = new();

        public ulong WndProc;
        public ulong ActivationContext;
        public ushort Fnid;
        public int WindowExtraBytes;
        public bool IsDialog;
        public bool Dirty
        {
            get => DirtyValue;
            set
            {
                bool Was = IsPaintCandidate;
                DirtyValue = value;
                NotePaintCandidate(Was);
            }
        }

        public WinScrollBarInfo HorizontalScroll = WinScrollBarInfo.Default;
        public WinScrollBarInfo VerticalScroll = WinScrollBarInfo.Default;
        // NT: the window has a pSBInfo. ESB_DISABLE_* bits, horizontal in bits 0-1 and vertical in bits 2-3.
        public bool HasScrollInfo;
        public uint ScrollDisableFlags;

        public string ObjectId => $"HWND_{Hwnd:X}";
        public HandleType ObjectType => HandleType.Window;
    }


    public struct WinScrollBarInfo
    {
        public int Minimum;
        public int Maximum;
        public uint Page;
        public int Position;

        public static WinScrollBarInfo Default => new WinScrollBarInfo { Maximum = 100 };
    }

    public sealed class WinIoCompletionEntry
    {
        public ulong KeyContext;
        public ulong ApcContext;
        public NTSTATUS IoStatus;
        public ulong IoStatusInformation;
        public WinWaitCompletionPacket Packet;
        public WinWorkerFactory WorkerFactory;
        public bool WorkerFactoryRelease;
        internal WinReserveObject Reserve;
    }

    public sealed class WinIoCompletion : WaitableHandleObject
    {
        public string Name;
        public uint Count;

        private readonly Queue<WinIoCompletionEntry> Queued = new Queue<WinIoCompletionEntry>();

        internal readonly List<WinWaitCompletionPacket> WaitPackets = new List<WinWaitCompletionPacket>();

        // Under SchedulerLock. The wake epoch at which none of the packets had a signalled target.
        internal long PacketsCheckedEpoch = -1;

        // Of those, the ones whose target has no wait object, such as console input, which only KernelLock covers.
        internal int UnwaitableTargetPackets;

        // Of those, the ones on a shared event, which only the home grants.
        internal int SharedPackets;

        public int PendingCount => Queued.Count;

        internal WinIoCompletionEntry First
        {
            get
            {
                using RankedLock.Scope StateScope = EnterStateScope();
                return Queued.Count != 0 ? Queued.Peek() : null;
            }
        }

        internal WinWorkerFactory Factory;

        // A wait packet is queued when its target has signalled, and the signal stamps the target, not the port.
        internal override bool IsPolled => true;

        public void Post(WinIoCompletionEntry Entry)
        {
            using RankedLock.Scope StateScope = EnterStateScope();
            Queued.Enqueue(Entry);
            Factory?.NoteArrival();
            Signal();
        }

        public WinIoCompletionEntry Take()
        {
            CheckWrite();
            WinIoCompletionEntry Entry = Queued.Dequeue();
            if (Entry.Reserve != null)
                Entry.Reserve.InUse = false;
            return Entry;
        }

        public bool Remove(WinIoCompletionEntry Entry)
        {
            CheckWrite();
            bool Found = false;
            for (int Remaining = Queued.Count; Remaining > 0; Remaining--)
            {
                WinIoCompletionEntry Next = Queued.Dequeue();
                if (!Found && ReferenceEquals(Next, Entry))
                {
                    Found = true;
                    continue;
                }

                Queued.Enqueue(Next);
            }

            if (Found && Entry.Reserve != null)
                Entry.Reserve.InUse = false;
            return Found;
        }

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread)
        {
            Instance.MaterializeSignaledWaitPackets(this);
            return Queued.Count > 0;
        }

        public override string ObjectId => Name;

        public override HandleType ObjectType => HandleType.IoCompletionHandle;
    }

    internal enum ReserveType : uint
    {
        UserApc = 0,
        IoCompletion = 1,
    }

    internal sealed class WinReserveObject : IHandleObject
    {
        public string Name;
        internal ReserveType Type;
        internal bool InUse;

        public string ObjectId => Name;
        public HandleType ObjectType => HandleType.ReserveHandle;
    }

    public sealed class WinWorkerFactory : WaitableHandleObject
    {
        public string Name;
        public uint FactoryId;
        public WinIoCompletion Completion;
        public ulong WorkerProcessHandle;
        public ulong StartRoutine;
        public ulong StartParameter;
        public uint MaxThreadCount;
        public ulong StackReserve;
        public ulong StackCommit;
        public uint ThreadMinimum;
        public uint ThreadMaximum;
        public uint ThreadSoftMaximum;
        public uint BindingCount;
        public uint Paused;
        public uint Flags;
        // 0 means workers take the base priority of the process class.
        public uint ThreadBasePriority;
        public uint TimeoutWaiters;
        public long Timeout;
        public long RetryTimeout;
        public long IdleTimeout;
        public uint LastInfoClass;
        public uint LastInfoLength;
        public ulong LastInfoValue;
        public bool ReleasePending;
        public List<ulong> WorkerThreads = new List<ulong>();
        public List<ulong> StartingWorkers = new List<ulong>();

        private bool ShutdownState;
        private uint PendingReleases;

        // Owned by the process's WinSyscallsHelper. A post can come from a host thread, so it only queues the factory.
        internal System.Collections.Concurrent.ConcurrentQueue<WinWorkerFactory> Arrivals;
        private int ArrivalQueued;

        // NT: a factory with bindings starts a worker for a packet that no worker waits for (ExpWorkerFactoryCheckCreate).
        internal void NoteArrival()
        {
            if (System.Threading.Volatile.Read(ref BindingCount) != 0 && Arrivals != null && System.Threading.Interlocked.Exchange(ref ArrivalQueued, 1) == 0)
                Arrivals.Enqueue(this);
        }

        internal bool TakeArrival() => System.Threading.Interlocked.Exchange(ref ArrivalQueued, 0) != 0;

        // A shut-down factory satisfies every wait on it immediately.
        public bool Shutdown
        {
            get => ShutdownState;
            set
            {
                CheckWrite();
                ShutdownState = value;
                if (value)
                    Signal();
            }
        }

        public uint PendingReleaseCount
        {
            get => PendingReleases;
            set
            {
                CheckWrite();
                bool Released = value > PendingReleases;
                PendingReleases = value;
                if (Released)
                    Signal();
            }
        }

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread)
        {
            if (ShutdownState)
                return true;

            Instance.MaterializeSignaledWaitPackets(Completion);
            return Completion.PendingCount > 0;
        }

        public override string ObjectId => Name;

        public override HandleType ObjectType => HandleType.WorkerFactoryHandle;
    }


    internal static class WorkerFactoryHelper
    {
        internal const uint WORKER_FACTORY_FLAG_LOADER_POOL = 0x1;

        internal static WinWorkerFactory GetFactory(BinaryEmulator Instance, ulong Handle)
        {
            return Instance?.WinHelper?.HandleManager?.GetObjectByHandle<WinWorkerFactory>(Handle);
        }

        // NT: ExpShutdownWorkerFactory, from NtShutdownWorkerFactory and from the factory's last handle close.
        internal static void Shutdown(WinWorkerFactory Factory)
        {
            using RankedLock.Scope StateScope = Factory.EnterStateScope();
            Factory.Shutdown = true;
            Factory.PendingReleaseCount = 0;
            Factory.ReleasePending = false;
            Factory.WorkerThreads.Clear();
            if (Factory.Completion.Factory == Factory)
                Factory.Completion.Factory = null;
        }

        internal static uint GetThreadLimit(WinWorkerFactory Factory)
        {
            uint Limit = uint.MaxValue;

            if (Factory.MaxThreadCount != 0 && Factory.MaxThreadCount < Limit)
                Limit = Factory.MaxThreadCount;

            if (Factory.ThreadMaximum != 0 && Factory.ThreadMaximum < Limit)
                Limit = Factory.ThreadMaximum;

            if (Factory.ThreadSoftMaximum != 0 && Factory.ThreadSoftMaximum < Limit)
                Limit = Factory.ThreadSoftMaximum;

            return Limit;
        }

        internal static void PruneWorkerThreads(BinaryEmulator Instance, WinWorkerFactory Factory)
        {
            if (Instance == null || Factory == null || Factory.WorkerThreads == null)
                return;

            RemoveGoneWorkers(Instance, Factory.WorkerThreads);
            RemoveGoneWorkers(Instance, Factory.StartingWorkers);
        }

        private static void RemoveGoneWorkers(BinaryEmulator Instance, List<ulong> Workers)
        {
            int Kept = 0;
            for (int i = 0; i < Workers.Count; i++)
            {
                EmulatedThread Thread = Instance.WinHelper.HandleManager.GetObjectByHandle<EmulatedThread>(Workers[i]);
                if (Thread != null && Thread.State != EmulatedThreadState.Terminated)
                    Workers[Kept++] = Workers[i];
            }

            Workers.RemoveRange(Kept, Workers.Count - Kept);
        }

        private static bool HasWaitingWorker(BinaryEmulator Instance, WinWorkerFactory Factory)
        {
            for (int i = 0; i < Factory.WorkerThreads.Count; i++)
            {
                EmulatedThread Thread = Instance.WinHelper.HandleManager.GetObjectByHandle<EmulatedThread>(Factory.WorkerThreads[i]);
                if (Thread == null || Thread.State != EmulatedThreadState.Waiting)
                    continue;

                WindowsThreadState State = WinEmulatedThread.TryGetState(Thread);
                if (State != null && State.WaitKind == WindowsWaitKind.WorkerFactory && State.WorkerFactory == Factory)
                    return true;
            }

            return false;
        }

        private static bool HasUntakenWork(WinWorkerFactory Factory)
            => Factory.ReleasePending || Factory.PendingReleaseCount != 0 || Factory.Completion.PendingCount != 0;

        internal static NTSTATUS MarkWorkerReady(BinaryEmulator Instance, ulong WorkerFactoryHandle)
        {
            WinWorkerFactory Factory = GetFactory(Instance, WorkerFactoryHandle);
            if (Factory == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            for (int i = 0; i < Factory.StartingWorkers.Count; i++)
            {
                if (Instance.WinHelper.HandleManager.GetObjectByHandle<EmulatedThread>(Factory.StartingWorkers[i]) == Instance.CurrentThread)
                {
                    Factory.StartingWorkers.RemoveAt(i);
                    break;
                }
            }

            EnsureWorkerThreads(Instance, Factory);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static void EnqueueReleaseCompletion(WinWorkerFactory Factory)
        {
            Factory.Completion.Post(new WinIoCompletionEntry
            {
                IoStatus = NTSTATUS.STATUS_SUCCESS,
                IoStatusInformation = 0,
                WorkerFactory = Factory,
                WorkerFactoryRelease = true
            });
        }

        internal static void OnIoCompletionEntryDequeued(WinIoCompletionEntry Entry)
        {
            if (Entry == null || !Entry.WorkerFactoryRelease)
                return;

            WinWorkerFactory Factory = Entry.WorkerFactory;
            using RankedLock.Scope StateScope = Factory.EnterStateScope();
            if (Factory.PendingReleaseCount > 0)
                Factory.PendingReleaseCount--;

            if (Factory.Shutdown || Factory.PendingReleaseCount == 0)
            {
                Factory.ReleasePending = false;
                return;
            }

            EnqueueReleaseCompletion(Factory);
        }

        // Under KernelLock, from the pass.
        internal static bool ServiceArrivals(BinaryEmulator Instance, System.Collections.Concurrent.ConcurrentQueue<WinWorkerFactory> Arrivals)
        {
            bool Served = false;
            while (Arrivals.TryDequeue(out WinWorkerFactory Factory))
            {
                if (!Factory.TakeArrival())
                    continue;

                EnsureWorkerThreads(Instance, Factory);
                Served = true;
            }

            return Served;
        }

        internal static void EnsureWorkerThreads(BinaryEmulator Instance, WinWorkerFactory Factory)
        {
            if (Instance == null || Factory == null)
                return;

            if (Factory.Shutdown || Factory.Paused != 0 || Factory.StartRoutine == 0)
                return;

            PruneWorkerThreads(Instance, Factory);

            uint Limit = GetThreadLimit(Factory);
            if (Limit == 0)
                return;

            uint Desired = Factory.ThreadMinimum;
            if (Factory.BindingCount > Desired)
                Desired = Factory.BindingCount;
            // NT starts one more worker for work no worker waits for, and none while one has not reported ready.
            if (Factory.StartingWorkers.Count == 0 && HasUntakenWork(Factory) && !HasWaitingWorker(Instance, Factory))
                Desired = Math.Max(Desired, (uint)Factory.WorkerThreads.Count + 1);
            if (Desired > Limit)
                Desired = Limit;

            Brovan.Core.Emulation.Guests.WindowsGuest Guest = Instance.Guest as Brovan.Core.Emulation.Guests.WindowsGuest;
            if (Guest == null)
                return;

            while ((uint)Factory.WorkerThreads.Count < Desired)
            {
                ulong? StackOverride = Factory.StackReserve != 0 ? Factory.StackReserve : (ulong?)null;
                uint CreateFlags = 0;
                if ((Factory.Flags & WORKER_FACTORY_FLAG_LOADER_POOL) != 0)
                    CreateFlags |= Brovan.Core.Emulation.Guests.WindowsGuest.THREAD_CREATE_FLAGS_LOADER_WORKER;

                string ThreadName = (CreateFlags & Brovan.Core.Emulation.Guests.WindowsGuest.THREAD_CREATE_FLAGS_LOADER_WORKER) != 0
                    ? "loader worker"
                    : null;
                int BasePriority = (int)(Factory.ThreadBasePriority != 0 ? Factory.ThreadBasePriority : Instance.WinHelper.CurrentPriority);
                EmulatedThread Thread = Guest.CreateEmulatedThread(Instance, Factory.StartRoutine, ThreadName, Factory.StartParameter, StackOverride, BasePriority, CreateFlags, false, Factory.StackCommit);
                if (Thread == null)
                    break;

                WinHandle Handle = Instance.WinHelper.HandleManager.AddHandle(Thread, AccessMask.GiveTemp);
                Factory.WorkerThreads.Add(Handle.Handle);
                Factory.StartingWorkers.Add(Handle.Handle);
            }
        }
    }

    public sealed class WinWaitCompletionPacket : WaitableHandleObject
    {
        public string Name;
        public WinIoCompletion Completion;
        internal WaitEntry Target;
        public ulong KeyContext;
        public ulong ApcContext;
        public NTSTATUS IoStatus;
        public ulong IoStatusInformation;
        public bool Associated;

        // The registration at the home while the target is a shared event. A process never gives one twice.
        internal ulong SharedSequence;

        private WinIoCompletionEntry QueuedEntryState;

        public WinIoCompletionEntry QueuedEntry
        {
            get => QueuedEntryState;
            set
            {
                CheckWrite();
                QueuedEntryState = value;
                if (value != null)
                    Signal();
            }
        }

        public bool QueuedCompletion => QueuedEntryState != null;

        internal void Associate(WinIoCompletion Port, WaitEntry TargetWait, ulong Key, ulong Apc, NTSTATUS Status, ulong Information, ulong Shared = 0)
        {
            CheckWrite();
            Completion = Port;
            Target = TargetWait;
            KeyContext = Key;
            ApcContext = Apc;
            IoStatus = Status;
            IoStatusInformation = Information;
            Associated = true;
            SharedSequence = Shared;
            if (Shared != 0)
                Port.SharedPackets++;
            Port.WaitPackets.Add(this);
            Port.PacketsCheckedEpoch = -1;
            if (TargetWait.Waitable != null)
            {
                (TargetWait.Waitable.TargetedBy ??= new List<WinWaitCompletionPacket>()).Add(this);
                TargetWait.Waitable.HoldAtHost();
            }
            else
                Port.UnwaitableTargetPackets++;
        }

        public void Disassociate()
        {
            CheckWrite();
            if (Associated)
            {
                if (SharedSequence != 0)
                    Completion.SharedPackets--;
                Completion.WaitPackets.Remove(this);
                if (Target.Waitable != null)
                {
                    Target.Waitable.TargetedBy.Remove(this);
                    Target.Waitable.EndHoldAtHost();
                }
                else
                    Completion.UnwaitableTargetPackets--;
            }

            Associated = false;
            SharedSequence = 0;
            QueuedEntry = null;
            Completion = null;
            Target = default;
        }

        public override string ObjectId => Name;

        public override HandleType ObjectType => HandleType.WaitCompletionPacketHandle;
    }

    /// <summary>
    /// Represents a user-mode ETW provider registration object returned by NtTraceControl.
    /// </summary>
    public sealed class WinEtwRegistration : IHandleObject
    {
        public Guid ProviderGuid;
        public uint NotificationType;
        public ushort RegistrationIndex;
        public ulong Callback;
        public byte[] Traits;

        public string ObjectId => $"ETW_{ProviderGuid:N}_{RegistrationIndex}";

        public HandleType ObjectType => HandleType.EtwRegistrationHandle;
    }

    public class WinTimer : WaitableHandleObject
    {
        public string Name;
        public uint TimerId;
        public uint Attributes;
        public TIMER_TYPE TimerType = TIMER_TYPE.SynchronizationTimer;
        public bool Active;
        public long Due100ns;
        public long Period100ns;

        // On WinSysHelper.ArmedTimers.
        internal bool Listed;
        internal bool HandlesClosed;

        public EmulatedThread ApcThread;
        public ulong ApcRoutine;
        public ulong ApcContext;
        public WinPendingUserApc QueuedApc;

        private bool SignaledState;

        public bool Signaled
        {
            get => SignaledState;
            set
            {
                CheckWrite();
                SignaledState = value;
                if (value)
                    Signal();
            }
        }

        internal override bool IsSignaledFor(BinaryEmulator Instance, EmulatedThread Thread)
        {
            Instance.RefreshTimerState(this);
            return SignaledState;
        }

        internal override bool TryAcquireFor(BinaryEmulator Instance, EmulatedThread Thread, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (!IsSignaledFor(Instance, Thread))
                return false;

            if (TimerType == TIMER_TYPE.SynchronizationTimer)
                Signaled = false;
            return true;
        }

        public override string ObjectId => Name;
        public override HandleType ObjectType => HandleType.TimerHandle;
    }

    // NT: a separate object type, IRTimer, that most of the classic timer calls refuse.
    public sealed class WinIRTimer : WinTimer
    {
        public const uint IRTimerAttribute = 2;
        // CreateWaitableTimerExW gives it for CREATE_WAITABLE_TIMER_HIGH_RESOLUTION.
        private const uint HighResolutionAttribute = 4;
        internal bool HasHighResolution => (Attributes & HighResolutionAttribute) != 0;
        public const uint NotificationAttribute = 0x80000000;
    }

    public class WinSymbolicLink : IHandleObject
    {
        public string FullName;
        public string Target;
        // NT: the rest of the MaximumLength buffer, where DefineDosDevice stacks earlier targets.
        public string TargetTail = "\0";

        // The record at the home that keeps this link for the session. Null for a link that every process has from its start.
        internal SharedEventKey Shared { get; init; }

        public string ObjectId => FullName;

        public HandleType ObjectType => HandleType.FileHandle;

        public string TargetBuffer => Target + TargetTail;
    }

    public sealed class WinObjectDirectory : IHandleObject
    {
        private const uint BucketCount = 37;

        public readonly string Path;
        // NT: an open that misses here goes on in the shadow. ShadowPath can name one Brovan does not model.
        public readonly WinObjectDirectory Shadow;
        public readonly string ShadowPath;
        public readonly AccessMask UserAccess;
        public readonly AccessMask AppContainerAccess;
        public readonly AccessMask EntryUserAccess;

        private readonly List<Entry> Entries = new List<Entry>();
        private readonly Dictionary<string, List<IHandleObject>> EntriesByName = new Dictionary<string, List<IHandleObject>>(StringComparer.OrdinalIgnoreCase);
        private readonly int[] BucketCounts = new int[BucketCount];

        public WinObjectDirectory(string Path, AccessMask UserAccess, AccessMask AppContainerAccess, AccessMask EntryUserAccess, WinObjectDirectory Shadow = null, string ShadowPath = null)
        {
            this.Path = Path;
            this.Shadow = Shadow;
            this.ShadowPath = Shadow?.Path ?? ShadowPath;
            this.UserAccess = UserAccess;
            this.AppContainerAccess = AppContainerAccess;
            this.EntryUserAccess = EntryUserAccess;
        }

        // The record at the home that keeps this directory for the session. Null for one that every process has from its start.
        internal SharedEventKey Shared { get; init; }

        public string ObjectId => Path;
        public HandleType ObjectType => HandleType.DirectoryHandle;
        public int Count => Entries.Count;

        public IHandleObject Find(string Name)
        {
            return EntriesByName.TryGetValue(Name, out List<IHandleObject> Same) ? Same[0] : null;
        }

        public WinSymbolicLink AddLink(string Name, string Target, string TargetTail = "\0")
        {
            WinSymbolicLink Link = new WinSymbolicLink { FullName = Path + "\\" + Name, Target = Target, TargetTail = TargetTail };
            Add(Name, Link);
            return Link;
        }

        public WinObjectDirectory AddDirectory(string Name, AccessMask UserAccess, AccessMask AppContainerAccess, AccessMask EntryUserAccess, WinObjectDirectory Shadow = null, string ShadowPath = null)
        {
            WinObjectDirectory Directory = new WinObjectDirectory(Path + "\\" + Name, UserAccess, AppContainerAccess, EntryUserAccess, Shadow, ShadowPath);
            Add(Name, Directory);
            return Directory;
        }

        public void Add(string Name, IHandleObject Object)
        {
            // NT inserts at the head of the hash chain and enumerates the chains in bucket order.
            uint Bucket = GetBucket(Name);
            Entries.Insert(GetBucketStart(Bucket), new Entry(Name, Object));
            BucketCounts[Bucket]++;

            if (!EntriesByName.TryGetValue(Name, out List<IHandleObject> Same))
            {
                Same = new List<IHandleObject>(1);
                EntriesByName[Name] = Same;
            }

            Same.Insert(0, Object);
        }

        public bool Remove(string Name, IHandleObject Object)
        {
            uint Bucket = GetBucket(Name);
            int Start = GetBucketStart(Bucket);
            for (int Index = Start; Index < Start + BucketCounts[Bucket]; Index++)
            {
                if (!ReferenceEquals(Entries[Index].Object, Object))
                    continue;

                Entries.RemoveAt(Index);
                BucketCounts[Bucket]--;

                List<IHandleObject> Same = EntriesByName[Name];
                Same.Remove(Object);
                if (Same.Count == 0)
                    EntriesByName.Remove(Name);
                return true;
            }

            return false;
        }

        private int GetBucketStart(uint Bucket)
        {
            int Start = 0;
            for (uint Index = 0; Index < Bucket; Index++)
                Start += BucketCounts[Index];

            return Start;
        }

        public string GetEntry(int Index, out IHandleObject Object)
        {
            Object = Entries[Index].Object;
            return Entries[Index].Name;
        }

        // NT: ObpLookupDirectoryEntry.
        private static uint GetBucket(string Name)
        {
            int Position = 0;
            int Remaining = Name.Length;
            uint Hash = 0;

            if (Remaining >= 4)
            {
                ulong Wide = 0;
                while (Remaining >= 4)
                {
                    ulong Chunk = Name[Position] | ((ulong)Name[Position + 1] << 16) | ((ulong)Name[Position + 2] << 32) | ((ulong)Name[Position + 3] << 48);
                    if ((Chunk & 0xFF80FF80FF80FF80UL) != 0)
                        Chunk = UpcaseChar(Name[Position]) | ((ulong)UpcaseChar(Name[Position + 1]) << 16) | ((ulong)UpcaseChar(Name[Position + 2]) << 32) | ((ulong)UpcaseChar(Name[Position + 3]) << 48);
                    else
                        Chunk &= 0xFFDFFFDFFFDFFFDFUL;

                    Wide = Chunk + (Wide >> 1) + 3 * Wide;
                    Position += 4;
                    Remaining -= 4;
                }

                Hash = (uint)Wide + (uint)(Wide >> 32);
            }

            while (Remaining-- > 0)
                Hash = UpcaseChar(Name[Position++]) + (Hash >> 1) + 3 * Hash;

            return Hash % BucketCount;
        }

        private static uint UpcaseChar(char Value)
        {
            if (Value < 'a')
                return Value;

            return Value <= 'z' ? (uint)(Value - 32) : char.ToUpperInvariant(Value);
        }

        private readonly struct Entry
        {
            public readonly string Name;
            public readonly IHandleObject Object;

            public Entry(string Name, IHandleObject Object)
            {
                this.Name = Name;
                this.Object = Object;
            }
        }
    }

    public sealed class WinPrivateNamespace : IHandleObject
    {
        // NT shows a private namespace object as "\...\<name>". The id after the prefix keeps namespaces apart.
        public const string PathPrefix = "\\...\\";

        private static long LastId;

        public readonly uint BoundarySize;
        public readonly byte[][] BoundaryEntries;
        public readonly string Path;
        private readonly string Id;

        public WinPrivateNamespace(uint BoundarySize, byte[][] BoundaryEntries)
        {
            long Number = System.Threading.Interlocked.Increment(ref LastId);
            this.BoundarySize = BoundarySize;
            this.BoundaryEntries = BoundaryEntries;
            Path = PathPrefix + Number.ToString(System.Globalization.CultureInfo.InvariantCulture);
            Id = "PRIVATENAMESPACE_" + Number.ToString(System.Globalization.CultureInfo.InvariantCulture);
        }

        public string ObjectId => Id;
        public HandleType ObjectType => HandleType.DirectoryHandle;

        public bool Matches(uint Size, byte[][] Entries)
        {
            if (Size != BoundarySize || Entries.Length != BoundaryEntries.Length)
                return false;

            foreach (byte[] Entry in Entries)
            {
                if (!HasEntry(Entry))
                    return false;
            }

            return true;
        }

        private bool HasEntry(byte[] Entry)
        {
            foreach (byte[] Own in BoundaryEntries)
            {
                if (Own.AsSpan().SequenceEqual(Entry))
                    return true;
            }

            return false;
        }

        public static string ToQueriedName(string Name)
        {
            if (Name == null || !Name.StartsWith(PathPrefix, StringComparison.Ordinal))
                return Name;

            int Leaf = Name.IndexOf('\\', PathPrefix.Length);
            return Leaf < 0 ? Name : PathPrefix + Name.Substring(Leaf + 1);
        }
    }

    public sealed class PortReply
    {
        public byte[] Data;
        public List<ulong> Handles;
        public List<ulong> SentHandles;
        public long NotBeforeTick;

        public Task HostWork;

        internal WinPort Port;
        internal ulong HandleKey;
        private ServedClient? Served;

        internal bool SenderWaits;
        internal AlpcRequestFacts Facts;
        internal DeferredAnswer Deferred;

        internal ServedClient Client => Served ??= AlpcMessaging.ServedClientOf(Port, HandleKey);

        // Null when the answer cannot wait, and the handler then answers now. One that gets it answers only through it.
        internal DeferredAnswer TakeDeferredAnswer()
        {
            if (Deferred != null)
                return null;

            Deferred = AlpcMessaging.TakeDeferredAnswer(Port, Client, Facts, SenderWaits);
            return Deferred;
        }

        // The handler gives the handle up: the ALPC layer keeps it with the reply for the client, or closes it.
        public void AttachHandle(ulong Handle)
        {
            Handles ??= new List<ulong>();
            Handles.Add(Handle);
        }
    }

    /// <summary>
    /// Per-port ALPC/LPC message handler.
    /// </summary>
    public delegate NTSTATUS PortAlpcHandler(WinPort Port, byte[] SendData, PortReply Reply, BinaryEmulator Instance);

    public sealed class WinPort : IHandleObject
    {
        private static long NextUnnamedId;

        public string Name;

        // Set on a connection port from NtAlpcCreatePort and on the client port of a connection the guest makes.
        internal AlpcReceiveQueue Queue;
        public bool IsServer => Queue is AlpcServerQueue;
        internal AlpcServerQueue ServerQueue => Queue as AlpcServerQueue;
        internal AlpcHostServer HostServer;

        // Both communication ports of a connection share it.
        internal AlpcConnection Connection;
        internal readonly AlpcViewTable Views = new AlpcViewTable();
        internal bool IsClientEnd;
        internal bool Disconnected;
        private string UnnamedId;

        internal bool AcceptsRequests;
        internal WinSemaphore WaitSemaphore;

        internal AlpcSessionPort SessionRecord;

        // Another process of the session serves this port, so it has no queue.
        internal bool IsRemote;

        // Made by NtAlpcConnectPort for a name that nothing serves, so a session port of that name comes first.
        internal bool Fallback;

        // NT keeps the security contexts of a port in the ALPC handle table of the port.
        internal Dictionary<ulong, AlpcSecurityContext> SecurityContexts;
        internal ulong NextSecurityContext;

        internal HashSet<uint> Reserves;
        internal uint NextReserve;

        internal Dictionary<ulong, ServedClient> ServedClients;

        /// <summary>
        /// Optional per-port message handler invoked by NtAlpcSendWaitReceivePort.
        /// </summary>
        public PortAlpcHandler Handler;

        // Replies with handles, by message id, until their clients release them.
        internal Dictionary<uint, AlpcHandleBlob> HandleBlobs;
        internal bool HandleBlobLimitLogged;

        public string ObjectId => !string.IsNullOrEmpty(Name) ? Name : UnnamedId ??= $"\\ALPC Port {System.Threading.Interlocked.Increment(ref NextUnnamedId):X}";
        public HandleType ObjectType => HandleType.PortHandle;
    }

    public sealed class WinJob : IHandleObject
    {
        private const int MaxParents = 100;

        public string Name;
        public bool IsTerminated;
        // Also the processes of the jobs nested in this one.
        public readonly List<WinProcess> Members = new List<WinProcess>();
        internal WinJob Parent { get; private set; }

        internal bool IsWithin(WinJob Outer)
        {
            for (WinJob Level = this; Level != null; Level = Level.Parent)
            {
                if (ReferenceEquals(Level, Outer))
                    return true;
            }

            return false;
        }

        // NT (PsAssignProcessToJobObject): a process moves down to a job below its own, or its job becomes the parent of a job that never had a process.
        internal NTSTATUS Assign(WinProcess Process)
        {
            WinJob Current = Process.Job;
            if (Current != null && Current.IsWithin(this))
                return NTSTATUS.STATUS_SUCCESS;

            bool Nests = Current != null && !IsWithin(Current);
            if (Nests)
            {
                if (Parent != null || Members.Count != 0)
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                if ((HasUiLimits && Current.ChainHasUiLimits()) || Current.CountParents() >= MaxParents)
                    return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            NTSTATUS Status = CheckRoom(Current);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Nests)
                Parent = Current;

            Process.Job = this;
            for (WinJob Level = this; Level != null; Level = Level.Parent)
                Level.AddMember(Process);

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal bool EndsMembersOnClose()
        {
            for (WinJob Level = this; Level != null; Level = Level.Parent)
            {
                if ((Level.LimitFlags & NtTerminateJobObject.JobLimitKillOnJobClose) != 0)
                    return true;
            }

            return false;
        }

        internal NTSTATUS CheckRoom(WinJob Above)
        {
            const uint LimitActiveProcess = 0x8;

            for (WinJob Level = this; Level != null && !ReferenceEquals(Level, Above); Level = Level.Parent)
            {
                if ((Level.LimitFlags & LimitActiveProcess) != 0 && Level.CountActive() >= Level.ActiveProcessLimit)
                    return NTSTATUS.STATUS_QUOTA_EXCEEDED;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT (PspSetUILimitJobObject): of the jobs around one process, only one has user interface limits.
        internal NTSTATUS SetUiRestrictions(uint Class)
        {
            const uint ValidClasses = 0x3FF;

            if ((Class & ~ValidClasses) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Parent != null && Parent.ChainHasUiLimits())
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            foreach (WinProcess Process in Members)
            {
                for (WinJob Level = Process.Job; Level != null && !ReferenceEquals(Level, this); Level = Level.Parent)
                {
                    if (Level.HasUiLimits)
                        return NTSTATUS.STATUS_NOT_SUPPORTED;
                }
            }

            HasUiLimits |= Class != UiRestrictionsClass;
            UiRestrictionsClass = Class;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private bool ChainHasUiLimits()
        {
            for (WinJob Level = this; Level != null; Level = Level.Parent)
            {
                if (Level.HasUiLimits)
                    return true;
            }

            return false;
        }

        private int CountParents()
        {
            int Count = 0;
            for (WinJob Level = Parent; Level != null; Level = Level.Parent)
                Count++;

            return Count;
        }

        private uint CountActive()
        {
            uint Active = 0;
            foreach (WinProcess Process in Members)
            {
                if (WinSysHelper.IsProcessAlive(Process))
                    Active++;
            }

            return Active;
        }

        internal void AddMember(WinProcess Process)
        {
            for (int Index = 0; Index < Members.Count; Index++)
            {
                if (ReferenceEquals(Members[Index], Process))
                    return;
            }

            Members.Add(Process);
        }

        public ulong PerProcessUserTimeLimit;
        public ulong PerJobUserTimeLimit;
        public uint LimitFlags;
        public ulong MinimumWorkingSetSize;
        public ulong MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public ulong Affinity;
        public uint PriorityClass;
        public uint SchedulingClass;

        public uint UiRestrictionsClass { get; private set; }
        private bool HasUiLimits;
        public uint EndOfJobTimeAction;

        public ulong CompletionPort;
        public ulong CompletionKey;

        public ulong ProcessMemoryLimit;
        public ulong JobMemoryLimit;
        public ulong PeakProcessMemoryUsed;
        public ulong PeakJobMemoryUsed;

        public ulong IoReadBytesLimit;
        public ulong IoWriteBytesLimit;
        public ulong NotificationPerJobUserTimeLimit;
        public ulong NotificationJobMemoryLimit;
        public uint NotificationRateControlTolerance;
        public uint NotificationRateControlToleranceInterval;
        public uint NotificationLimitFlags;

        public uint CpuRateControlFlags;
        public uint CpuRateControlValue;
        public uint CpuRateControlWeight;
        public ushort CpuRateControlMinRate;
        public ushort CpuRateControlMaxRate;

        public ulong NetRateControlMaxBandwidth;
        public uint NetRateControlFlags;
        public byte NetRateControlDscpTag;

        public string ObjectId => Name;
        public HandleType ObjectType => HandleType.JobHandle;
    }
}
