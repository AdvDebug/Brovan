using System.Buffers;
using System.Buffers.Binary;
using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Reflection.PortableExecutable;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // True only means the request was accepted. The process reports itself in the session table under SpawnToken.
    internal delegate bool GuestHostLauncher(string HostImage, string GuestArguments, string GuestDirectory, string SessionId, uint SpawnToken, int Depth);

    internal readonly record struct LaunchRequest(string ImagePath, string CommandLine, string CurrentDirectory, bool StartSuspended, WinToken Token,
        List<string> EmulatorOptions, uint ParentProcessId, uint SpawnToken = 0);

    // An admission holds one place under the session cap, until TryStart takes it or CancelAdmission gives it back.
    internal readonly record struct LaunchAdmission(string HostImage, SECTION_IMAGE_INFORMATION ImageInformation, int Depth, int SessionProcesses);

    internal readonly record struct PreparedLaunch(LaunchRequest Request, LaunchAdmission Admission, string WorkingDirectory, uint SpawnToken, byte[] Identity,
        byte[] InheritRecord);

    // HostProcess is null when the host launcher starts the process.
    internal readonly record struct StartedProcess(Process HostProcess, uint SpawnToken, string HostImage, string InheritPath, byte[] Identity, int Depth,
        SECTION_IMAGE_INFORMATION ImageInformation);

    // Each string is the content of a UNICODE_STRING. RuntimeData holds the bytes of the C runtime of the creator.
    internal sealed record StartupParameters(byte[] DllPath, byte[] WindowTitle, byte[] ShellInfo, byte[] RuntimeData, byte[] Window, long ConsoleHandle, uint ConsoleFlags,
        uint ProcessGroupId, bool HidesConsole)
    {
        // DETACHED_PROCESS. The other values below zero ask for a new console.
        internal const long DetachedConsole = -1;

        // CREATE_NO_WINDOW.
        private const long ConsoleWithoutWindow = -3;

        private const int WindowFlagsOffset = 28;
        private const uint UseStdHandles = 0x100;

        // kernelbase (ConsoleAllocate): without it a new console brings its own three handles.
        internal bool NamesStandardHandles => (BinaryPrimitives.ReadUInt32LittleEndian(Window.AsSpan(WindowFlagsOffset)) & UseStdHandles) != 0;

        internal const ulong ConsoleHandleOffset = 0x10;
        internal const ulong ConsoleFlags64 = 0x18;
        internal const ulong ProcessGroupId64 = 0x408;
        internal const ulong ConsoleFlags32 = 0x14;
        internal const ulong ProcessGroupId32 = 0x29C;

        // StartingX to ShowWindowFlags.
        internal const int WindowBytes = 36;

        internal const ulong DllPath64 = 0x50;
        internal const ulong Window64 = 0x88;
        internal const ulong WindowTitle64 = 0xB0;
        internal const ulong ShellInfo64 = 0xD0;
        internal const ulong RuntimeData64 = 0xE0;

        internal const ulong DllPath32 = 0x30;
        internal const ulong Window32 = 0x4C;
        internal const ulong WindowTitle32 = 0x70;
        internal const ulong ShellInfo32 = 0x80;
        internal const ulong RuntimeData32 = 0x88;

        internal static bool TryRead(BinaryEmulator Instance, ulong ProcessParameters, out StartupParameters Startup)
        {
            bool Is64 = Instance.WinHelper.PointerSize == 8;
            byte[] Window = new byte[WindowBytes];
            Span<byte> Console = stackalloc byte[12];
            Span<byte> Group = stackalloc byte[4];
            Startup = null;
            if (!TryReadString(Instance, ProcessParameters + (Is64 ? DllPath64 : DllPath32), Is64, out byte[] DllPath)
                || !TryReadString(Instance, ProcessParameters + (Is64 ? WindowTitle64 : WindowTitle32), Is64, out byte[] WindowTitle)
                || !TryReadString(Instance, ProcessParameters + (Is64 ? ShellInfo64 : ShellInfo32), Is64, out byte[] ShellInfo)
                || !TryReadString(Instance, ProcessParameters + (Is64 ? RuntimeData64 : RuntimeData32), Is64, out byte[] RuntimeData)
                || !Instance.ReadMemory(ProcessParameters + (Is64 ? Window64 : Window32), Window)
                || !Instance.ReadMemory(ProcessParameters + ConsoleHandleOffset, Console)
                || !Instance.ReadMemory(ProcessParameters + (Is64 ? ProcessGroupId64 : ProcessGroupId32), Group))
                return false;

            long ConsoleHandle = Is64 ? BinaryPrimitives.ReadInt64LittleEndian(Console) : BinaryPrimitives.ReadInt32LittleEndian(Console);
            uint ConsoleFlags = BinaryPrimitives.ReadUInt32LittleEndian(Console.Slice((int)((Is64 ? ConsoleFlags64 : ConsoleFlags32) - ConsoleHandleOffset)));
            bool HidesConsole = ConsoleHandle == ConsoleWithoutWindow || (HostTerminal.IsHidden && (int)ConsoleHandle > 0);
            Startup = new StartupParameters(DllPath, WindowTitle, ShellInfo, RuntimeData, Window, ConsoleHandle, ConsoleFlags, BinaryPrimitives.ReadUInt32LittleEndian(Group),
                HidesConsole);
            return true;
        }

        private static bool TryReadString(BinaryEmulator Instance, ulong Address, bool Is64, out byte[] Data)
        {
            Span<byte> Header = stackalloc byte[16];
            Header = Header.Slice(0, Is64 ? 16 : 8);
            Data = Array.Empty<byte>();
            if (!Instance.ReadMemory(Address, Header))
                return false;

            ushort Length = BinaryPrimitives.ReadUInt16LittleEndian(Header);
            ulong Buffer = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(Header.Slice(8)) : BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(4));
            if (Length == 0 || Buffer == 0)
                return true;

            Data = new byte[Length];
            return Instance.ReadMemory(Buffer, Data);
        }

        internal static void Write(BinaryWriter Writer, StartupParameters Startup)
        {
            Writer.Write(Startup != null);
            if (Startup == null)
                return;

            WriteString(Writer, Startup.DllPath);
            WriteString(Writer, Startup.WindowTitle);
            WriteString(Writer, Startup.ShellInfo);
            WriteString(Writer, Startup.RuntimeData);
            Writer.Write(Startup.Window);
            Writer.Write(Startup.ConsoleHandle);
            Writer.Write(Startup.ConsoleFlags);
            Writer.Write(Startup.ProcessGroupId);
            Writer.Write(Startup.HidesConsole);
        }

        private static void WriteString(BinaryWriter Writer, byte[] Data)
        {
            Writer.Write((ushort)Data.Length);
            Writer.Write(Data);
        }

        internal static StartupParameters Read(BinaryReader Reader)
        {
            return Reader.ReadBoolean()
                ? new StartupParameters(ReadString(Reader), ReadString(Reader), ReadString(Reader), ReadString(Reader), ReadExactly(Reader, WindowBytes), Reader.ReadInt64(),
                    Reader.ReadUInt32(), Reader.ReadUInt32(), Reader.ReadBoolean())
                : null;
        }

        private static byte[] ReadString(BinaryReader Reader) => ReadExactly(Reader, Reader.ReadUInt16());

        private static byte[] ReadExactly(BinaryReader Reader, int Count)
        {
            byte[] Data = Reader.ReadBytes(Count);
            return Data.Length == Count ? Data : throw new EndOfStreamException();
        }
    }

    // Handles and environment a new process gets from its creator, passed in a session file named by the spawn token.
    internal static class ProcessInheritance
    {
        private const uint Magic = 0x48495642;
        private const uint Version = 21;
        private const int MaxEntries = 4096;
        private const int MaxMounts = 256;
        private const int MaxMountExclusions = 256;
        private const int MaxFileBytes = 64 * GuestSessionMailbox.LaneSize;
        private const int MaxEnvironmentBytes = 1 << 20;
        private const int MaxServiceStrings = 1024;

        internal const uint StdHandleRequestDuplicate = 1;
        internal const uint StdHandleAlwaysDuplicate = 2;

        private const ulong ParamsStandardInput64 = 0x20;
        private const ulong ParamsStandardInput32 = 0x18;
        private const ulong ParamsEnvironment64 = 0x80;
        private const ulong ParamsEnvironment32 = 0x48;
        private const ulong ParamsEnvironmentSize64 = 0x3F0;
        private const ulong ParamsEnvironmentSize32 = 0x290;

        internal static string PathFor(uint SpawnToken) => Path.Combine(GuestSession.Directory, $"inherit-{SpawnToken:x8}.bin");

        // NT: RtlCreateProcessParametersEx pads EnvironmentSize with uninitialized heap. The block ends at its first empty string.
        internal static NTSTATUS ReadEnvironment(BinaryEmulator Instance, ulong ProcessParameters, out byte[] Block)
        {
            Block = null;

            bool Is64 = Instance.WinHelper.PointerSize == 8;
            int Width = Is64 ? 8 : 4;
            Span<byte> Field = stackalloc byte[16];
            if (!Instance.ReadMemory(ProcessParameters + (Is64 ? ParamsEnvironment64 : ParamsEnvironment32), Field.Slice(0, Width)) ||
                !Instance.ReadMemory(ProcessParameters + (Is64 ? ParamsEnvironmentSize64 : ParamsEnvironmentSize32), Field.Slice(8, Width)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ulong Environment = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(Field) : BinaryPrimitives.ReadUInt32LittleEndian(Field);
            ulong Size = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(Field.Slice(8)) : BinaryPrimitives.ReadUInt32LittleEndian(Field.Slice(8));
            if (Environment == 0 || Size == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if (Size > MaxEnvironmentBytes)
            {
                Utils.LogError($"[ProcessInheritance] An environment block of {Size} bytes is larger than {MaxEnvironmentBytes}.");
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            int Length = (int)Size & ~1;
            byte[] Raw = ArrayPool<byte>.Shared.Rent(Length + 4);
            try
            {
                Span<byte> Data = Raw.AsSpan(0, Length + 4);
                if (!Instance.ReadMemory(Environment, Data.Slice(0, Length)))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Data.Slice(Length).Clear();
                Block = Data.Slice(0, FindEnvironmentEnd(Data)).ToArray();
            }
            finally
            {
                ArrayPool<byte>.Shared.Return(Raw);
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static int FindEnvironmentEnd(ReadOnlySpan<byte> Block)
        {
            bool AtStart = true;
            for (int i = 0; i + 1 < Block.Length; i += 2)
            {
                if (Block[i] != 0 || Block[i + 1] != 0)
                {
                    AtStart = false;
                    continue;
                }

                if (AtStart)
                    return i + 2;

                AtStart = true;
            }

            return 0;
        }

        private static bool IsEnvironmentBlock(byte[] Block)
        {
            return Block.Length >= 2 && Block.Length <= MaxEnvironmentBytes + 4 && (Block.Length & 1) == 0 && FindEnvironmentEnd(Block) == Block.Length;
        }

        private static bool ReadStandardHandles(BinaryEmulator Instance, ulong ProcessParameters, ulong[] Std)
        {
            if (ProcessParameters == 0)
                return false;

            bool Is64 = Instance.WinHelper.PointerSize == 8;
            ulong First = ProcessParameters + (Is64 ? ParamsStandardInput64 : ParamsStandardInput32);
            Span<byte> Raw = stackalloc byte[24];
            int Bytes = Is64 ? 24 : 12;
            if (!Instance.ReadMemory(First, Raw.Slice(0, Bytes)))
                return false;

            for (int i = 0; i < 3; i++)
                Std[i] = Is64 ? BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(i * 8)) : BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(i * 4));

            return true;
        }

        // NT duplicates requested standard handles whether they are inheritable or not (PspCopyAndFixupParameters), when the launch inherits nothing.
        /// <param name="Holds">Receives a held handle for every object in the record, which keeps it alive until the child applied it, and an exit cell for every process.</param>
        internal static byte[] Build(BinaryEmulator Instance, ulong ProcessParameters, byte[] Environment, StartupParameters Startup, bool InheritHandles, ArraySegment<ulong> HandleList,
            uint StdHandleState, uint StdHandleSubsystem, uint ImageSubsystem, byte[] Identity, uint HardErrorMode, bool StartSuspended, uint ParentProcessId,
            bool Background, LaunchHolds Holds, SharedPublication Publication, out NTSTATUS Refusal)
        {
            Refusal = NTSTATUS.STATUS_INVALID_PARAMETER;
            Dictionary<ulong, HandleEntry> Chosen = new Dictionary<ulong, HandleEntry>();

            // NT answers a request only for an image of the subsystem it names (PspSetupUserProcessAddressSpace).
            if (StdHandleState == StdHandleRequestDuplicate && ImageSubsystem != StdHandleSubsystem)
                StdHandleState = 0;

            ulong[] Std = new ulong[3];
            if (!TrySelect(Instance, ProcessParameters, InheritHandles, HandleList, StdHandleState, Std, Chosen))
                return null;

            using MemoryStream Buffer = new MemoryStream();
            using BinaryWriter Writer = new BinaryWriter(Buffer, Encoding.UTF8);
            Instance.WinHelper.RemoteThreads.TryReserve(out Holds.InitialThread);
            WriteRecordHeader(Writer, Std, Environment, Startup, Identity, HardErrorMode, StartSuspended, ParentProcessId, Holds.InitialThread, Background, null);

            long CountPosition = Buffer.Position;
            Writer.Write(0);
            int Count = 0;

            foreach (KeyValuePair<ulong, HandleEntry> Pair in Chosen)
            {
                if (Pair.Value.Object is WinEvent or WinMutex or WinSemaphore)
                {
                    SharedEventKey Key = null;
                    ulong Ticket = 0;
                    bool Carried = Publication != null && Publication.TryGetTicket(Pair.Value.Object, out Key, out Ticket);
                    if (Carried)
                        HandleTransfer.WriteShared(Writer, Pair.Key, Pair.Value, Key, Ticket);
                    else
                        WriteSharedUncarried(Instance, Writer, Pair.Key, Pair.Value, InheritHandles, Publication);

                    if (++Count > MaxEntries || Buffer.Length > MaxFileBytes)
                        break;

                    if (Carried)
                        Holds.Handles.Add(Instance.WinHelper.Hold(Pair.Value.Object, Pair.Value.Permissions));
                    continue;
                }

                // NT carries a process handle with or without a handle list.
                if (Pair.Value.Object is WinProcess Process)
                {
                    if (!ProcessHandleLaunch.TryWrite(Instance, Writer, Pair.Key, Pair.Value, Process, Holds))
                        HandleTransfer.WriteUncarried(Writer, Pair.Key, Pair.Value);

                    if (++Count > MaxEntries || Buffer.Length > MaxFileBytes)
                        break;
                    continue;
                }

                if (!HandleTransfer.TryWrite(Instance, Writer, Pair.Key, Pair.Value, out NTSTATUS WriteRefusal))
                {
                    if (WriteRefusal != NTSTATUS.STATUS_SUCCESS)
                    {
                        Refusal = WriteRefusal;
                        return null;
                    }

                    HandleTransfer.WriteUncarried(Writer, Pair.Key, Pair.Value);
                    if (++Count > MaxEntries || Buffer.Length > MaxFileBytes)
                        break;
                    continue;
                }

                if (++Count > MaxEntries || Buffer.Length > MaxFileBytes)
                    break;

                Holds.Handles.Add(Instance.WinHelper.Hold(Pair.Value.Object, Pair.Value.Permissions));
            }

            if (Count > MaxEntries || Buffer.Length > MaxFileBytes)
            {
                Instance.TriggerEventMessage("[-] ProcessInheritance: the inherited handles do not fit in one launch record.", LogFlags.Issues);
                Refusal = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                return null;
            }

            WriteConsole(Instance, Writer, ImageSubsystem == (uint)Subsystem.WindowsCui ? Startup.ConsoleHandle : 0, Holds);
            Buffer.Position = CountPosition;
            Writer.Write(Count);
            Refusal = NTSTATUS.STATUS_SUCCESS;
            return Buffer.ToArray();
        }

        // NT duplicates the console of the creator, whatever the launch inherits, and starts the process also when that fails.
        private static void WriteConsole(BinaryEmulator Instance, BinaryWriter Writer, long Console, LaunchHolds Holds)
        {
            long Start = Writer.BaseStream.Position;
            Writer.Write(true);
            if ((int)Console > 0 && Instance.WinHelper.HandleManager.TryGetHandle((ulong)Console, out HandleEntry Entry) && Entry.Object is WinFile
                && HandleTransfer.TryWrite(Instance, Writer, (ulong)Console, Entry, out _))
            {
                Holds.Handles.Add(Instance.WinHelper.Hold(Entry.Object, Entry.Permissions));
                return;
            }

            Writer.BaseStream.SetLength(Start);
            Writer.BaseStream.Position = Start;
            Writer.Write(false);
        }

        private static void WriteSharedUncarried(BinaryEmulator Instance, BinaryWriter Writer, ulong Handle, HandleEntry Entry, bool Inherited, SharedPublication Publication)
        {
            if ((Instance.Settings.Flags & LogFlags.Issues) != 0)
            {
                string Reason = SharedPublication.RefusalOf(Entry.Object)
                    ?? (!Inherited ? "is a standard handle of a launch that inherits nothing"
                    : Publication?.FailureOf(Entry.Object) ?? "got no ticket from the home");
                Instance.TriggerEventMessage($"[-] {SharedPublication.KindOf(Entry.Object)} handle 0x{Handle:X} {Reason}, so the new process gets a reserved value for it.", LogFlags.Issues);
            }

            HandleTransfer.WriteUncarried(Writer, Handle, Entry);
        }

        // False for a handle list that NT refuses. The launch refuses it when it builds the record.
        internal static bool TrySelectObjects(BinaryEmulator Instance, ulong ProcessParameters, bool InheritHandles, ArraySegment<ulong> HandleList,
            uint StdHandleState, List<IHandleObject> Objects)
        {
            if (HandleList.Array == null && !InheritHandles)
                return true;

            Dictionary<ulong, HandleEntry> Chosen = new Dictionary<ulong, HandleEntry>();
            if (!TrySelect(Instance, ProcessParameters, InheritHandles, HandleList, StdHandleState, new ulong[3], Chosen))
                return false;

            if (HandleList.Array == null)
            {
                foreach (HandleEntry Entry in Chosen.Values)
                    Objects.Add(Entry.Object);
                return true;
            }

            foreach (ulong Value in HandleList)
            {
                if (Value != 0 && Chosen.TryGetValue(Value, out HandleEntry Entry))
                    Objects.Add(Entry.Object);
            }
            return true;
        }

        // A launch that inherits handles carries a standard handle only as it carries any inheritable handle.
        internal static bool DuplicatesStandardHandles(uint StdHandleState, bool InheritHandles)
            => !InheritHandles && (StdHandleState == StdHandleRequestDuplicate || StdHandleState == StdHandleAlwaysDuplicate);

        // False for a handle list that NT refuses.
        private static bool TrySelect(BinaryEmulator Instance, ulong ProcessParameters, bool InheritHandles, ArraySegment<ulong> HandleList, uint StdHandleState,
            ulong[] Std, Dictionary<ulong, HandleEntry> Chosen)
        {
            HandleManager Handles = Instance.WinHelper.HandleManager;
            ReadStandardHandles(Instance, ProcessParameters, Std);

            if (DuplicatesStandardHandles(StdHandleState, InheritHandles))
            {
                if (StdHandleState == StdHandleRequestDuplicate)
                {
                    ulong OwnParameters = Instance.WinHelper.ReadPointer(Instance.PEB + (Instance.WinHelper.PointerSize == 8 ? 0x20UL : 0x10UL));
                    ReadStandardHandles(Instance, OwnParameters, Std);
                }

                for (int i = 0; i < 3; i++)
                {
                    if (Std[i] != 0 && Handles.TryGetHandle(Std[i], out HandleEntry Entry))
                        Chosen[Std[i] & ~3UL] = Entry;
                }
            }

            if (InheritHandles)
            {
                if (HandleList.Array != null)
                {
                    // NT (ExDupHandleTable): entries are aligned, distinct and below the table extent. A zero entry, sorted
                    // first, matches no handle, so the child inherits none. Otherwise every entry names an inheritable handle.
                    Span<ulong> Listed = HandleList.AsSpan();
                    Listed.Sort();
                    for (int i = 0; i < Listed.Length; i++)
                    {
                        if ((Listed[i] & 3) != 0 || (i > 0 && Listed[i] == Listed[i - 1]))
                            return false;
                    }

                    if (Listed[Listed.Length - 1] >= Handles.Extent)
                        return false;

                    if (Listed[0] != 0)
                    {
                        foreach (ulong Value in Listed)
                        {
                            if (!Handles.TryGetHandle(Value, out HandleEntry Entry) || (Entry.Flags & ObjectHandleFlags.Inherit) == 0)
                                return false;

                            Chosen[Value] = Entry;
                        }
                    }
                }
                else
                {
                    foreach (KeyValuePair<ulong, IHandleObject> Pair in Handles.SnapshotHandles())
                    {
                        if (Handles.TryGetHandle(Pair.Key, out HandleEntry Entry) && (Entry.Flags & ObjectHandleFlags.Inherit) != 0)
                            Chosen[Pair.Key] = Entry;
                    }
                }
            }

            return true;
        }

        internal static byte[] BuildWithoutHandles(byte[] Identity, bool StartSuspended, uint ParentProcessId, ServiceAttempt Service = null)
        {
            using MemoryStream Buffer = new MemoryStream();
            using BinaryWriter Writer = new BinaryWriter(Buffer, Encoding.UTF8);
            WriteRecordHeader(Writer, new ulong[3], null, null, Identity, WinSysHelper.InitialHardErrorMode, StartSuspended, ParentProcessId, default, Service != null,
                Service);
            Writer.Write(0);
            Writer.Write(false);
            return Buffer.ToArray();
        }

        private static void WriteRecordHeader(BinaryWriter Writer, ulong[] Std, byte[] Environment, StartupParameters Startup, byte[] Identity, uint HardErrorMode,
            bool StartSuspended, uint ParentProcessId, in ThreadTicket InitialThread, bool Background, ServiceAttempt Service)
        {
            Writer.Write(Magic);
            Writer.Write(Version);
            WriteMounts(Writer);
            LogonPrivileges.Session.Write(Writer);
            Writer.Write(Std[0]);
            Writer.Write(Std[1]);
            Writer.Write(Std[2]);
            Writer.Write(Environment?.Length ?? 0);
            if (Environment != null)
                Writer.Write(Environment);

            StartupParameters.Write(Writer, Startup);
            Writer.Write(Identity.Length);
            Writer.Write(Identity);
            Writer.Write(HardErrorMode);
            Writer.Write(StartSuspended);
            Writer.Write(ParentProcessId);
            Span<byte> Ticket = stackalloc byte[ThreadTicket.Bytes];
            InitialThread.Write(Ticket);
            Writer.Write(Ticket);
            Writer.Write(Background);
            WriteService(Writer, Service);
        }

        private static void WriteService(BinaryWriter Writer, ServiceAttempt Service)
        {
            Writer.Write(Service != null);
            if (Service == null)
                return;

            Writer.Write(Service.Record);
            Writer.Write(Service.Lifetime);
            Writer.Write(Service.Attempt);
            Writer.Write(Service.Name);
            WriteStrings(Writer, Service.Arguments);
            WriteStrings(Writer, Service.Environment);
        }

        private static void WriteStrings(BinaryWriter Writer, string[] Values)
        {
            Writer.Write(Values.Length);
            foreach (string Value in Values)
                Writer.Write(Value);
        }

        private static ServiceAttempt ReadService(BinaryReader Reader)
        {
            if (!Reader.ReadBoolean())
                return null;

            int Record = Reader.ReadInt32();
            ulong Lifetime = Reader.ReadUInt64();
            ulong Attempt = Reader.ReadUInt64();
            string Name = Reader.ReadString();
            string[] Arguments = ReadStrings(Reader);
            string[] Environment = ReadStrings(Reader);
            if (Record < 0 || Lifetime == 0 || Attempt == 0 || Arguments == null || Environment == null)
                throw new FormatException("The service attempt in the launch record is damaged.");

            return new ServiceAttempt(Record, Lifetime, Attempt, Name, Arguments, Environment);
        }

        private static string[] ReadStrings(BinaryReader Reader)
        {
            int Count = Reader.ReadInt32();
            if (Count < 0 || Count > MaxServiceStrings)
                return null;

            string[] Values = new string[Count];
            for (int i = 0; i < Count; i++)
                Values[i] = Reader.ReadString();
            return Values;
        }

        // The guest has one file namespace, so a child sees every directory its creator sees.
        private static void WriteMounts(BinaryWriter Writer)
        {
            List<(string GuestDirectory, string HostRoot, string[] Excluded)> Mounts = GeneralHelper.IO.SnapshotWindowsMountMappings();
            int Count = Math.Min(Mounts.Count, MaxMounts);
            if (Count < Mounts.Count)
                Utils.LogError($"[ProcessInheritance] Only {MaxMounts} of {Mounts.Count} mounted directories pass to the new process.");

            Writer.Write(Count);
            for (int i = 0; i < Count; i++)
            {
                (string GuestDirectory, string HostRoot, string[] Excluded) = Mounts[i];
                Writer.Write(GuestDirectory);
                Writer.Write(HostRoot);

                int Exclusions = Excluded == null ? -1 : Math.Min(Excluded.Length, MaxMountExclusions);
                Writer.Write(Exclusions);
                for (int j = 0; j < Exclusions; j++)
                    Writer.Write(Excluded[j]);
            }
        }

        private static bool ApplyMounts(BinaryReader Reader)
        {
            int Count = Reader.ReadInt32();
            if (Count < 0 || Count > MaxMounts)
                return false;

            for (int i = 0; i < Count; i++)
            {
                string GuestDirectory = Reader.ReadString();
                string HostRoot = Reader.ReadString();

                int Exclusions = Reader.ReadInt32();
                if (Exclusions < -1 || Exclusions > MaxMountExclusions)
                    return false;

                string[] Excluded = Exclusions < 0 ? null : new string[Exclusions];
                for (int j = 0; j < Exclusions; j++)
                    Excluded[j] = Reader.ReadString();

                GeneralHelper.IO.AddWindowsMountMapping(GuestDirectory, HostRoot, Excluded);
            }

            return true;
        }

        internal static bool IsLaunched => GuestSession.SpawnToken != 0;

        // Before the image path is resolved, because the image can lie in a directory that its creator mounted.
        internal static void ApplyMounts()
        {
            if (!IsLaunched)
                return;

            try
            {
                using BinaryReader Reader = new BinaryReader(File.OpenRead(PathFor(GuestSession.SpawnToken)), Encoding.UTF8);
                if (Reader.ReadUInt32() == Magic && Reader.ReadUInt32() == Version)
                    ApplyMounts(Reader);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException or FormatException or ArgumentException)
            {
                Utils.LogError($"[ProcessInheritance] Cannot read the mounted directories: {Error.Message}");
            }
        }

        // Returns the standard handles as the creator wrote them. An object need not have crossed.
        internal static ulong[] Apply(BinaryEmulator Emulator, WinSysHelper Helper, out byte[] Identity, out uint ParentProcessId)
        {
            Identity = null;
            ParentProcessId = 0;
            ulong[] Arrived = new ulong[3];
            if (!IsLaunched)
                return Arrived;

            uint SpawnToken = GuestSession.SpawnToken;

            string RecordPath = PathFor(SpawnToken);
            byte[] Record;
            try
            {
                if (!File.Exists(RecordPath))
                {
                    Utils.LogError("[ProcessInheritance] The launch record is missing.");
                    return Arrived;
                }

                FileInfo Info = new FileInfo(RecordPath);
                Record = Info.Length <= MaxFileBytes ? File.ReadAllBytes(RecordPath) : null;
                File.Delete(RecordPath);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[ProcessInheritance] Cannot read the inherited handles: {Error.Message}");
                return Arrived;
            }

            if (Record == null)
            {
                Utils.LogError("[ProcessInheritance] The inherited handle record is too large.");
                return Arrived;
            }

            ulong[] Std = new ulong[3];
            try
            {
                using BinaryReader Reader = new BinaryReader(new MemoryStream(Record), Encoding.UTF8);
                if (Reader.ReadUInt32() != Magic || Reader.ReadUInt32() != Version)
                {
                    Utils.LogError("[ProcessInheritance] The launch record has another format.");
                    return Arrived;
                }

                if (!ApplyMounts(Reader))
                {
                    Utils.LogError("[ProcessInheritance] The mounted directories in the launch record are damaged.");
                    return Arrived;
                }

                // Before the token, which a child takes only with the logon privileges of its session.
                if (!LogonPrivileges.TryRead(Reader, out LogonPrivileges Logon))
                {
                    Utils.LogError("[ProcessInheritance] The logon privileges in the launch record are damaged.");
                    return Arrived;
                }

                LogonPrivileges.SetSession(Logon);
                for (int i = 0; i < 3; i++)
                    Std[i] = Reader.ReadUInt64();

                int EnvironmentLength = Reader.ReadInt32();
                if (EnvironmentLength < 0 || EnvironmentLength > MaxEnvironmentBytes + 4)
                {
                    Utils.LogError("[ProcessInheritance] The launch record is damaged.");
                    return Arrived;
                }

                if (EnvironmentLength != 0)
                {
                    byte[] Environment = Reader.ReadBytes(EnvironmentLength);
                    if (IsEnvironmentBlock(Environment))
                        Helper.InheritedEnvironment = Environment;
                    else
                        Utils.LogError("[ProcessInheritance] The inherited environment block is damaged.");
                }

                Helper.InheritedStartup = StartupParameters.Read(Reader);
                if (Helper.InheritedStartup is { HidesConsole: true })
                    HostTerminal.Hide(Helper.ReadOemCodePage);
                int IdentityLength = Reader.ReadInt32();
                byte[] Form = IdentityLength > 0 && IdentityLength <= TokenTransfer.MaxFormBytes ? Reader.ReadBytes(IdentityLength) : null;
                if (Form == null || Form.Length != IdentityLength)
                {
                    Utils.LogError("[ProcessInheritance] The launch record carries no token.");
                    return Arrived;
                }

                Identity = Form;
                Helper.DefaultHardErrorMode = Reader.ReadUInt32();
                Emulator.Settings.StartSuspended = Reader.ReadBoolean();
                ParentProcessId = Reader.ReadUInt32();
                Helper.RemoteThreads.InitialThread = ThreadTicket.Read(Reader.ReadBytes(ThreadTicket.Bytes));
                Helper.RemoteThreads.TryAttach(Helper.RemoteThreads.InitialThread);
                Helper.Background = Reader.ReadBoolean();
                Helper.ServiceAttempt = ReadService(Reader);

                int Count = Reader.ReadInt32();
                if (Count < 0 || Count > MaxEntries)
                    return Arrived;

                bool Whole = true;
                for (int i = 0; i < Count && Whole; i++)
                    Whole = HandleTransfer.TryApply(Emulator, Helper, Reader, HandleTransfer.Placement.AtRecordValue, out _) != HandleTransfer.ApplyResult.Damaged;

                // Behind the inherited handles, which keep their values.
                if (Whole && Reader.ReadBoolean()
                    && HandleTransfer.TryApply(Emulator, Helper, Reader, HandleTransfer.Placement.NewValue, out ulong Console) == HandleTransfer.ApplyResult.Applied)
                    Helper.InheritedConsole = Console;
            }
            catch (Exception Error) when (Error is EndOfStreamException || Error is IOException || Error is FormatException || Error is ArgumentException)
            {
                Utils.LogError($"[ProcessInheritance] The inherited handle record is damaged: {Error.Message}");
            }

            return Std;
        }

    }

    internal static class GuestProcessLauncher
    {
        internal delegate byte[] InheritRecordBuilder(uint ImageSubsystem, byte[] Identity, out NTSTATUS Refusal);

        // Set on hosts where the system starts the process because Environment.ProcessPath is empty.
        internal static GuestHostLauncher HostLauncher;

        private const string SpawnDepthVariable = "BROVAN_GUEST_SPAWN_DEPTH";
                private const string SpawnTokenVariable = "BROVAN_SPAWN_TOKEN";

        // Guards _startingLaunches, and holds the spawn token of each started launch that WaitForStartup has not returned for.
        private static readonly List<uint> StartedTokens = new List<uint>();
        private static int _startingLaunches;
        private const int MaxSpawnDepth = 8;

        private const int SlotRetrySliceMilliseconds = 1;

        private const ushort MachineAmd64 = 0x8664;

        private const int MaxCommandLineChars = 8000;

        private const ulong ParamsCurrentDirectory64 = 0x38;
        private const ulong ParamsImagePathName64 = 0x60;
        private const ulong ParamsCommandLine64 = 0x70;

        private const ulong ParamsCurrentDirectory32 = 0x24;
        private const ulong ParamsImagePathName32 = 0x38;
        private const ulong ParamsCommandLine32 = 0x40;

        private const int MaxStringBytes = 0x8000;

        private const int StartupTimeoutMilliseconds = 60000;
        internal const int StartupPollMilliseconds = 10;

        // A startup hold keeps the creator waiting at most this long. The grace is the wait that is left when the hold ends.
        private const int MaxStartupHoldMilliseconds = 10 * 60 * 1000;
        private const int StartupHoldGraceMilliseconds = 30000;

        // No creator waits longer than this for the startup of its child.
        internal const int LongestStartupMilliseconds = StartupTimeoutMilliseconds + MaxStartupHoldMilliseconds + StartupHoldGraceMilliseconds;

        private const int KillTimeoutMilliseconds = 2000;

        private const int HeaderBytes = 0x400;
        private const ushort DosSignature = 0x5A4D;
        private const uint NtSignature = 0x00004550;
        private const ushort OptionalHeaderMagic32 = 0x10B;
        private const ushort OptionalHeaderMagic64 = 0x20B;

        // NT lets a creator without SeAssignPrimaryTokenPrivilege name only a token of its own logon
        // (PspInitializeProcessSecurity).
        internal static NTSTATUS ResolveLaunchToken(BinaryEmulator Instance, ulong TokenHandle, WinProcess Parent, out WinToken Launch)
        {
            Launch = null;
            if (TokenHandle == 0)
            {
                Launch = Parent.GetPrimaryToken();
                return NTSTATUS.STATUS_SUCCESS;
            }

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(TokenHandle, AccessMask.TokenAssignPrimary, out WinToken Named);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Named.IsLaunchSnapshot)
                return WinToken.RefuseSnapshot("a process launch");

            WinToken Creator = Instance.WinHelper.OwnProcess.GetPrimaryToken();
            if (NtQueryInformationToken.AuthenticationIdOf(Named) != NtQueryInformationToken.AuthenticationIdOf(Creator))
                return NTSTATUS.STATUS_PRIVILEGE_NOT_HELD;

            Launch = Named;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal sealed class PendingLaunch : IAbandonableWork
        {
            private const int Starting = 0;
            private const int Running = 1;
            private const int Cancelled = 2;

            internal readonly PreparedLaunch Prepared;
            internal readonly uint ProcessFlags;
            private readonly WinSysHelper Owner;
            private LaunchHolds Holds;
            internal Task<PendingLaunch> Startup;
            internal StartedProcess Started;
            internal bool Ready;
            internal NTSTATUS Refusal = NTSTATUS.STATUS_UNSUCCESSFUL;
            internal MemberProcess Child;
            internal ulong PebAddress;
            internal ulong StartupParameters;
            internal MemberIncarnation Member;
            internal NtCreateUserProcess.CreatorOutputs Outputs;
            internal SharedPublication Publication;
            private readonly TaskCompletionSource StartEnd = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            private long Cell = GuestSession.NoCell;
            private int Dropped;
            private int Stage;

            internal Task StartEnded => StartEnd.Task;

            internal bool Runs => Volatile.Read(ref Stage) == Running;

            // Under KernelLock.
            internal bool Settled => StartEnded.IsCompleted && Holds == null;

            // Under KernelLock. A create is finished when its thread takes the child, or when the child of an ended thread started.
            internal bool Unfinished => Holds != null && (Volatile.Read(ref Dropped) == 0 || !Startup.IsCompleted || !Ready);

            internal void EndStart() => StartEnd.TrySetResult();

            internal PendingLaunch(WinSysHelper Owner, in PreparedLaunch Prepared, uint ProcessFlags, LaunchHolds Holds)
            {
                this.Owner = Owner;
                this.Prepared = Prepared;
                this.ProcessFlags = ProcessFlags;
                this.Holds = Holds;
            }

            internal void NoteStarted(in StartedProcess Child)
            {
                Started = Child;
                if (Interlocked.CompareExchange(ref Stage, Running, Starting) == Cancelled)
                    GuestProcessLauncher.Abandon(Child);
            }

            // Under KernelLock.
            internal bool Cancel()
            {
                ReleaseHolds();
                Drop();
                if (Interlocked.Exchange(ref Stage, Cancelled) != Running)
                    return false;

                GuestProcessLauncher.Abandon(Started);
                return true;
            }

            // Under KernelLock.
            internal void ReleaseHolds()
            {
                LaunchHolds Held = Holds;
                Holds = null;
                Held?.Release(Owner);
            }

            // The startup task stores the cell, and a launch dropped before or after that releases it once.
            internal void StoreCell(long Opened)
            {
                Interlocked.Exchange(ref Cell, Opened);
                if (Volatile.Read(ref Dropped) != 0)
                    GuestSession.ReleaseCell(TakeCell());
            }

            internal long TakeCell() => Interlocked.Exchange(ref Cell, GuestSession.NoCell);

            // Under KernelLock, before ReleaseHolds.
            internal ThreadTicket TakeInitialThread()
            {
                if (Holds == null)
                    return default;

                ThreadTicket Taken = Holds.InitialThread;
                Holds.InitialThread = default;
                return Taken;
            }

            // Can run under SchedulerLock, so the release waits in the session queue.
            internal void Drop()
            {
                Interlocked.Exchange(ref Dropped, 1);
                GuestSession.QueueCellRelease(TakeCell());
            }

            // NT finishes a create before the creating thread ends, so the child keeps running. At the end of the process the
            // holds stay, and CancelUnfinished ends the child or leaves them to pass what they hold on to it.
            void IAbandonableWork.Abandon()
            {
                if (!Owner.OwnProcess.Exiting)
                    ReleaseHolds();
                Drop();
            }
        }

        /// <param name="Status">STATUS_PENDING only when the call parked to run again, because the session lock was held.</param>
        /// <param name="Launch">The token the child is given. Its copy is made only after the admission, because a launch that finds the session lock held runs again.</param>
        internal static bool TryAdmitLaunch(BinaryEmulator Instance, ulong ProcessParameters, string ImageNameHint, bool StartSuspended, WinToken Launch,
            out LaunchRequest Request, out LaunchAdmission Admission, out NTSTATUS Status)
        {
            bool Is64 = Instance._binary.Architecture == BinaryArchitecture.x64;
            string ImagePath = ReadUnicodeString(Instance, ProcessParameters + (Is64 ? ParamsImagePathName64 : ParamsImagePathName32), Is64);
            string CommandLine = ReadUnicodeString(Instance, ProcessParameters + (Is64 ? ParamsCommandLine64 : ParamsCommandLine32), Is64);
            string CurrentDirectory = ReadUnicodeString(Instance, ProcessParameters + (Is64 ? ParamsCurrentDirectory64 : ParamsCurrentDirectory32), Is64);

            if (string.IsNullOrWhiteSpace(ImagePath))
                ImagePath = ImageNameHint;

            Request = new LaunchRequest(ImagePath, CommandLine, CurrentDirectory, StartSuspended, null, EmulatorOptions(Instance), Instance.WinHelper.PID);

            // NT opens the image for execution and shares no writing.
            if (!string.IsNullOrWhiteSpace(ImagePath)
                && !Instance.WinHelper.ShareAccessAllows(StripNtPrefix(ImagePath), AccessMask.FileExecute, WinSysHelper.FILE_SHARE_READ | WinSysHelper.FILE_SHARE_DELETE))
            {
                Admission = default;
                Status = NTSTATUS.STATUS_SHARING_VIOLATION;
                return false;
            }

            if (!TryAdmit(Request, false, out Admission, out Status, out bool SessionBusy))
            {
                if (!SessionBusy)
                    return false;

                if (Instance.WinHelper.TryRetryBusyLaunch(ProcessParameters, SlotRetrySliceMilliseconds))
                    Status = NTSTATUS.STATUS_PENDING;
                else
                    Utils.LogError("[GuestProcessLauncher] Refusing to launch: the session lock was not taken, so the session counts as full.");

                return false;
            }

            Request = Request with { Token = Launch.AssignPrimary(0) };
            return true;
        }

        // A child can hold its startup for minutes, and the creator holds KernelLock.
        /// <param name="Admission">The place of the launch under the session cap. This call takes it, also when the start fails.</param>
        /// <param name="InheritRecordFor">Builds the inheritance record from the image subsystem and the token form.</param>
        /// <param name="Holds">The handles and exit cells InheritRecordFor holds. The launch owns them, and a refused one releases them.</param>
        internal static bool TryBeginLaunch(BinaryEmulator Instance, in LaunchRequest Request, in LaunchAdmission Admission, uint ProcessFlags,
            InheritRecordBuilder InheritRecordFor, LaunchHolds Holds, out PendingLaunch Launch, out NTSTATUS Status)
        {
            Launch = null;

            bool Ready = false;
            PreparedLaunch Prepared = default;
            Status = NTSTATUS.STATUS_UNSUCCESSFUL;
            try
            {
                Ready = TryPrepare(Request, Admission, InheritRecordFor, out Prepared, out Status);
            }
            finally
            {
                if (!Ready)
                    Holds.Release(Instance.WinHelper);
            }

            if (!Ready)
                return false;

            Launch = new PendingLaunch(Instance.WinHelper, Prepared, ProcessFlags, Holds);
            List<PendingLaunch> Launches = Instance.WinHelper.Launches;
            Launches.RemoveAll(static Old => Old.Settled);
            Launches.Add(Launch);
            Launch.Startup = Task.Factory.StartNew(static State => StartAndAwait((PendingLaunch)State), Launch, CancellationToken.None,
                TaskCreationOptions.LongRunning, TaskScheduler.Default);
            Launch.Startup.ContinueWith(static (_, State) => ((BinaryEmulator)State).WakeSignal.Bump(), Instance, TaskContinuationOptions.ExecuteSynchronously);
            return true;
        }

        // Under KernelLock, before the files of the process run down.
        // NT: PspInsertProcess refuses the child of a terminated creator with STATUS_PROCESS_IS_TERMINATING.
        internal static void CancelUnfinished(BinaryEmulator Instance)
        {
            foreach (PendingLaunch Launch in Instance.WinHelper.Launches)
            {
                if (!Launch.Unfinished)
                    continue;

                Launch.Refusal = NTSTATUS.STATUS_PROCESS_IS_TERMINATING;

                // The child can hold a shared file until its host process is gone.
                if (Launch.Cancel() && !HasEnded(Launch.Started.HostProcess, KillTimeoutMilliseconds))
                    Utils.LogError("[GuestProcessLauncher] The host process of a cancelled child did not end, so a file it holds can stay.");
            }
        }

        // NT finishes a create before its thread ends.
        internal static void EndStarts(BinaryEmulator Instance, int TimeoutMilliseconds)
        {
            PendingLaunch[] Launches;
            using (Instance.KernelLock.EnterScope())
            {
                CancelUnfinished(Instance);
                Launches = Instance.WinHelper.Launches.ToArray();
            }

            if (Launches.Length == 0)
                return;

            if (!Task.WaitAll(Array.ConvertAll(Launches, static Launch => Launch.StartEnded), TimeoutMilliseconds))
                Utils.LogError("[GuestProcessLauncher] A process start did not end at guest end, so its child does not run.");

            using (Instance.KernelLock.EnterScope())
            {
                foreach (PendingLaunch Launch in Launches)
                {
                    if (!Launch.Runs)
                        Launch.Cancel();
                }
            }
        }

        private static PendingLaunch StartAndAwait(PendingLaunch Launch)
        {
            try
            {
                if (!TryStart(Launch.Prepared, out StartedProcess Started, out NTSTATUS Refusal))
                {
                    Launch.Refusal = Refusal;
                    return Launch;
                }

                Launch.NoteStarted(Started);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[GuestProcessLauncher] Starting {Path.GetFileName(Launch.Prepared.Admission.HostImage)} failed: {Error.Message}");
                return Launch;
            }
            finally
            {
                Launch.EndStart();
            }

            try
            {
                Launch.Ready = WaitForStartup(Launch.Started, Environment.TickCount64 + StartupTimeoutMilliseconds, CancellationToken.None, true,
                    out Launch.Child, out _, out Launch.PebAddress, out Launch.StartupParameters, out Launch.Member, out long Cell);
                Launch.StoreCell(Cell);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[GuestProcessLauncher] Waiting for {Path.GetFileName(Launch.Started.HostImage)} failed: {Error.Message}");
                Launch.Ready = false;
            }

            // Cancel ended the child of a launch that no longer runs.
            if (!Launch.Ready && Launch.Runs)
            {
                Utils.LogError($"[GuestProcessLauncher] {Path.GetFileName(Launch.Started.HostImage)} never reached guest startup.");
                Abandon(Launch.Started);
            }

            return Launch;
        }

        internal static bool TryFinishLaunch(BinaryEmulator Instance, PendingLaunch Launch, out WinProcess Process, out NTSTATUS Status)
        {
            Process = null;
            Launch.ReleaseHolds();
            if (!Launch.Ready || !Launch.Runs)
            {
                // Never a status that passes NT_SUCCESS, because the creator would take the launch as a created process.
                Status = Launch.Refusal;
                return false;
            }

            StartedProcess Started = Launch.Started;
            SECTION_IMAGE_INFORMATION ImageInformation = Started.ImageInformation;

            // The creator keeps the token it gave, under the identity the child reports for it.
            TokenTransfer.TryRead(Started.Identity, Launch.Child.ProcessId, out WinToken ChildToken, LaunchSnapshot: true);

            Process = new WinProcess
            {
                PID = Launch.Child.ProcessId,
                PPID = Instance.WinHelper.PID,
                Name = Path.GetFileName(Started.HostImage),
                Path = Launch.Child.ImagePath.Length != 0 ? Launch.Child.ImagePath : Launch.Prepared.Request.ImagePath,
                HostImagePath = Started.HostImage,
                Arch = ImageInformation.Machine == MachineAmd64 ? BinaryArchitecture.x64 : BinaryArchitecture.x86,
                CreationTime = Launch.Child.CreationTime,
                PrimaryToken = ChildToken,
                MainThreadId = Launch.Child.MainThreadId,
                ImageInformation = ImageInformation,
                Remote = RemoteGuestProcess.Adopt(Launch.Child.ProcessId, Launch.Member, Launch.TakeCell(), Started.HostProcess, Instance, Launch.PebAddress,
                    Launch.StartupParameters),
            };

            Instance.WinHelper.ClaimProcessId(Launch.Child.ProcessId);
            if (Launch.Child.MainThreadId != 0)
                Instance.WinHelper.ClaimProcessId(Launch.Child.MainThreadId);

            Instance.TriggerEventMessage($"[GuestProcessLauncher] Launched {Process.Name} as guest process {Process.PID} (depth {Started.Depth + 1}).", LogFlags.Syscall);

            Status = NTSTATUS.STATUS_SUCCESS;
            return true;
        }

        // Only InheritRecordFor reads emulator state, so a caller off KernelLock passes one that reads none.
        // A started process counts against the session cap until WaitForStartup returns for it, so every caller waits once.
        internal static bool TryStart(in LaunchRequest Request, InheritRecordBuilder InheritRecordFor, out StartedProcess Started, out NTSTATUS Status)
        {
            Started = default;
            return TryAdmit(Request, out LaunchAdmission Admission, out Status) && TryStart(Request, Admission, InheritRecordFor, out Started, out Status);
        }

        // For a caller off KernelLock, which waits for the session lock.
        internal static bool TryAdmit(in LaunchRequest Request, out LaunchAdmission Admission, out NTSTATUS Status)
            => TryAdmit(Request, true, out Admission, out Status, out _);

        private static bool TryStart(in LaunchRequest Request, in LaunchAdmission Admission, InheritRecordBuilder InheritRecordFor, out StartedProcess Started, out NTSTATUS Status)
        {
            Started = default;
            return TryPrepare(Request, Admission, InheritRecordFor, out PreparedLaunch Prepared, out Status) && TryStart(Prepared, out Started, out Status);
        }

        private static bool TryPrepare(in LaunchRequest Request, in LaunchAdmission Admission, InheritRecordBuilder InheritRecordFor, out PreparedLaunch Prepared, out NTSTATUS Status)
        {
            Prepared = default;
            bool Done = false;
            try
            {
                string WorkingDirectory = ResolveWorkingDirectory(Request.CurrentDirectory, Admission.HostImage);
                byte[] Identity = TokenTransfer.Write(Request.Token);
                if (Identity == null)
                {
                    Utils.LogError($"[GuestProcessLauncher] The token of {Path.GetFileName(Admission.HostImage)} does not fit the token form.");
                    Status = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                    return false;
                }

                byte[] InheritRecord = InheritRecordFor(Admission.ImageInformation.SubSystemType, Identity, out Status);
                if (InheritRecord == null)
                    return false;

                uint SpawnToken = Request.SpawnToken != 0 ? Request.SpawnToken : NextSpawnToken();
                Prepared = new PreparedLaunch(Request, Admission, WorkingDirectory, SpawnToken, Identity, InheritRecord);
                Status = NTSTATUS.STATUS_SUCCESS;
                Done = true;
                return true;
            }
            finally
            {
                if (!Done)
                    CancelAdmission();
            }
        }

        private static bool TryStart(in PreparedLaunch Prepared, out StartedProcess Started, out NTSTATUS Status)
        {
            string InheritPath = null;
            bool Done = false;
            try
            {
                Done = TryStartWithRecord(Prepared, ref InheritPath, out Started, out Status);
            }
            finally
            {
                if (!Done)
                {
                    DeleteRecord(InheritPath);
                    CancelAdmission();
                }
            }

            return Done;
        }

        internal static void CancelAdmission()
        {
            lock (StartedTokens)
                _startingLaunches--;
        }

        internal static void Abandon(in StartedProcess Started)
        {
            Terminate(Started.HostProcess);
            DeleteRecord(Started.InheritPath);
            GuestSession.EndStartupHold(Started.SpawnToken);
        }

        private static void DeleteRecord(string InheritPath)
        {
            if (InheritPath == null)
                return;

            try
            {
                File.Delete(InheritPath);
            }
            catch (Exception Error)
            {
                Utils.LogError($"[GuestProcessLauncher] Cannot remove an unused handle record: {Error.Message}");
            }
        }

        /// <param name="WaitForSession">False under KernelLock, where the count of the session waits for no lock.</param>
        /// <param name="SessionBusy">Set when the session lock was not taken without a wait, so the caller can run the launch again.</param>
        private static bool TryAdmit(in LaunchRequest Request, bool WaitForSession, out LaunchAdmission Admission, out NTSTATUS Status, out bool SessionBusy)
        {
            Admission = default;
            SessionBusy = false;
            string ImagePath = Request.ImagePath;
            string CommandLine = Request.CommandLine;
            string CurrentDirectory = Request.CurrentDirectory;

            if (string.IsNullOrWhiteSpace(ImagePath))
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!IsAcceptableImagePath(ImagePath))
            {
                Utils.LogError($"[GuestProcessLauncher] Refusing to launch {ImagePath}: unsupported path form.");
                Status = NTSTATUS.STATUS_OBJECT_PATH_SYNTAX_BAD;
                return false;
            }

            string HostImage = GeneralHelper.IO.ResolveHostPath(StripNtPrefix(ImagePath), BinaryFormat.PE);
            if (string.IsNullOrEmpty(HostImage) || !File.Exists(HostImage))
            {
                Status = NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;
                return false;
            }

            if (!TryReadImageInformation(HostImage, out SECTION_IMAGE_INFORMATION ImageInformation))
            {
                Utils.LogError($"[GuestProcessLauncher] Refusing to launch {HostImage}: not a PE image.");
                Status = NTSTATUS.STATUS_INVALID_IMAGE_FORMAT;
                return false;
            }

            if ((CommandLine?.Length ?? 0) > MaxCommandLineChars || (CurrentDirectory?.Length ?? 0) > MaxCommandLineChars)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return false;
            }

            if (!TryReserveLaunchSlot(WaitForSession, out Status, out int SessionProcesses, out SessionBusy))
                return false;

            int Depth = GetSpawnDepth();
            if (Depth >= MaxSpawnDepth)
            {
                CancelAdmission();
                Utils.LogError($"[GuestProcessLauncher] Refusing to launch {ImagePath}: spawn depth {Depth} reached.");
                Status = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                return false;
            }

            Admission = new LaunchAdmission(HostImage, ImageInformation, Depth, SessionProcesses);
            return true;
        }

        private static bool TryStartWithRecord(in PreparedLaunch Prepared, ref string InheritPath, out StartedProcess Started, out NTSTATUS Status)
        {
            Started = default;
            LaunchRequest Request = Prepared.Request;
            string HostImage = Prepared.Admission.HostImage;
            int Depth = Prepared.Admission.Depth;
            string GuestArguments = StripArgv0(Request.CommandLine);
            uint SpawnToken = Prepared.SpawnToken;
            DiagnosticLog.NotePeak("session-peak", Prepared.Admission.SessionProcesses);

            try
            {
                System.IO.Directory.CreateDirectory(GuestSession.Directory);

                // A token that names the record of a launch still starting is drawn again. The token of a publication is
                // never drawn again, because tickets can name it, so that launch fails.
                for (int Attempt = 0; ; Attempt++)
                {
                    string Candidate = ProcessInheritance.PathFor(SpawnToken);
                    FileStream Record;
                    try
                    {
                        Record = new FileStream(Candidate, FileMode.CreateNew, FileAccess.Write);
                    }
                    catch (IOException) when (Attempt < 3 && Request.SpawnToken == 0 && File.Exists(Candidate))
                    {
                        SpawnToken = NextSpawnToken();
                        continue;
                    }

                    InheritPath = Candidate;
                    using (Record)
                        Record.Write(Prepared.InheritRecord);
                    break;
                }
            }
            catch (Exception Error)
            {
                Utils.LogError($"[GuestProcessLauncher] Cannot pass the inherited handles: {Error.Message}");
                Status = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                return false;
            }

            Process HostProcess;

            if (HostLauncher != null)
            {
                // The guest form of the directory: the new process maps it back to a guest path.
                if (!HostLauncher(HostImage, GuestArguments, StripNtPrefix(Request.CurrentDirectory), GuestSession.SessionId, SpawnToken, Depth + 1))
                {
                    Utils.LogError($"[GuestProcessLauncher] The host refused to launch {HostImage}.");
                    Status = NTSTATUS.STATUS_NOT_SUPPORTED;
                    return false;
                }

                HostProcess = null;
            }
            else if (!TryStartEmulator(Request, HostImage, GuestArguments, Prepared.WorkingDirectory, SpawnToken, Depth, out HostProcess))
            {
                Status = NTSTATUS.STATUS_NOT_SUPPORTED;
                return false;
            }

            lock (StartedTokens)
                StartedTokens.Add(SpawnToken);

            Started = new StartedProcess(HostProcess, SpawnToken, HostImage, InheritPath, Prepared.Identity, Depth, Prepared.Admission.ImageInformation);
            Status = NTSTATUS.STATUS_SUCCESS;
            return true;
        }

        // Under "dotnet Brovan.dll" the process path is the shared runtime host, so a child needs the
        // managed assembly to lead its arguments. Only that host sits outside the base directory, which
        // is the test; argv[0] names the assembly for an apphost build as well.
        private static string GetManagedEntryForSharedHost(string HostExecutable)
        {
            string HostDirectory = Path.GetDirectoryName(HostExecutable);
            if (string.IsNullOrEmpty(HostDirectory)) return null;

            StringComparison Comparison = GeneralHelper.IsWindows
                ? StringComparison.OrdinalIgnoreCase
                : StringComparison.Ordinal;

            if (string.Equals(Path.TrimEndingDirectorySeparator(HostDirectory),
                    Path.TrimEndingDirectorySeparator(AppContext.BaseDirectory), Comparison))
                return null;

            string[] Arguments = Environment.GetCommandLineArgs();
            if (Arguments.Length == 0) return null;

            string Entry = Arguments[0];
            if (string.IsNullOrEmpty(Entry) || !Entry.EndsWith(".dll", StringComparison.OrdinalIgnoreCase))
                return null;

            return Path.IsPathRooted(Entry)
                ? Entry
                : Path.Combine(AppContext.BaseDirectory, Path.GetFileName(Entry));
        }

        private static bool TryStartEmulator(
            in LaunchRequest Request,
            string HostImage,
            string GuestArguments,
            string WorkingDirectory,
            uint SpawnToken,
            int Depth,
            out Process HostProcess)
        {
            HostProcess = null;

            string HostExecutable = Environment.ProcessPath;
            if (string.IsNullOrEmpty(HostExecutable))
                return false;

            ProcessStartInfo StartInfo = new ProcessStartInfo
            {
                FileName = HostExecutable,
                UseShellExecute = false,
                WorkingDirectory = WorkingDirectory,
                CreateNoWindow = Utils.SilentMode && GeneralHelper.ChildConsoleOpensWindow(),
            };

            string ManagedEntry = GetManagedEntryForSharedHost(HostExecutable);
            if (ManagedEntry != null)
                StartInfo.ArgumentList.Add(ManagedEntry);

            foreach (string Option in Request.EmulatorOptions)
                StartInfo.ArgumentList.Add(Option);

            if (!string.IsNullOrEmpty(GuestArguments))
            {
                StartInfo.ArgumentList.Add("--guest-cmdline");
                StartInfo.ArgumentList.Add(Encode(GuestArguments));
            }

            if (!string.IsNullOrWhiteSpace(Request.CurrentDirectory))
            {
                StartInfo.ArgumentList.Add("--cwd");
                StartInfo.ArgumentList.Add(Encode(StripNtPrefix(Request.CurrentDirectory)));
            }

            StartInfo.ArgumentList.Add(HostImage);
            StartInfo.Environment[SpawnDepthVariable] = (Depth + 1).ToString();
            StartInfo.Environment[SessionIdentity.Variable] = GuestSession.SessionId;
            StartInfo.Environment[SpawnTokenVariable] = SpawnToken.ToString();

            try
            {
                HostProcess = System.Diagnostics.Process.Start(StartInfo);
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[GuestProcessLauncher] Failed to launch {HostImage}: {Ex.Message}");
                return false;
            }

            GuestSession.WatchHostExit(HostProcess);
            return HostProcess != null;
        }

        // A creator also finds an exited child by its token, so no token may repeat, also in a session made again.
        internal static uint NextSpawnToken()
        {
            uint Token;
            do
                Token = (uint)System.Security.Cryptography.RandomNumberGenerator.GetInt32(int.MinValue, int.MaxValue);
            while (Token == 0);

            return Token;
        }

        /// <summary>
        /// The child only owns a PEB and answers cross-process requests once its emulator booted, and the creating
        /// kernel32 uses both as soon as this returns. Windows hands back an address space that already exists.
        /// </summary>
        /// <param name="OpenCell">Opens an exit cell for a caller that will hold the child as a process object.</param>
        internal static bool WaitForStartup(in StartedProcess Started, long Deadline, CancellationToken Cancel, bool OpenCell, out MemberProcess Child,
            out uint HostProcessId, out ulong PebAddress, out ulong StartupParameters, out MemberIncarnation Member, out long Cell)
        {
            try
            {
                return PollStartup(Started.HostProcess, Started.SpawnToken, Deadline, Cancel, OpenCell, out Child, out HostProcessId, out PebAddress,
                    out StartupParameters, out Member, out Cell);
            }
            finally
            {
                lock (StartedTokens)
                {
                    StartedTokens.Remove(Started.SpawnToken);
                    _startingLaunches--;
                }
            }
        }

        private static bool PollStartup(Process HostProcess, uint SpawnToken, long Deadline, CancellationToken Cancel, bool OpenCell, out MemberProcess Child,
            out uint HostProcessId, out ulong PebAddress, out ulong StartupParameters, out MemberIncarnation Member, out long Cell)
        {
            long HoldLimit = 0;
            DeliveryWait Woke = DeliveryWait.Expired;
            SpawnLookup Lookup = SpawnLookup.Absent;
            ulong MissedEpoch = 0;
            long NextLookup = 0;
            Child = default;
            HostProcessId = 0;
            PebAddress = 0;
            StartupParameters = 0;
            Member = default;
            Cell = GuestSession.NoCell;

            while (true)
            {
                long Seen = SessionPump.Deliveries;

                long Now = Environment.TickCount64;
                bool LookedUp = Woke != DeliveryWait.Delivered || Lookup == SpawnLookup.Busy || GuestSession.Observed.Epoch != MissedEpoch
                    || Now >= NextLookup || Now >= Deadline;
                if (LookedUp)
                {
                    NextLookup = Now + SessionPump.BackstopMilliseconds;
                    Lookup = GuestSession.TryResolveSpawn(SpawnToken, OpenCell, out Child, out HostProcessId, out PebAddress, out StartupParameters,
                        out Member, out Cell, out MissedEpoch);
                    if (Lookup == SpawnLookup.Found)
                        return true;
                }

                Now = Environment.TickCount64;
                if (Deadline - Now < StartupHoldGraceMilliseconds && GuestSession.IsStartupHeld(SpawnToken))
                {
                    if (HoldLimit == 0)
                        HoldLimit = Now + MaxStartupHoldMilliseconds;
                    if (Now < HoldLimit)
                        Deadline = Now + StartupHoldGraceMilliseconds;
                }

                // A child can publish startup and exit between the lookup and this check, so an exited host gets one more.
                bool HostExited = HostProcess != null && HostProcess.HasExited;
                if (HostExited && GuestSession.TryResolveSpawn(SpawnToken, OpenCell, out Child, out HostProcessId, out PebAddress, out StartupParameters,
                        out Member, out Cell, out _) == SpawnLookup.Found)
                    return true;

                if (!HostExited && !LookedUp && Now >= Deadline && !Cancel.IsCancellationRequested)
                {
                    Woke = DeliveryWait.Expired;
                    continue;
                }

                if (HostExited || Now >= Deadline || Cancel.IsCancellationRequested)
                {
                    Child = default;
                    HostProcessId = 0;
                    PebAddress = 0;
                    StartupParameters = 0;
                    return false;
                }

                Woke = SessionPump.WaitForDelivery(Seen, SessionPump.AnySlot, Lookup == SpawnLookup.Busy, Deadline, int.MaxValue, StartupPollMilliseconds,
                    Cancel);
            }
        }

        private static void Terminate(Process HostProcess)
        {
            if (HostProcess == null)
                return;

            try
            {
                if (!HostProcess.HasExited)
                    HostProcess.Kill();
            }
            catch (Exception Ex)
            {
                Utils.LogError($"[GuestProcessLauncher] Failed to stop host process {HostProcess.Id}: {Ex.Message}");
            }
        }

        private static bool HasEnded(Process HostProcess, int TimeoutMilliseconds)
        {
            try
            {
                return HostProcess == null || HostProcess.WaitForExit(TimeoutMilliseconds);
            }
            catch (Exception Error) when (Error is InvalidOperationException or System.ComponentModel.Win32Exception)
            {
                return false;
            }
        }

        private static string ResolveWorkingDirectory(string RequestedDirectory, string HostImage)
        {
            if (!string.IsNullOrWhiteSpace(RequestedDirectory))
            {
                string Resolved = GeneralHelper.IO.ResolveHostPath(StripNtPrefix(RequestedDirectory), BinaryFormat.PE);
                if (!string.IsNullOrEmpty(Resolved) && Directory.Exists(Resolved))
                    return Resolved;
            }

            return Path.GetDirectoryName(HostImage) ?? Environment.CurrentDirectory;
        }

        internal static List<string> EmulatorOptions(BinaryEmulator Instance)
        {
            List<string> Arguments = new List<string>();
            string Backend = Instance.Settings.BackendKind switch
            {
                EmulationBackendKind.Whp => "whp",
                EmulationBackendKind.Kvm => "kvm",
                EmulationBackendKind.Fex => "fex",
                _ => "unicorn",
            };

            Arguments.Add($"--backend={Backend}");

            if (Utils.SilentMode)
                Arguments.Add("--silent");

            if (MemoryBudget.Profile != MemoryProfile.Off)
                Arguments.Add($"--low-memory={MemoryBudget.Profile.ToString().ToLowerInvariant()}");

            if (Instance.Settings.NoHooks)
                Arguments.Add("--no-hooks");

            if (!Instance.Settings.Smp)
                Arguments.Add("--no-smp");
            else if (Instance.Settings.SmpWorkers > 0)
                Arguments.Add($"--cores={Instance.Settings.SmpWorkers}");

            if (!Instance.Settings.GuestKernel)
                Arguments.Add("--no-guest-kernel");

            if (!Instance.Settings.Contain)
                Arguments.Add("--no-contain");

            Arguments.Add($"--x87={Instance.Settings.X87.ToString().ToLowerInvariant()}");

            if (SharedHelpers.GuiThreadManager.ShowFrameBadge)
                Arguments.Add("--show-fps");

            if (BrovVulkWsi.RenderScale < 1f)
            {
                Arguments.Add($"--render-scale={BrovVulkWsi.RenderScale.ToString(CultureInfo.InvariantCulture)}");
                Arguments.Add($"--upscaler={BrovVulkWsi.Filter.ToString().ToLowerInvariant()}");
            }

            if (Direct3DRuntimeChoice.Requested != Direct3DRuntime.Auto)
                Arguments.Add($"--set=graphics.d3d={Direct3DRuntimeChoice.Requested.ToString().ToLowerInvariant()}");

            if (Direct3DRuntimeChoice.Requested12 != Direct3D12Use.Auto)
                Arguments.Add($"--set=graphics.d3d12={Direct3DRuntimeChoice.Requested12.ToString().ToLowerInvariant()}");

            if (!Instance.Settings.PipelineCache)
                Arguments.Add("--no-pipeline-cache");

            if (!Instance.Settings.BackgroundCompile)
                Arguments.Add("--no-background-compile");

            if (!UnicornCodeCache.Enabled)
                Arguments.Add("--no-jit-cache");
            else if (!string.IsNullOrEmpty(UnicornCodeCache.CacheDirectory))
                Arguments.Add($"--jit-cache={UnicornCodeCache.CacheDirectory}");

            NetworkAccessPolicy Policy = Instance.Settings.GetNetworkPolicy();
            Arguments.Add($"--net={Policy.Mode.ToString().ToLowerInvariant()}");
            foreach (IPAddress Allowed in Policy.Allowed)
                Arguments.Add($"--net-allow={Allowed}");

            ForwardHostOptions(Arguments);

            Arguments.Add("-c");
            Arguments.Add("start;exit");
            return Arguments;
        }

        private static void ForwardHostOptions(List<string> Arguments)
        {
            string[] HostArguments = Environment.GetCommandLineArgs();

            for (int i = 1; i < HostArguments.Length; i++)
            {
                string Argument = HostArguments[i];

                if (Argument.Equals("-q", StringComparison.OrdinalIgnoreCase) ||
                    Argument.Equals("--quick", StringComparison.OrdinalIgnoreCase))
                    Arguments.Add(Argument);
            }
        }

        internal static bool LauncherShowsEnd =>
            GetSpawnDepth() == 0 && Environment.GetEnvironmentVariable(SessionIdentity.LauncherVariable) == "1";

        private static int GetSpawnDepth()
        {
            return int.TryParse(Environment.GetEnvironmentVariable(SpawnDepthVariable), out int Depth) && Depth > 0 ? Depth : 0;
        }

        private static bool TryReserveLaunchSlot(bool WaitForSession, out NTSTATUS Status, out int SessionProcesses, out bool SessionBusy)
        {
            SessionProcesses = 0;
            SessionBusy = false;
            int OthersStarting;
            uint[] Started;
            lock (StartedTokens)
            {
                OthersStarting = _startingLaunches++;
                Started = StartedTokens.ToArray();
            }

            if (!GuestSession.TryCountTaken(WaitForSession, Started, out int Taken, out int Joined))
            {
                CancelAdmission();
                SessionBusy = !WaitForSession;
                if (WaitForSession)
                    Utils.LogError("[GuestProcessLauncher] Refusing to launch: the session lock was not taken, so the session counts as full.");

                Status = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                return false;
            }

            // A started launch whose token a slot holds needs no other slot.
            SessionProcesses = Taken + OthersStarting - Joined + 1;
            if (SessionProcesses > MemoryBudget.SessionProcesses)
            {
                CancelAdmission();
                Utils.LogError($"[GuestProcessLauncher] Refusing to launch: the session already has {SessionProcesses - 1} guest processes.");
                Status = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                return false;
            }

            Status = NTSTATUS.STATUS_SUCCESS;
            return true;
        }

        private static bool IsAcceptableImagePath(string ImagePath)
        {
            string Path = StripNtPrefix(ImagePath).Replace('/', '\\');

            if (Path.StartsWith("\\\\", StringComparison.Ordinal))
                return false;

            if (Path.StartsWith("\\Device\\", StringComparison.OrdinalIgnoreCase))
                return false;

            return Path.Length >= 2 && Path[1] == ':' && char.IsAsciiLetter(Path[0]);
        }

        private static bool TryReadImageInformation(string HostImage, out SECTION_IMAGE_INFORMATION Information)
        {
            Information = default;

            try
            {
                using FileStream Stream = new FileStream(HostImage, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);

                Span<byte> Headers = stackalloc byte[HeaderBytes];
                int Available = Stream.ReadAtLeast(Headers, HeaderBytes, false);
                long FileSize = Stream.Length;

                if (Available < Unsafe.SizeOf<IMAGE_DOS_HEADER>())
                    return false;

                IMAGE_DOS_HEADER DosHeader = MemoryMarshal.Read<IMAGE_DOS_HEADER>(Headers);
                if (DosHeader.e_magic != DosSignature || DosHeader.e_lfanew < 0 ||
                    DosHeader.e_lfanew > Available - 4 - Unsafe.SizeOf<IMAGE_FILE_HEADER>() - 2)
                    return false;

                int FileHeaderOffset = DosHeader.e_lfanew + 4;
                int OptionalHeaderOffset = FileHeaderOffset + Unsafe.SizeOf<IMAGE_FILE_HEADER>();
                if (OptionalHeaderOffset + 2 > Available)
                    return false;

                if (BinaryPrimitives.ReadUInt32LittleEndian(Headers.Slice(DosHeader.e_lfanew, 4)) != NtSignature)
                    return false;

                IMAGE_FILE_HEADER FileHeader = MemoryMarshal.Read<IMAGE_FILE_HEADER>(Headers.Slice(FileHeaderOffset));
                ushort Magic = BinaryPrimitives.ReadUInt16LittleEndian(Headers.Slice(OptionalHeaderOffset, 2));

                if (Magic == OptionalHeaderMagic64)
                {
                    if (OptionalHeaderOffset + Unsafe.SizeOf<IMAGE_OPTIONAL_HEADER64>() > Available)
                        return false;

                    IMAGE_OPTIONAL_HEADER64 Optional = MemoryMarshal.Read<IMAGE_OPTIONAL_HEADER64>(Headers.Slice(OptionalHeaderOffset));

                    Information.TransferAddress = Optional.ImageBase + Optional.AddressOfEntryPoint;
                    Information.MaximumStackSize = Optional.SizeOfStackReserve;
                    Information.CommittedStackSize = Optional.SizeOfStackCommit;
                    Information.SubSystemType = Optional.Subsystem;
                    Information.SubSystemMinorVersion = Optional.MinorSubsystemVersion;
                    Information.SubSystemMajorVersion = Optional.MajorSubsystemVersion;
                    Information.MajorOperatingSystemVersion = Optional.MajorOperatingSystemVersion;
                    Information.MinorOperatingSystemVersion = Optional.MinorOperatingSystemVersion;
                    Information.DllCharacteristics = Optional.DllCharacteristics;
                    Information.LoaderFlags = Optional.LoaderFlags;
                    Information.CheckSum = Optional.CheckSum;
                }
                else if (Magic == OptionalHeaderMagic32)
                {
                    if (OptionalHeaderOffset + Unsafe.SizeOf<IMAGE_OPTIONAL_HEADER32>() > Available)
                        return false;

                    IMAGE_OPTIONAL_HEADER32 Optional = MemoryMarshal.Read<IMAGE_OPTIONAL_HEADER32>(Headers.Slice(OptionalHeaderOffset));

                    Information.TransferAddress = (ulong)Optional.ImageBase + Optional.AddressOfEntryPoint;
                    Information.MaximumStackSize = Optional.SizeOfStackReserve;
                    Information.CommittedStackSize = Optional.SizeOfStackCommit;
                    Information.SubSystemType = Optional.Subsystem;
                    Information.SubSystemMinorVersion = Optional.MinorSubsystemVersion;
                    Information.SubSystemMajorVersion = Optional.MajorSubsystemVersion;
                    Information.MajorOperatingSystemVersion = Optional.MajorOperatingSystemVersion;
                    Information.MinorOperatingSystemVersion = Optional.MinorOperatingSystemVersion;
                    Information.DllCharacteristics = Optional.DllCharacteristics;
                    Information.LoaderFlags = Optional.LoaderFlags;
                    Information.CheckSum = Optional.CheckSum;
                }
                else
                {
                    return false;
                }

                Information.ImageCharacteristics = FileHeader.Characteristics;
                Information.Machine = FileHeader.Machine;
                Information.ImageContainsCode = true;
                Information.ImageFileSize = (uint)Math.Min(FileSize, uint.MaxValue);
                return true;
            }
            catch (IOException)
            {
                return false;
            }
            catch (UnauthorizedAccessException)
            {
                return false;
            }
        }

        private static string StripNtPrefix(string Path)
        {
            if (Path.StartsWith("\\??\\", StringComparison.Ordinal))
                return Path.Substring(4);

            if (Path.StartsWith("\\\\?\\", StringComparison.Ordinal))
                return Path.Substring(4);

            return Path;
        }

        private static string ReadUnicodeString(BinaryEmulator Instance, ulong Address, bool Is64)
        {
            if (Address == 0 || !Instance.IsRegionMapped(Address, Is64 ? 16UL : 8UL))
                return null;

            ushort Length = Instance._emulator.ReadMemoryUShort(Address);
            ulong Buffer = Is64 ? Instance.ReadMemoryULong(Address + 8) : Instance.ReadMemoryUInt(Address + 4);
            if (Length == 0 || Length > MaxStringBytes || Buffer == 0 || !Instance.IsRegionMapped(Buffer, Length))
                return null;

            return Instance._emulator.ReadMemoryString(Buffer, Length, Encoding.Unicode)?.TrimEnd('\0');
        }

        private static string Encode(string Value)
        {
            return "base64:" + Convert.ToBase64String(Encoding.UTF8.GetBytes(Value));
        }

        private static string StripArgv0(string CommandLine)
        {
            if (string.IsNullOrWhiteSpace(CommandLine))
                return null;

            int Index = Argv0Length(CommandLine);
            return Index >= CommandLine.Length ? null : CommandLine.Substring(Index).TrimStart(' ', '\t');
        }

        internal static string Argv0(string CommandLine) => CommandLine.Substring(0, Argv0Length(CommandLine)).Trim('"');

        private static readonly char[] CommandLineBreaks = { ' ', '\t' };

        // NT: CreateProcess tries unquoted image prefixes at spaces or tabs and adds .exe if needed.
        internal static string FindImage(string CommandLine)
        {
            string Line = CommandLine.TrimStart();
            if (Line.StartsWith('"'))
                return Argv0(Line);

            int End = 0;
            while (End < Line.Length)
            {
                int Break = Line.IndexOfAny(CommandLineBreaks, End + 1);
                End = Break < 0 ? Line.Length : Break;
                string Candidate = Line.Substring(0, End);
                if (!GeneralHelper.IO.GetWindowsFileName(Candidate).Contains('.'))
                    Candidate += ".exe";

                string HostImage = GeneralHelper.IO.ResolveHostPath(Candidate, BinaryHelpers.BinaryFormat.PE);
                if (!string.IsNullOrEmpty(HostImage) && File.Exists(HostImage))
                    return Candidate;
            }

            return Argv0(Line);
        }

        private static readonly (NTSTATUS Status, uint Error, string Text)[] LaunchErrors =
        {
            (NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND, 2, "The system cannot find the file specified.\r\n"),
            (NTSTATUS.STATUS_NOT_SUPPORTED, 50, "The request is not supported.\r\n"),
            (NTSTATUS.STATUS_INVALID_PARAMETER, 87, "The parameter is incorrect.\r\n"),
            (NTSTATUS.STATUS_OBJECT_PATH_SYNTAX_BAD, 161, "The specified path is invalid.\r\n"),
            (NTSTATUS.STATUS_INVALID_IMAGE_FORMAT, 193, "%1 is not a valid Win32 application.\r\n"),
            (NTSTATUS.STATUS_INSUFFICIENT_RESOURCES, 1450, "Insufficient system resources exist to complete the requested service.\r\n"),
        };

        internal static uint LaunchError(NTSTATUS Refused)
        {
            foreach ((NTSTATUS Status, uint Error, string _) in LaunchErrors)
            {
                if (Status == Refused)
                    return Error;
            }

            return 0;
        }

        internal static string DescribeLaunchError(uint Error)
        {
            foreach ((NTSTATUS _, uint Listed, string Text) in LaunchErrors)
            {
                if (Listed == Error)
                    return Text;
            }

            return string.Empty;
        }

        private static int Argv0Length(string CommandLine)
        {
            if (CommandLine.Length != 0 && CommandLine[0] == '"')
            {
                int Quote = CommandLine.IndexOf('"', 1);
                return Quote < 0 ? CommandLine.Length : Quote + 1;
            }

            int Index = 0;
            while (Index < CommandLine.Length && CommandLine[Index] != ' ' && CommandLine[Index] != '\t')
                Index++;
            return Index;
        }
    }
}
