using System;
using System.Buffers.Binary;
using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    // The service control manager's ntsvcs endpoint. Reads are answered under KernelLock. A call that changes the
    // service database runs off KernelLock under the SYSTEM hive lock (ScmDatabase) and is answered from the pass.
    public static class ScmPortHandler
    {
        public const string PortName = "\\RPC Control\\ntsvcs";

        private static readonly Guid SvcCtl = new Guid("367abb81-9844-35f1-ad32-98f038001003");
        private static readonly Guid[] ServedInterfaces = { SvcCtl };

        // sechost's OpenSCManagerW sends opnum 64, not ROpenSCManagerW (15).
        private const uint ProcCloseServiceHandle = 0;
        private const uint ProcDeleteService = 2;
        private const uint ProcQueryServiceStatus = 6;
        private const uint ProcChangeServiceConfigW = 11;
        private const uint ProcCreateServiceW = 12;
        private const uint ProcOpenServiceW = 16;
        private const uint ProcQueryServiceConfigW = 17;
        private const uint ProcQueryServiceStatusEx = 40;
        private const uint ProcQueryServiceConfigInternal = 55;
        private const uint ProcCreateWowService = 60;
        private const uint ProcOpenSCManagerW = 64;

        private const int MaximumServiceNameLength = 256;
        private const int MaximumPathLength = 32 * 1024;
        private const int MaximumDependSize = 4 * 1024;
        private const int MaximumAccountLength = 2 * 1024;
        private const int MaximumPasswordSize = 514;
        private const int MaximumStatusBuffer = 8 * 1024;

        private const uint ErrorSuccess = 0;
        private const uint ErrorAccessDenied = 5;
        private const uint ErrorInvalidHandle = 6;
        private const uint ErrorNotEnoughMemory = 8;
        private const uint ErrorInvalidParameter = 87;
        private const uint ErrorInsufficientBuffer = 122;
        private const uint ErrorInvalidName = 123;
        private const uint ErrorInvalidLevel = 124;
        private const uint ErrorPrivilegeNotHeld = 1314;
        private const uint ErrorInvalidSecurityDescriptor = 1338;
        private const uint ErrorInvalidServiceAccount = 1057;
        private const uint ErrorCircularDependency = 1059;
        private const uint ErrorServiceDoesNotExist = 1060;
        private const uint ErrorDatabaseDoesNotExist = 1065;
        private const uint ErrorServiceMarkedForDelete = 1072;
        private const uint ErrorServiceExists = 1073;
        private const uint ErrorServiceNeverStarted = 1077;
        private const uint ErrorDuplicateServiceName = 1078;

        // rpcrt4 faults a call that names a context handle its server does not hold.
        private const uint RpcXSsContextMismatch = 6;

        private const string ActiveDatabase = "ServicesActive";
        private const string FailedDatabase = "ServicesFailed";
        private const string LocalSystem = "LocalSystem";

        private const uint ScManagerConnect = 0x0001;
        private const uint ScManagerCreateService = 0x0002;
        private const uint ServiceQueryConfig = 0x0001;
        private const uint ServiceChangeConfig = 0x0002;
        private const uint ServiceQueryStatus = 0x0004;
        private const uint Delete = 0x00010000;
        private const uint AccessSystemSecurity = 0x01000000;
        private const uint MaximumAllowed = 0x02000000;
        private const uint GenericAll = 0x10000000;

        private const uint NoChange = 0xFFFFFFFF;
        private const uint ServiceStopped = 1;
        private const uint ServiceRunning = 4;
        private const uint ServiceAcceptStop = 1;
        private const uint StatusBytes = 28;
        private const uint StatusProcessBytes = 36;

        private const ushort MachineAmd64 = 0x8664;
        private const ushort MachineI386 = 0x014C;

        // services.exe GenericMapping and the service object mapping.
        private static readonly GENERIC_MAPPING ManagerMapping = new GENERIC_MAPPING { GenericRead = 0x20014, GenericWrite = 0x20022, GenericExecute = 0x20009, GenericAll = 0xF003F };
        private static readonly GENERIC_MAPPING ServiceMapping = new GENERIC_MAPPING { GenericRead = 0x2008D, GenericWrite = 0x20002, GenericExecute = 0x20170, GenericAll = 0xF01FF };

        private const string ManagerSecurityKey = @"\Registry\Machine\System\CurrentControlSet\Control\ServiceGroupOrder\Security";
        private const string ServicesKey = @"\Registry\Machine\System\CurrentControlSet\Services\";
        private const string SystemMount = @"\Registry\Machine\SYSTEM";
        private const string SecurityValue = "Security";

        // The descriptors services.exe uses when the registry has none.
        private static readonly byte[] DefaultManagerDescriptor = NtAccessCheck.BuildSelfRelative(NtQueryInformationToken.LocalSystemSid, NtQueryInformationToken.LocalSystemSid,
            NtAccessCheck.BuildAcl(
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.AuthenticatedUsersSid, 0x00001),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.InteractiveSid, 0x20015),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.BuildSid(5, 6), 0x20015),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.LocalSystemSid, 0x20035),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.AdministratorsSid, 0xF003F),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.AllApplicationPackagesSid, 0x00001),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.BuildSid(15, 3, 1024, 528118966, 3876874398, 709513571, 1907873084, 3598227634, 3698730060, 278077788, 3990600205), 0x00001)),
            ReadOnlySpan<byte>.Empty);

        private static readonly byte[] DefaultServiceDescriptor = NtAccessCheck.BuildSelfRelative(NtQueryInformationToken.LocalSystemSid, NtQueryInformationToken.LocalSystemSid,
            NtAccessCheck.BuildAcl(
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.LocalSystemSid, 0x201FD),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.AdministratorsSid, 0xF01FF),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.InteractiveSid, 0x2018D),
                NtAccessCheck.AceEntry.Allow(NtQueryInformationToken.BuildSid(5, 6), 0x2018D)),
            ReadOnlySpan<byte>.Empty);

        private static readonly string[] HostServedServices =
        {
            "AudioSrv",
            "AudioEndpointBuilder",
        };

        private sealed class ManagerContext : LrpcContext
        {
            internal uint Access { get; init; }

            internal override void Rundown(BinaryEmulator Instance)
            {
            }
        }

        private sealed class ServiceContext : LrpcContext
        {
            internal string Name { get; init; }
            internal uint Access { get; init; }
            internal bool HostServed { get; init; }
            internal int Record { get; init; }
            internal ulong Lifetime { get; init; }

            internal override void Rundown(BinaryEmulator Instance)
            {
                if (!HostServed)
                    Queue(new ScmWork { Kind = WorkKind.Release, Record = Record, Lifetime = Lifetime }, Instance);
            }
        }

        private enum WorkKind
        {
            Open,
            Create,
            Delete,
            ChangeConfig,
            Release,
        }

        private sealed class ServiceConfig
        {
            internal string Name;
            internal string DisplayName;
            internal uint ServiceType;
            internal uint StartType;
            internal uint ErrorControl;
            internal string ImagePath;
            internal string Group;
            internal bool TagRequested;
            internal string[] Dependencies;
            internal string Account;
            internal ushort Machine;
        }

        // A call that runs off KernelLock. The task fills the results, and Advance applies them under KernelLock.
        private sealed class ScmWork
        {
            internal WorkKind Kind;
            internal LrpcMessage Request;
            internal ServedClient Client;
            internal DeferredAnswer Answer;
            internal WinToken Caller;
            internal uint Desired;
            internal ServiceConfig Config;
            internal byte[] DependencyBytes;
            internal Hive SystemHive;

            internal uint Error;
            internal int Record = -1;
            internal ulong Lifetime;
            internal uint Tag;
            internal byte[] Descriptor;
            internal readonly List<HiveChange> Changes = new List<HiveChange>();
            internal string MountPoint;
            internal int Done;
        }

        private static readonly List<ScmWork> Pending = new List<ScmWork>();
        private static readonly object TaskSync = new();
        private static readonly List<Task> Tasks = new List<Task>();
        private static bool Closed;
        private static int Finished;

        private static readonly object DatabaseSync = new();
        private static ScmDatabase Database;
        private static bool DatabaseFailed;

        private const int ShutdownWaitMilliseconds = 10000;

        internal static bool HasFinishedWork => Volatile.Read(ref Finished) != 0;

        internal static bool HasPendingWork => Pending.Count != 0;

        // Other interfaces share this port, so anything not served here returns false.
        internal static bool TryHandle(WinPort Port, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance, out byte[] Reply)
        {
            Reply = null;

            if (Port == null || !string.Equals(Port.Name, PortName, StringComparison.OrdinalIgnoreCase) || Served.Client is not ServedClient Client)
                return false;

            if (Message.Type == LrpcMessageType.Bind)
                return LrpcBindings.TryAccept(Client.Bindings, Message, ServedInterfaces, out _, out Reply);

            if (Message.Type != LrpcMessageType.Request || !LrpcBindings.TryResolve(Client.Bindings, Message, out Guid Target, out _) || Target != SvcCtl)
                return false;

            Reply = HandleSvcCtl(Client, Served, Message, Instance);
            return Reply != null || Served.Deferred != null;
        }

        private static byte[] HandleSvcCtl(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            switch (Message.ProcNumber)
            {
                case ProcOpenSCManagerW:
                    return OpenManager(Client, Message, Instance);

                case ProcOpenServiceW:
                    return OpenService(Client, Served, Message, Instance);

                case ProcCreateServiceW:
                    return CreateService(Client, Served, Message, Instance, Wow: false);

                case ProcCreateWowService:
                    return CreateService(Client, Served, Message, Instance, Wow: true);

                case ProcDeleteService:
                    return DeleteService(Client, Served, Message, Instance);

                case ProcChangeServiceConfigW:
                    return ChangeServiceConfig(Client, Served, Message, Instance);

                case ProcQueryServiceStatus:
                case ProcQueryServiceStatusEx:
                    return QueryStatus(Client, Message, Instance);

                case ProcQueryServiceConfigW:
                    return QueryConfig(Client, Message, Instance);

                case ProcQueryServiceConfigInternal:
                    return QueryConfigInternal(Client, Message);

                case ProcCloseServiceHandle:
                    return CloseHandle(Client, Served, Message, Instance);
            }

            return null;
        }

        // The checks and their order follow ROpenSCManagerW.
        private static byte[] OpenManager(ServedClient Client, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadUniqueWideString(out string Database) || !Reader.TryReadUInt32(out uint Desired))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (Database != null)
            {
                bool Active = string.Equals(Database, ActiveDatabase, StringComparison.OrdinalIgnoreCase);
                if (!Active && !string.Equals(Database, FailedDatabase, StringComparison.OrdinalIgnoreCase))
                    return BuildHandleReply(Message, default, ErrorInvalidName);
                if (!Active)
                    return BuildHandleReply(Message, default, ErrorDatabaseDoesNotExist);
            }

            byte[] Descriptor = Instance.WinHelper.TryReadRegistryValue(ManagerSecurityKey, SecurityValue, out ValueNode Value) && Value.Data != null
                ? Value.Data
                : DefaultManagerDescriptor;

            uint Error = CheckAccess(NtQueryInformationToken.EffectiveToken(Instance), Descriptor, Desired | ScManagerConnect, ManagerMapping, out uint Granted);
            if (Error != ErrorSuccess)
                return BuildHandleReply(Message, default, Error);

            return ReplyWithNewContext(Client, Message, new ManagerContext { Access = Granted });
        }

        // The checks and their order follow ScOpenService.
        private static byte[] OpenService(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !Reader.TryReadConformantWideString(out string Name) || !Reader.TryReadUInt32(out uint Desired))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Manager))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Manager is not ManagerContext)
                return BuildHandleReply(Message, default, ErrorInvalidHandle);

            if (!IsValidServiceName(Name))
                return BuildHandleReply(Message, default, ErrorInvalidName);

            string Known = null;
            foreach (string Entry in HostServedServices)
            {
                if (string.Equals(Entry, Name, StringComparison.OrdinalIgnoreCase))
                    Known = Entry;
            }

            WinToken Caller = NtQueryInformationToken.EffectiveToken(Instance);
            if (Known != null)
            {
                uint Error = CheckAccess(Caller, ReadServiceDescriptor(Instance, Known), Desired, ServiceMapping, out uint Granted);
                if (Error != ErrorSuccess)
                    return BuildHandleReply(Message, default, Error);

                return ReplyWithNewContext(Client, Message, new ServiceContext { Name = Known, Access = Granted, HostServed = true });
            }

            return Defer(Served, Message, Instance, new ScmWork { Kind = WorkKind.Open, Client = Client, Caller = Caller, Desired = Desired, Config = new ServiceConfig { Name = Name } });
        }

        // The checks and their order follow ScCreateServiceRpc and ScCreateService.
        private static byte[] CreateService(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance, bool Wow)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            ServiceConfig Config = new ServiceConfig();
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !TryReadString(ref Reader, MaximumServiceNameLength + 1, out Config.Name)
                || !TryReadUniqueString(ref Reader, MaximumServiceNameLength + 1, out Config.DisplayName) || !Reader.TryReadUInt32(out uint Desired)
                || !Reader.TryReadUInt32(out Config.ServiceType) || !Reader.TryReadUInt32(out Config.StartType) || !Reader.TryReadUInt32(out Config.ErrorControl)
                || !TryReadString(ref Reader, MaximumPathLength, out Config.ImagePath) || !TryReadUniqueString(ref Reader, MaximumServiceNameLength + 1, out Config.Group)
                || !Reader.TryReadUniqueUInt32(out Config.TagRequested, out _) || !TryReadUniqueBytes(ref Reader, MaximumDependSize, out byte[] Dependencies)
                || !Reader.TryReadUInt32(out uint DependSize) || !TryReadUniqueString(ref Reader, MaximumAccountLength, out Config.Account)
                || !TryReadUniqueBytes(ref Reader, MaximumPasswordSize, out _) || !Reader.TryReadUInt32(out _))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (Wow)
            {
                if (!Reader.TryReadUInt16(out Config.Machine))
                    return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                if (Config.Machine == MachineAmd64)
                    Config.Machine = 0;
            }

            if (Dependencies != null && Dependencies.Length != DependSize)
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Manager))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Manager is not ManagerContext Opened)
                return BuildCreateReply(Message, Config.TagRequested, 0, default, ErrorInvalidHandle);

            if ((Opened.Access & ScManagerCreateService) == 0)
                return BuildCreateReply(Message, Config.TagRequested, 0, default, ErrorAccessDenied);

            if (!IsValidServiceName(Config.Name))
                return BuildCreateReply(Message, Config.TagRequested, 0, default, ErrorInvalidName);

            if (Config.Machine != 0 && (Config.ServiceType & 0x30) != 0 && Config.Machine != MachineI386)
                return BuildCreateReply(Message, Config.TagRequested, 0, default, ErrorInvalidParameter);

            if ((Desired & AccessSystemSecurity) != 0)
                return BuildCreateReply(Message, Config.TagRequested, 0, default, ErrorPrivilegeNotHeld);

            uint Error = CheckConfigParameters(false, Config.Name, Config.ServiceType, Config.ServiceType, Config.StartType, Config.ErrorControl, Config.ImagePath,
                Config.Group, Dependencies, Config.Account, out Config.Dependencies);
            if (Error == ErrorSuccess && Config.TagRequested && string.IsNullOrEmpty(Config.Group))
                Error = ErrorInvalidParameter;
            if (Error == ErrorSuccess && (Config.ServiceType & 0x30) != 0)
                Error = CanonicalAccount(Config, (Config.ServiceType & 0x100) != 0);
            if (Error != ErrorSuccess)
                return BuildCreateReply(Message, Config.TagRequested, 0, default, Error);

            if ((Desired & MaximumAllowed) != 0)
                Desired = (Desired & ~MaximumAllowed & ~AccessSystemSecurity) | GenericAll;

            return Defer(Served, Message, Instance, new ScmWork
            {
                Kind = WorkKind.Create,
                Client = Client,
                Desired = NtAccessCheck.ApplyGenericMapping(Desired, ServiceMapping.GenericRead, ServiceMapping.GenericWrite, ServiceMapping.GenericExecute, ServiceMapping.GenericAll),
                Config = Config,
            });
        }

        // The checks and their order follow RDeleteService.
        private static byte[] DeleteService(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Opened is not ServiceContext Service)
                return BuildStatusReply(Message, ErrorInvalidHandle);

            if ((Service.Access & Delete) == 0 || Service.HostServed)
                return BuildStatusReply(Message, ErrorAccessDenied);

            return Defer(Served, Message, Instance, new ScmWork { Kind = WorkKind.Delete, Client = Client, Record = Service.Record, Lifetime = Service.Lifetime });
        }

        private static byte[] ChangeServiceConfig(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            ServiceConfig Config = new ServiceConfig();
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !Reader.TryReadUInt32(out Config.ServiceType) || !Reader.TryReadUInt32(out Config.StartType)
                || !Reader.TryReadUInt32(out Config.ErrorControl) || !TryReadUniqueString(ref Reader, MaximumPathLength, out Config.ImagePath)
                || !TryReadUniqueString(ref Reader, MaximumServiceNameLength + 1, out Config.Group) || !Reader.TryReadUniqueUInt32(out Config.TagRequested, out _)
                || !TryReadUniqueBytes(ref Reader, MaximumDependSize, out byte[] Dependencies) || !Reader.TryReadUInt32(out uint DependSize)
                || !TryReadUniqueString(ref Reader, MaximumAccountLength, out Config.Account) || !TryReadUniqueBytes(ref Reader, MaximumPasswordSize, out _)
                || !Reader.TryReadUInt32(out _) || !TryReadUniqueString(ref Reader, MaximumServiceNameLength + 1, out Config.DisplayName))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (Dependencies != null && Dependencies.Length != DependSize)
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Opened is not ServiceContext Service)
                return BuildTagReply(Message, Config.TagRequested, 0, ErrorInvalidHandle);

            if ((Service.Access & ServiceChangeConfig) == 0 || Service.HostServed)
                return BuildTagReply(Message, Config.TagRequested, 0, ErrorAccessDenied);

            Config.Name = Service.Name;
            if (Dependencies != null)
                Config.Dependencies = SplitMultiString(Dependencies);

            return Defer(Served, Message, Instance, new ScmWork
            {
                Kind = WorkKind.ChangeConfig,
                Client = Client,
                Record = Service.Record,
                Lifetime = Service.Lifetime,
                Config = Config,
                DependencyBytes = Dependencies,
            });
        }

        // RQueryServiceStatus and RQueryServiceStatusEx. A service Brovan does not run reports what services.exe
        // reports for one that never started. A host-served service runs.
        private static byte[] QueryStatus(ServedClient Client, in LrpcMessage Message, BinaryEmulator Instance)
        {
            bool Extended = Message.ProcNumber == ProcQueryServiceStatusEx;
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            uint Level = 0;
            uint BufferSize = 0;
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie)
                || (Extended && (!Reader.TryReadUInt32(out Level) || !Reader.TryReadUInt32(out BufferSize) || BufferSize > MaximumStatusBuffer)))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            uint Error = Opened is not ServiceContext Service ? ErrorInvalidHandle
                : (Service.Access & ServiceQueryStatus) == 0 ? ErrorAccessDenied
                : Extended && Level != 0 ? ErrorInvalidLevel
                : Extended && BufferSize < StatusProcessBytes ? ErrorInsufficientBuffer
                : ErrorSuccess;

            Span<byte> Status = stackalloc byte[(int)StatusProcessBytes];
            Status.Clear();
            if (Error == ErrorSuccess)
            {
                ServiceContext Found = (ServiceContext)Opened;
                BinaryPrimitives.WriteUInt32LittleEndian(Status, ReadServiceType(Instance, Found.Name));
                BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(4), Found.HostServed ? ServiceRunning : ServiceStopped);
                BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(8), Found.HostServed ? ServiceAcceptStop : 0);
                BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(12), Found.HostServed ? 0 : ErrorServiceNeverStarted);
            }

            Ndr20Writer Writer = new Ndr20Writer(64 + (int)BufferSize);
            if (!Extended)
            {
                Writer.WriteBytes(Status.Slice(0, (int)StatusBytes));
                Writer.WriteUInt32(Error);
                return LrpcPacket.BuildResponse(Message, Writer.Written);
            }

            Writer.WriteUInt32(BufferSize);
            Span<byte> Buffer = Writer.Take((int)BufferSize);
            if (Error == ErrorSuccess)
                Status.CopyTo(Buffer);
            Writer.AlignTo(4);
            Writer.WriteUInt32(Error == ErrorSuccess || Error == ErrorInsufficientBuffer ? StatusProcessBytes : 0);
            Writer.WriteUInt32(Error);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        // RQueryServiceConfigW. The strings follow the structure, and the size rule is services.exe's own.
        private static byte[] QueryConfig(ServedClient Client, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !Reader.TryReadUInt32(out uint BufferSize))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            uint Error = Opened is not ServiceContext Service ? ErrorInvalidHandle : (Service.Access & ServiceQueryConfig) == 0 ? ErrorAccessDenied : ErrorSuccess;
            uint Needed = 0;
            string[] Strings = null;
            uint[] Numbers = new uint[4];
            if (Error == ErrorSuccess)
            {
                string Key = ServicesKey + ((ServiceContext)Opened).Name;
                Numbers[0] = ReadDword(Instance, Key, "Type");
                Numbers[1] = ReadDword(Instance, Key, "Start");
                Numbers[2] = ReadDword(Instance, Key, "ErrorControl");
                Numbers[3] = ReadDword(Instance, Key, "Tag");

                string Path = ReadString(Instance, Key, "ImagePath", out int PathType);
                if (Path != null && PathType == WinSysHelper.RegExpandSz)
                    Path = RpcssLaunch.ExpandSystemVariables(Path);

                List<string> Depends = new List<string>(ReadMultiString(Instance, Key, "DependOnService"));
                foreach (string Group in ReadMultiString(Instance, Key, "DependOnGroup"))
                    Depends.Add("+" + Group);

                string Display = ReadString(Instance, Key, "DisplayName", out _) ?? ((ServiceContext)Opened).Name;
                string GroupName = ReadString(Instance, Key, "Group", out _) ?? string.Empty;
                string StartName = ReadString(Instance, Key, "ObjectName", out _) ?? string.Empty;

                int DependBytes = 4;
                if (Depends.Count != 0)
                {
                    DependBytes = 2;
                    foreach (string Entry in Depends)
                        DependBytes += 2 * Entry.Length + 2;
                }

                long Size = 2L * (Path?.Length ?? 0) + 89 + 2L * Display.Length + 2L * GroupName.Length + DependBytes + 16 + 2L * StartName.Length;
                Needed = (uint)((Size + 3) & ~1L);
                if (Needed > BufferSize)
                    Error = ErrorInsufficientBuffer;
                else
                    Strings = new[] { Path ?? string.Empty, GroupName, Depends.Count == 0 ? "/" : string.Join('/', Depends) + "/", StartName, Display };
            }

            Ndr20Writer Writer = new Ndr20Writer(256);
            Writer.WriteUInt32(Strings != null ? Numbers[0] : 0);
            Writer.WriteUInt32(Strings != null ? Numbers[1] : 0);
            Writer.WriteUInt32(Strings != null ? Numbers[2] : 0);
            WriteReferent(ref Writer, Strings != null);
            WriteReferent(ref Writer, Strings != null);
            Writer.WriteUInt32(Strings != null ? Numbers[3] : 0);
            WriteReferent(ref Writer, Strings != null);
            WriteReferent(ref Writer, Strings != null);
            WriteReferent(ref Writer, Strings != null);
            if (Strings != null)
            {
                foreach (string Text in Strings)
                    Writer.WriteConformantWideString(Text);
            }

            Writer.WriteUInt32(Error == ErrorSuccess || Error == ErrorInsufficientBuffer ? Needed : 0);
            Writer.WriteUInt32(Error);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        private static void WriteReferent(ref Ndr20Writer Writer, bool Present)
        {
            if (Present)
                Writer.WriteUniqueReferent();
            else
                Writer.WriteUInt32(0);
        }

        private static uint ReadDword(BinaryEmulator Instance, string Key, string Name)
            => Instance.WinHelper.TryReadRegistryValue(Key, Name, out ValueNode Value) && Value.Data is { Length: >= 4 } ? BinaryPrimitives.ReadUInt32LittleEndian(Value.Data) : 0;

        private static string ReadString(BinaryEmulator Instance, string Key, string Name, out int Type)
        {
            Type = 0;
            if (!Instance.WinHelper.TryReadRegistryValue(Key, Name, out ValueNode Value) || (Value.Type != WinSysHelper.RegSz && Value.Type != WinSysHelper.RegExpandSz))
                return null;

            Type = Value.Type;
            return WinSysHelper.DecodeRegistryString(Value.Data);
        }

        private static string[] ReadMultiString(BinaryEmulator Instance, string Key, string Name)
            => Instance.WinHelper.TryReadRegistryValue(Key, Name, out ValueNode Value) && Value.Type == WinSysHelper.RegMultiSz && Value.Data != null
                ? SplitMultiString(Value.Data)
                : Array.Empty<string>();

        private static byte[] QueryConfigInternal(ServedClient Client, in LrpcMessage Message)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !Reader.TryReadUInt32(out uint InfoLevel))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Service))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Service is not ServiceContext)
                return null;

            // A switch_is union on the info level, then a unique pointer to the arm. Every arm opens with the WNF state name.
            Ndr20Writer Writer = new Ndr20Writer(20);
            Writer.WriteUInt32(InfoLevel);
            Writer.WriteUniqueReferent();
            Writer.WriteUInt64(WnfStateNames.ServiceStateName);
            Writer.WriteUInt32(ErrorSuccess);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        private static byte[] CloseHandle(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryRemove(Cookie, out LrpcContext Closed))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Closed is not ServiceContext { HostServed: false } Service)
                return BuildHandleReply(Message, default, ErrorSuccess);

            // A service waiting for deletion goes with its last handle, so the close answers after the release.
            byte[] Fault = Defer(Served, Message, Instance, new ScmWork { Kind = WorkKind.Release, Client = Client, Record = Service.Record, Lifetime = Service.Lifetime });
            if (Fault != null)
                Service.Rundown(Instance);
            return Fault;
        }

        private static byte[] Defer(PortReply Served, in LrpcMessage Message, BinaryEmulator Instance, ScmWork Work)
        {
            Work.Request = Message;
            Work.SystemHive = FindSystemHive(Instance);
            Work.Answer = Served.TakeDeferredAnswer();
            if (Work.Answer == null)
            {
                Utils.LogError($"[-] SCM: svcctl call {Message.ProcNumber} cannot wait for its answer here.");
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
            }

            if (!Queue(Work, Instance))
            {
                AlpcMessaging.AbandonDeferredAnswer(Instance, Work.Answer, WakeSender: false);
                Served.Deferred = null;
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
            }

            return null;
        }

        private static bool Queue(ScmWork Work, BinaryEmulator Instance)
        {
            Work.SystemHive ??= FindSystemHive(Instance);
            WakeSignal Wake = Instance.WakeSignal;
            lock (TaskSync)
            {
                if (Closed)
                    return false;

                // A release gives back a reference, so it is always taken.
                if (Work.Kind != WorkKind.Release && Pending.Count >= MemoryBudget.ScmPendingWork)
                    return false;

                Pending.Add(Work);
                Tasks.RemoveAll(Each => Each.IsCompleted);
                Tasks.Add(Task.Run(() =>
                {
                    try
                    {
                        Run(Work);
                    }
                    catch (Exception Error)
                    {
                        Utils.LogError($"[-] SCM: a service database call failed: {Error.Message}");
                        Work.Error = ErrorNotEnoughMemory;
                    }
                    finally
                    {
                        Volatile.Write(ref Work.Done, 1);
                        Interlocked.Increment(ref Finished);
                        Wake.Bump();
                    }
                }));
            }

            return true;
        }

        private static Hive FindSystemHive(BinaryEmulator Instance)
        {
            foreach (Hive Mounted in Instance.WinHelper.RegManager.MachineHives)
            {
                if (string.Equals(Mounted.NtMountPoint, SystemMount, StringComparison.OrdinalIgnoreCase))
                    return Mounted;
            }

            return null;
        }

        private static ScmDatabase OpenDatabase(Hive SystemHive)
        {
            lock (DatabaseSync)
            {
                if (Database == null && !DatabaseFailed && SystemHive != null)
                {
                    Database = ScmDatabase.Open(SystemHive, out bool LockTimedOut);
                    DatabaseFailed = Database == null && !LockTimedOut;
                }

                return Database;
            }
        }

        // Off KernelLock, under the SYSTEM hive lock only.
        private static void Run(ScmWork Work)
        {
            ScmDatabase Services = OpenDatabase(Work.SystemHive);
            if (Services == null)
            {
                Work.Error = ErrorNotEnoughMemory;
                return;
            }

            Work.MountPoint = Services.MountPoint;
            if (!Services.Enter(Work.Changes))
            {
                Utils.LogError("[-] SCM: the SYSTEM hive lock is not available.");
                Work.Error = ErrorNotEnoughMemory;
                return;
            }

            try
            {
                Work.Error = Work.Kind switch
                {
                    WorkKind.Open => RunOpen(Services, Work),
                    WorkKind.Create => RunCreate(Services, Work),
                    WorkKind.Delete => RunDelete(Services, Work),
                    WorkKind.ChangeConfig => RunChangeConfig(Services, Work),
                    _ => RunRelease(Services, Work),
                };
            }
            finally
            {
                Services.Exit();
            }
        }

        // A key that waits for deletion and has no open handle left is gone, as it is after the last close natively.
        private static bool FinalizeIfUnused(ScmDatabase Services, string Name, int Record, List<HiveChange> Changes)
        {
            if (Record >= 0 && Services.HasLiveReference(Record))
                return false;

            if (Record < 0)
                Record = Services.ClaimRecord(Name, out _);
            if (Record < 0)
                return false;

            Services.BeginOperation(ScmDatabase.Operation.Finalize, Record, Services.LifetimeOf(Record));
            bool Removed = Services.RemoveKey(Name, Changes);
            if (Removed)
                Services.FreeRecord(Record);
            else
                Services.SetFlags(Record, Services.FlagsOf(Record) | ScmDatabase.FlagDeletePending);
            Services.EndOperation();
            return Removed;
        }

        private static bool IsDeleteMarked(ScmDatabase Services, string Name)
            => Services.TryGetValue(Name, "DeleteFlag", out ValueNode Flag) && Flag.Data is { Length: >= 4 } && BinaryPrimitives.ReadUInt32LittleEndian(Flag.Data) != 0;

        private static uint RunOpen(ScmDatabase Services, ScmWork Work)
        {
            string Name = Work.Config.Name;
            int Record = Services.FindRecord(Name);
            if (!Services.KeyExists(Name))
            {
                if (Record >= 0 && !Services.HasLiveReference(Record))
                    Services.FreeRecord(Record);
                return ErrorServiceDoesNotExist;
            }

            if (IsDeleteMarked(Services, Name))
            {
                if (FinalizeIfUnused(Services, Name, Record, Work.Changes))
                    return ErrorServiceDoesNotExist;
            }
            else if (Record >= 0 && (Services.FlagsOf(Record) & ScmDatabase.FlagDeletePending) != 0)
            {
                // The hive holds the delete state. A record marked for a key that has no DeleteFlag is out of date.
                Services.SetFlags(Record, Services.FlagsOf(Record) & ~ScmDatabase.FlagDeletePending);
            }

            if (Record < 0)
                Record = Services.ClaimRecord(Name, out _);
            if (Record < 0 || !Services.AddReference(Record))
                return ErrorNotEnoughMemory;

            Work.Record = Record;
            Work.Lifetime = Services.LifetimeOf(Record);
            Work.Descriptor = Services.View.TryGetValue(ScmDatabase.KeyPath(Name) + "\\Security", SecurityValue, out ValueNode Security) && Security.Data != null
                ? Security.Data
                : DefaultServiceDescriptor;
            Work.Config.Name = Services.NameOf(Record);
            return ErrorSuccess;
        }

        private static uint RunCreate(ScmDatabase Services, ScmWork Work)
        {
            ServiceConfig Config = Work.Config;
            int Record = Services.FindRecord(Config.Name);
            if (Services.KeyExists(Config.Name))
            {
                bool Marked = IsDeleteMarked(Services, Config.Name);
                if (!Marked || !FinalizeIfUnused(Services, Config.Name, Record, Work.Changes))
                    return Marked ? ErrorServiceMarkedForDelete : ErrorServiceExists;
            }
            else if (Record >= 0 && !Services.HasLiveReference(Record))
            {
                Services.FreeRecord(Record);
            }

            if (!string.IsNullOrEmpty(Config.DisplayName) && !string.Equals(Config.DisplayName, Config.Name, StringComparison.OrdinalIgnoreCase))
            {
                if (Config.DisplayName.Length > MaximumServiceNameLength)
                    return ErrorInvalidName;
                if (Services.KeyExists(Config.DisplayName))
                    return ErrorDuplicateServiceName;
            }

            Record = Services.ClaimRecord(Config.Name, out ulong Lifetime);
            if (Record < 0)
                return ErrorNotEnoughMemory;

            if (Config.TagRequested)
                Work.Tag = NextTag(Services, Config.Group);

            Services.BeginOperation(ScmDatabase.Operation.Create, Record, Lifetime);
            string Key = ScmDatabase.KeyPath(Config.Name);
            bool Written = Services.Update(Writer =>
            {
                if (!Writer.TryCreateKey(Key)
                    || !Writer.TrySetValue(Key, "Type", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Config.ServiceType))
                    || !Writer.TrySetValue(Key, "Start", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Config.StartType))
                    || !Writer.TrySetValue(Key, "ErrorControl", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Config.ErrorControl)))
                    return false;

                if (Config.TagRequested && !Writer.TrySetValue(Key, "Tag", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Work.Tag)))
                    return false;

                return Writer.TrySetValue(Key, "ImagePath", WinSysHelper.RegExpandSz, ScmDatabase.StringBytes(Config.ImagePath))
                    && (string.IsNullOrEmpty(Config.DisplayName) || Writer.TrySetValue(Key, "DisplayName", WinSysHelper.RegSz, ScmDatabase.StringBytes(Config.DisplayName)))
                    && (string.IsNullOrEmpty(Config.Group) || Writer.TrySetValue(Key, "Group", WinSysHelper.RegSz, ScmDatabase.StringBytes(Config.Group)))
                    && WriteDependencies(Writer, Key, Config.Dependencies)
                    && (Config.Machine == 0 || Writer.TrySetValue(Key, "WOW64", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Config.Machine)))
                    && (Config.Account == null || Writer.TrySetValue(Key, "ObjectName", WinSysHelper.RegSz, ScmDatabase.StringBytes(Config.Account)));
            }, Work.Changes);

            if (!Written || !Services.AddReference(Record))
            {
                Services.RemoveKey(Config.Name, Work.Changes);
                Services.FreeRecord(Record);
                Services.EndOperation();
                return ErrorNotEnoughMemory;
            }

            Services.EndOperation();
            Work.Record = Record;
            Work.Lifetime = Lifetime;
            return ErrorSuccess;
        }

        private static uint RunDelete(ScmDatabase Services, ScmWork Work)
        {
            if (Services.LifetimeOf(Work.Record) != Work.Lifetime)
                return ErrorInvalidHandle;

            uint Flags = Services.FlagsOf(Work.Record);
            if ((Flags & ScmDatabase.FlagDeletePending) != 0)
                return ErrorServiceMarkedForDelete;

            string Name = Services.NameOf(Work.Record);
            Services.BeginOperation(ScmDatabase.Operation.Delete, Work.Record, Work.Lifetime);
            bool Marked = Services.WriteDeleteMarks(Name, Work.Changes);
            if (Marked)
                Services.SetFlags(Work.Record, Flags | ScmDatabase.FlagDeletePending);
            Services.EndOperation();
            return Marked ? ErrorSuccess : ErrorNotEnoughMemory;
        }

        private static uint RunChangeConfig(ScmDatabase Services, ScmWork Work)
        {
            if (Services.LifetimeOf(Work.Record) != Work.Lifetime)
                return ErrorInvalidHandle;

            if ((Services.FlagsOf(Work.Record) & ScmDatabase.FlagDeletePending) != 0)
                return ErrorServiceMarkedForDelete;

            ServiceConfig Config = Work.Config;
            string Name = Services.NameOf(Work.Record);
            uint Current = Services.TryGetValue(Name, "Type", out ValueNode Type) && Type.Data is { Length: >= 4 } ? BinaryPrimitives.ReadUInt32LittleEndian(Type.Data) : 0;
            uint Error = CheckConfigParameters(true, Name, Current, Config.ServiceType, Config.StartType, Config.ErrorControl, Config.ImagePath, Config.Group,
                Work.DependencyBytes, Config.Account, out _);
            if (Error != ErrorSuccess)
                return Error;

            if (Config.Account != null && CanonicalAccount(Config, ((Config.ServiceType == NoChange ? Current : Config.ServiceType) & 0x100) != 0) is uint AccountError
                && AccountError != ErrorSuccess)
                return AccountError;

            if (!string.IsNullOrEmpty(Config.DisplayName) && !string.Equals(Config.DisplayName, Name, StringComparison.OrdinalIgnoreCase))
            {
                if (Config.DisplayName.Length > MaximumServiceNameLength)
                    return ErrorInvalidName;
                if (Services.KeyExists(Config.DisplayName))
                    return ErrorDuplicateServiceName;
            }

            if (Config.TagRequested)
                Work.Tag = NextTag(Services, Config.Group);

            string Key = ScmDatabase.KeyPath(Name);
            bool Written = Services.Update(Writer =>
                (Config.ServiceType == NoChange || Writer.TrySetValue(Key, "Type", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Config.ServiceType)))
                && (Config.StartType == NoChange || Writer.TrySetValue(Key, "Start", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Config.StartType)))
                && (Config.ErrorControl == NoChange || Writer.TrySetValue(Key, "ErrorControl", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Config.ErrorControl)))
                && (Config.ImagePath == null || Writer.TrySetValue(Key, "ImagePath", WinSysHelper.RegExpandSz, ScmDatabase.StringBytes(Config.ImagePath)))
                && (Config.Group == null || Writer.TrySetValue(Key, "Group", WinSysHelper.RegSz, ScmDatabase.StringBytes(Config.Group)))
                && (!Config.TagRequested || Writer.TrySetValue(Key, "Tag", WinSysHelper.RegDword, ScmDatabase.DwordBytes(Work.Tag)))
                && (Config.Dependencies == null || ReplaceDependencies(Writer, Key, Config.Dependencies))
                && (Config.Account == null || Writer.TrySetValue(Key, "ObjectName", WinSysHelper.RegSz, ScmDatabase.StringBytes(Config.Account)))
                && (Config.DisplayName == null || Writer.TrySetValue(Key, "DisplayName", WinSysHelper.RegSz, ScmDatabase.StringBytes(Config.DisplayName))),
                Work.Changes);

            return Written ? ErrorSuccess : ErrorNotEnoughMemory;
        }

        private static uint RunRelease(ScmDatabase Services, ScmWork Work)
        {
            if (Work.Record < 0 || Services.LifetimeOf(Work.Record) != Work.Lifetime)
                return ErrorSuccess;

            Services.ReleaseReference(Work.Record, Work.Lifetime);
            if (Services.HasLiveReference(Work.Record))
                return ErrorSuccess;

            if ((Services.FlagsOf(Work.Record) & ScmDatabase.FlagDeletePending) != 0)
                FinalizeIfUnused(Services, Services.NameOf(Work.Record), Work.Record, Work.Changes);
            else
                Services.FreeRecord(Work.Record);

            return ErrorSuccess;
        }

        // Under KernelLock, from the pass, after a task bumped WakeSignal.
        internal static void Advance(BinaryEmulator Instance)
        {
            for (int Index = 0; Index < Pending.Count; Index++)
            {
                ScmWork Work = Pending[Index];
                if (Volatile.Read(ref Work.Done) == 0)
                    continue;

                Pending.RemoveAt(Index--);
                Interlocked.Decrement(ref Finished);
                if (Work.Changes.Count != 0 && Work.MountPoint != null)
                    Instance.WinHelper.NoteHiveChanges(Work.MountPoint, Work.Changes);

                Complete(Work, Instance);
            }
        }

        private static void Complete(ScmWork Work, BinaryEmulator Instance)
        {
            if (Work.Answer == null)
                return;

            LrpcMessage Message = Work.Request;
            switch (Work.Kind)
            {
                case WorkKind.Open:
                case WorkKind.Create:
                {
                    uint Error = Work.Error;
                    uint Granted = Work.Desired;
                    if (Error == ErrorSuccess && Work.Kind == WorkKind.Open)
                        Error = CheckAccess(Work.Caller, Work.Descriptor, Work.Desired, ServiceMapping, out Granted);

                    Span<byte> Cookie = stackalloc byte[Ndr20Writer.ContextHandleSize];
                    Cookie.Clear();
                    ServiceContext Context = null;
                    if (Error == ErrorSuccess)
                    {
                        Context = new ServiceContext { Name = Work.Config.Name, Access = Granted, Record = Work.Record, Lifetime = Work.Lifetime };
                        if (Work.Client.Handles <= 0 || !Work.Client.Contexts.TryAdd(Context, MemoryBudget.ScmClientContexts, Cookie))
                        {
                            Context = null;
                            Error = ErrorNotEnoughMemory;
                        }
                    }

                    byte[] Reply = Work.Kind == WorkKind.Create
                        ? BuildCreateReply(Message, Work.Config.TagRequested, Work.Tag, Cookie, Error)
                        : BuildHandleReply(Message, Cookie, Error);

                    bool Delivered = Work.Answer.Send(Instance, Reply);
                    if (Context != null && !Delivered)
                        Work.Client.Contexts.TryRemove(Cookie, out _);

                    if (Work.Record >= 0 && (Context == null || !Delivered))
                        Queue(new ScmWork { Kind = WorkKind.Release, Record = Work.Record, Lifetime = Work.Lifetime }, Instance);
                    break;
                }

                case WorkKind.Delete:
                    Work.Answer.Send(Instance, BuildStatusReply(Message, Work.Error));
                    break;

                case WorkKind.ChangeConfig:
                    Work.Answer.Send(Instance, BuildTagReply(Message, Work.Config.TagRequested, Work.Tag, Work.Error));
                    break;

                default:
                    Work.Answer.Send(Instance, BuildHandleReply(Message, default, ErrorSuccess));
                    break;
            }
        }

        // Before KernelLock is taken for teardown. Work still running ends, then this process's handles are given
        // up, so a service it deleted goes with them.
        internal static void Shutdown()
        {
            Task[] Running;
            lock (TaskSync)
            {
                Closed = true;
                Running = Tasks.ToArray();
                Tasks.Clear();
            }

            // A call still running keeps the table mapped. The references of this process then go when it is gone.
            if (Running.Length != 0 && !Task.WaitAll(Running, ShutdownWaitMilliseconds))
            {
                Utils.LogError("[-] SCM: a service database call did not end at shutdown.");
                return;
            }

            ScmDatabase Services;
            lock (DatabaseSync)
            {
                Services = Database;
                Database = null;
                DatabaseFailed = true;
            }

            if (Services == null)
                return;

            List<HiveChange> Changes = new List<HiveChange>();
            if (Services.Enter(Changes))
            {
                try
                {
                    HashSet<int> Records = new HashSet<int>();
                    Services.ReleaseOwnReferences(Records);
                    foreach (int Record in Records)
                    {
                        if (Services.LifetimeOf(Record) == 0 || Services.HasLiveReference(Record))
                            continue;

                        if ((Services.FlagsOf(Record) & ScmDatabase.FlagDeletePending) != 0)
                            FinalizeIfUnused(Services, Services.NameOf(Record), Record, Changes);
                        else
                            Services.FreeRecord(Record);
                    }
                }
                finally
                {
                    Services.Exit();
                }
            }

            Services.Dispose();
        }

        // ScIsValidServiceName.
        private static bool IsValidServiceName(string Name)
            => !string.IsNullOrEmpty(Name) && Name.Length <= MaximumServiceNameLength && Name.AsSpan().IndexOfAny('\\', '/') < 0;

        // ScCheckServiceConfigParms. Change is false for a create, where every value is given.
        private static uint CheckConfigParameters(bool Change, string Name, uint CurrentType, uint Type, uint Start, uint ErrorControl, string ImagePath, string Group,
            byte[] Dependencies, string Account, out string[] Parsed)
        {
            Parsed = null;
            if (!Change && (Type == NoChange || Start == NoChange || ErrorControl == NoChange || string.IsNullOrEmpty(ImagePath)))
                return ErrorInvalidParameter;

            uint Effective = CurrentType;
            if (Type != NoChange)
            {
                Effective = Type;
                uint Kind = Type & ~0x100u;
                bool Win32 = Kind is 0xE0 or 0x10 or 0x20 or 0x50 or 0x60 or 0xD0 or 0x210;
                if (!Win32 && Type - 1 > 1)
                    return ErrorInvalidParameter;

                if ((!Win32 || (Type & 0xB) != 0) && (CurrentType & 0x30) != 0)
                    return ErrorInvalidParameter;

                if (((Type & 0x30) != 0 && (CurrentType & 0xB) != 0) || ((CurrentType & 0x400) != 0) != ((Type & 0x400) != 0))
                    return ErrorInvalidParameter;
            }

            if (CurrentType == NoChange)
                return ErrorInvalidParameter;

            if (Start != NoChange)
            {
                if (Start < 2 ? Effective - 1 > 1 : Start - 2 > 2 || ((Effective & 0x400) != 0 && Start - 3 > 1))
                    return ErrorInvalidParameter;
            }

            if (ErrorControl != NoChange && (ErrorControl > 3 || ((Effective & 0x400) != 0 && ErrorControl != 0)))
                return ErrorInvalidParameter;

            if (ImagePath != null && ImagePath.Length == 0)
                return ErrorInvalidParameter;

            bool Package = (Effective & 0x400) != 0;
            if (Package && !string.IsNullOrEmpty(Group))
                return ErrorInvalidParameter;

            if (Dependencies == null || Dependencies.Length < 2 || (Dependencies[0] == 0 && Dependencies[1] == 0))
                return Package && Account != null ? ErrorInvalidParameter : ErrorSuccess;

            if ((CurrentType & 0x400) != 0)
                return ErrorInvalidParameter;

            // ScValidateMultiSZ: an even size of at least 4 that ends in two NULs.
            int Size = Dependencies.Length;
            if ((Size & 1) != 0 || Size < 4 || BinaryPrimitives.ReadUInt16LittleEndian(Dependencies.AsSpan(Size - 2)) != 0
                || BinaryPrimitives.ReadUInt16LittleEndian(Dependencies.AsSpan(Size - 4)) != 0)
                return ErrorInvalidParameter;

            Parsed = SplitMultiString(Dependencies);
            foreach (string Entry in Parsed)
            {
                if (Entry.StartsWith('+'))
                {
                    if (!string.IsNullOrEmpty(Group) && string.Equals(Entry.Substring(1), Group, StringComparison.OrdinalIgnoreCase))
                        return ErrorCircularDependency;
                }
                else if (string.Equals(Entry, Name, StringComparison.OrdinalIgnoreCase))
                {
                    return ErrorCircularDependency;
                }
            }

            return ErrorSuccess;
        }

        // The accounts this SCM runs a service as. A user account needs a logon Brovan does not have.
        private static uint CanonicalAccount(ServiceConfig Config, bool Interactive)
        {
            string Account = Config.Account;
            if (Account == null || string.Equals(Account, LocalSystem, StringComparison.OrdinalIgnoreCase) || string.Equals(Account, ".\\" + LocalSystem, StringComparison.OrdinalIgnoreCase))
            {
                Config.Account = LocalSystem;
                return ErrorSuccess;
            }

            if (Interactive)
                return ErrorInvalidParameter;

            if (string.Equals(Account, "NT AUTHORITY\\LocalService", StringComparison.OrdinalIgnoreCase) || string.Equals(Account, "NT AUTHORITY\\NetworkService", StringComparison.OrdinalIgnoreCase))
                return ErrorSuccess;

            return ErrorInvalidServiceAccount;
        }

        private static string[] SplitMultiString(byte[] Data)
        {
            string Text = Encoding.Unicode.GetString(Data, 0, Data.Length & ~1);
            return Text.Split('\0', StringSplitOptions.RemoveEmptyEntries);
        }

        private static byte[] MultiStringBytes(List<string> Entries)
        {
            StringBuilder Text = new StringBuilder();
            foreach (string Entry in Entries)
                Text.Append(Entry).Append('\0');
            Text.Append('\0');
            return Encoding.Unicode.GetBytes(Text.ToString());
        }

        // ScWriteDependencies: services in DependOnService, groups (a leading +) in DependOnGroup.
        private static bool WriteDependencies(HiveUpdate Writer, string Key, string[] Dependencies)
        {
            if (Dependencies == null || Dependencies.Length == 0)
                return true;

            List<string> Services = new List<string>();
            List<string> Groups = new List<string>();
            foreach (string Entry in Dependencies)
            {
                if (Entry.StartsWith('+'))
                    Groups.Add(Entry.Substring(1));
                else
                    Services.Add(Entry);
            }

            return (Services.Count == 0 || Writer.TrySetValue(Key, "DependOnService", WinSysHelper.RegMultiSz, MultiStringBytes(Services)))
                && (Groups.Count == 0 || Writer.TrySetValue(Key, "DependOnGroup", WinSysHelper.RegMultiSz, MultiStringBytes(Groups)));
        }

        private static bool ReplaceDependencies(HiveUpdate Writer, string Key, string[] Dependencies)
        {
            if (Writer.TryGetValue(Key, "DependOnService", out _))
                Writer.TryDeleteValue(Key, "DependOnService");
            if (Writer.TryGetValue(Key, "DependOnGroup", out _))
                Writer.TryDeleteValue(Key, "DependOnGroup");
            return WriteDependencies(Writer, Key, Dependencies);
        }

        // ScGetUniqueTag gives a tag no other service of the group uses.
        private static uint NextTag(ScmDatabase Services, string Group)
        {
            uint Highest = 0;
            if (Services.View.Reader.TryOpenPath("\\ControlSet001\\Services", out RegistryHiveReader.HiveKey Root)
                && Services.View.Reader.TryGetSubKeyNames(ref Root, out Dictionary<string, int> Names))
            {
                foreach (string Name in Names.Keys)
                {
                    if (Services.TryGetValue(Name, "Group", out ValueNode GroupValue) && GroupValue.Type == WinSysHelper.RegSz
                        && string.Equals(WinSysHelper.DecodeRegistryString(GroupValue.Data), Group, StringComparison.OrdinalIgnoreCase)
                        && Services.TryGetValue(Name, "Tag", out ValueNode TagValue) && TagValue.Data is { Length: >= 4 })
                        Highest = Math.Max(Highest, BinaryPrimitives.ReadUInt32LittleEndian(TagValue.Data));
                }
            }

            return Highest + 1;
        }

        private static byte[] ReadServiceDescriptor(BinaryEmulator Instance, string Name)
            => Instance.WinHelper.TryReadRegistryValue(ServicesKey + Name + "\\Security", SecurityValue, out ValueNode Value) && Value.Data != null
                ? Value.Data
                : DefaultServiceDescriptor;

        private static uint ReadServiceType(BinaryEmulator Instance, string Name)
            => Instance.WinHelper.TryReadRegistryValue(ServicesKey + Name, "Type", out ValueNode Value) && Value.Data is { Length: >= 4 }
                ? BinaryPrimitives.ReadUInt32LittleEndian(Value.Data)
                : 0;

        // services.exe maps the request, checks it against the caller's token and keeps the granted access.
        private static uint CheckAccess(WinToken Caller, byte[] Descriptor, uint Desired, in GENERIC_MAPPING Mapping, out uint Granted)
        {
            Granted = 0;
            if (Caller == null)
                return ErrorAccessDenied;

            uint Mapped = NtAccessCheck.ApplyGenericMapping(Desired, Mapping.GenericRead, Mapping.GenericWrite, Mapping.GenericExecute, Mapping.GenericAll);
            NTSTATUS Status = NtAccessCheck.CheckHost(Descriptor, Caller, ReadOnlySpan<byte>.Empty, Mapped, Mapping, out Granted);
            return Status switch
            {
                NTSTATUS.STATUS_SUCCESS => ErrorSuccess,
                NTSTATUS.STATUS_PRIVILEGE_NOT_HELD => ErrorPrivilegeNotHeld,
                NTSTATUS.STATUS_INVALID_SECURITY_DESCR => ErrorInvalidSecurityDescriptor,
                _ => ErrorAccessDenied,
            };
        }

        private static bool TryReadString(ref Ndr20Reader Reader, int MaximumChars, out string Value)
        {
            Value = null;
            if (!Reader.TryReadConformantWideChars(out ReadOnlySpan<byte> Chars, out uint Offset) || Offset != 0 || Chars.Length / 2 > MaximumChars)
                return false;

            Value = Encoding.Unicode.GetString(Chars).TrimEnd('\0');
            return true;
        }

        private static bool TryReadUniqueString(ref Ndr20Reader Reader, int MaximumChars, out string Value)
        {
            Value = null;
            return Reader.TryReadUInt32(out uint Referent) && (Referent == 0 || TryReadString(ref Reader, MaximumChars, out Value));
        }

        private static bool TryReadUniqueBytes(ref Ndr20Reader Reader, int MaximumBytes, out byte[] Value)
        {
            Value = null;
            if (!Reader.TryReadUInt32(out uint Referent))
                return false;
            if (Referent == 0)
                return true;

            if (!Reader.TryReadUInt32(out uint Count) || Count > (uint)MaximumBytes || !Reader.TryReadBytes((int)Count, out ReadOnlySpan<byte> Bytes))
                return false;

            Value = Bytes.ToArray();
            return true;
        }

        private static byte[] ReplyWithNewContext(ServedClient Client, in LrpcMessage Message, LrpcContext Context)
        {
            Span<byte> Cookie = stackalloc byte[Ndr20Writer.ContextHandleSize];
            if (!Client.Contexts.TryAdd(Context, MemoryBudget.ScmClientContexts, Cookie))
                return BuildHandleReply(Message, default, ErrorNotEnoughMemory);

            return BuildHandleReply(Message, Cookie, ErrorSuccess);
        }

        private static byte[] BuildHandleReply(in LrpcMessage Message, ReadOnlySpan<byte> Cookie, uint Status)
        {
            Ndr20Writer Writer = new Ndr20Writer(Ndr20Writer.ContextHandleSize + 4);
            Writer.WriteContextHandle(Cookie);
            Writer.WriteUInt32(Status);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        private static byte[] BuildStatusReply(in LrpcMessage Message, uint Status)
        {
            Ndr20Writer Writer = new Ndr20Writer(4);
            Writer.WriteUInt32(Status);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        private static byte[] BuildTagReply(in LrpcMessage Message, bool TagRequested, uint Tag, uint Status)
        {
            Ndr20Writer Writer = new Ndr20Writer(12);
            Writer.WriteUniqueUInt32(TagRequested, Tag);
            Writer.WriteUInt32(Status);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        private static byte[] BuildCreateReply(in LrpcMessage Message, bool TagRequested, uint Tag, ReadOnlySpan<byte> Cookie, uint Status)
        {
            Ndr20Writer Writer = new Ndr20Writer(Ndr20Writer.ContextHandleSize + 12);
            Writer.WriteUniqueUInt32(TagRequested, Tag);
            Writer.WriteContextHandle(Cookie);
            Writer.WriteUInt32(Status);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }
    }
}
