using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    // The scheduler pass owns run state. Pending, DueAt and SeenChange are read without KernelLock.
    internal sealed class ScmServices
    {
        internal readonly object Sync = new();
        internal ScmDatabase Database;
        internal bool Failed;
        internal bool ReleaseRegistered;

        internal readonly List<ServiceStartWaiter> Starts = new List<ServiceStartWaiter>();
        internal readonly List<ServiceControlWaiter> Controls = new List<ServiceControlWaiter>();
        internal readonly Dictionary<ulong, long> ProbedAt = new Dictionary<ulong, long>();

        internal readonly List<Func<ScmDatabase, uint>> Unreleased = new List<Func<ScmDatabase, uint>>();
        internal int Pending;
        internal long DueAt;
        internal ulong SeenChange;

        internal ServiceAttempt Own;
        internal ServiceChannel Channel;
        internal ulong LastTicket;
        internal int ChannelCommits;

        internal bool ClosePending;
        internal long ClosedAt;
        internal ScmRun.PollAnswer? ClosedAnswer;
        internal bool Expiring;
        internal bool ExpiringExchange;
        internal bool Stopping;
        internal bool SessionStopSent;
        internal bool Ending;
        internal bool ExitUndelivered;
        internal bool Ended;
    }

    internal sealed class ServiceChannel : LrpcContext
    {
        internal DeferredAnswer Poll;
        internal LrpcMessage PollRequest;
        internal bool StartRequested;
        internal ulong StartSequence;
        internal uint HandlerTimeout;

        internal ulong PollTicket;
        internal ulong Delivered;
        internal ulong DeliveredTicket;

        internal ScmRun.PollAnswer? Pending;
        internal bool PendingCommitting;

        internal override void Rundown(BinaryEmulator Instance) => ScmPortHandler.CloseChannel(Instance, this);
    }

    // Reads answer under KernelLock. Writes run as host jobs under the SYSTEM hive lock and answer from the pass.
    public static class ScmPortHandler
    {
        public const string PortName = "\\RPC Control\\ntsvcs";

        private static readonly Guid SvcCtl = new Guid("367abb81-9844-35f1-ad32-98f038001003");
        private static readonly Guid ServiceChannelInterface = new Guid("a2c45f7c-7d32-46ad-96f5-adafb486be74");
        private static readonly Guid[] ServedInterfaces = { SvcCtl, ServiceChannelInterface };

        // sechost's OpenSCManagerW sends opnum 64, not ROpenSCManagerW (15).
        private const uint ProcCloseServiceHandle = 0;
        private const uint ProcControlService = 1;
        private const uint ProcDeleteService = 2;
        private const uint ProcControlServiceExW = 51;
        private const uint ProcQueryServiceStatus = 6;
        private const uint ProcSetServiceStatus = 7;
        private const uint ProcChangeServiceConfigW = 11;
        private const uint ProcCreateServiceW = 12;
        private const uint ProcOpenServiceW = 16;
        private const uint ProcQueryServiceConfigW = 17;
        private const uint ProcStartServiceW = 19;
        private const uint ProcChangeServiceConfig2W = 37;
        private const uint ProcQueryServiceConfig2W = 39;
        private const uint ProcQueryServiceStatusEx = 40;
        private const uint ProcOpenServiceStatusHandle = 54;
        private const uint ProcQueryServiceConfigInternal = 55;
        private const uint ProcCreateWowService = 60;
        private const uint ProcOpenSCManagerW = 64;

        private const uint ProcOpenServiceChannel = 0;
        private const uint ProcSendResponseReceiveControls = 1;
        private const uint ProcCloseServiceChannel = 2;

        // NT: services.exe dispatcher controls and argument kinds.
        private const uint ControlExit = 0x20;
        private const uint ControlStartOwnProcess = 0x51;
        private const uint ArgumentsNone = 0;
        private const uint ArgumentsStart = 1;

        private const int MaximumStartArguments = 1024;

        // MS-SCMR: SC_MAX_ARGUMENT_LENGTH includes the terminator.
        private const int MaximumArgumentLength = 1024;

        // MS-SCMR: SC_MAX_COMMENT_LENGTH. RControlServiceExW takes fewer than 127 characters.
        private const int MaximumCommentWireLength = 128;
        private const int MaximumCommentLength = 127;

        private const uint ControlTriggerEvent = 0x20;
        private const uint FirstUserControl = 128;
        private const uint LastUserControl = 255;
        private const uint ControlLevelReason = 1;
        private const uint RpcSInvalidTag = 1733;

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
        private const uint ErrorInvalidData = 13;
        private const uint ErrorNotSupported = 50;
        private const uint ErrorInvalidParameter = 87;
        private const uint ErrorInsufficientBuffer = 122;
        private const uint ErrorInvalidName = 123;
        private const uint ErrorInvalidLevel = 124;
        private const uint ErrorCallNotImplemented = 120;
        private const uint ErrorNoSuchPrivilege = 1313;
        private const uint ErrorPrivilegeNotHeld = 1314;
        private const uint ErrorInvalidSecurityDescriptor = 1338;
        private const uint ErrorInvalidServiceAccount = 1057;
        private const uint ErrorCircularDependency = 1059;
        private const uint ErrorServiceDoesNotExist = 1060;
        private const uint ErrorDatabaseDoesNotExist = 1065;
        private const uint ErrorServiceMarkedForDelete = 1072;
        private const uint ErrorServiceExists = 1073;
        private const uint ErrorServiceAlreadyRunning = 1056;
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
        private const uint ServiceStart = 0x0010;
        private const uint ServiceStop = 0x0020;
        private const uint ServicePauseContinue = 0x0040;
        private const uint ServiceInterrogate = 0x0080;
        private const uint ServiceUserDefinedControl = 0x0100;
        private const uint Delete = 0x00010000;
        private const uint AccessSystemSecurity = 0x01000000;
        private const uint MaximumAllowed = 0x02000000;
        private const uint GenericAll = 0x10000000;

        private const uint NoChange = 0xFFFFFFFF;

        private const uint ConfigServiceSidInfo = 5;
        private const uint ConfigRequiredPrivilegesInfo = 6;
        private const uint ConfigRunLevelInfo = 10;
        private const uint LastConfigLevel = 12;
        private const int MaximumRequiredPrivilegesBytes = 4 * 1024;
        private const uint ServiceTypeWin32 = 0x30;
        private const uint ServiceTypeUserInstance = 0x80;
        private const uint ServiceTypePackage = 0x400;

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

        private readonly record struct HostServedService(string Name, uint ServiceType, uint ControlsAccepted);

        private static readonly HostServedService[] HostServedServices =
        {
            new HostServedService("AudioSrv", 0x10, 0xC1),
            new HostServedService("AudioEndpointBuilder", 0x30, 0xC1),
            new HostServedService("RpcSs", 0x20, 0xC0),
            new HostServedService("RpcEptMapper", 0x20, 0x00),
            new HostServedService("DcomLaunch", 0x20, 0x80),
            new HostServedService("Dnscache", 0x10, 0x58),
        };

        private static int FindHostServed(string Name)
        {
            for (int Index = 0; Index < HostServedServices.Length; Index++)
            {
                if (string.Equals(HostServedServices[Index].Name, Name, StringComparison.OrdinalIgnoreCase))
                    return Index;
            }

            return -1;
        }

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

            // A context that is not host-served holds a cleanup slot, which pays for this release.
            internal override void Rundown(BinaryEmulator Instance)
            {
                if (!HostServed)
                    StartRelease(Instance, Record, Lifetime);
            }
        }

        private sealed class StatusContext : LrpcContext
        {
            internal ServiceAttempt Service { get; init; }

            internal override void Rundown(BinaryEmulator Instance)
            {
            }
        }

        private sealed class SvcctlStartWaiter : ServiceStartWaiter
        {
            internal DeferredAnswer Answer;
            internal LrpcMessage Request;

            internal override void Complete(BinaryEmulator Instance, uint Result) => Answer.Send(Instance, BuildStatusReply(Request, Result));
        }

        private sealed class SvcctlControlWaiter : ServiceControlWaiter
        {
            internal DeferredAnswer Answer;
            internal LrpcMessage Request;
            internal ServiceContext Service;
            internal byte[] StatusBefore;

            // NT: ControlServiceEx returns a user control's handler result except for 0 and 120.
            internal override void Complete(BinaryEmulator Instance, uint Result, in ServiceResult Landed)
            {
                if (Result == ErrorSuccess && Request.ProcNumber == ProcControlServiceExW && Code >= FirstUserControl && Landed.HandlerResult != 0
                    && Landed.HandlerResult != ErrorCallNotImplemented)
                    Result = Landed.HandlerResult;

                Span<byte> Status = stackalloc byte[(int)StatusProcessBytes];
                StatusBefore.CopyTo(Status);
                if (Result == ErrorSuccess && Landed.Landed != 0)
                    WriteStatus(Status, Landed.Status);
                else if (Result == ErrorSuccess)
                    ReadStatus(Instance, Service, Status);

                Answer.Send(Instance, BuildControlServiceReply(Request, Status, Result));
            }
        }

        private enum WorkKind
        {
            Open,
            Create,
            Delete,
            ChangeConfig,
            ChangeConfig2,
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

        // A call that runs off KernelLock. RunAsync fills the results, and Complete answers under KernelLock.
        private sealed class ScmWork : HostJob
        {
            internal WorkKind Kind;
            internal LrpcMessage Request;
            internal ServedClient Client;
            internal DeferredAnswer Answer;
            internal WinToken Caller;
            internal uint Desired;
            internal ServiceConfig Config;
            internal byte[] DependencyBytes;
            internal uint InfoLevel;
            internal byte[] Info;
            internal Hive SystemHive;
            internal ScmServices Services;
            internal HostJobs Jobs;
            internal Func<BinaryEmulator, uint, int, ulong, bool> Opened;

            // An Open or Create holds the cleanup slot that its service context, or its release, takes over.
            internal bool HoldsCleanup;
            internal bool SlotHanded;

            internal uint Error;
            internal int Record = -1;
            internal ulong Lifetime;
            internal uint Tag;
            internal byte[] Descriptor;
            internal readonly List<HiveChange> Changes = new List<HiveChange>();
            internal string MountPoint;

            internal override Task RunAsync(CancellationToken Token)
            {
                Run(this);
                return Task.CompletedTask;
            }

            internal override void Complete(BinaryEmulator Instance)
            {
                try
                {
                    if (Changes.Count != 0 && MountPoint != null)
                        Instance.WinHelper.NoteHiveChanges(MountPoint, Changes);

                    if (Failure != null)
                    {
                        Utils.LogError($"[-] SCM: a service database call failed: {Failure.Message}");
                        Error = ErrorNotEnoughMemory;
                    }

                    CompleteWork(this, Instance);
                }
                finally
                {
                    if (HoldsCleanup && !SlotHanded)
                        HandOffSlot(this, Instance, Delivered: false);
                }
            }

            // The guest has ended, so a reference this call took has no handle to go to.
            internal override void Discard()
            {
                try
                {
                    if (Failure == null && Error == ErrorSuccess && Record >= 0 && Kind is WorkKind.Open or WorkKind.Create)
                        Run(new ScmWork { Kind = WorkKind.Release, Record = Record, Lifetime = Lifetime, SystemHive = SystemHive, Services = Services });
                }
                finally
                {
                    if (HoldsCleanup)
                        Jobs.ReturnCleanup();
                }
            }
        }

        // A self-relative descriptor: the header, two SIDs of at most 15 subauthorities and two ACLs, each sized by a USHORT.
        private const int MaximumDescriptorBytes = 20 + 2 * 68 + 2 * ushort.MaxValue;

        // The request, its strings decoded, the change list and, for an open, the descriptor.
        private static long RetainedBytes(int RequestBytes, WorkKind Kind)
            => 3L * RequestBytes + 4096 + (Kind == WorkKind.Open ? MaximumDescriptorBytes : 0);

        private const int ReleaseLockAttempts = 3;

        // Other interfaces share this port, so anything not served here returns false.
        internal static bool TryHandle(WinPort Port, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance, out byte[] Reply)
        {
            Reply = null;

            if (Port == null || !string.Equals(Port.Name, PortName, StringComparison.OrdinalIgnoreCase) || Served.Client is not ServedClient Client)
                return false;

            if (Message.Type == LrpcMessageType.Bind)
                return LrpcBindings.TryAccept(Client.Bindings, Message, ServedInterfaces, out _, out Reply);

            if (Message.Type != LrpcMessageType.Request || !LrpcBindings.TryResolve(Client.Bindings, Message, out Guid Target, out _))
                return false;

            if (Target == SvcCtl)
                Reply = HandleSvcCtl(Client, Served, Message, Instance);
            else if (Target == ServiceChannelInterface)
                Reply = HandleChannel(Client, Served, Message, Instance);
            else
                return false;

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

                case ProcChangeServiceConfig2W:
                    return ChangeServiceConfig2(Client, Served, Message, Instance);

                case ProcQueryServiceConfig2W:
                    return QueryServiceConfig2(Client, Message, Instance);

                case ProcQueryServiceStatus:
                case ProcQueryServiceStatusEx:
                    return QueryStatus(Client, Message, Instance);

                case ProcQueryServiceConfigW:
                    return QueryConfig(Client, Message, Instance);

                case ProcQueryServiceConfigInternal:
                    return QueryConfigInternal(Client, Message);

                case ProcCloseServiceHandle:
                    return CloseHandle(Client, Served, Message, Instance);

                case ProcStartServiceW:
                    return StartService(Client, Served, Message, Instance);

                case ProcControlService:
                case ProcControlServiceExW:
                    return ControlService(Client, Served, Message, Instance);

                case ProcOpenServiceStatusHandle:
                    return OpenStatusHandle(Client, Served, Message, Instance);

                case ProcSetServiceStatus:
                    return SetServiceStatus(Client, Served, Message, Instance);
            }

            return null;
        }

        private static byte[] HandleChannel(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            return Message.ProcNumber switch
            {
                ProcOpenServiceChannel => OpenChannel(Client, Served, Message, Instance),
                ProcSendResponseReceiveControls => ReceiveControls(Client, Served, Message, Instance),
                ProcCloseServiceChannel => CloseChannelCall(Client, Message, Instance),
                _ => LrpcPacket.BuildFault(Message, LrpcPacket.RpcSProcnumOutOfRange),
            };
        }

        // NT: RStartServiceW check order.
        private static byte[] StartService(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !Reader.TryReadUInt32(out uint Argc) || !Reader.TryReadUInt32(out uint ArgvReferent))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (Argc > MaximumStartArguments)
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            string[] Arguments = Array.Empty<string>();
            bool NullArgument = false;
            if (ArgvReferent != 0)
            {
                if (!Reader.TryReadUInt32(out uint MaxCount) || MaxCount != Argc || Argc > (uint)(Message.StubData.Length / 4))
                    return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

                uint[] Referents = new uint[Argc];
                for (int Index = 0; Index < Referents.Length; Index++)
                {
                    if (!Reader.TryReadUInt32(out Referents[Index]))
                        return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                }

                Arguments = new string[Argc];
                for (int Index = 0; Index < Arguments.Length; Index++)
                {
                    if (Referents[Index] == 0)
                        NullArgument = true;
                    else if (!TryReadString(ref Reader, MaximumArgumentLength, out Arguments[Index]))
                        return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                }
            }

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Opened is not ServiceContext Service)
                return BuildStatusReply(Message, ErrorInvalidHandle);

            if ((Argc != 0 && ArgvReferent == 0) || NullArgument)
                return BuildStatusReply(Message, ErrorInvalidParameter);

            if ((Service.Access & ServiceStart) == 0)
                return BuildStatusReply(Message, ErrorAccessDenied);

            uint Refused = CheckStart(Service.Name, Arguments);
            if (Refused != ErrorSuccess)
                return BuildStatusReply(Message, Refused);

            ScmServices Services = Instance.WinHelper.Services;
            if (!HasWaiterRoom(Services))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);

            DeferredAnswer Answer = Served.TakeDeferredAnswer();
            if (Answer == null)
            {
                Utils.LogError("[-] SCM: a service start cannot wait for its answer here.");
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
            }

            SvcctlStartWaiter Waiter = new SvcctlStartWaiter
            {
                Record = Service.Record,
                Lifetime = Service.Lifetime,
                Arguments = Arguments,
                Answer = Answer,
                Request = Message,
            };

            Answer.Abandoned = () => ScmRun.Abandon(Instance, Waiter);
            if (ScmRun.Start(Instance, Waiter))
                return null;

            Answer.Abandoned = null;
            AlpcMessaging.AbandonDeferredAnswer(Instance, Answer, WakeSender: false);
            Served.Deferred = null;
            return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
        }

        // NT: RControlService and RControlServiceExW use ScControlService checks.
        // Failure replies carry the status before the control. Success replies carry the status after it.
        private static byte[] ControlService(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            bool Extended = Message.ProcNumber == ProcControlServiceExW;
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !Reader.TryReadUInt32(out uint Code))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            uint Reason = 0;
            bool HasParameters = false;
            bool HasComment = false;
            int CommentLength = 0;
            if (Extended)
            {
                if (!Reader.TryReadUInt32(out uint Level) || !Reader.TryReadUInt32(out uint Switch) || Switch != Level)
                    return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                if (Level != ControlLevelReason)
                    return LrpcPacket.BuildFault(Message, RpcSInvalidTag);
                if (!Reader.TryReadUInt32(out uint Referent))
                    return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

                HasParameters = Referent != 0;
                if (HasParameters)
                {
                    if (!Reader.TryReadUInt32(out Reason) || !Reader.TryReadUInt32(out uint CommentReferent))
                        return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

                    HasComment = CommentReferent != 0;
                    if (HasComment)
                    {
                        if (!TryReadString(ref Reader, MaximumCommentWireLength, out string Comment))
                            return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                        CommentLength = Comment.Length;
                    }
                }
            }

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Extended && (!HasParameters || (Code == ScmRun.ControlStop && !IsValidStopReason(Reason))
                || (HasComment && (Code != ScmRun.ControlStop || CommentLength >= MaximumCommentLength))))
                return BuildControlServiceReply(Message, default, ErrorInvalidParameter);

            Span<byte> Status = stackalloc byte[(int)StatusProcessBytes];
            Status.Clear();
            if (Opened is not ServiceContext Service)
                return BuildControlServiceReply(Message, Status, ErrorInvalidHandle);
            if (!TryGetControlAccess(Code, out uint Access, out uint Accept))
                return BuildControlServiceReply(Message, Status, ErrorInvalidParameter);
            if ((Service.Access & Access) != Access || (Code == ControlTriggerEvent && !IsSystemCaller(Instance)))
                return BuildControlServiceReply(Message, Status, ErrorAccessDenied);

            uint Error = ReadStatus(Instance, Service, Status);
            uint Type = BinaryPrimitives.ReadUInt32LittleEndian(Status);
            if (Error != ErrorSuccess || (Type & ScmRun.ServiceTypeUserService) != 0)
            {
                Status.Clear();
                return BuildControlServiceReply(Message, Status, Error != ErrorSuccess ? Error : ScmRun.ErrorInvalidServiceControl);
            }

            Error = ScmRun.CheckControl(BinaryPrimitives.ReadUInt32LittleEndian(Status.Slice(4)), BinaryPrimitives.ReadUInt32LittleEndian(Status.Slice(8)), Code, Accept);
            if (Error == ScmRun.AnsweredWithoutSend)
                return BuildControlServiceReply(Message, Status, ErrorSuccess);
            if (Error != ErrorSuccess)
                return BuildControlServiceReply(Message, Status, Error);

            if (Service.HostServed)
            {
                if (Code == ScmRun.ControlInterrogate)
                    return BuildControlServiceReply(Message, Status, ErrorSuccess);

                Utils.LogError($"[-] SCM: control {Code} of {Service.Name}, which Brovan serves itself, is not carried out.");
                return BuildControlServiceReply(Message, Status, ScmRun.ErrorCannotAcceptControl);
            }

            ScmServices Services = Instance.WinHelper.Services;
            if (!HasWaiterRoom(Services))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);

            DeferredAnswer Answer = Served.TakeDeferredAnswer();
            if (Answer == null)
            {
                Utils.LogError("[-] SCM: a service control cannot wait for its answer here.");
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
            }

            SvcctlControlWaiter Waiter = new SvcctlControlWaiter
            {
                Record = Service.Record,
                Lifetime = Service.Lifetime,
                Code = Code,
                Accept = Accept,
                Reason = Reason,
                Answer = Answer,
                Request = Message,
                Service = Service,
                StatusBefore = Status.ToArray(),
            };

            Answer.Abandoned = () => ScmRun.Abandon(Instance, Waiter);
            if (ScmRun.Control(Instance, Waiter))
                return null;

            Answer.Abandoned = null;
            AlpcMessaging.AbandonDeferredAnswer(Instance, Answer, WakeSender: false);
            Served.Deferred = null;
            return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
        }

        // NT: ScControlService access and accept bits.
        private static bool TryGetControlAccess(uint Code, out uint Access, out uint Accept)
        {
            Accept = 0;
            Access = Code switch
            {
                ScmRun.ControlInterrogate => ServiceInterrogate,
                ScmRun.ControlStop => ServiceStop,
                2 or 3 or 6 or 7 or 8 or 9 or 10 => ServicePauseContinue,
                ControlTriggerEvent or 0x60 => ServiceStart,
                >= FirstUserControl and <= LastUserControl => ServiceUserDefinedControl,
                _ => 0,
            };

            Accept = Code switch
            {
                ScmRun.ControlStop => ScmRun.AcceptStop,
                2 or 3 => 0x2,
                6 => 0x8,
                7 or 8 or 9 or 10 => 0x10,
                ControlTriggerEvent => 0x400,
                0x60 => 0x2000,
                _ => 0,
            };
            return Access != 0;
        }

        // NT: ScStatusAccessCheck without a service.
        private static bool IsSystemCaller(BinaryEmulator Instance)
        {
            WinToken Caller = NtQueryInformationToken.EffectiveToken(Instance);
            if (Caller == null || (Caller.Type == TokenType.Impersonation && Caller.ImpersonationLevel < SecurityImpersonationLevel.SecurityImpersonation))
                return false;

            return NtQueryInformationToken.AuthenticationIdOf(Caller) == WinToken.SystemLogonId;
        }

        // NT: RControlServiceExW SERVICE_STOP_REASON check.
        private static bool IsValidStopReason(uint Reason)
        {
            const uint Custom = 0x20000000;
            uint Flag = Reason & 0xF0000000;
            if (Reason == 0 || ((Flag - 0x10000000) & 0xCFFFFFFF) != 0 || Flag == 0x30000000)
                return false;

            uint Major = Reason & 0x00FF0000;
            if ((Major - 1 > 0x6FFFE || Flag == Custom) && (Major < 0x400000 || Flag != Custom))
                return false;

            uint Minor = Reason & 0xFFFF;
            return !((Minor - 1 > 0x17 || Flag == Custom) && (Minor < 0x100 || Flag != Custom));
        }

        // NT: RControlServiceExW returns a null union pointer when it refuses the parameters.
        private static byte[] BuildControlServiceReply(in LrpcMessage Message, ReadOnlySpan<byte> Status, uint Error)
        {
            Ndr20Writer Writer = new Ndr20Writer(64);
            if (Message.ProcNumber == ProcControlServiceExW)
            {
                Writer.WriteUInt32(ControlLevelReason);
                if (Status.IsEmpty)
                {
                    Writer.WriteUInt32(0);
                }
                else
                {
                    Writer.WriteUniqueReferent();
                    Writer.WriteBytes(Status.Slice(0, (int)StatusProcessBytes));
                }
            }
            else
            {
                Span<byte> Zero = stackalloc byte[(int)StatusBytes];
                Zero.Clear();
                Writer.WriteBytes(Status.IsEmpty ? Zero : Status.Slice(0, (int)StatusBytes));
            }

            Writer.WriteUInt32(Error);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        internal static bool HasWaiterRoom(ScmServices Services)
        {
            if (Services.Starts.Count + Services.Controls.Count < MemoryBudget.ScmWaiters)
                return true;

            Utils.LogError($"[-] SCM: this process already waits for {MemoryBudget.ScmWaiters} service starts and controls.");
            return false;
        }

        internal static uint CheckStart(string Name, string[] Arguments)
        {
            if (FindHostServed(Name) >= 0)
                return ErrorServiceAlreadyRunning;

            if (StartControlBytes(Name, Arguments) > LrpcPacket.MaxResponseStubLength)
            {
                Utils.LogError($"[-] SCM: the start arguments of {Name} do not fit one control message.");
                return ErrorNotEnoughMemory;
            }

            return ErrorSuccess;
        }

        private static long StartControlBytes(string Name, string[] Arguments)
        {
            long Bytes = 64 + 2L * Name.Length + 4L * Arguments.Length;
            foreach (string Argument in Arguments)
                Bytes += 16 + 2L * Argument.Length;
            return Bytes;
        }

        // NT: RI_ScOpenServiceStatusHandle.
        private static byte[] OpenStatusHandle(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !TryReadString(ref Reader, MaximumServiceNameLength + 1, out string Name)
                || !Reader.TryReadUInt64(out ulong Sequence))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Manager))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Manager is not ManagerContext)
                return BuildHandleReply(Message, default, ErrorInvalidHandle);

            ServiceAttempt Own = Instance.WinHelper.Services.Own;
            if (Own == null || Sequence == 0 || !string.Equals(Name, Own.Name, StringComparison.OrdinalIgnoreCase))
                return BuildHandleReply(Message, default, ScmRun.ErrorSequenceMismatch);

            byte[] StatusCookie = new byte[Ndr20Writer.ContextHandleSize];
            if (!Client.Contexts.TryAdd(new StatusContext { Service = Own }, MemoryBudget.ScmClientContexts, StatusCookie))
                return BuildHandleReply(Message, default, ErrorNotEnoughMemory);

            LrpcMessage Request = Message;
            byte[] Refused = CommitAndAnswer(Served, Message, Instance, Database => ScmRun.OpenStatus(Database, Own, Sequence), Result =>
            {
                if (Result == ErrorSuccess)
                    return BuildHandleReply(Request, StatusCookie, ErrorSuccess);

                Client.Contexts.TryRemove(StatusCookie, out _);
                return BuildHandleReply(Request, default, Result);
            });

            if (Refused != null)
                Client.Contexts.TryRemove(StatusCookie, out _);
            return Refused;
        }

        // NT: RSetServiceStatus check order.
        private static byte[] SetServiceStatus(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            Span<uint> Fields = stackalloc uint[7];
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            for (int Index = 0; Index < Fields.Length; Index++)
            {
                if (!Reader.TryReadUInt32(out Fields[Index]))
                    return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
            }

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Opened is not StatusContext Status)
                return BuildStatusReply(Message, ErrorInvalidHandle);

            uint Type = Fields[0];
            uint State = Fields[1];
            uint Accepted = Fields[2];
            if (State < ServiceState.Stopped || State > ServicePaused || !IsReportableType(Type) || (Accepted & UnknownControlsAccepted) != 0)
                return BuildStatusReply(Message, ErrorInvalidData);

            uint ExitCode = Fields[3];
            uint SpecificExitCode = Fields[4];
            uint CheckPoint = Fields[5];
            uint WaitHint = Fields[6];
            if (State != ServiceState.Stopped && State != ServiceState.StopPending)
            {
                ExitCode = 0;
                SpecificExitCode = 0;
            }

            if (State == ServiceState.Stopped || State == ServiceState.Running || State == ServicePaused)
            {
                CheckPoint = 0;
                WaitHint = 0;
            }

            ScmRun.ReportedStatus Reported = new ScmRun.ReportedStatus(Type, State, Accepted, ExitCode, SpecificExitCode, CheckPoint, WaitHint);
            LrpcMessage Request = Message;
            return CommitAndAnswer(Served, Message, Instance, Database => ScmRun.SetStatus(Database, Status.Service, Reported), Result => BuildStatusReply(Request, Result));
        }

        private const uint ServicePaused = 7;
        private const uint UnknownControlsAccepted = 0xFFFF8800;

        // NT: RSetServiceStatus ignores SERVICE_INTERACTIVE_PROCESS.
        private static bool IsReportableType(uint Type)
        {
            if (Type == 0xB)
                return true;

            return (Type & ~ScmRun.ServiceTypeInteractive) is 0x10 or 0x20 or 0x30 or 0x50 or 0x60 or 0xD0 or 0xE0 or 0x210;
        }

        // NT: RI_ScOpenServiceChannelHandle.
        private static byte[] OpenChannel(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadBytes(1, out _))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            ScmServices Services = Instance.WinHelper.Services;
            ServiceAttempt Own = Services.Own;
            if (Own == null || Services.Channel != null || Services.Ending)
                return BuildHandleReply(Message, default, ErrorNotSupported);

            ServiceChannel Channel = new ServiceChannel();
            byte[] Cookie = new byte[Ndr20Writer.ContextHandleSize];
            if (!Client.Contexts.TryAdd(Channel, MemoryBudget.ScmClientContexts, Cookie))
                return BuildHandleReply(Message, default, ErrorNotEnoughMemory);

            LrpcMessage Request = Message;
            byte[] Refused = CommitAndAnswer(Served, Message, Instance, Database => ScmRun.OpenChannel(Database, Own), Result =>
            {
                if (Result == ErrorSuccess && (Services.Channel != null || Services.Ending || !Client.Contexts.TryGet(Cookie, out LrpcContext Held) || Held != Channel))
                    Result = ErrorNotSupported;
                if (Result != ErrorSuccess)
                {
                    Client.Contexts.TryRemove(Cookie, out _);
                    return BuildHandleReply(Request, default, Result);
                }

                Services.Channel = Channel;
                return BuildHandleReply(Request, Cookie, ErrorSuccess);
            });

            if (Refused != null)
                Client.Contexts.TryRemove(Cookie, out _);
            return Refused;
        }

        // NT: RI_ScSendResponseReceiveControls.
        private static byte[] ReceiveControls(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            Reader.Align(8);
            if (!Reader.TryReadUInt32(out uint DispatcherStatus) || !Reader.TrySkip(4) || !Reader.TryReadUInt64(out ulong Sequence)
                || !Reader.TryReadUInt32(out uint HandlerResult))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Opened is not ServiceChannel Channel)
                return BuildControlReply(Message, null, 0, 0, 0, null, 0, ErrorAccessDenied);

            DeferredAnswer Answer = Served.TakeDeferredAnswer();
            if (Answer == null)
            {
                Utils.LogError("[-] SCM: a service dispatcher poll cannot wait for its control here.");
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
            }

            ScmServices Services = Instance.WinHelper.Services;
            ServiceAttempt Own = Services.Own;
            bool Parks = !Services.Ending && Own != null && Services.Channel == Channel;

            ulong Delivered = Channel.Delivered;
            bool Retired = Sequence != 0 && Sequence < Delivered;
            if (!Retired)
                Channel.Delivered = 0;
            ulong StartSequence = Channel.StartSequence;
            if (Sequence != 0 && Sequence == StartSequence)
                Channel.StartSequence = 0;

            ScmRun.PollAnswer Answered = new ScmRun.PollAnswer(Retired ? 0 : Delivered, Sequence, StartSequence, DispatcherStatus, HandlerResult,
                ScmRun.Now, Parks ? ++Services.LastTicket : 0);

            // NT: a new poll replaces the parked poll.
            if (Channel.Poll != null)
                AlpcMessaging.AbandonDeferredAnswer(Instance, Channel.Poll, WakeSender: false);

            Channel.Poll = Answer;
            Channel.PollRequest = Message;
            Channel.PollTicket = Answered.Ticket;
            Answer.Abandoned = () =>
            {
                if (Channel.Poll != Answer)
                    return;

                Channel.Poll = null;
                Channel.PollTicket = 0;
                long Ended = ScmRun.Now;
                if (Own != null && Answered.Ticket != 0)
                    ScmRun.CommitChannel(Instance, Database => ScmRun.WithdrawPoll(Database, Own, Answered.Ticket, Closed: false, Ended), null);
            };

            if (Own != null && (Answered.Ticket != 0 || Answered.Carries))
                ScmRun.SettlePoll(Instance, Channel, Answered);

            if (!Parks)
            {
                if (!SendExit(Instance, Channel) && Services.Ending)
                {
                    Services.ExitUndelivered = true;
                    Volatile.Write(ref Services.DueAt, 0);
                }
                return null;
            }

            if (Sequence == 0 && !Channel.StartRequested)
            {
                ulong Prepared = 0;
                uint HandlerTimeout = 0;
                Channel.StartRequested = ScmRun.StartCommit(Instance, Database => ScmRun.BeginStart(Database, Own, out Prepared, out HandlerTimeout), (Done, Result) =>
                {
                    if (Result == ErrorSuccess && !Services.Ending && Channel.Poll != null)
                    {
                        Channel.HandlerTimeout = HandlerTimeout;
                        if (SendToPoll(Done, Channel, Own.Name, ControlStartOwnProcess, Prepared, HandlerTimeout, Own.Arguments, 0))
                            Channel.StartSequence = Prepared;
                    }
                });
            }

            return null;
        }

        // NT: RI_ScCloseServiceChannelHandle.
        private static byte[] CloseChannelCall(ServedClient Client, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Opened is not ServiceChannel Channel)
                return BuildHandleReply(Message, default, ErrorAccessDenied);

            Client.Contexts.TryRemove(Cookie, out _);
            CloseChannel(Instance, Channel);
            return BuildHandleReply(Message, default, ErrorSuccess);
        }

        internal static void CloseChannel(BinaryEmulator Instance, ServiceChannel Channel)
        {
            ScmServices Services = Instance.WinHelper.Services;
            if (Channel.Poll is DeferredAnswer Poll)
            {
                Channel.Poll = null;
                Channel.PollTicket = 0;
                AlpcMessaging.AbandonDeferredAnswer(Instance, Poll, WakeSender: false);
            }

            if (Services.Channel != Channel)
                return;

            Services.Channel = null;
            if (Services.Own == null)
                return;

            Services.ClosePending = true;
            Services.ClosedAt = ScmRun.Now;
            Services.ClosedAnswer = Channel.Pending;
            ScmRun.CloseRecord(Instance, Services);
        }

        internal static bool SendToPoll(BinaryEmulator Instance, ServiceChannel Channel, string Name, uint Control, ulong Sequence, uint HandlerTimeout,
            string[] Arguments, uint Reason)
        {
            if (Channel.Poll is not DeferredAnswer Poll)
                return false;

            Channel.Poll = null;
            Channel.PollTicket = 0;
            return Poll.Send(Instance, BuildControlReply(Channel.PollRequest, Name, Control, Sequence, HandlerTimeout, Arguments, Reason, ErrorSuccess));
        }

        // NT: the dispatcher exits on control 0x20 with an empty service name.
        internal static bool SendExit(BinaryEmulator Instance) => SendExit(Instance, Instance.WinHelper.Services.Channel);

        private static bool SendExit(BinaryEmulator Instance, ServiceChannel Channel) =>
            Channel?.Poll == null || SendToPoll(Instance, Channel, string.Empty, ControlExit, 0, 0, null, 0);

        // NT: RI_ScSendResponseReceiveControls returns SC_CONTROL_MESSAGE_OUT_PARAMS.
        private static byte[] BuildControlReply(in LrpcMessage Message, string Name, uint Control, ulong Sequence, uint HandlerTimeout, string[] Arguments,
            uint Reason, uint Status)
        {
            Ndr20Writer Writer = new Ndr20Writer(256);
            Writer.WriteUniqueWideString(Name);
            Writer.AlignTo(8);
            Writer.WriteUInt32(Control);
            Writer.WriteUInt32(0);
            Writer.WriteUInt64(Sequence);
            Writer.WriteUInt32(0);
            Writer.WriteUInt32(0);
            Writer.WriteUInt32(HandlerTimeout);
            Writer.WriteUInt32(Reason);
            uint ArgumentKind = Arguments != null ? ArgumentsStart : ArgumentsNone;
            Writer.WriteUInt32(ArgumentKind);
            Writer.WriteUInt32(ArgumentKind);
            if (Arguments != null)
            {
                Writer.WriteUniqueReferent();
                Writer.WriteUInt32((uint)Arguments.Length);
                Writer.WriteUInt32((uint)Arguments.Length);
                foreach (string _ in Arguments)
                    Writer.WriteUniqueReferent();
                foreach (string Argument in Arguments)
                    Writer.WriteConformantWideString(Argument);
            }
            else
            {
                Writer.WriteUInt32(0);
            }

            Writer.WriteUInt32(Status);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        // Reply runs on the scheduler pass under KernelLock.
        private static byte[] CommitAndAnswer(PortReply Served, in LrpcMessage Message, BinaryEmulator Instance, Func<ScmDatabase, uint> Body, Func<uint, byte[]> Reply)
        {
            DeferredAnswer Answer = Served.TakeDeferredAnswer();
            if (Answer == null)
            {
                Utils.LogError($"[-] SCM: svcctl call {Message.ProcNumber} cannot wait for its answer here.");
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
            }

            if (ScmRun.StartCommit(Instance, Body, (Done, Result) => Answer.Send(Done, Reply(Result))))
                return null;

            AlpcMessaging.AbandonDeferredAnswer(Instance, Answer, WakeSender: false);
            Served.Deferred = null;
            return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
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

            int HostIndex = FindHostServed(Name);
            WinToken Caller = NtQueryInformationToken.EffectiveToken(Instance);
            if (HostIndex >= 0)
            {
                string Known = HostServedServices[HostIndex].Name;
                uint Error = CheckAccess(Caller, ReadServiceDescriptor(Instance, Known), Desired, ServiceMapping, out uint Granted);
                if (Error != ErrorSuccess)
                    return BuildHandleReply(Message, default, Error);

                return ReplyWithNewContext(Client, Message, new ServiceContext { Name = Known, Access = Granted, HostServed = true });
            }

            if (!Instance.WinHelper.HostJobs.TryReserveCleanup())
                return BuildHandleReply(Message, default, ErrorNotEnoughMemory);

            return Defer(Served, Message, Instance, new ScmWork
            {
                Kind = WorkKind.Open,
                Client = Client,
                Caller = Caller,
                Desired = Desired,
                Config = new ServiceConfig { Name = Name },
                HoldsCleanup = true,
            });
        }

        // Under KernelLock. rpcss opens as itself, so no caller access check. Opened returns true to keep the reference.
        internal static uint OpenForRpcss(BinaryEmulator Instance, string Name, Func<BinaryEmulator, uint, int, ulong, bool> Opened)
        {
            if (!IsValidServiceName(Name))
                return ErrorInvalidName;

            if (!Instance.WinHelper.HostJobs.TryReserveCleanup())
                return ErrorNotEnoughMemory;

            ScmWork Work = new ScmWork
            {
                Kind = WorkKind.Open,
                Config = new ServiceConfig { Name = Name },
                HoldsCleanup = true,
                Opened = Opened,
            };

            Prepare(Instance, Work);
            if (Work.Jobs.TryStart(Work, RetainedBytes(2 * Name.Length, WorkKind.Open)))
                return ErrorSuccess;

            Work.Jobs.ReturnCleanup();
            return ErrorNotEnoughMemory;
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

            if (!Instance.WinHelper.HostJobs.TryReserveCleanup())
                return BuildCreateReply(Message, Config.TagRequested, 0, default, ErrorNotEnoughMemory);

            return Defer(Served, Message, Instance, new ScmWork
            {
                Kind = WorkKind.Create,
                Client = Client,
                Desired = NtAccessCheck.ApplyGenericMapping(Desired, ServiceMapping.GenericRead, ServiceMapping.GenericWrite, ServiceMapping.GenericExecute, ServiceMapping.GenericAll),
                Config = Config,
                HoldsCleanup = true,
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

        // RChangeServiceConfig2W. SC_RPC_CONFIG_INFOW holds the level, then the union discriminant and a unique pointer to the arm.
        private static byte[] ChangeServiceConfig2(ServedClient Client, PortReply Served, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !Reader.TryReadUInt32(out uint Level) || !Reader.TryReadUInt32(out uint Arm))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (Arm == 0 || Arm > LastConfigLevel)
                return LrpcPacket.BuildFault(Message, RpcSInvalidTag);

            if (Arm != Level || !Reader.TryReadUInt32(out uint Referent))
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (Level != ConfigServiceSidInfo && Level != ConfigRequiredPrivilegesInfo)
                return null;

            byte[] Info = null;
            if (Referent != 0 && Level == ConfigServiceSidInfo)
            {
                if (!Reader.TryReadBytes(sizeof(uint), out ReadOnlySpan<byte> SidType))
                    return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                Info = SidType.ToArray();
            }
            else if (Referent != 0)
            {
                if (!Reader.TryReadUInt32(out uint Size) || !Reader.TryReadUInt32(out uint ListReferent))
                    return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                if (Size > MaximumRequiredPrivilegesBytes)
                    return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSInvalidBound);

                if (ListReferent != 0)
                {
                    if (!Reader.TryReadUInt32(out uint Count) || Count != Size || !Reader.TryReadBytes((int)Size, out ReadOnlySpan<byte> List))
                        return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);
                    Info = List.ToArray();
                }
            }

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            if (Opened is not ServiceContext Service)
                return BuildStatusReply(Message, ErrorInvalidHandle);

            if ((Service.Access & ServiceChangeConfig) == 0 || Service.HostServed)
                return BuildStatusReply(Message, ErrorAccessDenied);

            return Defer(Served, Message, Instance, new ScmWork
            {
                Kind = WorkKind.ChangeConfig2,
                Client = Client,
                Record = Service.Record,
                Lifetime = Service.Lifetime,
                InfoLevel = Level,
                Info = Info,
            });
        }

        private static uint ReadStatus(BinaryEmulator Instance, ServiceContext Service, Span<byte> Status)
            => ReadStatus(Instance, Service.Name, Service.HostServed, Service.Record, Service.Lifetime, Status);

        internal static uint ReadState(BinaryEmulator Instance, string Name, int Record, ulong Lifetime, out uint State)
        {
            Span<byte> Status = stackalloc byte[(int)StatusProcessBytes];
            Status.Clear();
            uint Error = ReadStatus(Instance, Name, false, Record, Lifetime, Status);
            State = BinaryPrimitives.ReadUInt32LittleEndian(Status.Slice(4));
            return Error;
        }

        private static uint ReadStatus(BinaryEmulator Instance, string Name, bool HostServed, int Record, ulong Lifetime, Span<byte> Status)
        {
            int HostIndex = HostServed ? FindHostServed(Name) : -1;
            if (HostIndex >= 0)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Status, HostServedServices[HostIndex].ServiceType);
                BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(4), ServiceState.Running);
                BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(8), HostServedServices[HostIndex].ControlsAccepted);
                return ErrorSuccess;
            }

            uint Error = ReadRun(Instance, Record, Lifetime, out ServiceRun Run, out bool Known);
            if (Error != ErrorSuccess)
                return Error;

            uint Type = Known && Run.ServiceType != 0 ? Run.ServiceType : ReadServiceType(Instance, Name);
            BinaryPrimitives.WriteUInt32LittleEndian(Status, Type);
            if (!Known)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(4), ServiceState.Stopped);
                BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(12), ServiceState.NeverStarted);
                return ErrorSuccess;
            }

            ScmRun.ProbeFromQuery(Instance, Record, Lifetime, Run);
            ServiceStatusCopy Copy = ScmRun.CopyStatus(Run);
            Copy.ServiceType = Type;
            WriteStatus(Status, Copy);
            return ErrorSuccess;
        }

        // Without the hive lock. Known is false when the record no longer belongs to this lifetime.
        internal static uint ReadRun(BinaryEmulator Instance, int Record, ulong Lifetime, out ServiceRun Run, out bool Known)
        {
            ScmDatabase Services;
            lock (Instance.WinHelper.Services.Sync)
                Services = Instance.WinHelper.Services.Database;

            Run = default;
            Known = false;
            ServiceEntry Entry = default;
            if (Services != null && !Services.TryRead(Record, out Entry))
                return ErrorNotEnoughMemory;

            Run = Entry.Run;
            Known = Services != null && Entry.Lifetime == Lifetime;
            return ErrorSuccess;
        }

        private static void WriteStatus(Span<byte> Status, in ServiceStatusCopy Value)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(Status, Value.ServiceType);
            BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(4), Value.State);
            BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(8), Value.ControlsAccepted);
            BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(12), Value.Win32ExitCode);
            BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(16), Value.ServiceSpecificExitCode);
            BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(20), Value.CheckPoint);
            BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(24), Value.WaitHint);
            BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(28), Value.ProcessId);
            BinaryPrimitives.WriteUInt32LittleEndian(Status.Slice(32), Value.ServiceFlags);
        }

        // NT: RQueryServiceStatus and RQueryServiceStatusEx.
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
                Error = ReadStatus(Instance, (ServiceContext)Opened, Status);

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

        // RQueryServiceConfig2W. The buffer holds the 32-bit layout with offsets, and sechost converts it.
        private static byte[] QueryServiceConfig2(ServedClient Client, in LrpcMessage Message, BinaryEmulator Instance)
        {
            Ndr20Reader Reader = new Ndr20Reader(Message.StubData);
            if (!Reader.TryReadContextHandle(out ReadOnlySpan<byte> Cookie) || !Reader.TryReadUInt32(out uint Level) || !Reader.TryReadUInt32(out uint BufferSize)
                || BufferSize > MaximumStatusBuffer)
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcXBadStubData);

            if (Level != 0 && Level <= LastConfigLevel && Level != ConfigRunLevelInfo && Level != ConfigServiceSidInfo && Level != ConfigRequiredPrivilegesInfo)
                return null;

            if (!Client.Contexts.TryGet(Cookie, out LrpcContext Opened))
                return LrpcPacket.BuildFault(Message, RpcXSsContextMismatch);

            uint Error = Opened is not ServiceContext Service ? ErrorInvalidHandle : (Service.Access & ServiceQueryConfig) == 0 ? ErrorAccessDenied : ErrorSuccess;
            uint Needed = 0;
            Ndr20Writer Writer = new Ndr20Writer(16 + (int)BufferSize);
            Writer.WriteUInt32(BufferSize);
            Span<byte> Buffer = Writer.Take((int)BufferSize);
            if (Error == ErrorSuccess)
                Error = ReadConfig2(Instance, ServicesKey + ((ServiceContext)Opened).Name, Level, Buffer, out Needed);

            Writer.AlignTo(4);
            Writer.WriteUInt32(Needed);
            Writer.WriteUInt32(Error);
            return LrpcPacket.BuildResponse(Message, Writer.Written);
        }

        private static uint ReadConfig2(BinaryEmulator Instance, string Key, uint Level, Span<byte> Buffer, out uint Needed)
        {
            Needed = 0;
            if (Level == ConfigServiceSidInfo)
            {
                Needed = sizeof(uint);
                if (Buffer.Length < sizeof(uint))
                    return ErrorInsufficientBuffer;

                BinaryPrimitives.WriteUInt32LittleEndian(Buffer, ScmRun.SidTypeOf(ReadDword(Instance, Key, "ServiceSidType")));
                return ErrorSuccess;
            }

            if (Level != ConfigRequiredPrivilegesInfo)
                return ErrorInvalidLevel;

            Needed = sizeof(uint);
            byte[] List = null;
            if (Instance.WinHelper.TryReadRegistryValue(Key, "RequiredPrivileges", out ValueNode Value))
            {
                List = Value.Data ?? Array.Empty<byte>();
                uint Error = CheckPrivilegeList(List);
                if (Error != ErrorSuccess)
                    return Error;
                Needed += (uint)List.Length;
            }

            if (Buffer.Length < Needed)
                return ErrorInsufficientBuffer;

            BinaryPrimitives.WriteUInt32LittleEndian(Buffer, List != null ? sizeof(uint) : 0u);
            List?.CopyTo(Buffer.Slice(sizeof(uint)));
            return ErrorSuccess;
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

            // A service waiting for deletion goes with its last handle, so the close answers after the release. The
            // kept request must fit the cleanup slot.
            ScmWork Release = new ScmWork { Kind = WorkKind.Release, Client = Client, Record = Service.Record, Lifetime = Service.Lifetime };
            if (Message.StubData.Length > HostJobs.CleanupSlotBytes / 2 || Served.TakeDeferredAnswer() is not DeferredAnswer Answer)
            {
                Service.Rundown(Instance);
                return BuildHandleReply(Message, default, ErrorSuccess);
            }

            Release.Answer = Answer;
            return Start(Served, Message, Instance, Release, UsesReservation: true);
        }

        private static byte[] Defer(PortReply Served, in LrpcMessage Message, BinaryEmulator Instance, ScmWork Work)
        {
            Work.Answer = Served.TakeDeferredAnswer();
            if (Work.Answer == null)
            {
                Utils.LogError($"[-] SCM: svcctl call {Message.ProcNumber} cannot wait for its answer here.");
                if (Work.HoldsCleanup)
                    Instance.WinHelper.HostJobs.ReturnCleanup();
                return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
            }

            return Start(Served, Message, Instance, Work, UsesReservation: false);
        }

        private static byte[] Start(PortReply Served, in LrpcMessage Message, BinaryEmulator Instance, ScmWork Work, bool UsesReservation)
        {
            Work.Request = Message;
            Prepare(Instance, Work);
            bool Started = UsesReservation ? Work.Jobs.TryStartCleanup(Work) : Work.Jobs.TryStart(Work, RetainedBytes(Message.StubData.Length, Work.Kind));
            if (Started)
                return null;

            if (Work.HoldsCleanup)
                Instance.WinHelper.HostJobs.ReturnCleanup();
            AlpcMessaging.AbandonDeferredAnswer(Instance, Work.Answer, WakeSender: false);
            Served.Deferred = null;
            return LrpcPacket.BuildFault(Message, LrpcPacket.RpcSServerUnavailable);
        }

        private static void Prepare(BinaryEmulator Instance, ScmWork Work)
        {
            Work.Services = Instance.WinHelper.Services;
            Work.Jobs = Instance.WinHelper.HostJobs;
            Work.SystemHive = FindSystemHive(Instance);
            PrepareRelease(Instance);
        }

        // Caller holds KernelLock.
        internal static void PrepareRelease(BinaryEmulator Instance)
        {
            ScmServices Services = Instance.WinHelper.Services;
            if (Services.ReleaseRegistered)
                return;

            Services.ReleaseRegistered = true;
            Instance.WinHelper.HostJobs.RegisterRelease(() => ReleaseDatabase(Services));
        }

        internal static bool IsHostServed(string Name) => FindHostServed(Name) >= 0;

        // Under KernelLock. The caller's cleanup slot pays for the job; a refused start leaves the reference to the
        // guest-end release.
        internal static void StartRelease(BinaryEmulator Instance, int Record, ulong Lifetime)
        {
            ScmWork Release = new ScmWork { Kind = WorkKind.Release, Record = Record, Lifetime = Lifetime };
            Prepare(Instance, Release);
            Release.Jobs.TryStartCleanup(Release);
        }

        internal static Hive FindSystemHive(BinaryEmulator Instance)
        {
            foreach (Hive Mounted in Instance.WinHelper.RegManager.MachineHives)
            {
                if (string.Equals(Mounted.NtMountPoint, SystemMount, StringComparison.OrdinalIgnoreCase))
                    return Mounted;
            }

            return null;
        }

        internal static ScmDatabase OpenDatabase(ScmServices Attached, Hive SystemHive)
        {
            lock (Attached.Sync)
            {
                if (Attached.Database == null && !Attached.Failed && SystemHive != null)
                {
                    Attached.Database = ScmDatabase.Open(SystemHive, out bool LockTimedOut);
                    Attached.Failed = Attached.Database == null && !LockTimedOut;
                }

                return Attached.Database;
            }
        }

        // Off KernelLock, under the SYSTEM hive lock only.
        private static void Run(ScmWork Work)
        {
            ScmDatabase Services = OpenDatabase(Work.Services, Work.SystemHive);
            if (Services == null)
            {
                Work.Error = ErrorNotEnoughMemory;
                return;
            }

            Work.MountPoint = Services.MountPoint;

            // A release must not be lost to a busy hive, so it tries again before it gives up.
            int Attempts = Work.Kind == WorkKind.Release ? ReleaseLockAttempts : 1;
            bool Entered = false;
            for (int Attempt = 0; Attempt < Attempts && !Entered; Attempt++)
                Entered = Services.Enter(Work.Changes);

            if (!Entered)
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
                    WorkKind.ChangeConfig2 => RunChangeConfig2(Services, Work),
                    _ => RunRelease(Services, Work),
                };
            }
            finally
            {
                Services.Exit();
            }
        }

        internal static void FinalizeReleased(ScmDatabase Services, List<HiveChange> Changes)
        {
            List<int> Marked = Services.ChangedDeletePending();
            if (Marked == null)
                return;

            foreach (int Record in Marked)
            {
                if (Services.LifetimeOf(Record) != 0 && (Services.FlagsOf(Record) & ScmDatabase.FlagDeletePending) != 0)
                    FinalizeIfUnused(Services, Services.NameOf(Record), Record, Changes);
            }
        }

        // A key that waits for deletion and has no open handle left is gone, as it is after the last close natively.
        private static bool FinalizeIfUnused(ScmDatabase Services, string Name, int Record, List<HiveChange> Changes)
        {
            if (Record >= 0 && Services.IsInUse(Record))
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
                if (Record >= 0 && !Services.IsInUse(Record))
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

            string SecurityKey = ScmDatabase.KeyPath(Name) + "\\Security";
            if (Services.View.TryGetValueLength(SecurityKey, SecurityValue, out int DescriptorLength) && DescriptorLength > MaximumDescriptorBytes)
                return ErrorNotEnoughMemory;

            byte[] Descriptor = Services.View.TryGetValue(SecurityKey, SecurityValue, out ValueNode Security) && Security.Data != null
                ? Security.Data
                : DefaultServiceDescriptor;

            if (Record < 0)
                Record = Services.ClaimRecord(Name, out _);
            if (Record < 0 || !Services.AddReference(Record))
                return ErrorNotEnoughMemory;

            Work.Record = Record;
            Work.Lifetime = Services.LifetimeOf(Record);
            Work.Descriptor = Descriptor;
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
            else if (Record >= 0 && !Services.IsInUse(Record))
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

        // The checks and their order follow RChangeServiceConfig2W and ScWritePrivileges.
        private static uint RunChangeConfig2(ScmDatabase Services, ScmWork Work)
        {
            if (Services.LifetimeOf(Work.Record) != Work.Lifetime)
                return ErrorInvalidHandle;

            if ((Services.FlagsOf(Work.Record) & ScmDatabase.FlagDeletePending) != 0)
                return ErrorServiceMarkedForDelete;

            string Name = Services.NameOf(Work.Record);
            uint Type = Services.TryGetValue(Name, "Type", out ValueNode TypeValue) && TypeValue.Data is { Length: >= 4 } ? BinaryPrimitives.ReadUInt32LittleEndian(TypeValue.Data) : 0;
            if ((Type & (ServiceTypeUserInstance | ServiceTypePackage)) != 0)
                return ErrorInvalidParameter;

            byte[] Info = Work.Info;
            if (Info == null)
                return ErrorSuccess;

            string Key = ScmDatabase.KeyPath(Name);
            if (Work.InfoLevel == ConfigServiceSidInfo)
            {
                uint SidType = BinaryPrimitives.ReadUInt32LittleEndian(Info);
                if ((SidType & ~3u) != 0 || SidType == 2 || (Type & ServiceTypeWin32) == 0)
                    return ErrorInvalidParameter;

                return Services.Update(Writer => Writer.TrySetValue(Key, "ServiceSidType", WinSysHelper.RegDword, Info), Work.Changes) ? ErrorSuccess : ErrorNotEnoughMemory;
            }

            if (Info.Length < sizeof(char))
                return ErrorInvalidParameter;

            if (BinaryPrimitives.ReadUInt16LittleEndian(Info) == 0)
            {
                bool Removed = Services.Update(Writer => !Writer.TryGetValue(Key, "RequiredPrivileges", out _) || Writer.TryDeleteValue(Key, "RequiredPrivileges"), Work.Changes);
                return Removed ? ErrorSuccess : ErrorNotEnoughMemory;
            }

            uint Error = CheckPrivilegeList(Info);
            if (Error != ErrorSuccess)
                return Error;

            if ((Type & ServiceTypeWin32) == 0)
                return ErrorInvalidParameter;

            return Services.Update(Writer => Writer.TrySetValue(Key, "RequiredPrivileges", WinSysHelper.RegMultiSz, Info), Work.Changes) ? ErrorSuccess : ErrorNotEnoughMemory;
        }

        private static uint RunRelease(ScmDatabase Services, ScmWork Work)
        {
            if (Work.Record < 0 || Services.LifetimeOf(Work.Record) != Work.Lifetime)
                return ErrorSuccess;

            Services.ReleaseReference(Work.Record, Work.Lifetime);
            if (Services.IsInUse(Work.Record))
                return ErrorSuccess;

            if ((Services.FlagsOf(Work.Record) & ScmDatabase.FlagDeletePending) != 0)
                FinalizeIfUnused(Services, Services.NameOf(Work.Record), Work.Record, Work.Changes);
            else
                Services.FreeRecord(Work.Record);

            return ErrorSuccess;
        }

        // Under KernelLock. The slot of an Open or Create goes to its delivered context, else it pays for the release of
        // the reference the call took, else it goes back. Exactly once.
        private static void HandOffSlot(ScmWork Work, BinaryEmulator Instance, bool Delivered)
        {
            Work.SlotHanded = true;
            if (Delivered)
                return;

            if (Work.Record >= 0)
                StartRelease(Instance, Work.Record, Work.Lifetime);
            else
                Work.Jobs.ReturnCleanup();
        }

        // Under KernelLock, from the pass.
        private static void CompleteWork(ScmWork Work, BinaryEmulator Instance)
        {
            if (Work.Opened != null)
            {
                bool Open = Work.Error == ErrorSuccess && Work.Record >= 0;
                HandOffSlot(Work, Instance, Open);
                if (!Work.Opened(Instance, Work.Error, Work.Record, Work.Lifetime) && Open)
                    StartRelease(Instance, Work.Record, Work.Lifetime);
                return;
            }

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
                    bool Delivered = false;
                    try
                    {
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

                        Delivered = Work.Answer.Send(Instance, Reply);
                    }
                    finally
                    {
                        if (Context != null && !Delivered)
                            Work.Client.Contexts.TryRemove(Cookie, out _);

                        HandOffSlot(Work, Instance, Context != null && Delivered);
                    }

                    break;
                }

                case WorkKind.Delete:
                    Work.Answer.Send(Instance, BuildStatusReply(Message, Work.Error));
                    break;

                case WorkKind.ChangeConfig:
                    Work.Answer.Send(Instance, BuildTagReply(Message, Work.Config.TagRequested, Work.Tag, Work.Error));
                    break;

                case WorkKind.ChangeConfig2:
                    Work.Answer.Send(Instance, BuildStatusReply(Message, Work.Error));
                    break;

                // NT closes the handle whatever happens to the service. A reference the release could not drop
                // goes with the guest-end release.
                default:
                    Work.Answer.Send(Instance, BuildHandleReply(Message, default, ErrorSuccess));
                    break;
            }
        }

        // Runs at guest end after all calls retire. If the hive lock stays busy, a later host exit check cleans up.
        private static void ReleaseDatabase(ScmServices Attached)
        {
            ScmDatabase Services;
            lock (Attached.Sync)
            {
                Services = Attached.Database;
                Attached.Database = null;
                Attached.Failed = true;
            }

            if (Services == null)
                return;

            List<HiveChange> Changes = new List<HiveChange>();
            bool Entered = false;
            for (int Attempt = 0; Attempt < ReleaseLockAttempts && !Entered; Attempt++)
                Entered = Services.Enter(Changes);

            if (!Entered)
            {
                Utils.LogError("[-] SCM: the SYSTEM hive lock stayed taken, so this process keeps its service handles until it ends.");
            }
            else
            {
                try
                {
                    HashSet<int> Records = new HashSet<int>();
                    if (Attached.Own != null)
                    {
                        ScmRun.EndOwn(Services, Attached.Own, ScmRun.KeptAnswer(Attached));
                        Records.Add(Attached.Own.Record);
                    }

                    Services.ReleaseOwnReferences(Records);
                    ScmRun.DropOwnResults(Services, Records);
                    foreach (int Record in Records)
                    {
                        if (Services.LifetimeOf(Record) == 0 || Services.IsInUse(Record))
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

        internal static string[] SplitMultiString(byte[] Data)
        {
            string Text = Encoding.Unicode.GetString(Data, 0, Data.Length & ~1);
            return Text.Split('\0', StringSplitOptions.RemoveEmptyEntries);
        }

        // ScValidateMultiSZ, then every name before the first empty one is a privilege services.exe knows.
        private static uint CheckPrivilegeList(ReadOnlySpan<byte> List)
        {
            if ((List.Length & 1) != 0 || List.Length < 2 * sizeof(char))
                return ErrorInvalidParameter;

            ReadOnlySpan<char> Text = MemoryMarshal.Cast<byte, char>(List);
            if (Text[^1] != '\0' || Text[^2] != '\0')
                return ErrorInvalidParameter;

            while (Text[0] != '\0')
            {
                int End = Text.IndexOf('\0');
                if (PrivilegeMasks.LuidOf(Text.Slice(0, End)) == 0)
                    return ErrorNoSuchPrivilege;
                Text = Text.Slice(End + 1);
            }

            return ErrorSuccess;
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

        // NDR: [string] includes a terminator. [range] bounds conformance.
        private static bool TryReadString(ref Ndr20Reader Reader, int MaximumChars, out string Value)
        {
            Value = null;
            if (!Reader.TryReadUInt32(out uint MaxCount) || !Reader.TryReadUInt32(out uint Offset) || !Reader.TryReadUInt32(out uint ActualCount)
                || MaxCount > (uint)MaximumChars || Offset != 0 || ActualCount == 0 || ActualCount > MaxCount
                || !Reader.TryReadBytes((int)ActualCount * 2, out ReadOnlySpan<byte> Chars) || BinaryPrimitives.ReadUInt16LittleEndian(Chars.Slice(Chars.Length - 2)) != 0)
                return false;

            ReadOnlySpan<char> Text = MemoryMarshal.Cast<byte, char>(Chars);
            int End = Text.IndexOf('\0');
            Value = new string(Text.Slice(0, End));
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
