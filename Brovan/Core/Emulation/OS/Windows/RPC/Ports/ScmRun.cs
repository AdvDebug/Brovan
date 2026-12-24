using System.Buffers.Binary;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed record ServiceAttempt(int Record, ulong Lifetime, ulong Attempt, string Name, string[] Arguments, string[] Environment);
}

namespace Brovan.Core.Emulation.OS.Windows.RPC.Ports
{
    internal abstract class ServiceWaiter
    {
        internal int Record;
        internal ulong Lifetime;
        internal bool Retry;
        internal bool Expiring;

        // The scheduler pass sets Ended. Admission and claim read it under the hive lock.
        internal bool Ended;

        // This reservation guarantees a host job slot for result cleanup.
        internal bool HoldsCleanup;
    }

    internal abstract class ServiceStartWaiter : ServiceWaiter
    {
        internal string[] Arguments;

        // The launch job writes Attempt, or RunningAttempt with 1056. The scheduler pass reads them.
        internal ulong Attempt;
        internal ulong RunningAttempt;

        internal abstract void Complete(BinaryEmulator Instance, uint Result);
    }

    // Body runs under the SYSTEM hive lock without KernelLock. Then runs on the scheduler pass.
    internal sealed class ScmCommit : HostJob
    {
        internal ScmServices Services;
        internal Hive SystemHive;
        internal Func<ScmDatabase, uint> Body;
        internal Action<BinaryEmulator, uint> Then;
        internal uint Result = ScmRun.ErrorNotEnoughMemory;
        internal bool ReadsHive;
        internal readonly List<HiveChange> Changes = new List<HiveChange>();
        internal string MountPoint;

        internal override Task RunAsync(CancellationToken Token)
        {
            ScmDatabase Database = ScmPortHandler.OpenDatabase(Services, SystemHive);
            if (Database == null || !Database.Enter(Changes, ReadsHive))
            {
                Utils.LogError("[-] SCM: a service state change could not take the SYSTEM hive lock.");
                return Task.CompletedTask;
            }

            MountPoint = Database.MountPoint;
            try
            {
                Result = Body(Database);
                ScmPortHandler.FinalizeReleased(Database, Changes);
            }
            finally
            {
                Database.Exit();
            }

            return Task.CompletedTask;
        }

        internal override void Complete(BinaryEmulator Instance)
        {
            if (Changes.Count != 0 && MountPoint != null)
                Instance.WinHelper.NoteHiveChanges(MountPoint, Changes);

            if (Failure != null)
            {
                Utils.LogError($"[-] SCM: a service state change failed: {Failure.Message}");
                Result = ScmRun.ErrorNotEnoughMemory;
            }

            Then?.Invoke(Instance, Result);
        }
    }

    internal sealed class ScmLaunch : HostJob
    {
        internal ScmServices Services;
        internal Hive SystemHive;
        internal ServiceStartWaiter Waiter;
        internal List<string> EmulatorOptions;
        internal uint Error;

        private readonly List<HiveChange> Changes = new List<HiveChange>();
        private string MountPoint;

        internal override bool LongRunning => true;

        internal override Task RunAsync(CancellationToken Token)
        {
            ScmDatabase Database = ScmPortHandler.OpenDatabase(Services, SystemHive);
            if (Database == null || !Database.Enter(Changes))
            {
                Error = ScmRun.ErrorNotEnoughMemory;
                return Task.CompletedTask;
            }

            ScmRun.Launch Admitted;
            MountPoint = Database.MountPoint;
            try
            {
                Error = ScmRun.Admit(Database, Waiter, out Admitted);
            }
            finally
            {
                Database.Exit();
            }

            if (Error != ScmRun.ErrorSuccess || Admitted == null)
                return Task.CompletedTask;

            Volatile.Write(ref Waiter.Attempt, Admitted.Service.Attempt);
            ScmRun.Spawn(Services, SystemHive, Changes, Admitted, EmulatorOptions, Token);
            return Task.CompletedTask;
        }

        internal override void Complete(BinaryEmulator Instance)
        {
            if (Changes.Count != 0 && MountPoint != null)
                Instance.WinHelper.NoteHiveChanges(MountPoint, Changes);

            if (Failure != null)
            {
                Utils.LogError($"[-] SCM: a service start failed: {Failure.Message}");
                if (Volatile.Read(ref Waiter.Attempt) == 0)
                    Error = ScmRun.ErrorNotEnoughMemory;
            }

            ScmRun.Launched(Instance, this);
        }

        internal override void Discard()
        {
            Volatile.Write(ref Waiter.Ended, true);
        }
    }

    internal static partial class ScmRun
    {
        internal const uint ErrorSuccess = 0;
        internal const uint ErrorPathNotFound = 3;
        internal const uint ErrorInvalidHandle = 6;
        internal const uint ErrorNotEnoughMemory = 8;
        internal const uint ErrorNotSupported = 50;
        internal const uint ErrorBrokenPipe = 109;
        internal const uint ErrorRequestTimeout = 1053;
        internal const uint ErrorAlreadyRunning = 1056;
        internal const uint ErrorServiceDisabled = 1058;
        internal const uint ErrorProcessStartFailed = 1066;
        internal const uint ErrorProcessAborted = 1067;
        internal const uint ErrorDependencyFail = 1068;
        internal const uint ErrorLogonFailed = 1069;
        internal const uint ErrorIncompatibleServicePrivilege = 1297;
        internal const uint ErrorInvalidParameter = 87;
        private const uint ServiceSidTypeNone = 0;
        private const uint ServiceSidTypeUnrestricted = 1;
        private const uint ServiceSidTypeRestricted = 3;
        internal const uint ErrorMarkedForDelete = 1072;
        internal const uint ErrorSequenceMismatch = 776;

        internal const uint ErrorRetry = uint.MaxValue;

        internal const uint ServiceTypeOwnProcess = 0x10;
        internal const uint ServiceTypeInteractive = 0x100;
        internal const uint ServiceTypeUserService = 0x400;

        private const uint StartWaitHint = 2000;

        private const int DefaultPipeTimeoutMilliseconds = 30000;
        private const int RecheckMilliseconds = 1000;
        private const int ProbeMilliseconds = 1000;

        // A process of another session changes the same table and rings nobody here.
        private const int OtherSessionMilliseconds = 50;
        private const int ProbedHoldersLimit = 64;

        private const string ControlKey = "\\ControlSet001\\Control";
        private const string LocalSystem = "LocalSystem";
        private const string SystemDirectory = "\\system32";

        internal sealed record Launch(ServiceAttempt Service, string ImagePath, string CommandLine, long Deadline, PrivilegeMasks Privileges, bool HasServiceSid);

        internal static long Now => Environment.TickCount64;

        internal static bool IsDue(WinSysHelper Helper) => DelayMs(Helper) == HostWorkDelay.Due;

        // Called without KernelLock.
        internal static int DelayMs(WinSysHelper Helper)
        {
            ScmServices Services = Helper.Services;
            if (Volatile.Read(ref Services.Pending) == 0)
                return HostWorkDelay.Quiet;

            int Delay = HostWorkDelay.Until(Volatile.Read(ref Services.DueAt), Now);
            ScmDatabase Database = Volatile.Read(ref Services.Database);
            if (Database == null)
                return Delay;

            return Database.ChangeCount != Volatile.Read(ref Services.SeenChange) ? HostWorkDelay.Due : Math.Min(Delay, OtherSessionMilliseconds);
        }

        internal static bool Waits(WinSysHelper Helper) => Volatile.Read(ref Helper.Services.Pending) != 0;

        private static void UpdatePending(ScmServices Services)
        {
            bool Instance = Services.Own != null && !Services.Ended;
            Volatile.Write(ref Services.Pending, Services.Starts.Count + Services.Controls.Count + Services.Unreleased.Count + (Instance ? 1 : 0));
        }

        // Caller holds KernelLock.
        internal static bool Start(BinaryEmulator Instance, ServiceStartWaiter Waiter)
        {
            HostJobs Jobs = Instance.WinHelper.HostJobs;
            if (!Jobs.TryReserveCleanup())
                return false;

            if (!TryStartLaunch(Instance, Waiter))
            {
                Jobs.ReturnCleanup();
                return false;
            }

            Waiter.HoldsCleanup = true;

            ScmServices Services = Instance.WinHelper.Services;
            Services.Starts.Add(Waiter);
            UpdatePending(Services);
            return true;
        }

        private static bool TryStartLaunch(BinaryEmulator Instance, ServiceStartWaiter Waiter)
        {
            Waiter.Retry = false;
            ScmLaunch Job = new ScmLaunch
            {
                Services = Instance.WinHelper.Services,
                SystemHive = ScmPortHandler.FindSystemHive(Instance),
                Waiter = Waiter,
                EmulatorOptions = GuestProcessLauncher.EmulatorOptions(Instance),
            };

            ScmPortHandler.PrepareRelease(Instance);
            return Instance.WinHelper.HostJobs.TryStart(Job, LaunchBytes(Waiter));
        }

        private static long LaunchBytes(ServiceStartWaiter Waiter)
        {
            long Bytes = 8192;
            foreach (string Argument in Waiter.Arguments)
                Bytes += 2L * Argument.Length + 16;
            return Bytes;
        }

        internal static void Launched(BinaryEmulator Instance, ScmLaunch Job)
        {
            ServiceStartWaiter Waiter = Job.Waiter;
            ulong Attempt = Volatile.Read(ref Waiter.Attempt);
            if (Waiter.Ended)
            {
                ReleaseResult(Instance, Waiter, ServiceResultKind.Start, Attempt, Detach);
                return;
            }

            if (Job.Error == ErrorRetry)
            {
                Waiter.Retry = true;
                Volatile.Write(ref Instance.WinHelper.Services.DueAt, Now + RecheckMilliseconds);
                return;
            }

            if (Job.Error != ErrorSuccess || Attempt == 0)
                Finish(Instance, Waiter, Job.Error != ErrorSuccess ? Job.Error : ErrorNotEnoughMemory, 0);
        }

        private static void Finish(BinaryEmulator Instance, ServiceStartWaiter Waiter, uint Result, ulong Attempt)
        {
            if (!End(Instance, Waiter))
                return;

            Waiter.Complete(Instance, Result);
            ReleaseResult(Instance, Waiter, ServiceResultKind.Start, Attempt, FreeResult);
        }

        private static void ReleaseResult(BinaryEmulator Instance, ServiceWaiter Waiter, ServiceResultKind Kind, ulong Key,
            Func<ScmDatabase, int, ulong, ServiceResultKind, ulong, uint> Release)
        {
            if (!Waiter.HoldsCleanup)
                return;

            Waiter.HoldsCleanup = false;
            HostJobs Jobs = Instance.WinHelper.HostJobs;
            if (Key == 0)
            {
                Jobs.ReturnCleanup();
                return;
            }

            int Record = Waiter.Record;
            ulong Lifetime = Waiter.Lifetime;
            Func<ScmDatabase, uint> Body = Database => Release(Database, Record, Lifetime, Kind, Key);
            ScmCommit Job = new ScmCommit
            {
                Services = Instance.WinHelper.Services,
                SystemHive = ScmPortHandler.FindSystemHive(Instance),
                Body = Body,
                Then = (Done, Result) => KeepUnreleased(Done, Body, Result),
            };

            ScmPortHandler.PrepareRelease(Instance);
            if (!Jobs.TryStartCleanup(Job))
            {
                Utils.LogError("[-] SCM: the result slot of a service start or control could not be released.");
                KeepUnreleased(Instance, Body, ErrorNotEnoughMemory);
            }
        }

        private static void KeepUnreleased(BinaryEmulator Instance, Func<ScmDatabase, uint> Body, uint Result)
        {
            if (Result == ErrorSuccess)
                return;

            ScmServices Services = Instance.WinHelper.Services;
            Services.Unreleased.Add(Body);
            UpdatePending(Services);
            Volatile.Write(ref Services.DueAt, Now + RecheckMilliseconds);
        }

        private static bool End(BinaryEmulator Instance, ServiceWaiter Waiter)
        {
            if (Waiter.Ended)
                return false;

            Volatile.Write(ref Waiter.Ended, true);
            ScmServices Services = Instance.WinHelper.Services;
            if (Waiter is ServiceStartWaiter Start)
                Services.Starts.Remove(Start);
            else
                Services.Controls.Remove((ServiceControlWaiter)Waiter);
            UpdatePending(Services);
            return true;
        }

        // Caller holds KernelLock. The start continues after the caller leaves.
        internal static void Abandon(BinaryEmulator Instance, ServiceStartWaiter Waiter)
        {
            if (!End(Instance, Waiter))
                return;

            ulong Attempt = Volatile.Read(ref Waiter.Attempt);
            if (Attempt != 0 || Waiter.Retry)
                ReleaseResult(Instance, Waiter, ServiceResultKind.Start, Attempt, Detach);
        }

        private static uint Detach(ScmDatabase Database, int Record, ulong Lifetime, ServiceResultKind Kind, ulong Key)
        {
            if (Database.LifetimeOf(Record) != Lifetime)
                return ErrorSuccess;

            ref ServiceRun Run = ref Database.Edit(Record).Run;
            ref ServiceResult Result = ref FindResult(ref Run, Kind, Key, out bool Found);
            if (!Found)
                return ErrorSuccess;

            if (Result.Landed != 0)
                Result = default;
            else
                Result.Detached = 1;
            return ErrorSuccess;
        }

        // Caller holds the hive lock.
        internal static uint Admit(ScmDatabase Database, ServiceStartWaiter Waiter, out Launch Admitted)
        {
            Admitted = null;
            if (Volatile.Read(ref Waiter.Ended))
                return ErrorSuccess;

            int Record = Waiter.Record;
            if ((uint)Record >= (uint)Database.Capacity || Database.LifetimeOf(Record) != Waiter.Lifetime)
                return ErrorInvalidHandle;

            string Name = Database.NameOf(Record);
            if (ReadDword(Database, Name, "Start") == 4)
                return ErrorServiceDisabled;
            if ((Database.FlagsOf(Record) & ScmDatabase.FlagDeletePending) != 0 || ReadDword(Database, Name, "DeleteFlag") != 0)
                return ErrorMarkedForDelete;
            if ((ReadDword(Database, Name, "Type") & ServiceTypeUserService) != 0)
                return ErrorNotSupported;

            ReconcileDead(Database, Record);
            ref readonly ServiceRun Current = ref Database.Current(Record).Run;
            if (Current.State != ServiceState.Stopped || Current.Phase != ServiceRunPhase.None)
            {
                Volatile.Write(ref Waiter.RunningAttempt, Current.Attempt);
                return ErrorAlreadyRunning;
            }

            uint Refused = CheckServed(Database, Name);
            if (Refused != ErrorSuccess)
                return Refused;

            Refused = PrivilegesOf(Database, Name, out PrivilegeMasks Privileges);
            if (Refused != ErrorSuccess)
                return Refused;

            int Slot = FindFreeResult(Database, Record);
            int Departure = FindFreeDeparture(Database, Record);
            if (Slot < 0 || Departure < 0)
                return ErrorRetry;

            if (!TryReadString(Database, Name, "ImagePath", out string CommandLine) || string.IsNullOrWhiteSpace(CommandLine))
                return ErrorPathNotFound;

            int Timeout = PipeTimeout(Database, Name);
            string[] Environment = TryReadMultiString(Database, Name, "Environment", out string[] Pairs) ? Pairs : Array.Empty<string>();
            string Expanded = RpcssLaunch.ExpandSystemVariables(CommandLine);
            string ImagePath = GuestProcessLauncher.FindImage(Expanded);

            ulong Attempt = Database.NextSequence();
            ref ServiceRun Run = ref Database.Edit(Record).Run;
            Run.ServiceType = ReadDword(Database, Name, "Type");
            Run.State = ServiceState.StartPending;
            Run.ControlsAccepted = 0;
            Run.Win32ExitCode = 0;
            Run.ServiceSpecificExitCode = 0;
            Run.CheckPoint = 0;
            Run.WaitHint = StartWaitHint;
            Run.ServiceFlags = 0;
            Run.Phase = ServiceRunPhase.Launching;
            Run.Attempt = Attempt;
            Run.Launcher = GuestSession.OwnHolder;
            Run.Holder = 0;
            Run.ProcessId = 0;
            Run.Deadline = Now + Timeout;
            Run.StartSequence = 0;
            Run.Results[Slot] = new ServiceResult { Kind = ServiceResultKind.Start, Owner = GuestSession.OwnHolder, Key = Attempt };

            ServiceAttempt Service = new ServiceAttempt(Record, Waiter.Lifetime, Attempt, Name, Waiter.Arguments, Environment);
            Admitted = new Launch(Service, ImagePath, Expanded, Run.Deadline, Privileges, SidTypeOf(ReadDword(Database, Name, "ServiceSidType")) == ServiceSidTypeUnrestricted);
            return ErrorSuccess;
        }

        // NT: services.exe checks each listed privilege against the service token and stops at a name it does not know
        // (ScCheckPrivilegesInToken). It then removes every privilege not listed, except SeChangeNotify (ScRemovePrivileges).
        private static uint PrivilegesOf(ScmDatabase Database, string Name, out PrivilegeMasks Privileges)
        {
            Privileges = LogonPrivileges.ServicesProcess;
            if (!TryReadMultiString(Database, Name, "RequiredPrivileges", out string[] Required))
                return ErrorSuccess;

            if (Required.Length == 0)
                return ErrorInvalidParameter;

            ulong Keep = PrivilegeMasks.Bit(PrivilegeMasks.ChangeNotify);
            bool Checking = true;
            foreach (string Listed in Required)
            {
                uint Luid = PrivilegeMasks.LuidOf(Listed);
                if (Luid == 0)
                {
                    Checking = false;
                    continue;
                }

                if (Checking && (Privileges.Present & PrivilegeMasks.Bit(Luid)) == 0)
                {
                    Utils.LogError($"[-] SCM: {Name} requires {Listed}, which its token does not hold.");
                    return ErrorIncompatibleServicePrivilege;
                }

                Keep |= PrivilegeMasks.Bit(Luid);
            }

            Privileges = Privileges.Keep(Keep);
            return ErrorSuccess;
        }

        // NT: services.exe keeps 0 for a stored value outside the defined ones (ScReadServiceSidType).
        internal static uint SidTypeOf(uint Stored) => Stored is ServiceSidTypeUnrestricted or ServiceSidTypeRestricted ? Stored : ServiceSidTypeNone;

        private static WinToken ServiceToken(Launch Admitted) => new WinToken
        {
            Type = TokenType.Primary,
            User = User.System,
            SessionId = WinToken.InteractiveSessionId,
            InitialPrivileges = Admitted.Privileges,
            ServiceLogon = Admitted.HasServiceSid ? ServiceLogon.For(Admitted.Service.Name) : null,
        };

        private static uint CheckServed(ScmDatabase Database, string Name)
        {
            uint Type = ReadDword(Database, Name, "Type") & ~ServiceTypeInteractive;
            if (Type != ServiceTypeOwnProcess)
            {
                Utils.LogError($"[-] SCM: {Name} has service type 0x{Type:X}, and only own-process services are started.");
                return ErrorNotSupported;
            }

            if (TryReadString(Database, Name, "ObjectName", out string Account) && !string.IsNullOrEmpty(Account)
                && !string.Equals(Account, LocalSystem, StringComparison.OrdinalIgnoreCase))
            {
                Utils.LogError($"[-] SCM: {Name} runs as {Account}, and only LocalSystem services are started.");
                return ErrorLogonFailed;
            }

            if (SidTypeOf(ReadDword(Database, Name, "ServiceSidType")) == ServiceSidTypeRestricted)
            {
                Utils.LogError($"[-] SCM: {Name} asks for a restricted service SID, which is not given.");
                return ErrorLogonFailed;
            }

            if (TryReadMultiString(Database, Name, "DependOnGroup", out string[] Groups) && Groups.Length != 0)
            {
                Utils.LogError($"[-] SCM: {Name} depends on a service group, and group starts are not served.");
                return ErrorDependencyFail;
            }

            if (TryReadMultiString(Database, Name, "DependOnService", out string[] Dependencies))
            {
                foreach (string Dependency in Dependencies)
                {
                    if (ScmPortHandler.IsHostServed(Dependency))
                        continue;

                    int Other = Database.FindRecord(Dependency);
                    if (Other >= 0)
                        ReconcileDead(Database, Other);
                    if (Other < 0 || Database.Current(Other).Run.State != ServiceState.Running)
                    {
                        Utils.LogError($"[-] SCM: {Name} depends on {Dependency}, which is not running and is not started for it.");
                        return ErrorDependencyFail;
                    }
                }
            }

            return ErrorSuccess;
        }

        private static int ServicesPipeTimeout(ScmDatabase Database)
        {
            uint Value = Database.View.TryGetValue(ControlKey, "ServicesPipeTimeout", out ValueNode Global) && Global.Data is { Length: >= 4 }
                ? BinaryPrimitives.ReadUInt32LittleEndian(Global.Data) : 0;
            return Value != 0 && Value <= int.MaxValue ? (int)Value : DefaultPipeTimeoutMilliseconds;
        }

        // NT: a larger per-service timeout overrides ServicesPipeTimeout for the first response.
        private static int PipeTimeout(ScmDatabase Database, string Name)
        {
            int Timeout = ServicesPipeTimeout(Database);
            uint Own = ReadDword(Database, Name, "ServicesPipeTimeout");
            return Own > (uint)Timeout && Own <= int.MaxValue ? (int)Own : Timeout;
        }

        // NT: ServicesPipeTimeout also applies to the start control.
        internal static int ControlTimeout(ScmDatabase Database) => ServicesPipeTimeout(Database);

        private static int FindFreeResult(ScmDatabase Database, int Record)
        {
            for (int Pass = 0; Pass < 2; Pass++)
            {
                for (int Index = 0; Index < ServiceRun.ResultCount; Index++)
                {
                    if (Database.Current(Record).Run.Results[Index].Kind == ServiceResultKind.Free)
                        return Index;
                }

                ReapResults(Database, Record);
            }

            return -1;
        }

        private static void ReapResults(ScmDatabase Database, int Record)
        {
            for (int Index = 0; Index < ServiceRun.ResultCount; Index++)
            {
                ServiceResult Result = Database.Current(Record).Run.Results[Index];
                if (Result.Landed != 0 && (Result.Detached != 0 || !GuestSession.MayHolderBeAlive(Result.Owner)))
                    Database.Edit(Record).Run.Results[Index] = default;
            }
        }

        private static int FindFreeDeparture(ScmDatabase Database, int Record)
        {
            for (int Index = 0; Index < ServiceRun.DepartureCount; Index++)
            {
                ServiceDeparture Departure = Database.Current(Record).Run.Departing[Index];
                if (Departure.Holder == 0)
                    return Index;

                if (!GuestSession.MayHolderBeAlive(Departure.Holder))
                {
                    Database.Edit(Record).Run.Departing[Index] = default;
                    return Index;
                }
            }

            return -1;
        }

        // The launch job runs this without KernelLock.
        internal static void Spawn(ScmServices Services, Hive SystemHive, List<HiveChange> Changes, Launch Admitted, List<string> EmulatorOptions, CancellationToken Token)
        {
            ServiceAttempt Service = Admitted.Service;
            LaunchRequest Request = new LaunchRequest(Admitted.ImagePath, Admitted.CommandLine, WindowsVersionInfo.SystemRoot + SystemDirectory, false,
                ServiceToken(Admitted), EmulatorOptions, RpcssPortHandler.ScmProcessId);

            GuestProcessLauncher.InheritRecordBuilder InheritRecordFor = (uint _, byte[] Identity, out NTSTATUS Refusal) =>
            {
                Refusal = NTSTATUS.STATUS_SUCCESS;
                return ProcessInheritance.BuildWithoutHandles(Identity, false, RpcssPortHandler.ScmProcessId, Service);
            };

            if (!GuestProcessLauncher.TryStart(Request, InheritRecordFor, out StartedProcess Started, out NTSTATUS Refused))
            {
                uint Error = GuestProcessLauncher.LaunchError(Refused);
                Commit(Services, SystemHive, Changes, Database => CancelLaunch(Database, Service, Error != 0 ? Error : ErrorProcessStartFailed, ServiceRunPhase.Spawned));
                return;
            }

            try
            {
                if (!GuestProcessLauncher.WaitForStartup(Started, Admitted.Deadline, Token, false, out _, out _, out _, out _, out _, out _))
                {
                    // End the child only if the commit cancelled its launch attempt.
                    ServiceRunPhase Last = Token.IsCancellationRequested ? ServiceRunPhase.Launching : ServiceRunPhase.Spawned;
                    if (Commit(Services, SystemHive, Changes, Database => CancelLaunch(Database, Service, ErrorRequestTimeout, Last)))
                        GuestProcessLauncher.Abandon(Started);
                }
            }
            finally
            {
                Started.HostProcess?.Dispose();
            }
        }

        private static bool Commit(ScmServices Services, Hive SystemHive, List<HiveChange> Changes, Func<ScmDatabase, bool> Body)
        {
            ScmDatabase Database = ScmPortHandler.OpenDatabase(Services, SystemHive);
            if (Database == null || !Database.Enter(Changes, ReadsHive: false))
            {
                Utils.LogError("[-] SCM: a service state change could not take the SYSTEM hive lock.");
                return false;
            }

            try
            {
                bool Done = Body(Database);
                ScmPortHandler.FinalizeReleased(Database, Changes);
                return Done;
            }
            finally
            {
                Database.Exit();
            }
        }

        // Caller holds KernelLock. Then runs on the scheduler pass.
        internal static bool StartCommit(BinaryEmulator Instance, Func<ScmDatabase, uint> Body, Action<BinaryEmulator, uint> Then, bool ReadsHive = false)
        {
            ScmCommit Job = new ScmCommit
            {
                Services = Instance.WinHelper.Services,
                SystemHive = ScmPortHandler.FindSystemHive(Instance),
                Body = Body,
                Then = Then,
                ReadsHive = ReadsHive,
            };

            ScmPortHandler.PrepareRelease(Instance);
            if (Instance.WinHelper.HostJobs.TryStart(Job, 4096))
                return true;

            Utils.LogError("[-] SCM: a service state change could not start.");
            return false;
        }

        private static bool IsOwn(ScmDatabase Database, ServiceAttempt Own, ServiceRunPhase? Phase = null)
        {
            if (Database.LifetimeOf(Own.Record) != Own.Lifetime)
                return false;

            ref readonly ServiceRun Run = ref Database.Current(Own.Record).Run;
            return Run.Attempt == Own.Attempt && Run.Holder == GuestSession.OwnHolder && (Phase == null || Run.Phase == Phase);
        }

        internal static uint OpenChannel(ScmDatabase Database, ServiceAttempt Own)
        {
            if (!IsOwn(Database, Own, ServiceRunPhase.Spawned) || Now > Database.Current(Own.Record).Run.Deadline)
                return ErrorNotSupported;

            ref ServiceRun Run = ref Database.Edit(Own.Record).Run;
            Run.Phase = ServiceRunPhase.Bound;
            Run.Deadline = Now + ControlTimeout(Database);
            Run.ChannelOpen = 1;
            return ErrorSuccess;
        }

        // Publish the sequence on the channel only after sending control 0x51.
        internal static uint BeginStart(ScmDatabase Database, ServiceAttempt Own, out ulong Sequence, out uint HandlerTimeout)
        {
            Sequence = 0;
            HandlerTimeout = 0;
            if (!IsOwn(Database, Own, ServiceRunPhase.Bound) || Now > Database.Current(Own.Record).Run.Deadline)
                return ErrorRequestTimeout;

            ref ServiceRun Run = ref Database.Edit(Own.Record).Run;
            Run.Phase = ServiceRunPhase.Starting;
            Run.StartSequence = Database.NextSequence();
            Sequence = Run.StartSequence;
            HandlerTimeout = (uint)ControlTimeout(Database);
            return ErrorSuccess;
        }

        // NT: RI_ScOpenServiceStatusHandle consumes the start sequence once.
        internal static uint OpenStatus(ScmDatabase Database, ServiceAttempt Own, ulong Sequence)
        {
            if (!IsOwn(Database, Own, ServiceRunPhase.Starting) || Database.Current(Own.Record).Run.StartSequence != Sequence
                || Now > Database.Current(Own.Record).Run.Deadline)
                return ErrorSequenceMismatch;

            Database.Edit(Own.Record).Run.StartSequence = 0;
            return ErrorSuccess;
        }

        internal static uint EndStart(ScmDatabase Database, ServiceAttempt Own, uint DispatcherStatus, long Arrived)
        {
            if (!IsOwn(Database, Own, ServiceRunPhase.Starting) || Arrived >= Database.Current(Own.Record).Run.Deadline)
                return ErrorSuccess;

            ref ServiceRun Run = ref Database.Edit(Own.Record).Run;
            ResolveStart(ref Run, Own.Attempt, DispatcherStatus);
            if (DispatcherStatus != ErrorSuccess)
                Depart(ref Run, 0);
            else
                BeginRunning(Database, ref Run);
            return ErrorSuccess;
        }

        private static void BeginRunning(ScmDatabase Database, ref ServiceRun Run)
        {
            Run.Phase = ServiceRunPhase.Running;
            if (Run.StopQueued != 0)
                FinishStop(ref Run, ControlTimeout(Database));
        }

        private static void FinishStop(ref ServiceRun Run, int Timeout)
        {
            Run.StopQueued = 0;
            Depart(ref Run, Timeout);
        }

        internal readonly record struct ReportedStatus(uint ServiceType, uint State, uint ControlsAccepted, uint Win32ExitCode, uint ServiceSpecificExitCode,
            uint CheckPoint, uint WaitHint);

        // NT: CWin32ServiceRecord::SetStatus. STOP_PENDING until the start or control ends, nothing after STOPPED.
        internal static uint SetStatus(ScmDatabase Database, ServiceAttempt Own, ReportedStatus Status)
        {
            if (Database.LifetimeOf(Own.Record) != Own.Lifetime)
                return ErrorInvalidHandle;

            ref readonly ServiceRun Seen = ref Database.Current(Own.Record).Run;
            if (Seen.Attempt != Own.Attempt || Seen.Holder != GuestSession.OwnHolder || Seen.StopQueued != 0)
                return ErrorSuccess;

            ref ServiceRun Run = ref Database.Edit(Own.Record).Run;
            Run.ServiceType = Status.ServiceType;
            Run.State = Status.State;
            Run.ControlsAccepted = Status.ControlsAccepted;
            Run.Win32ExitCode = Status.Win32ExitCode;
            Run.ServiceSpecificExitCode = Status.ServiceSpecificExitCode;
            Run.CheckPoint = Status.CheckPoint;
            Run.WaitHint = Status.WaitHint;
            if (Status.State != ServiceState.Stopped)
                return ErrorSuccess;

            if (Run.Phase != ServiceRunPhase.Starting && Run.Phase != ServiceRunPhase.Running)
            {
                Depart(ref Run, ControlTimeout(Database));
                return ErrorSuccess;
            }

            Run.State = ServiceState.StopPending;
            Run.StopQueued = 1;
            return ErrorSuccess;
        }

        private static ref ServiceResult FindResult(ref ServiceRun Run, ServiceResultKind Kind, ulong Key, out bool Found)
        {
            for (int Index = 0; Index < ServiceRun.ResultCount; Index++)
            {
                ref ServiceResult Result = ref Run.Results[Index];
                if (Result.Kind == Kind && Result.Key == Key)
                {
                    Found = true;
                    return ref Result;
                }
            }

            Found = false;
            return ref Run.Results[0];
        }

        internal static void ResolveStart(ref ServiceRun Run, ulong Attempt, uint Result) => LandResult(ref Run, ServiceResultKind.Start, Attempt, Result, 0);

        private static bool LandResult(ref ServiceRun Run, ServiceResultKind Kind, ulong Key, uint Result, uint HandlerResult)
        {
            ref ServiceResult Slot = ref FindResult(ref Run, Kind, Key, out bool Found);
            if (!Found || Slot.Landed != 0)
                return false;

            if (Slot.Detached != 0)
            {
                Slot = default;
            }
            else
            {
                Slot.Landed = 1;
                Slot.Value = Result;
                Slot.HandlerResult = HandlerResult;
                Slot.Status = CopyStatus(Run);
            }

            return true;
        }

        internal static ServiceStatusCopy CopyStatus(in ServiceRun Run) => new ServiceStatusCopy
        {
            ServiceType = Run.ServiceType,
            State = Run.State,
            ControlsAccepted = Run.ControlsAccepted,
            Win32ExitCode = Run.Win32ExitCode,
            ServiceSpecificExitCode = Run.ServiceSpecificExitCode,
            CheckPoint = Run.CheckPoint,
            WaitHint = Run.WaitHint,
            ProcessId = Run.State != ServiceState.Stopped ? Run.ProcessId : 0,
            ServiceFlags = Run.ServiceFlags,
        };

        // NT: a start failure before channel open leaves the other START_PENDING fields intact.
        private static bool CancelLaunch(ScmDatabase Database, ServiceAttempt Service, uint Error, ServiceRunPhase Last)
        {
            if (Database.LifetimeOf(Service.Record) != Service.Lifetime)
                return false;

            ref ServiceRun Run = ref Database.Edit(Service.Record).Run;
            if (Run.Attempt != Service.Attempt || Run.Phase == ServiceRunPhase.None || Run.Phase > Last)
                return false;

            ResolveStart(ref Run, Service.Attempt, Error);
            StopInstance(ref Run);
            return true;
        }

        private static void StopInstance(ref ServiceRun Run)
        {
            Run.State = ServiceState.Stopped;
            EndInstance(ref Run);
        }

        private static void EndInstance(ref ServiceRun Run)
        {
            if (Run.Exchange.Sequence != 0)
            {
                LandResult(ref Run, ServiceResultKind.Control, Run.Exchange.Sequence, ErrorProcessAborted, 0);
                Run.Exchange = default;
            }

            Run.Phase = ServiceRunPhase.None;
            Run.Launcher = 0;
            Run.Holder = 0;
            Run.ProcessId = 0;
            Run.Deadline = 0;
            Run.StartSequence = 0;
            Run.PollTicket = 0;
            Run.LastTicket = 0;
            Run.ChannelOpen = 0;
            Run.StopQueued = 0;
        }

        // NT: death before channel open gives 1053 (ScWaitForFirstResponse).
        // ScProcessCleanup gives 109 to a pending start or control and preserves a reported STOPPED status.
        private static void Died(ref ServiceRun Run)
        {
            if (Run.Phase <= ServiceRunPhase.Spawned)
            {
                ResolveStart(ref Run, Run.Attempt, ErrorRequestTimeout);
                StopInstance(ref Run);
                return;
            }

            if (Run.Phase != ServiceRunPhase.Running)
                ResolveStart(ref Run, Run.Attempt, ErrorBrokenPipe);

            if (Run.Exchange.Sequence != 0)
            {
                LandResult(ref Run, ServiceResultKind.Control, Run.Exchange.Sequence, ErrorBrokenPipe, 0);
                Run.Exchange = default;
            }

            if (Run.StopQueued != 0)
            {
                Run.State = ServiceState.Stopped;
            }
            else if (Run.State != ServiceState.Stopped)
            {
                Run.State = ServiceState.Stopped;
                Run.ControlsAccepted = 0;
                Run.CheckPoint = 0;
                Run.WaitHint = 0;
                Run.Win32ExitCode = ErrorProcessAborted;
            }

            EndInstance(ref Run);
        }

        // Caller holds the hive lock.
        internal static void ReconcileDead(ScmDatabase Database, int Record)
        {
            ServiceRun Run = Database.Current(Record).Run;
            if (Run.Phase != ServiceRunPhase.None)
            {
                ulong Owner = Run.Holder != 0 ? Run.Holder : Run.Launcher;
                if (Owner != 0 && !GuestSession.MayHolderBeAlive(Owner))
                    Died(ref Database.Edit(Record).Run);
            }

            for (int Index = 0; Index < ServiceRun.DepartureCount; Index++)
            {
                ulong Holder = Database.Current(Record).Run.Departing[Index].Holder;
                if (Holder != 0 && !GuestSession.MayHolderBeAlive(Holder))
                    Database.Edit(Record).Run.Departing[Index] = default;
            }
        }

        internal static bool HandOff(BinaryEmulator Instance)
        {
            ServiceAttempt Service = Instance.WinHelper.ServiceAttempt;
            if (GuestSession.OwnSlot < 0)
            {
                Utils.LogError($"[-] SCM: the process of service {Service.Name} has no session slot, so it cannot learn when its session ends.");
                return false;
            }

            ScmServices Services = Instance.WinHelper.Services;
            ScmDatabase Database = ScmPortHandler.OpenDatabase(Services, ScmPortHandler.FindSystemHive(Instance));
            List<HiveChange> Unused = new List<HiveChange>();
            if (Database == null || !Database.Enter(Unused, ReadsHive: false))
                return false;

            bool Bound = false;
            try
            {
                if ((uint)Service.Record < (uint)Database.Capacity && Database.LifetimeOf(Service.Record) == Service.Lifetime)
                {
                    ref ServiceRun Run = ref Database.Edit(Service.Record).Run;
                    if (Run.Attempt == Service.Attempt && Run.Phase == ServiceRunPhase.Launching && Now <= Run.Deadline)
                    {
                        Run.Phase = ServiceRunPhase.Spawned;
                        Run.Holder = GuestSession.OwnHolder;
                        Run.ProcessId = Instance.WinHelper.PID;
                        Bound = true;
                    }
                }
            }
            finally
            {
                Database.Exit();
            }

            if (!Bound)
                return false;

            Services.Own = Service;
            UpdatePending(Services);
            ScmPortHandler.PrepareRelease(Instance);
            GuestSession.WatchOrdinaryMembers();
            return true;
        }

        internal static void UndoHandOff(BinaryEmulator Instance)
        {
            ScmServices Services = Instance.WinHelper.Services;
            ServiceAttempt Own = Services.Own;
            if (Own == null)
                return;

            ScmDatabase Database = ScmPortHandler.OpenDatabase(Services, ScmPortHandler.FindSystemHive(Instance));
            List<HiveChange> Unused = new List<HiveChange>();
            if (Database == null || !Database.Enter(Unused, ReadsHive: false))
            {
                Utils.LogError($"[-] SCM: the start of service {Own.Name} could not be ended after its startup failed.");
                return;
            }

            try
            {
                EndOwn(Database, Own, null);
            }
            finally
            {
                Database.Exit();
            }

            Services.Own = null;
            UpdatePending(Services);
        }

        internal static void DropOwnResults(ScmDatabase Database, HashSet<int> Records)
        {
            for (int Record = 0; Record < Database.Capacity; Record++)
            {
                if (Database.LifetimeOf(Record) == 0)
                    continue;

                ServiceRun Run = Database.Current(Record).Run;
                for (int Index = 0; Index < ServiceRun.ResultCount; Index++)
                {
                    ServiceResult Result = Run.Results[Index];
                    if (Result.Kind == ServiceResultKind.Free || Result.Owner != GuestSession.OwnHolder || Result.Detached != 0)
                        continue;

                    ref ServiceResult Owned = ref Database.Edit(Record).Run.Results[Index];
                    if (Owned.Landed != 0)
                        Owned = default;
                    else
                        Owned.Detached = 1;
                    Records.Add(Record);
                }
            }
        }

        // Commit any pending answer before recording the service's death.
        internal static void EndOwn(ScmDatabase Database, ServiceAttempt Service, PollAnswer? Kept)
        {
            if (Database.LifetimeOf(Service.Record) != Service.Lifetime)
                return;

            if (Kept is PollAnswer Answer)
                AnswerPoll(Database, Service, Answer with { Ticket = 0 });

            ref ServiceRun Run = ref Database.Edit(Service.Record).Run;
            if (Run.Attempt == Service.Attempt && Run.Holder == GuestSession.OwnHolder)
                Died(ref Run);

            for (int Index = 0; Index < ServiceRun.DepartureCount; Index++)
            {
                if (Run.Departing[Index].Attempt == Service.Attempt && Run.Departing[Index].Holder == GuestSession.OwnHolder)
                    Run.Departing[Index] = default;
            }
        }

        // Caller holds KernelLock.
        internal static void Advance(BinaryEmulator Instance)
        {
            ScmServices Services = Instance.WinHelper.Services;
            ScmDatabase Database = Volatile.Read(ref Services.Database);
            if (Database != null)
                Volatile.Write(ref Services.SeenChange, Database.ChangeCount);

            long Due = Now + RecheckMilliseconds;
            for (int Index = Services.Starts.Count - 1; Index >= 0; Index--)
            {
                if (Index >= Services.Starts.Count)
                    continue;

                ServiceStartWaiter Waiter = Services.Starts[Index];
                if (Waiter.Retry)
                {
                    if (!TryStartLaunch(Instance, Waiter))
                        Finish(Instance, Waiter, ErrorNotEnoughMemory, 0);
                    continue;
                }

                ulong Attempt = Volatile.Read(ref Waiter.Attempt);
                if (Attempt == 0 || Database == null || !Database.TryRead(Waiter.Record, out ServiceEntry Entry))
                    continue;

                ref ServiceRun Run = ref Entry.Run;
                ref ServiceResult Result = ref FindResult(ref Run, ServiceResultKind.Start, Attempt, out bool Found);
                if (!Found || Entry.Lifetime != Waiter.Lifetime)
                {
                    Finish(Instance, Waiter, ErrorNotEnoughMemory, 0);
                    continue;
                }

                if (Result.Landed != 0)
                {
                    Finish(Instance, Waiter, Result.Value, Attempt);
                    continue;
                }

                if (Run.Attempt != Attempt || Run.Phase == ServiceRunPhase.None)
                    continue;

                if (Run.Phase < ServiceRunPhase.Bound && Now >= Run.Deadline && !Waiter.Expiring)
                {
                    ServiceStartWaiter Late = Waiter;
                    Late.Expiring = StartCommit(Instance, Commit => Expire(Commit, Late.Record, Late.Lifetime, Attempt, Own: false), (_, _) => Late.Expiring = false);
                }
                else if (Run.Phase < ServiceRunPhase.Bound && !Waiter.Expiring)
                {
                    Due = Math.Min(Due, Run.Deadline);
                }

                ProbeHolder(Instance, Services, Waiter.Record, Waiter.Lifetime, Run.Holder != 0 ? Run.Holder : Run.Launcher);
            }

            for (int Index = Services.Unreleased.Count - 1; Index >= 0; Index--)
            {
                Func<ScmDatabase, uint> Body = Services.Unreleased[Index];
                if (StartCommit(Instance, Body, (Done, Result) => KeepUnreleased(Done, Body, Result)))
                    Services.Unreleased.RemoveAt(Index);
            }

            Due = Math.Min(Due, AdvanceControls(Instance, Services, Database));
            if (Services.Own != null && !Services.Ended)
                Due = Math.Min(Due, AdvanceOwn(Instance, Services, Database));

            UpdatePending(Services);
            Volatile.Write(ref Services.DueAt, Due);
        }

        private static uint FreeResult(ScmDatabase Database, int Record, ulong Lifetime, ServiceResultKind Kind, ulong Key)
        {
            if (Database.LifetimeOf(Record) != Lifetime)
                return ErrorSuccess;

            ref ServiceRun Run = ref Database.Edit(Record).Run;
            ref ServiceResult Result = ref FindResult(ref Run, Kind, Key, out bool Found);
            if (Found)
                Result = default;
            return ErrorSuccess;
        }

        // Once the child binds, only its process can time out the start.
        // NT: opening the status handle lets the start succeed even if the dispatcher reply times out.
        private static uint Expire(ScmDatabase Database, int Record, ulong Lifetime, ulong Attempt, bool Own)
        {
            if (Database.LifetimeOf(Record) != Lifetime)
                return ErrorSuccess;

            ReconcileDead(Database, Record);
            ref ServiceRun Run = ref Database.Edit(Record).Run;
            if (Run.Attempt != Attempt || Run.Phase == ServiceRunPhase.None || Run.Phase == ServiceRunPhase.Running
                || (!Own && Run.Phase >= ServiceRunPhase.Bound) || Now < Run.Deadline)
                return ErrorSuccess;

            if (Run.Phase == ServiceRunPhase.Starting && Run.StartSequence == 0)
            {
                ResolveStart(ref Run, Attempt, ErrorSuccess);
                BeginRunning(Database, ref Run);
                return ErrorSuccess;
            }

            ResolveStart(ref Run, Attempt, ErrorRequestTimeout);
            if (Run.Holder != 0)
                Depart(ref Run, 0);
            else
                StopInstance(ref Run);
            return ErrorSuccess;
        }

        internal static void Depart(ref ServiceRun Run, int Timeout)
        {
            for (int Index = 0; Index < ServiceRun.DepartureCount; Index++)
            {
                ref ServiceDeparture Departure = ref Run.Departing[Index];
                if (Departure.Holder != 0)
                    continue;

                Departure = new ServiceDeparture { Attempt = Run.Attempt, Holder = Run.Holder, Deadline = Now + Timeout };
                break;
            }

            StopInstance(ref Run);
        }

        private static void ProbeHolder(BinaryEmulator Instance, ScmServices Services, int Record, ulong Lifetime, ulong Holder)
        {
            if (Holder == 0 || Holder == GuestSession.OwnHolder)
                return;

            long Current = Now;
            if (Services.ProbedAt.TryGetValue(Holder, out long Next) && Current < Next)
                return;

            if (Services.ProbedAt.Count >= ProbedHoldersLimit)
            {
                foreach (KeyValuePair<ulong, long> Entry in Services.ProbedAt)
                {
                    if (Entry.Value <= Current)
                        Services.ProbedAt.Remove(Entry.Key);
                }

                if (Services.ProbedAt.Count >= ProbedHoldersLimit)
                    return;
            }

            Services.ProbedAt[Holder] = Current + ProbeMilliseconds;
            StartCommit(Instance, Database =>
            {
                if (Database.LifetimeOf(Record) == Lifetime)
                    ReconcileDead(Database, Record);
                return ErrorSuccess;
            }, null);
        }

        internal static void ProbeFromQuery(BinaryEmulator Instance, int Record, ulong Lifetime, in ServiceRun Run)
        {
            if (Run.Phase != ServiceRunPhase.None)
                ProbeHolder(Instance, Instance.WinHelper.Services, Record, Lifetime, Run.Holder != 0 ? Run.Holder : Run.Launcher);
        }

        private static long AdvanceOwn(BinaryEmulator Instance, ScmServices Services, ScmDatabase Database)
        {
            ServiceAttempt Own = Services.Own;
            if (Database == null || !Database.TryRead(Own.Record, out ServiceEntry Entry))
                return Now + RecheckMilliseconds;

            ref ServiceRun Run = ref Entry.Run;
            if (Entry.Lifetime == Own.Lifetime && Run.Attempt == Own.Attempt && Run.Holder == GuestSession.OwnHolder)
            {
                if (GuestSession.OrdinaryMembersGone && !Services.SessionStopSent && Run.Phase == ServiceRunPhase.Running && Run.Exchange.Sequence == 0
                    && Run.State != ServiceState.StopPending && (Run.ControlsAccepted & AcceptStop) != 0)
                    Services.SessionStopSent = SendSessionStop(Instance, Own);

                if (Run.Phase == ServiceRunPhase.Running)
                {
                    SettleChannel(Instance, Services, Run);
                    if (Run.StopQueued != 0 && Run.Exchange.Sequence == 0 && !Services.Stopping)
                        Services.Stopping = StartCommit(Instance, Commit => FinishQueuedStop(Commit, Own), (_, _) => Services.Stopping = false);
                    return ExpireOwnExchange(Instance, Services, Run.Exchange);
                }

                bool Answering = RetryClose(Instance, Services) || RetryPending(Instance, Services);
                if (Now >= Run.Deadline && !Services.Expiring && !Answering)
                    Services.Expiring = StartCommit(Instance, Commit => Expire(Commit, Own.Record, Own.Lifetime, Own.Attempt, Own: true), (_, _) => Services.Expiring = false);

                return Now >= Run.Deadline ? Now + RecheckMilliseconds : Run.Deadline;
            }

            long EndAt = Now;
            if (Entry.Lifetime == Own.Lifetime)
            {
                for (int Index = 0; Index < ServiceRun.DepartureCount; Index++)
                {
                    ServiceDeparture Departure = Run.Departing[Index];
                    if (Departure.Attempt == Own.Attempt && Departure.Holder == GuestSession.OwnHolder)
                        EndAt = Departure.Deadline;
                }
            }

            if (!Services.Ending)
            {
                Services.Ending = true;
                if (!ScmPortHandler.SendExit(Instance))
                    Services.ExitUndelivered = true;
            }

            if (Now < EndAt && !Services.ExitUndelivered)
                return EndAt;

            Services.Ended = true;
            Utils.SetGuestExitCode(Guests.WindowsGuest.PublishExit(Instance, 0));
            Instance.RequestTermination();
            return Now + RecheckMilliseconds;
        }

        internal static uint ReadDword(ScmDatabase Database, string Name, string Value)
            => Database.TryGetValue(Name, Value, out ValueNode Found) && Found.Data is { Length: >= 4 } ? BinaryPrimitives.ReadUInt32LittleEndian(Found.Data) : 0;

        private static bool TryReadString(ScmDatabase Database, string Name, string Value, out string Text)
        {
            Text = null;
            if (!Database.TryGetValue(Name, Value, out ValueNode Found) || (Found.Type != WinSysHelper.RegSz && Found.Type != WinSysHelper.RegExpandSz) || Found.Data == null)
                return false;

            Text = WinSysHelper.DecodeRegistryString(Found.Data);
            return true;
        }

        private static bool TryReadMultiString(ScmDatabase Database, string Name, string Value, out string[] Entries)
        {
            Entries = null;
            if (!Database.TryGetValue(Name, Value, out ValueNode Found) || Found.Type != WinSysHelper.RegMultiSz || Found.Data == null)
                return false;

            Entries = ScmPortHandler.SplitMultiString(Found.Data);
            return true;
        }
    }
}
