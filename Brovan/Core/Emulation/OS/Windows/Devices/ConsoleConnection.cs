using System.Runtime.InteropServices;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    // The numbers condrv.sys gives the server.
    internal enum ConsoleFunction : uint
    {
        Connect = 1,
        Disconnect = 2,
        CreateObject = 3,
        CloseObject = 4,
        Write = 5,
        Read = 6,
        UserIo = 7,
        Flush = 8,
    }

    internal enum ConsoleTarget : uint
    {
        None,
        Input,
        Output,
        Object,
    }

    internal enum ConsoleMessageKind : uint
    {
        Submit = 1,
        GoOn,
        Cancel,
        Disconnect,
        Watch,
        Listen,
    }

    internal enum ConsoleAnswerKind : uint
    {
        SendInput = 1,
        TakeOutput,
        Done,
        State,
        Control,
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    internal struct ConsoleMessage
    {
        internal ConsoleMessageKind Kind;
        internal uint Tag;
        internal ConsoleFunction Function;
        internal ConsoleTarget Target;

        // The number of a created object, the kind of one to create, or the thread that connects.
        internal ulong Object;
        internal uint Connection;
        internal uint User;
        internal uint InputBytes;
        internal uint OutputBytes;
        internal uint ProcessId;
        internal uint Unused;

        internal static int Bytes => Marshal.SizeOf<ConsoleMessage>();
    }

    [StructLayout(LayoutKind.Sequential, Pack = 8)]
    internal struct ConsoleAnswer
    {
        // Of either direction, in one message.
        internal const int PartBytes = 0x8000;

        internal ConsoleAnswerKind Kind;
        internal uint InputState;
        internal uint Offset;
        internal uint Length;
        internal ulong Information;
        internal NTSTATUS Status;
        internal uint Unused;

        internal static int Bytes => Marshal.SizeOf<ConsoleAnswer>();
    }

    internal abstract class ConsoleCall
    {
        internal uint Tag;
        internal ConsoleFunction Function;
        internal ConsoleTarget Target;
        internal ulong Object;
        internal uint Connection;
        internal uint InputBytes;
        internal uint OutputBytes;

        internal bool IsDone { get; private set; }
        internal NTSTATUS Status { get; private set; }
        internal ulong Information { get; private set; }

        internal abstract bool TryRead(BinaryEmulator Instance, uint Offset, Span<byte> Into);

        internal abstract bool TryWrite(BinaryEmulator Instance, uint Offset, ReadOnlySpan<byte> From);

        internal void End(BinaryEmulator Instance, NTSTATUS Status, ulong Information)
        {
            if (IsDone)
                return;

            IsDone = true;
            this.Status = Status;
            this.Information = Information;
            Ended(Instance);
        }

        protected virtual void Ended(BinaryEmulator Instance)
        {
        }
    }

    internal sealed class ConsoleLink
    {
        private readonly ConsoleConnection Console;
        private readonly List<ConsoleCall> Waiting = new List<ConsoleCall>();
        private AlpcConnection Server;
        private bool Connected;
        private bool Watches;
        private bool Listens;
        private uint LastTag;

        internal ConsoleLink(ConsoleConnection Console) => this.Console = Console;

        internal IPendingIoSource Moves => Console.Owner;

        internal bool WaitsForServer => Waiting.Count != 0;

        // The call can be done when this returns, and then it failed.
        internal void Start(BinaryEmulator Instance, ConsoleCall Call)
        {
            Call.Tag = ++LastTag;
            if (Connected)
            {
                Submit(Instance, Call);
                return;
            }

            Waiting.Add(Call);
            TryConnect(Instance);
        }

        // NT: a client that comes before the server waits for it.
        internal void TryConnect(BinaryEmulator Instance)
        {
            if (Waiting.Count == 0 || Server != null)
                return;

            if (Console.Record.IsDisconnected || (!Console.Record.IsServed && !Console.Record.HasLiveServer))
            {
                EndWaiting(Instance, NTSTATUS.STATUS_PIPE_DISCONNECTED);
                return;
            }

            if (!Console.Record.IsServed)
                return;

            WinPort Port = AlpcMessaging.FindSessionPort(Instance, Console.Record.PortName, IsForHost: true);
            if (Port == null)
            {
                EndWaiting(Instance, NTSTATUS.STATUS_PIPE_DISCONNECTED);
                return;
            }

            AlpcHost Host = new AlpcHost
            {
                ProcessId = Instance.WinHelper.PID,
                ThreadId = Instance.CurrentThreadId >= 0 ? (ulong)Instance.CurrentThreadId : 0,
                Connected = Status => Accepted(Instance, Status),
            };

            AlpcSecurityContext Identity = new AlpcSecurityContext
            {
                Token = Instance.WinHelper.OwnProcess.PrimaryToken,
                Qos = new SecurityQos(SecurityImpersonationLevel.SecurityIdentification, DynamicTracking: false, EffectiveOnly: false),
            };

            NTSTATUS Result = AlpcMessaging.ConnectHost(Instance, Port, Host, Identity, out Server);
            if (Result != NTSTATUS.STATUS_SUCCESS)
                Accepted(Instance, Result);
        }

        private void Accepted(BinaryEmulator Instance, NTSTATUS Status)
        {
            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Server = null;
                EndWaiting(Instance, Status == NTSTATUS.STATUS_INSUFFICIENT_RESOURCES ? Status : NTSTATUS.STATUS_PIPE_DISCONNECTED);
                return;
            }

            Connected = true;
            Listen(Instance);
            ConsoleCall[] Calls = Waiting.ToArray();
            Waiting.Clear();
            foreach (ConsoleCall Call in Calls)
                Submit(Instance, Call);
        }

        private void EndWaiting(BinaryEmulator Instance, NTSTATUS Status)
        {
            ConsoleCall[] Calls = Waiting.ToArray();
            Waiting.Clear();
            foreach (ConsoleCall Call in Calls)
                End(Instance, Call, Status, 0);
        }

        private void End(BinaryEmulator Instance, ConsoleCall Call, NTSTATUS Status, ulong Information)
        {
            Call.End(Instance, Status, Information);
            Console.Owner.Move();
            Instance.WakeSignal.Bump();
        }

        private void Submit(BinaryEmulator Instance, ConsoleCall Call)
            => SendInput(Instance, Call, ConsoleMessageKind.Submit, 0, Math.Min(Call.InputBytes, ConsoleAnswer.PartBytes));

        private void SendInput(BinaryEmulator Instance, ConsoleCall Call, ConsoleMessageKind Kind, uint Offset, uint Length)
        {
            byte[] Data = new byte[ConsoleMessage.Bytes + (int)Length];
            ConsoleMessage Message = new ConsoleMessage
            {
                Kind = Kind,
                Tag = Call.Tag,
                Function = Call.Function,
                Target = Call.Target,
                Object = Call.Object,
                Connection = Call.Connection,
                User = (uint)Console.UserSlot,
                InputBytes = Call.InputBytes,
                OutputBytes = Call.OutputBytes,
                ProcessId = Instance.WinHelper.PID,
            };
            MemoryMarshal.Write(Data, in Message);
            if (Length != 0 && !Call.TryRead(Instance, Offset, Data.AsSpan(ConsoleMessage.Bytes)))
            {
                if (Kind == ConsoleMessageKind.GoOn)
                    Post(Instance, ConsoleMessageKind.Cancel, Call.Tag, 0);
                End(Instance, Call, NTSTATUS.STATUS_ACCESS_VIOLATION, 0);
                return;
            }

            NTSTATUS Status = AlpcMessaging.SendHost(Instance, Server, Data, default, (Result, Reply, _) => Answered(Instance, Call, Result, Reply));
            if (Status != NTSTATUS.STATUS_SUCCESS)
                End(Instance, Call, Status == NTSTATUS.STATUS_INSUFFICIENT_RESOURCES ? Status : NTSTATUS.STATUS_PIPE_DISCONNECTED, 0);
        }

        private void Answered(BinaryEmulator Instance, ConsoleCall Call, NTSTATUS Status, ReadOnlySpan<byte> Reply)
        {
            if (Status != NTSTATUS.STATUS_SUCCESS || !TryReadAnswer(Reply, out ConsoleAnswer Answer))
            {
                End(Instance, Call, NTSTATUS.STATUS_PIPE_DISCONNECTED, 0);
                return;
            }

            // Before the request, also when it is gone, because the program can look at the input as soon as its call returns.
            Console.Input.SetState(Answer.InputState != 0);
            if (Call.IsDone)
                return;

            ReadOnlySpan<byte> Data = Reply.Slice(ConsoleAnswer.Bytes);
            switch (Answer.Kind)
            {
                case ConsoleAnswerKind.SendInput:
                    SendInput(Instance, Call, ConsoleMessageKind.GoOn, Answer.Offset, Math.Min(Answer.Length, ConsoleAnswer.PartBytes));
                    return;

                case ConsoleAnswerKind.TakeOutput:
                    if (Call.TryWrite(Instance, Answer.Offset, Data))
                    {
                        SendInput(Instance, Call, ConsoleMessageKind.GoOn, 0, 0);
                        return;
                    }

                    Post(Instance, ConsoleMessageKind.Cancel, Call.Tag, 0);
                    End(Instance, Call, NTSTATUS.STATUS_ACCESS_VIOLATION, 0);
                    return;

                default:
                    bool Written = Data.IsEmpty || Call.TryWrite(Instance, Answer.Offset, Data);
                    End(Instance, Call, Written ? Answer.Status : NTSTATUS.STATUS_ACCESS_VIOLATION, Written ? Answer.Information : 0);
                    return;
            }
        }

        private static bool TryReadAnswer(ReadOnlySpan<byte> Reply, out ConsoleAnswer Answer)
        {
            Answer = default;
            if (Reply.Length < ConsoleAnswer.Bytes)
                return false;

            Answer = MemoryMarshal.Read<ConsoleAnswer>(Reply);
            return true;
        }

        internal void Cancel(BinaryEmulator Instance, ConsoleCall Call)
        {
            if (Call.IsDone)
                return;

            if (!Waiting.Remove(Call))
                Post(Instance, ConsoleMessageKind.Cancel, Call.Tag, 0);
            Call.End(Instance, NTSTATUS.STATUS_CANCELLED, 0);
        }

        internal void Disconnect(BinaryEmulator Instance, uint Connection) => Post(Instance, ConsoleMessageKind.Disconnect, 0, Connection);

        private void Post(BinaryEmulator Instance, ConsoleMessageKind Kind, uint Tag, uint Connection)
        {
            if (Server == null)
                return;

            byte[] Data = new byte[ConsoleMessage.Bytes];
            MemoryMarshal.Write(Data, new ConsoleMessage { Kind = Kind, Tag = Tag, Connection = Connection });
            AlpcMessaging.PostHost(Instance, Server, Data);
        }

        // The server answers it when its event has another state than its last answer to this process said.
        internal void Watch(BinaryEmulator Instance)
        {
            if (Watches || !Connected)
                return;

            byte[] Data = new byte[ConsoleMessage.Bytes];
            MemoryMarshal.Write(Data, new ConsoleMessage { Kind = ConsoleMessageKind.Watch });
            Watches = AlpcMessaging.SendHost(Instance, Server, Data, default, (Result, Reply, _) =>
            {
                Watches = false;
                if (Result != NTSTATUS.STATUS_SUCCESS || !TryReadAnswer(Reply, out ConsoleAnswer Answer))
                    return;

                Console.Input.SetState(Answer.InputState != 0);
                Watch(Instance);
            }) == NTSTATUS.STATUS_SUCCESS;
        }

        // The server answers it with a control event. The next one tells the server that this process has dealt with the last event.
        internal void Listen(BinaryEmulator Instance)
        {
            if (Listens || !Connected || Console.Owner.IsEnding)
                return;

            byte[] Data = new byte[ConsoleMessage.Bytes];
            MemoryMarshal.Write(Data, new ConsoleMessage { Kind = ConsoleMessageKind.Listen });
            Listens = AlpcMessaging.SendHost(Instance, Server, Data, default, (Result, Reply, _) =>
            {
                Listens = false;
                if (Result != NTSTATUS.STATUS_SUCCESS || !TryReadAnswer(Reply, out ConsoleAnswer Answer))
                    return;

                Console.Input.SetState(Answer.InputState != 0);
                Console.Owner.Control(Instance, (uint)Answer.Information);
                Listen(Instance);
            }) == NTSTATUS.STATUS_SUCCESS;
        }

        internal void Close(BinaryEmulator Instance)
        {
            EndWaiting(Instance, NTSTATUS.STATUS_PIPE_DISCONNECTED);
            if (Server == null)
                return;

            AlpcConnection Closing = Server;
            Server = null;
            Connected = false;
            AlpcMessaging.CloseClient(Instance, Closing);
        }
    }

    internal sealed class ConsoleConnection
    {
        private readonly Dictionary<ulong, int> Objects = new Dictionary<ulong, int>();
        private int Files;
        private int ServerFiles;
        private int UserFiles;
        private int ServerSlot = -1;
        private bool RanDown;

        internal ConsoleConnections Owner { get; }

        internal ConsoleRecord Record { get; }

        internal ConsoleLink Link { get; }

        internal int UserSlot { get; private set; } = -1;

        internal ConsoleHost Host { get; private set; }

        // Stands for the event of the server. Each answer brings its state.
        internal WinEvent Input { get; } = new WinEvent { EventType = 0 };

        internal ConsoleConnection(ConsoleConnections Owner, ConsoleRecord Record)
        {
            this.Owner = Owner;
            this.Record = Record;
            Link = new ConsoleLink(this);
        }

        // False when the console has ended.
        internal bool TryAdd(ConsoleFileKind Kind, ulong Number)
        {
            if (!RanDown && TryCount(Kind, Number))
            {
                Files++;
                return true;
            }

            // Nothing in this process stands for the console then.
            if (Files == 0 && !RanDown)
            {
                Record.RemoveUnused();
                Owner.Forget(this);
            }

            return false;
        }

        private bool TryCount(ConsoleFileKind Kind, ulong Number)
        {
            if (Kind == ConsoleFileKind.Server)
            {
                if (ServerFiles == 0 && (ServerSlot = Record.AddServer()) < 0)
                    return false;
                ServerFiles++;
            }
            else if (IsUser(Kind))
            {
                if (UserFiles == 0 && (UserSlot = Record.AddUser()) < 0)
                    return false;
                UserFiles++;
                if (Kind == ConsoleFileKind.Object && !TryAddObject(Number))
                {
                    RemoveUser();
                    return false;
                }
            }

            return true;
        }

        // NT: an input or output file belongs to no server.
        private static bool IsUser(ConsoleFileKind Kind) => Kind is ConsoleFileKind.Reference or ConsoleFileKind.Connect or ConsoleFileKind.Object;

        private bool TryAddObject(ulong Number)
        {
            if (!Objects.TryGetValue(Number, out int Count) && !Record.TryShareObject(Number, UserSlot))
                return false;

            Objects[Number] = Count + 1;
            return true;
        }

        internal void LeaveObject(ulong Number)
        {
            if (!RanDown && !Objects.ContainsKey(Number))
                Record.LeaveObject(Number, UserSlot);
        }

        internal void Remove(BinaryEmulator Instance, ConsoleFileKind Kind, ulong Number)
        {
            if (RanDown)
                return;

            Files--;
            if (Kind == ConsoleFileKind.Object && --Objects[Number] == 0)
            {
                Objects.Remove(Number);
                Record.LeaveObject(Number, UserSlot);
            }

            bool LastServer = Kind == ConsoleFileKind.Server && --ServerFiles == 0;
            if (LastServer)
                StopServing(Instance);

            bool LastUser = IsUser(Kind) && UserFiles == 1;
            if (LastUser)
                Link.Close(Instance);

            // The last one of the console ends the record, so nothing reads it after.
            if (LastServer)
                Record.RemoveServer(ServerSlot);
            if (IsUser(Kind))
                RemoveUser();
            if (Files == 0)
                Owner.Forget(this);
        }

        private void RemoveUser()
        {
            if (--UserFiles != 0)
                return;

            int Slot = UserSlot;
            UserSlot = -1;
            Record.RemoveUser(Slot);
        }

        internal bool TryServe(BinaryEmulator Instance)
        {
            if (Host != null)
                return true;

            Host = ConsoleHost.TryStart(Instance, Record);
            Owner.NoteHosts();
            return Host != null;
        }

        private void StopServing(BinaryEmulator Instance)
        {
            ConsoleHost Ended = Host;
            if (Ended == null)
                return;

            Host = null;
            Owner.NoteHosts();
            Ended.Close(Instance);
        }

        internal void Hear(BinaryEmulator Instance)
        {
            Link.TryConnect(Instance);
            // One that found no room before.
            Link.Listen(Instance);
            Link.Watch(Instance);
            Host?.Hear();
        }

        // A file on its way to a new process still needs this one as its holder, until the host ends.
        internal void RunDown(BinaryEmulator Instance, bool IsPassing)
        {
            RanDown = true;
            StopServing(Instance);
            Link.Close(Instance);
            if (UserFiles != 0 && !IsPassing)
                Record.RemoveUser(UserSlot);
            if (ServerFiles != 0 && !IsPassing)
                Record.RemoveServer(ServerSlot);
            Record.Close();
        }
    }

    internal sealed class ConsoleConnections : IPendingIoSource
    {
        private long _generation;

        public long Generation => Volatile.Read(ref _generation);

        internal void Move() => Interlocked.Increment(ref _generation);

        private readonly List<ConsoleConnection> Consoles = new List<ConsoleConnection>();

        // Replaced as a whole, because the scheduler reads it without KernelLock.
        private ConsoleHost[] Hosts = Array.Empty<ConsoleHost>();

        // It goes on when the process leaves the console.
        private ConsoleControl Ending;

        internal bool IsEnding => Volatile.Read(ref Ending) != null;

        private bool IsFull => Consoles.Count >= MemoryBudget.AlpcRemoteConnections;

        internal ConsoleConnection Create()
            => !IsFull && ConsoleRecord.Create() is ConsoleRecord Record ? Add(Record) : null;

        internal ConsoleConnection Open(string Location)
        {
            foreach (ConsoleConnection Known in Consoles)
            {
                if (Known.Record.Location == Location)
                    return Known;
            }

            return !IsFull && ConsoleRecord.Open(Location) is ConsoleRecord Record ? Add(Record) : null;
        }

        private ConsoleConnection Add(ConsoleRecord Record)
        {
            ConsoleConnection Console = new ConsoleConnection(this, Record);
            Consoles.Add(Console);
            return Console;
        }

        internal void Forget(ConsoleConnection Console)
        {
            Consoles.Remove(Console);
            Console.Record.Close();
        }

        internal void NoteHosts() => Volatile.Write(ref Hosts, Consoles.Where(static Console => Console.Host != null).Select(static Console => Console.Host).ToArray());

        internal void Hear(BinaryEmulator Instance)
        {
            for (int i = Consoles.Count - 1; i >= 0; i--)
                Consoles[i].Hear(Instance);
        }

        internal int DelayMs
        {
            get
            {
                // The guest sets the event of a server without a ring for anybody.
                foreach (ConsoleHost Host in Volatile.Read(ref Hosts))
                {
                    if (Host.InputMoved)
                        return HostWorkDelay.Due;
                }

                return Volatile.Read(ref Ending)?.DelayMs ?? HostWorkDelay.Quiet;
            }
        }

        internal void Service(BinaryEmulator Instance)
        {
            foreach (ConsoleHost Host in Hosts)
                Host.TellInput();

            if (Ending == null || Ending.DelayMs != HostWorkDelay.Due || !Ending.TrySettle(Instance))
                return;

            Volatile.Write(ref Ending, null);
            foreach (ConsoleConnection Console in Consoles)
                Console.Link.Listen(Instance);
        }

        internal void Control(BinaryEmulator Instance, uint Event)
        {
            ConsoleControl Begun = ConsoleControl.Begin(Instance, Event);
            if (Ending == null)
                Volatile.Write(ref Ending, Begun);
        }

        // False when this process serves no console of the target. NT compares the ProcessConsoleHostProcess of the target.
        internal bool TryControl(uint ProcessId, uint Event, Action Done)
        {
            foreach (ConsoleHost Host in Hosts)
            {
                if (Host.TryControl(ProcessId, Event, Done))
                    return true;
            }

            return false;
        }

        internal bool AwaitsHostWork
        {
            get
            {
                if (Ending != null)
                    return true;

                foreach (ConsoleConnection Console in Consoles)
                {
                    if (Console.Link.WaitsForServer)
                        return true;
                }

                return false;
            }
        }

        internal void RunDown(BinaryEmulator Instance)
        {
            HandleManager Handles = Instance.WinHelper.HandleManager;
            HashSet<ConsoleConnection> Passing = new HashSet<ConsoleConnection>();
            foreach (KeyValuePair<ulong, IHandleObject> Pair in Handles.SnapshotHandles())
            {
                if (ConsoleFile.Of(Pair.Value as WinFile) is ConsoleFile File && Handles.IsHeld(Pair.Value))
                    Passing.Add(File.Console);
            }

            foreach (ConsoleConnection Console in Consoles)
                Console.RunDown(Instance, Passing.Contains(Console));
            Consoles.Clear();
        }
    }
}
