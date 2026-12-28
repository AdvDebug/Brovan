using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class ConsoleIo
    {
        internal ulong Id;
        internal ConsoleFunction Function;
        internal ulong Client;
        internal ulong Object;
        internal uint InputBytes;
        internal uint OutputBytes;

        internal byte[] Head = Array.Empty<byte>();

        // Null for a request that the driver makes itself, whose end nobody waits for.
        internal ConsoleHost.Client Owner;
        internal uint Tag;

        // The message of the client that has no answer yet. While it is null the client works on the last answer.
        internal AlpcHostRequest Turn;
        internal byte[] Arrived;
        internal ConsoleCopy Working;

        // The numbers that the server wrote for a connect.
        internal byte[] Given;

        internal bool IsCancelled;

        internal bool IsCompleted;
        internal NTSTATUS Status;
        internal ulong Information;
        internal byte[] Tail = Array.Empty<byte>();
        internal uint TailOffset;
        internal int TailSent;
    }

    internal sealed class ConsoleHost : AlpcLaterServer
    {
        internal readonly record struct Numbers(ulong Client, ulong Input, ulong Output);

        internal readonly record struct ControlCall(uint Event, Action Done);

        internal sealed class Client
        {
            internal readonly Dictionary<uint, Numbers> Connections = new Dictionary<uint, Numbers>();
            internal readonly Dictionary<uint, ConsoleIo> Requests = new Dictionary<uint, ConsoleIo>();
            internal uint LastConnection;
            internal uint User;
            internal uint ProcessId;
            internal AlpcHostRequest Watch;

            // One control event at a time, and the next listen of the client ends it.
            internal readonly Queue<ControlCall> Controls = new Queue<ControlCall>();
            internal AlpcHostRequest Listen;
            internal Action Running;

            // The state of the event in the last answer. A client starts with an event that is not set.
            internal bool Told;
        }

        internal const int HeaderBytes = 0x28;

        // What conhost gives a client that connects: the numbers of the client, its input and its output.
        private const int NumbersBytes = 0x18;

        private readonly BinaryEmulator Instance;
        private readonly ConsoleRecord Record;
        private readonly List<(ConsoleCopy Copy, WinPendingIo Io)> Copies = new List<(ConsoleCopy, WinPendingIo)>();
        private readonly List<ConsoleIo> Ready = new List<ConsoleIo>();
        private readonly Dictionary<ulong, ConsoleIo> Reading = new Dictionary<ulong, ConsoleIo>();
        private readonly List<Client> Clients = new List<Client>();
        private readonly List<ulong> Unheld = new List<ulong>();
        private WinPort Port;
        private WinEvent Event;

        // The open watches of the clients that know the event as set, and of the others.
        private int WatchesOfSet;
        private int WatchesOfClear;
        private uint SeenChanges;
        private long SeenMembers = -1;

        internal override int RingBytes => 0x20000;

        internal bool IsDisconnected { get; private set; }

        private void Move()
        {
            Instance.WinHelper.Consoles.Move();
            for (int i = 0; i < Copies.Count; i++)
            {
                (ConsoleCopy Copy, WinPendingIo Io) = Copies[i];
                bool Alive = Copy.IsLive;
                if (Alive ? !Copy.TryProgress(Instance) : !Copy.End(NTSTATUS.STATUS_CANCELLED))
                    continue;

                Copies.RemoveAt(i);

                // The next copy of the same request can go on.
                i = -1;
                if (!Alive)
                {
                    Io.Event?.ReleaseKept();
                    continue;
                }

                Instance.WinHelper.WriteIoStatusBlock(Instance, Io.IoStatusBlock, Copy.Status, Copy.Moved);
                WinSysHelper.SignalIoEvent(Io.Event, Copy.Status);
                Instance.WinHelper.QueueImmediateCompletion(Io.File, Io.ApcRoutine, Io.ApcContext, Io.IoStatusBlock, Copy.Status, Copy.Moved);
                Io.Event?.ReleaseKept();
                Instance.WakeSignal.Bump();
            }
        }

        internal NTSTATUS Run(ConsoleCopy Copy, in WinPendingIo Io)
        {
            if (Copy.TryProgress(Instance))
                return Copy.Status;

            Io.Event?.MarkKept();
            Copies.Add((Copy, Io));
            Instance.WinHelper.ParkForIoRequest(Copy);
            return NTSTATUS.STATUS_PENDING;
        }

        private ConsoleHost(BinaryEmulator Instance, ConsoleRecord Record)
        {
            this.Instance = Instance;
            this.Record = Record;
        }

        // Null when another process serves the console.
        internal static ConsoleHost TryStart(BinaryEmulator Instance, ConsoleRecord Record)
        {
            ConsoleHost Host = new ConsoleHost(Instance, Record) { ProcessId = Instance.WinHelper.PID, ThreadId = (ulong)Math.Max(Instance.CurrentThreadId, 0) };
            string Name = "\\BrovanConsole\\" + Convert.ToHexString(RandomNumberGenerator.GetBytes(14));
            Host.Port = AlpcMessaging.CreateHostPort(Name, Host);
            if (AlpcMessaging.Publish(Host.Port) == NTSTATUS.STATUS_SUCCESS && Host.Port.SessionRecord != null && Record.TryServe(Name))
                return Host;

            AlpcMessaging.CloseHostPort(Instance, Host.Port);
            Utils.LogError("[Console] Another process serves this console, or this one has no place in the session.");
            return null;
        }

        internal void Close(BinaryEmulator Instance)
        {
            Event?.EndHoldAtHost();
            Event = null;
            Disconnect();
            AlpcMessaging.CloseHostPort(Instance, Port);
        }

        internal NTSTATUS SetEvent(BinaryEmulator Instance, WinEvent Given)
        {
            if (Event != null)
                return NTSTATUS.STATUS_INVALID_DEVICE_STATE;
            if (!Given.TryMarkUsedLocally())
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            Given.HoldAtHost();
            Event = Given;
            Record.NoteEvent(Instance.WinHelper.PID);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal IPendingIoSource Moves => Instance.WinHelper.Consoles;

        private bool InputState => Event is { Signaled: true };

        // The scheduler reads it without KernelLock.
        internal bool InputMoved => (InputState ? Volatile.Read(ref WatchesOfClear) : Volatile.Read(ref WatchesOfSet)) != 0;

        internal void TellInput()
        {
            foreach (Client Client in Clients)
            {
                if (Client.Watch != null && Client.Told != InputState)
                    AnswerWatch(Client);
            }
        }

        private void AnswerWatch(Client Client)
        {
            AlpcHostRequest Watch = Client.Watch;
            SetWatch(Client, null, Client.Told);
            Answer(Watch, Client, new ConsoleAnswer { Kind = ConsoleAnswerKind.State }, default);
        }

        private void SetWatch(Client Client, AlpcHostRequest Watch, bool Told)
        {
            CountWatch(Client, -1);
            Client.Watch = Watch;
            Client.Told = Told;
            CountWatch(Client, 1);
        }

        private void CountWatch(Client Client, int Change)
        {
            if (Client.Watch == null)
                return;

            ref int Count = ref Client.Told ? ref WatchesOfSet : ref WatchesOfClear;
            Volatile.Write(ref Count, Count + Change);
        }

        internal bool TryControl(uint ProcessId, uint Event, Action Done)
        {
            foreach (Client Client in Clients)
            {
                if (Client.ProcessId != ProcessId || Client.Connections.Count == 0)
                    continue;
                if (Client.Controls.Count >= MemoryBudget.ConsoleWaitingRequests)
                    return false;

                Client.Controls.Enqueue(new ControlCall(Event, Done));
                if (Client.Listen != null)
                    AnswerListen(Client);
                return true;
            }

            return false;
        }

        private void AnswerListen(Client Client)
        {
            AlpcHostRequest Listen = Client.Listen;
            ControlCall Call = Client.Controls.Dequeue();
            Client.Listen = null;
            Client.Running = Call.Done;
            Answer(Listen, Client, new ConsoleAnswer { Kind = ConsoleAnswerKind.Control, Information = Call.Event }, default);
        }

        private static void EndRunning(Client Client)
        {
            Action Done = Client.Running;
            Client.Running = null;
            Done?.Invoke();
        }

        private static void EndControls(Client Client)
        {
            EndRunning(Client);
            while (Client.Controls.TryDequeue(out ControlCall Call))
                Call.Done();
        }

        internal void Hear()
        {
            uint Changes = Record.Changes;
            long Members = GuestSession.MemberChanges;
            if (IsDisconnected || (Changes == SeenChanges && Members == SeenMembers && !Record.IsDisconnected))
                return;

            if (Record.TrySweep(Unheld))
            {
                SeenChanges = Changes;
                SeenMembers = Members;
            }
            else
            {
                SessionPump.Rescan();
            }

            foreach (ulong Number in Unheld)
                Post(ConsoleFunction.CloseObject, 0, Number);
            Unheld.Clear();

            if (Record.IsDisconnected)
                Disconnect();
        }

        // CdDisconnectIoPipe.
        internal void Disconnect()
        {
            if (IsDisconnected)
                return;

            IsDisconnected = true;
            Record.Disconnect();
            Ready.Clear();
            foreach (ConsoleIo Io in Reading.Values)
                Io.IsCancelled = true;
            Reading.Clear();
            foreach (Client Client in Clients)
            {
                foreach (ConsoleIo Io in Client.Requests.Values)
                {
                    if (Io.Turn != null)
                        Refuse(Io.Turn, Client, NTSTATUS.STATUS_PIPE_DISCONNECTED);
                }

                Client.Requests.Clear();
                EndControls(Client);
            }

            Move();
        }

        internal override bool Connect(BinaryEmulator Instance, AlpcConnection Connection, ReadOnlySpan<byte> Data, out byte[] Reply, out object State)
        {
            Client Client = new Client();
            Clients.Add(Client);
            Reply = null;
            State = Client;
            return true;
        }

        internal override void Disconnected(BinaryEmulator Instance, AlpcConnection Connection)
        {
            if (Connection.HostServerState is not Client Client || !Clients.Remove(Client))
                return;

            SetWatch(Client, null, Client.Told);
            foreach (ConsoleIo Io in Client.Requests.Values)
                Drop(Io);
            foreach (Numbers Numbers in Client.Connections.Values)
                Post(ConsoleFunction.Disconnect, Numbers.Client, 0);
            Client.Requests.Clear();
            Client.Connections.Clear();
            EndControls(Client);
            Move();
        }

        private void Drop(ConsoleIo Io)
        {
            Io.IsCancelled = true;
            Io.Turn = null;
            Ready.Remove(Io);
        }

        internal override void Receive(BinaryEmulator Instance, AlpcConnection Connection, AlpcHostRequest Request, ReadOnlySpan<byte> Data)
        {
            if (Connection.HostServerState is not Client Client || Data.Length < ConsoleMessage.Bytes)
                throw new FormatException("a console message that is too short");

            ConsoleMessage Message = MemoryMarshal.Read<ConsoleMessage>(Data);
            Data = Data.Slice(ConsoleMessage.Bytes);
            switch (Message.Kind)
            {
                case ConsoleMessageKind.Submit when Request != null:
                    NTSTATUS Status = Submit(Client, Request, in Message, Data);
                    if (Status != NTSTATUS.STATUS_SUCCESS)
                        Refuse(Request, Client, Status);
                    return;

                case ConsoleMessageKind.GoOn when Request != null:
                    if (!Client.Requests.TryGetValue(Message.Tag, out ConsoleIo Io) || Io.Turn != null)
                    {
                        Refuse(Request, Client, IsDisconnected ? NTSTATUS.STATUS_PIPE_DISCONNECTED : NTSTATUS.STATUS_CANCELLED);
                        return;
                    }

                    Io.Turn = Request;
                    Io.Arrived = Data.ToArray();
                    if (Io.IsCompleted)
                        Finish(Io);
                    Move();
                    return;

                case ConsoleMessageKind.Cancel:
                    if (Client.Requests.Remove(Message.Tag, out ConsoleIo Ended))
                    {
                        Drop(Ended);
                        Move();
                    }

                    return;

                case ConsoleMessageKind.Disconnect:
                    if (Client.Connections.Remove(Message.Connection, out Numbers Left))
                        Post(ConsoleFunction.Disconnect, Left.Client, 0);
                    return;

                case ConsoleMessageKind.Watch when Request != null && Client.Watch == null:
                    SetWatch(Client, Request, Client.Told);
                    if (Client.Told != InputState)
                        AnswerWatch(Client);
                    return;

                case ConsoleMessageKind.Listen when Request != null && Client.Listen == null:
                    Client.Listen = Request;
                    EndRunning(Client);
                    if (Client.Controls.Count != 0)
                        AnswerListen(Client);
                    return;

                default:
                    throw new FormatException($"a console message of the kind {(uint)Message.Kind}");
            }
        }

        private NTSTATUS Submit(Client Client, AlpcHostRequest Request, in ConsoleMessage Message, ReadOnlySpan<byte> Data)
        {
            if (IsDisconnected)
                return NTSTATUS.STATUS_PIPE_DISCONNECTED;
            if (Ready.Count + Reading.Count >= MemoryBudget.ConsoleWaitingRequests)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            if (Data.Length != Math.Min(Message.InputBytes, ConsoleAnswer.PartBytes) || Client.Requests.ContainsKey(Message.Tag))
                throw new FormatException("a console request with another size than it says");

            ConsoleIo Io = new ConsoleIo
            {
                Id = SessionIds.Next(SessionIdKind.Luid),
                Function = Message.Function,
                InputBytes = Message.InputBytes,
                OutputBytes = Message.OutputBytes,
                Head = Data.ToArray(),
                Owner = Client,
                Tag = Message.Tag,
                Turn = Request,
            };

            Client.User = Message.User;
            if (Message.Function == ConsoleFunction.Connect)
            {
                Client.ProcessId = Message.ProcessId;
                Io.Client = Message.ProcessId;
                Io.Object = Message.Object;
            }
            else
            {
                if (!Client.Connections.TryGetValue(Message.Connection, out Numbers Numbers))
                    return NTSTATUS.STATUS_UNSUCCESSFUL;

                Io.Client = Numbers.Client;
                switch (Message.Function)
                {
                    case ConsoleFunction.CreateObject:
                        Io.Object = Message.Object;
                        break;

                    case ConsoleFunction.Write or ConsoleFunction.Read or ConsoleFunction.UserIo or ConsoleFunction.Flush:
                        if (Message.Target == ConsoleTarget.Object && !Record.HasObject(Message.Object))
                            return NTSTATUS.STATUS_INVALID_HANDLE;

                        Io.Object = Message.Target switch
                        {
                            ConsoleTarget.Input => Numbers.Input,
                            ConsoleTarget.Output => Numbers.Output,
                            ConsoleTarget.Object => Message.Object,
                            _ => 0,
                        };
                        break;

                    default:
                        return NTSTATUS.STATUS_INVALID_PARAMETER;
                }
            }

            Client.Requests.Add(Io.Tag, Io);
            Ready.Add(Io);
            Move();
            return NTSTATUS.STATUS_SUCCESS;
        }

        private void Post(ConsoleFunction Function, ulong Client, ulong Object)
        {
            if (IsDisconnected)
                return;

            Ready.Add(new ConsoleIo { Id = SessionIds.Next(SessionIdKind.Luid), Function = Function, Client = Client, Object = Object });
            Move();
        }

        internal bool TryReadNext(uint Length, Span<byte> Header, out byte[] Input, out int InputBytes)
        {
            Input = null;
            InputBytes = 0;
            if (Ready.Count == 0)
                return false;

            ConsoleIo Io = Ready[0];
            Ready.RemoveAt(0);
            Reading.Add(Io.Id, Io);
            Header.Clear();
            BinaryPrimitives.WriteUInt64LittleEndian(Header, Io.Id);
            BinaryPrimitives.WriteUInt64LittleEndian(Header.Slice(0x08), Io.Client);
            BinaryPrimitives.WriteUInt64LittleEndian(Header.Slice(0x10), Io.Object);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x18), (uint)Io.Function);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x1C), Io.InputBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x20), Io.OutputBytes);
            Input = Io.Head;
            InputBytes = (int)Math.Min(Length - HeaderBytes, (uint)Io.Head.Length);
            return true;
        }

        internal ConsoleIo FindRead(ulong Id) => Reading.TryGetValue(Id, out ConsoleIo Io) && !Io.IsCancelled ? Io : null;

        internal NTSTATUS Complete(ulong Id, NTSTATUS Status, ulong Information, uint Offset, byte[] Data)
        {
            if (!Reading.Remove(Id, out ConsoleIo Io))
                return NTSTATUS.STATUS_CANCELLED;

            if ((int)Status >= 0)
                Status = TakeNumbers(Io, Status, ref Information, Data);

            if (Io.IsCancelled)
                return NTSTATUS.STATUS_CANCELLED;
            if (Io.Owner == null)
                return NTSTATUS.STATUS_SUCCESS;

            Io.IsCompleted = true;
            Io.Status = Status;
            Io.Information = Information;
            Io.Tail = Data;
            Io.TailOffset = Offset;
            Finish(Io);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS TakeNumbers(ConsoleIo Io, NTSTATUS Status, ref ulong Information, byte[] Data)
        {
            if (Io.Function == ConsoleFunction.CreateObject)
            {
                if (!Io.IsCancelled && Record.TryAddObject(Information, (int)Io.Owner.User))
                    return Status;

                Post(ConsoleFunction.CloseObject, 0, Information);
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            if (Io.Function != ConsoleFunction.Connect)
                return Status;

            byte[] Given = Data.Length != 0 ? Data : Io.Given ?? Array.Empty<byte>();
            Numbers Numbers = Information == NumbersBytes && Given.Length >= NumbersBytes
                ? new Numbers(BinaryPrimitives.ReadUInt64LittleEndian(Given), BinaryPrimitives.ReadUInt64LittleEndian(Given.AsSpan(8)), BinaryPrimitives.ReadUInt64LittleEndian(Given.AsSpan(16)))
                : default;
            if (Io.IsCancelled)
            {
                Post(ConsoleFunction.Disconnect, Numbers.Client, 0);
                return Status;
            }

            // The client names its connection by this value, and the numbers of the server stay here.
            Information = ++Io.Owner.LastConnection;
            Io.Owner.Connections.Add(Io.Owner.LastConnection, Numbers);
            return Status;
        }

        private void Finish(ConsoleIo Io)
        {
            if (Io.Turn == null)
                return;

            ReadOnlySpan<byte> Rest = Io.Function == ConsoleFunction.Connect ? default : Io.Tail.AsSpan(Io.TailSent);
            uint Offset = Io.TailOffset + (uint)Io.TailSent;
            if (Rest.Length > ConsoleAnswer.PartBytes)
            {
                Io.TailSent += ConsoleAnswer.PartBytes;
                GiveOutput(Io, Offset, Rest.Slice(0, ConsoleAnswer.PartBytes));
                return;
            }

            Io.Owner.Requests.Remove(Io.Tag);
            AlpcHostRequest Turn = Io.Turn;
            Io.Turn = null;
            Answer(Turn, Io.Owner, new ConsoleAnswer { Kind = ConsoleAnswerKind.Done, Status = Io.Status, Information = Io.Information, Offset = Offset }, Rest);
        }

        internal void AskInput(ConsoleIo Io, uint Offset, uint Length)
        {
            AlpcHostRequest Turn = Io.Turn;
            Io.Turn = null;
            Io.Arrived = null;
            Answer(Turn, Io.Owner, new ConsoleAnswer { Kind = ConsoleAnswerKind.SendInput, Offset = Offset, Length = Length }, default);
        }

        internal void GiveOutput(ConsoleIo Io, uint Offset, ReadOnlySpan<byte> Data)
        {
            AlpcHostRequest Turn = Io.Turn;
            Io.Turn = null;
            Answer(Turn, Io.Owner, new ConsoleAnswer { Kind = ConsoleAnswerKind.TakeOutput, Offset = Offset, Length = (uint)Data.Length }, Data);
        }

        private void Refuse(AlpcHostRequest Request, Client Client, NTSTATUS Status)
            => Answer(Request, Client, new ConsoleAnswer { Kind = ConsoleAnswerKind.Done, Status = Status }, default);

        private void Answer(AlpcHostRequest Request, Client Client, ConsoleAnswer Header, ReadOnlySpan<byte> Data)
        {
            bool State = InputState;
            Header.InputState = State ? 1u : 0u;
            SetWatch(Client, Client.Watch, State);
            byte[] Message = new byte[ConsoleAnswer.Bytes + Data.Length];
            MemoryMarshal.Write(Message, in Header);
            Data.CopyTo(Message.AsSpan(ConsoleAnswer.Bytes));
            Request.Answer(Message);
        }
    }

    internal sealed class ConsoleReadNext : PendingIoRequest
    {
        internal ConsoleHost Host;
        internal ulong Buffer;
        internal uint Length;

        internal override IPendingIoSource WaitsOn => Host.Moves;

        internal override string WaitLabel => "console-server";

        internal override bool TryProgress(BinaryEmulator Instance)
        {
            if (Host.IsDisconnected)
            {
                Finish(NTSTATUS.STATUS_PIPE_DISCONNECTED);
                return true;
            }

            Span<byte> Header = stackalloc byte[ConsoleHost.HeaderBytes];
            if (!Host.TryReadNext(Length, Header, out byte[] Input, out int InputBytes))
                return false;

            bool Written = Instance.WriteMemory(Buffer, Header) && (InputBytes == 0 || Instance.WriteMemory(Buffer + ConsoleHost.HeaderBytes, Input.AsSpan(0, InputBytes)));
            Finish(Written ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION);
            Information = Written ? (ulong)(ConsoleHost.HeaderBytes + InputBytes) : 0;
            return true;
        }
    }

    // NT copies in a fast I/O call, which returns when it is done and never signals the file. The other threads of the server wait on that file.
    internal sealed class ConsoleCopy : ParkedIoRequest
    {
        internal ConsoleHost Host;
        internal ConsoleIo Target;
        internal bool ToClient;
        internal ulong Buffer;
        internal uint Offset;
        internal uint Length;
        private uint Asked;

        internal uint Moved { get; private set; }

        internal override WinFile File => null;

        internal override string WaitLabel => ToClient ? "console-output" : "console-input";

        internal bool TryProgress(BinaryEmulator Instance)
        {
            if (Target.IsCancelled)
                return End(NTSTATUS.STATUS_CANCELLED);

            if (Target.Working != null && Target.Working != this)
                return false;

            Target.Working = this;
            if (Target.Turn == null)
                return false;

            if (Asked != 0)
            {
                if (!ToClient)
                {
                    ReadOnlySpan<byte> Part = Target.Arrived;
                    if (Part.Length != Asked)
                        return End(NTSTATUS.STATUS_CANCELLED);
                    if (!Instance.WriteMemory(Buffer + Moved, Part))
                        return End(NTSTATUS.STATUS_ACCESS_VIOLATION);
                }

                Moved += Asked;
                Asked = 0;
            }

            if (Moved == Length)
                return End(NTSTATUS.STATUS_SUCCESS);

            Asked = Math.Min(Length - Moved, ConsoleAnswer.PartBytes);
            if (!ToClient)
            {
                Host.AskInput(Target, Offset + Moved, Asked);
                return false;
            }

            byte[] Output = new byte[Asked];
            if (!Instance.ReadMemory(Buffer + Moved, Output))
                return End(NTSTATUS.STATUS_ACCESS_VIOLATION);

            Host.GiveOutput(Target, Offset + Moved, Output);
            return false;
        }

        // Also for a thread that ended while it waited.
        internal bool End(NTSTATUS Result)
        {
            if (Target.Working == this)
                Target.Working = null;
            if (Result != NTSTATUS.STATUS_SUCCESS)
                Moved = 0;
            Finish(Result);
            return true;
        }
    }
}
