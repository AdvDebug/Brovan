using System.Buffers.Binary;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal enum ConsoleFileKind : byte
    {
        Server,
        Reference,
        Connect,
        Input,
        Output,
        Object,
    }

    internal sealed class ConsoleFile : IWinDeviceFile, IWinDeviceRead, IWinDeviceWrite
    {
        private const uint IoctlReadIo = 0x500006;
        private const uint IoctlCompleteIo = 0x50000B;
        private const uint IoctlReadInput = 0x50000F;
        private const uint IoctlWriteOutput = 0x500013;
        private const uint IoctlDisconnectPipe = 0x50001B;
        private const uint IoctlSetServerInformation = 0x50001F;
        private const uint IoctlAllowUiAccess = 0x500033;

        private const int CompletionBytes = 0x28;
        private const int CopyBytes = 0x18;

        internal ConsoleConnection Console { get; }

        internal ConsoleFileKind Kind { get; }

        internal ulong Number { get; }

        // Zero for a connection that another process made.
        internal uint Connection { get; private set; }

        private ConsoleFile(ConsoleConnection Console, ConsoleFileKind Kind, ulong Number, uint Connection)
        {
            this.Console = Console;
            this.Kind = Kind;
            this.Number = Number;
            this.Connection = Connection;
        }

        // Null when the console has ended.
        internal static WinFile TryMake(ConsoleConnection Console, ConsoleFileKind Kind, uint Mode, ulong Number = 0)
        {
            if (!Console.TryAdd(Kind, Number))
                return null;

            return Wrap(new ConsoleFile(Console, Kind, Number, 0), Mode);
        }

        // The caller added the file to the console already.
        internal static WinFile MakeConnection(ConsoleConnection Console, uint Mode, uint Connection)
            => Wrap(new ConsoleFile(Console, ConsoleFileKind.Connect, 0, Connection), Mode);

        private static WinFile Wrap(ConsoleFile Made, uint Mode) => new WinFile
        {
            Device = true,
            Path = ConsoleDriver.DeviceName + Made.Kind switch
            {
                ConsoleFileKind.Server => "\\Server",
                ConsoleFileKind.Reference => "\\Reference",
                ConsoleFileKind.Connect => "\\Connect",
                ConsoleFileKind.Input => "\\Input",
                ConsoleFileKind.Output => "\\Output",
                _ => "\\ScreenBuffer",
            },
            Mode = Mode,
            Handler = Made.Handle,
        };

        internal static ConsoleFile Of(WinFile File) => File?.Handler?.Target as ConsoleFile;

        // NT: a wait on a file of a client is a wait on the event of the server, taken at the open.
        internal WinEvent WaitEvent => Kind is ConsoleFileKind.Input or ConsoleFileKind.Output or ConsoleFileKind.Object ? Console.Input : null;

        internal ConsoleTarget Target => Kind switch
        {
            ConsoleFileKind.Input => ConsoleTarget.Input,
            ConsoleFileKind.Output => ConsoleTarget.Output,
            ConsoleFileKind.Object => ConsoleTarget.Object,
            _ => ConsoleTarget.None,
        };

        public void Closed(BinaryEmulator Instance, WinFile File)
        {
            if (Kind == ConsoleFileKind.Connect && Connection != 0)
                Console.Link.Disconnect(Instance, Connection);
            Connection = 0;
            Console.Remove(Instance, Kind, Number);
        }

        public NTSTATUS Read(BinaryEmulator Instance, WinFile File, WinEvent? Event, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, ulong Buffer, uint Length)
            => Submit(Instance, ConsoleRequest.Transfer(ConsoleFunction.Read, PendingIoRequest.CreateIo(Instance, File, Event, ApcRoutine, ApcContext, IoStatusBlock), Buffer, Length));

        public NTSTATUS Write(BinaryEmulator Instance, WinFile File, WinEvent? Event, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock, ulong Buffer, uint Length)
            => Submit(Instance, ConsoleRequest.Transfer(ConsoleFunction.Write, PendingIoRequest.CreateIo(Instance, File, Event, ApcRoutine, ApcContext, IoStatusBlock), Buffer, Length));

        public NTSTATUS Flush(BinaryEmulator Instance, WinFile File, ulong IoStatusBlock)
            => Submit(Instance, ConsoleRequest.Transfer(ConsoleFunction.Flush, PendingIoRequest.CreateIo(Instance, File, null, 0, 0, IoStatusBlock), 0, 0));

        // CdpGetClientTarget: a request goes to the console of the process that makes it.
        private NTSTATUS Submit(BinaryEmulator Instance, ConsoleRequest Request)
        {
            if (Target == ConsoleTarget.None)
                return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;

            NTSTATUS Status = ConsoleDriver.FindConnection(Instance, null, out WinFile Found);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;
            if (Of(Found) is not ConsoleFile Own)
                return Target == ConsoleTarget.Object ? NTSTATUS.STATUS_INVALID_HANDLE : NTSTATUS.STATUS_NOT_SUPPORTED;
            if (Target == ConsoleTarget.Object && Own.Console != Console)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            return Own.Send(Instance, Target, Number, Request);
        }

        internal NTSTATUS Send(BinaryEmulator Instance, ConsoleTarget Target, ulong Number, ConsoleRequest Request)
        {
            if (!Request.AreBuffersMapped(Instance))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Request.Aim(Console.Link, Connection, Target, Number);
            return Instance.WinHelper.PendingIo.Submit(Instance, Request);
        }

        private NTSTATUS Handle(uint Code, ref DeviceData Data, BinaryEmulator Instance)
        {
            switch (Kind)
            {
                case ConsoleFileKind.Server:
                    return Serve(Code, ref Data, Instance);

                case ConsoleFileKind.Connect when Code == ConsoleDriver.IoctlGetServerPid:
                    if (Data.OutputLength != sizeof(ulong))
                        return NTSTATUS.STATUS_INVALID_BUFFER_SIZE;
                    return Instance._emulator.WriteMemory(Data.UserBuffer, Console.Record.ServingProcess, sizeof(ulong)) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;

                case ConsoleFileKind.Connect when Code == ConsoleDriver.IoctlIssueUserIo:
                    return IssueOnConnection(ref Data, Instance);

                case ConsoleFileKind.Input or ConsoleFileKind.Output or ConsoleFileKind.Object when Code == ConsoleDriver.IoctlIssueUserIo:
                    NTSTATUS Status = ConsoleRequest.TryReadUserIo(Instance, in Data, out ConsoleRequest Request);
                    return Status == NTSTATUS.STATUS_SUCCESS ? Submit(Instance, Request) : Status;

                default:
                    return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;
            }
        }

        // CdpConnectionIoctl.
        private NTSTATUS IssueOnConnection(ref DeviceData Data, BinaryEmulator Instance)
        {
            if (!Data.File.Synchronous)
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            if (Connection == 0)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            NTSTATUS Status = ConsoleRequest.TryReadUserIo(Instance, in Data, out ConsoleRequest Request);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            ulong Handle = BinaryPrimitives.ReadUInt64LittleEndian(Data.InputBuffer);
            if (Handle == 0)
                return Send(Instance, ConsoleTarget.None, 0, Request);

            Status = Instance.WinHelper.ReferenceObjectByHandle(Handle, AccessMask.None, out WinFile Named);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;
            if (Of(Named) is { WaitEvent: not null } Object)
                return Object.Submit(Instance, Request);

            // An input or output file has no console of its own, so one of Brovan's console serves here too.
            return Named.ConsoleKind switch
            {
                ConsoleObjectKind.Input => Send(Instance, ConsoleTarget.Input, 0, Request),
                ConsoleObjectKind.Output => Send(Instance, ConsoleTarget.Output, 0, Request),
                _ => NTSTATUS.STATUS_INVALID_HANDLE,
            };
        }

        // CdpServerFastIoctl and CdpServerIoctl.
        private NTSTATUS Serve(uint Code, ref DeviceData Data, BinaryEmulator Instance)
        {
            uint Expected = Code switch
            {
                IoctlReadIo => Data.InputLength == 0 ? 0u : CompletionBytes,
                IoctlCompleteIo => CompletionBytes,
                IoctlReadInput or IoctlWriteOutput => CopyBytes,
                IoctlSetServerInformation => sizeof(ulong),
                IoctlDisconnectPipe or IoctlAllowUiAccess => Data.InputLength,
                _ => uint.MaxValue,
            };
            if (Expected == uint.MaxValue)
                return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;
            if (Data.InputLength != Expected || (Expected != 0 && Data.InputBuffer == null))
                return NTSTATUS.STATUS_INVALID_BUFFER_SIZE;

            if (Console.Host == null && Console.Record.IsDisconnected)
                return Code == IoctlReadIo ? NTSTATUS.STATUS_PIPE_DISCONNECTED : NTSTATUS.STATUS_CANCELLED;
            if (!Console.TryServe(Instance))
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            ConsoleHost Host = Console.Host;
            switch (Code)
            {
                case IoctlCompleteIo:
                    return Complete(Host, in Data, Instance);

                case IoctlReadInput:
                    return Copy(Host, ref Data, Instance, ToClient: false);

                case IoctlWriteOutput:
                    return Copy(Host, ref Data, Instance, ToClient: true);

                case IoctlSetServerInformation:
                    NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(BinaryPrimitives.ReadUInt64LittleEndian(Data.InputBuffer), AccessMask.Synchronize, out WinEvent Event);
                    return Status == NTSTATUS.STATUS_SUCCESS ? Host.SetEvent(Instance, Event) : Status;

                case IoctlDisconnectPipe:
                    Host.Disconnect();
                    return NTSTATUS.STATUS_SUCCESS;

                case IoctlAllowUiAccess:
                    // Only a client of the kernel reads it.
                    return NTSTATUS.STATUS_SUCCESS;

                default:
                    if (Data.InputLength != 0)
                        Complete(Host, in Data, Instance);
                    return ReadNext(Host, ref Data, Instance);
            }
        }

        private static NTSTATUS Complete(ConsoleHost Host, in DeviceData Data, BinaryEmulator Instance)
        {
            ReadOnlySpan<byte> Raw = Data.InputBuffer;
            ulong Id = BinaryPrimitives.ReadUInt64LittleEndian(Raw);
            NTSTATUS Status = (NTSTATUS)BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x08));
            ulong Information = BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(0x10));
            ulong Address = BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(0x18));
            uint Length = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x20));
            uint Offset = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x24));

            ConsoleIo Io = Host.FindRead(Id);
            Length = Io == null || Offset >= Io.OutputBytes ? 0 : Math.Min(Length, Io.OutputBytes - Offset);
            byte[] Output = Array.Empty<byte>();
            if (Length > Settings.MemoryBudget.PooledIoBytes)
            {
                Status = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                Information = 0;
            }
            else if (Length != 0)
            {
                Output = new byte[Length];
                if (!Instance.ReadMemory(Address, Output))
                {
                    Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                    Information = 0;
                    Output = Array.Empty<byte>();
                }
            }

            return Host.Complete(Id, Status, Information, Offset, Output);
        }

        private static NTSTATUS Copy(ConsoleHost Host, ref DeviceData Data, BinaryEmulator Instance, bool ToClient)
        {
            ReadOnlySpan<byte> Raw = Data.InputBuffer;
            ConsoleIo Io = Host.FindRead(BinaryPrimitives.ReadUInt64LittleEndian(Raw));
            if (Io == null)
                return NTSTATUS.STATUS_CANCELLED;

            ulong Buffer = BinaryPrimitives.ReadUInt64LittleEndian(Raw.Slice(0x08));
            uint Length = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x10));
            uint Offset = BinaryPrimitives.ReadUInt32LittleEndian(Raw.Slice(0x14));

            // NT copies what lies inside the buffers of the client.
            uint Whole = ToClient ? Io.OutputBytes : Io.InputBytes;
            Length = Offset >= Whole ? 0 : Math.Min(Length, Whole - Offset);
            if (Length == 0)
                return NTSTATUS.STATUS_SUCCESS;
            if (!Instance.IsAccessible(Buffer, Length, !ToClient))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!ToClient && Offset + Length <= (uint)Io.Head.Length)
            {
                if (!Instance.WriteMemory(Buffer, Io.Head.AsSpan((int)Offset, (int)Length)))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Data.Information = Length;
                return NTSTATUS.STATUS_SUCCESS;
            }

            // The client of a connect gets a value of its own instead of the numbers of the server.
            if (ToClient && Io.Function == ConsoleFunction.Connect)
            {
                Io.Given ??= new byte[Whole];
                if (!Instance.ReadMemory(Buffer, Io.Given.AsSpan((int)Offset, (int)Length)))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Data.Information = Length;
                return NTSTATUS.STATUS_SUCCESS;
            }

            return Host.Run(new ConsoleCopy { Host = Host, Target = Io, ToClient = ToClient, Buffer = Buffer, Offset = Offset, Length = Length },
                PendingIoRequest.CreateIo(Instance, Data.File, Data.Event, Data.ApcRoutine, Data.ApcContext, Data.IoStatusBlock));
        }

        private static NTSTATUS ReadNext(ConsoleHost Host, ref DeviceData Data, BinaryEmulator Instance)
        {
            if (Data.OutputLength < ConsoleHost.HeaderBytes || Data.OutputBuffer == null)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;
            if (Host.IsDisconnected)
                return NTSTATUS.STATUS_PIPE_DISCONNECTED;

            if (Host.TryReadNext(Data.OutputLength, Data.OutputBuffer.AsSpan(0, ConsoleHost.HeaderBytes), out byte[] Input, out int InputBytes))
            {
                Input.AsSpan(0, InputBytes).CopyTo(Data.OutputBuffer.AsSpan(ConsoleHost.HeaderBytes));
                Data.Information = (ulong)(ConsoleHost.HeaderBytes + InputBytes);
                return NTSTATUS.STATUS_SUCCESS;
            }

            return Instance.WinHelper.PendingIo.Submit(Instance, new ConsoleReadNext
            {
                Io = PendingIoRequest.CreateIo(Instance, Data.File, Data.Event, Data.ApcRoutine, Data.ApcContext, Data.IoStatusBlock),
                Host = Host,
                Buffer = Data.UserBuffer,
                Length = Data.OutputLength,
            });
        }
    }

    internal sealed class ConsoleRequest : PendingIoRequest
    {
        private readonly record struct Part(ulong Address, uint Length);

        private sealed class GuestCall : ConsoleCall
        {
            internal readonly List<Part> Inputs = new List<Part>();
            internal readonly List<Part> Outputs = new List<Part>();

            internal override bool TryRead(BinaryEmulator Instance, uint Offset, Span<byte> Into)
            {
                foreach (Part Part in Inputs)
                {
                    if (Into.IsEmpty)
                        return true;
                    if (Offset >= Part.Length)
                    {
                        Offset -= Part.Length;
                        continue;
                    }

                    int Bytes = (int)Math.Min(Part.Length - Offset, (uint)Into.Length);
                    if (!Instance.ReadMemory(Part.Address + Offset, Into.Slice(0, Bytes)))
                        return false;

                    Into = Into.Slice(Bytes);
                    Offset = 0;
                }

                return Into.IsEmpty;
            }

            internal override bool TryWrite(BinaryEmulator Instance, uint Offset, ReadOnlySpan<byte> From)
            {
                foreach (Part Part in Outputs)
                {
                    if (From.IsEmpty)
                        return true;
                    if (Offset >= Part.Length)
                    {
                        Offset -= Part.Length;
                        continue;
                    }

                    int Bytes = (int)Math.Min(Part.Length - Offset, (uint)From.Length);
                    if (!Instance.WriteMemory(Part.Address + Offset, From.Slice(0, Bytes)))
                        return false;

                    From = From.Slice(Bytes);
                    Offset = 0;
                }

                return From.IsEmpty;
            }
        }

        private readonly GuestCall Call = new GuestCall();
        private BinaryEmulator Instance;
        private ConsoleLink Link;

        internal ConsoleRequest(ConsoleFunction Function, in WinPendingIo Io)
        {
            this.Io = Io;
            Call.Function = Function;
        }

        internal static ConsoleRequest Transfer(ConsoleFunction Function, in WinPendingIo Io, ulong Buffer, uint Length)
        {
            ConsoleRequest Request = new ConsoleRequest(Function, in Io);
            if (Function == ConsoleFunction.Read)
                Request.AddOutput(Buffer, Length);
            else
                Request.AddInput(Buffer, Length);
            return Request;
        }

        internal override IPendingIoSource WaitsOn => Link.Moves;

        internal override string WaitLabel => "console";

        // False when the sum does not fit.
        internal bool AddInput(ulong Address, uint Length)
        {
            if (Length > uint.MaxValue - Call.InputBytes)
                return false;

            Call.InputBytes += Length;
            if (Length != 0)
                Call.Inputs.Add(new Part(Address, Length));
            return true;
        }

        internal bool AddOutput(ulong Address, uint Length)
        {
            if (Length > uint.MaxValue - Call.OutputBytes)
                return false;

            Call.OutputBytes += Length;
            if (Length != 0)
                Call.Outputs.Add(new Part(Address, Length));
            return true;
        }

        internal static NTSTATUS TryReadUserIo(BinaryEmulator Instance, in DeviceData Data, out ConsoleRequest Request)
        {
            Request = null;
            NTSTATUS Status = ConsoleUserIo.TryRead(Instance, in Data, out ConsoleUserIo Asked);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            ConsoleRequest Made = new ConsoleRequest(ConsoleFunction.UserIo, Asked.SyncIo(Instance));
            for (uint i = 0; i < Asked.InputCount + Asked.OutputCount; i++)
            {
                Asked.TryGetBuffer(i, out uint Length, out ulong Address);
                if (!(i < Asked.InputCount ? Made.AddInput(Address, Length) : Made.AddOutput(Address, Length)))
                    return NTSTATUS.STATUS_INTEGER_OVERFLOW;
            }

            Request = Made;
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal bool AreBuffersMapped(BinaryEmulator Instance)
        {
            foreach (Part Part in Call.Inputs)
            {
                if (!Instance.IsAccessible(Part.Address, Part.Length, false))
                    return false;
            }

            foreach (Part Part in Call.Outputs)
            {
                if (!Instance.IsAccessible(Part.Address, Part.Length, true))
                    return false;
            }

            return true;
        }

        internal void Aim(ConsoleLink Link, uint Connection, ConsoleTarget Target, ulong Number)
        {
            this.Link = Link;
            Call.Connection = Connection;
            Call.Target = Target;
            Call.Object = Number;
        }

        internal override bool TryProgress(BinaryEmulator Instance)
        {
            if (this.Instance == null)
            {
                this.Instance = Instance;
                Link.Start(Instance, Call);
            }

            if (!Call.IsDone)
                return false;

            Finish(Call.Status);
            Information = Call.Information;
            return true;
        }

        protected override void Ended() => Link.Cancel(Instance, Call);
    }

    internal sealed class ConsoleOpenWait : ParkedIoRequest
    {
        private sealed class OpenCall : ConsoleCall
        {
            internal ConsoleOpenWait Wait;
            internal byte[] Data;

            internal override bool TryRead(BinaryEmulator Instance, uint Offset, Span<byte> Into)
            {
                if (Offset > (uint)Data.Length || Into.Length > Data.Length - (int)Offset)
                    return false;

                Data.AsSpan((int)Offset, Into.Length).CopyTo(Into);
                return true;
            }

            internal override bool TryWrite(BinaryEmulator Instance, uint Offset, ReadOnlySpan<byte> From) => false;

            protected override void Ended(BinaryEmulator Instance) => Wait.Answered(Instance);
        }

        private readonly ConsoleConnection Console;
        private readonly ConsoleOpen Open;
        private readonly OpenCall Call;

        // What the thread waits on, this or the request before it.
        private readonly ParkedIoRequest Waiter;
        private bool Parked;

        internal override WinFile File => null;

        internal override string WaitLabel => "console-open";

        private ConsoleOpenWait(ConsoleConnection Console, in ConsoleOpen Open, byte[] Data, ParkedIoRequest Waiter)
        {
            this.Console = Console;
            this.Open = Open;
            this.Waiter = Waiter ?? this;
            Call = new OpenCall { Wait = this, Data = Data, InputBytes = (uint)Data.Length };
        }

        // STATUS_PENDING says that the open completes the request of a thread that waits already.
        internal static NTSTATUS Connect(BinaryEmulator Instance, ConsoleConnection Console, in ConsoleOpen Open, byte[] ServerData, ParkedIoRequest Waiter = null)
        {
            // The connection counts as a user from the open on, as the driver counts it.
            if (!Console.TryAdd(ConsoleFileKind.Connect, 0))
                return NTSTATUS.STATUS_PIPE_DISCONNECTED;

            ConsoleOpenWait Wait = new ConsoleOpenWait(Console, in Open, ServerData ?? Array.Empty<byte>(), Waiter);
            Wait.Call.Function = ConsoleFunction.Connect;
            Wait.Call.Object = Waiter != null ? Waiter.Thread.ThreadId : (ulong)Math.Max(Instance.CurrentThreadId, 0);
            Wait.Call.OutputBytes = 0x18;
            return Wait.Start(Instance);
        }

        internal static NTSTATUS CreateObject(BinaryEmulator Instance, ConsoleFile Connection, in ConsoleOpen Open, uint Kind, byte[] Data)
        {
            ConsoleOpenWait Wait = new ConsoleOpenWait(Connection.Console, in Open, Data, null);
            Wait.Call.Function = ConsoleFunction.CreateObject;
            Wait.Call.Object = Kind;
            Wait.Call.Connection = Connection.Connection;
            return Wait.Start(Instance);
        }

        private NTSTATUS Start(BinaryEmulator Instance)
        {
            Console.Link.Start(Instance, Call);
            if (Call.IsDone)
                return Status;

            Parked = true;
            if (Waiter == this)
                Instance.WinHelper.ParkForIoRequest(this);
            return NTSTATUS.STATUS_PENDING;
        }

        private void Answered(BinaryEmulator Instance)
        {
            bool Alive = !Parked || Waiter.IsLive;
            NTSTATUS Result = Call.Status;
            bool Made = Result == NTSTATUS.STATUS_SUCCESS;
            WinFile Opened = null;
            uint Mode = NtCreateFile.ModeFromCreateOptions(Open.Options);
            if (Call.Function == ConsoleFunction.Connect)
            {
                if (Made && Alive)
                    Opened = ConsoleFile.MakeConnection(Console, Mode, (uint)Call.Information);
                else if (Made)
                    Console.Link.Disconnect(Instance, (uint)Call.Information);

                if (Opened == null)
                    Console.Remove(Instance, ConsoleFileKind.Connect, 0);
            }
            else if (Made)
            {
                Opened = Alive ? ConsoleFile.TryMake(Console, ConsoleFileKind.Object, Mode, Call.Information) : null;
                if (Opened == null)
                    Console.LeaveObject(Call.Information);
            }

            if (Opened != null)
                ConsoleDriver.Publish(Instance, in Open, Opened, Call.Function == ConsoleFunction.Connect ? 0x18 : Call.Information);
            else if (Made)
                Result = NTSTATUS.STATUS_PIPE_DISCONNECTED;

            if (Parked && Alive)
                Waiter.Complete(Instance, Result);
            else
                Finish(Result);

            if (Opened != null && Call.Function == ConsoleFunction.Connect)
                Console.Link.Watch(Instance);
        }
    }
}
