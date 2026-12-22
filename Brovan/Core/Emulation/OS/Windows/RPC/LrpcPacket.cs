using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Security.Cryptography;
using Brovan.Core.Helpers;

namespace Brovan.Core.Emulation.OS.Windows.RPC
{
    internal enum LrpcMessageType : ulong
    {
        Request = 0,
        Bind = 1,
        Fault = 2,
        Response = 3,
    }

    internal readonly struct LrpcMessage
    {
        public readonly byte[] Raw;
        public readonly LrpcMessageType Type;
        public readonly uint CallId;
        public readonly uint ProcNumber;
        public readonly uint SyntaxMask;

        public LrpcMessage(byte[] Raw, LrpcMessageType Type, uint CallId, uint ProcNumber, uint SyntaxMask)
        {
            this.Raw = Raw;
            this.Type = Type;
            this.CallId = CallId;
            this.ProcNumber = ProcNumber;
            this.SyntaxMask = SyntaxMask;
        }

        public ReadOnlySpan<byte> StubData =>
            Raw != null && Raw.Length > LrpcPacket.RequestStubDataOffset
                ? Raw.AsSpan(LrpcPacket.RequestStubDataOffset)
                : ReadOnlySpan<byte>.Empty;
    }

    internal sealed class LrpcBindingTable
    {
        private Dictionary<uint, Guid> Interfaces;

        internal void Bind(uint Context, Guid Interface) => (Interfaces ??= new Dictionary<uint, Guid>())[Context] = Interface;

        internal bool TryGetInterface(uint Context, out Guid Interface)
        {
            Interface = Guid.Empty;
            return Interfaces != null && Interfaces.TryGetValue(Context, out Interface);
        }
    }

    // A server object that an RPC context handle names. Rundown runs once, when the handle closes or its client goes.
    internal abstract class LrpcContext
    {
        internal abstract void Rundown(BinaryEmulator Instance);
    }

    // The context handles one client holds. rpcrt4 refuses a handle its server does not know before the call runs.
    internal sealed class LrpcContextTable
    {
        private Dictionary<Guid, LrpcContext> Contexts;

        // The cookie is the NDR context handle, attributes then the uuid.
        internal bool TryAdd(LrpcContext Context, int Limit, Span<byte> Cookie)
        {
            Contexts ??= new Dictionary<Guid, LrpcContext>();
            if (Contexts.Count >= Limit)
                return false;

            Guid Uuid = Guid.NewGuid();
            Contexts.Add(Uuid, Context);
            Cookie.Slice(0, 4).Clear();
            Uuid.TryWriteBytes(Cookie.Slice(4, 16));
            return true;
        }

        internal bool TryGet(ReadOnlySpan<byte> Cookie, out LrpcContext Context)
        {
            Context = null;
            return Contexts != null && TryReadUuid(Cookie, out Guid Uuid) && Contexts.TryGetValue(Uuid, out Context);
        }

        internal bool TryRemove(ReadOnlySpan<byte> Cookie, out LrpcContext Context)
        {
            Context = null;
            return Contexts != null && TryReadUuid(Cookie, out Guid Uuid) && Contexts.Remove(Uuid, out Context);
        }

        internal void RunDown(BinaryEmulator Instance)
        {
            if (Contexts == null)
                return;

            Dictionary<Guid, LrpcContext> Ended = Contexts;
            Contexts = null;
            foreach (LrpcContext Context in Ended.Values)
                Context.Rundown(Instance);
        }

        private static bool TryReadUuid(ReadOnlySpan<byte> Cookie, out Guid Uuid)
        {
            Uuid = Guid.Empty;
            if (Cookie.Length != Ndr20Writer.ContextHandleSize || BinaryPrimitives.ReadUInt32LittleEndian(Cookie) != 0)
                return false;

            Uuid = new Guid(Cookie.Slice(4, 16));
            return Uuid != Guid.Empty;
        }
    }

    internal static class LrpcBindings
    {
        // The checks and their order follow LRPC_SASSOCIATION::AddBinding in rpcrt4.
        // False means the interface is not served here.
        public static bool TryAccept(LrpcBindingTable Bindings, in LrpcMessage Request, ReadOnlySpan<Guid> Interfaces, out Guid Interface, out byte[] Answer)
        {
            Answer = null;
            uint Offered = Request.SyntaxMask & LrpcPacket.OfferedSyntaxes;
            if (!LrpcPacket.TryReadBind(Request, out Interface, out ushort Context) || Offered == 0 || Offered == LrpcPacket.OfferedSyntaxes)
            {
                Answer = LrpcPacket.BuildFault(Request, LrpcPacket.RpcSProtocolError);
                return true;
            }

            if (!Interfaces.Contains(Interface))
                return false;

            if ((Offered & LrpcPacket.SyntaxNdr20) == 0)
            {
                Answer = LrpcPacket.BuildFault(Request, LrpcPacket.RpcSUnsupportedTransferSyntax);
                return true;
            }

            Bindings.Bind(Context, Interface);
            Answer = LrpcPacket.BuildBindAccept(Request, out _);
            return true;
        }

        public static bool TryResolve(LrpcBindingTable Bindings, in LrpcMessage Request, out Guid Interface, out Guid ObjectId)
        {
            Interface = Guid.Empty;
            return LrpcPacket.TryReadRequestTarget(Request, out uint Context, out ObjectId) && Bindings.TryGetInterface(Context, out Interface);
        }
    }

    internal static class LrpcPacket
    {
        public const int HeaderSize = 0x28; // x64 PORT_MESSAGE
        public const int StubDataOffset = 0x40;
        public const int RequestStubDataOffset = StubDataOffset + 0x28;
        public const int ResponsePayloadStubOffset = StubDataOffset - HeaderSize;
        private const int RequestPayloadStubOffset = RequestStubDataOffset - HeaderSize;
        private const int OffMessageType = 0x00;
        private const int OffStatus = 0x08;
        private const int OffFlags = 0x08;
        private const int OffCallId = 0x0C;
        private const int OffContext = 0x10;
        private const int OffProcNumber = 0x14;
        private const int OffSyntaxMask = 0x20;
        private const int OffObjectUuid = 0x30;
        private const uint RequestObjectUuid = 1;

        // rpcrt4 builds this bind message in LRPC_CASSOCIATION::Bind.
        private const int BindSize = 0x48;
        private const int OffBindInterface = 0x0C;
        private const int OffBindNdr20Context = 0x24;
        private const int OffBindAssociationTick = 0x40;
        public const uint SyntaxNdr20 = 1;
        public const uint OfferedSyntaxes = 7;

        // rpcrt4 refuses a response shorter than a fault (LRPC_BASE_CCALL::UnpackResponse).
        private const int MinFaultSize = 0x10;

        // rpcrt4 puts a larger stub in a view and its length in the message (LRPC_BASE_CCALL::GetBuffer, LRPC_SCALL::GetBuffer).
        private const int MaxInlineRequestStub = 0xF98;
        private const int MaxInlineResponseStub = 0xFC0;
        private const uint StubInView = 4;

        public const uint RpcOk = 0;
        public const uint RpcSUnknownIf = 1717;
        public const uint RpcSServerUnavailable = 1722;
        public const uint RpcSCallFailedDne = 1727;
        public const uint RpcSProtocolError = 1728;
        public const uint RpcSInvalidBound = 1734;
        public const uint RpcSUnsupportedTransferSyntax = 1730;
        public const uint RpcSProcnumOutOfRange = 1745;
        public const uint RpcXBadStubData = 1783;

        public static bool TryParse(byte[] Message, out LrpcMessage Parsed)
        {
            Parsed = default;

            if (Message == null || Message.Length < HeaderSize + 8)
                return false;

            ReadOnlySpan<byte> Payload = Message.AsSpan(HeaderSize);
            LrpcMessageType Type = (LrpcMessageType)BinaryPrimitives.ReadUInt64LittleEndian(Payload.Slice(OffMessageType, 8));

            Parsed = new LrpcMessage(
                Message,
                Type,
                ReadPayloadU32(Payload, OffCallId),
                ReadPayloadU32(Payload, OffProcNumber),
                ReadPayloadU32(Payload, OffSyntaxMask));

            return true;
        }

        public static bool ExpectsAnswer(byte[] Message) =>
            TryParse(Message, out LrpcMessage Parsed) && (Parsed.Type == LrpcMessageType.Bind || Parsed.Type == LrpcMessageType.Request);

        public static byte[] BuildBindAccept(in LrpcMessage Request, out uint AcceptedSyntax)
        {
            AcceptedSyntax = Request.SyntaxMask & (uint)(-(int)Request.SyntaxMask);
            if (AcceptedSyntax == 0 || Request.Raw.Length < HeaderSize + OffSyntaxMask + 4)
                return null;

            byte[] Reply = (byte[])Request.Raw.Clone();
            BinaryPrimitives.WriteUInt32LittleEndian(Reply.AsSpan(HeaderSize + OffSyntaxMask, 4), AcceptedSyntax);
            return Reply;
        }

        // rpcrt4 gives each offered transfer syntax its own context id, NDR20 first, and the requests name the one accepted.
        public static bool TryReadBind(in LrpcMessage Request, out Guid Interface, out ushort Ndr20Context)
        {
            Interface = Guid.Empty;
            Ndr20Context = 0;
            if (Request.Raw.Length < HeaderSize + BindSize)
                return false;

            Interface = new Guid(Request.Raw.AsSpan(HeaderSize + OffBindInterface, 16));
            Ndr20Context = BinaryPrimitives.ReadUInt16LittleEndian(Request.Raw.AsSpan(HeaderSize + OffBindNdr20Context, 2));
            return true;
        }

        public static bool TryReadRequestTarget(in LrpcMessage Request, out uint Context, out Guid ObjectId)
        {
            Context = 0;
            ObjectId = Guid.Empty;
            if (Request.Raw.Length < RequestStubDataOffset)
                return false;

            ReadOnlySpan<byte> Payload = Request.Raw.AsSpan(HeaderSize);
            Context = BinaryPrimitives.ReadUInt32LittleEndian(Payload.Slice(OffContext));
            if ((BinaryPrimitives.ReadUInt32LittleEndian(Payload.Slice(OffFlags)) & RequestObjectUuid) != 0)
                ObjectId = new Guid(Payload.Slice(OffObjectUuid, 16));
            return true;
        }

        public static byte[] BuildResponse(in LrpcMessage Request, ReadOnlySpan<byte> StubData)
        {
            byte[] Reply = NewReply(Request, StubData.Length, LrpcMessageType.Response, 0);
            StubData.CopyTo(Reply.AsSpan(StubDataOffset));
            return Reply;
        }

        private static int StubOffsetOf(LrpcMessageType Type) => Type == LrpcMessageType.Request ? RequestPayloadStubOffset : ResponsePayloadStubOffset;

        private static bool IsMessage(ReadOnlySpan<byte> Payload, LrpcMessageType Type, int Length)
            => Payload.Length >= Length && BinaryPrimitives.ReadUInt64LittleEndian(Payload) == (ulong)Type;

        private static bool TryFindStubInView(ReadOnlySpan<byte> Payload, LrpcMessageType Type, ReadOnlySpan<byte> View, out ReadOnlySpan<byte> Stub)
        {
            Stub = default;
            int StubOffset = StubOffsetOf(Type);
            if (!IsMessage(Payload, Type, StubOffset + sizeof(ulong)) || (BinaryPrimitives.ReadUInt32LittleEndian(Payload.Slice(OffFlags)) & StubInView) == 0)
                return false;

            ulong Length = BinaryPrimitives.ReadUInt64LittleEndian(Payload.Slice(StubOffset));
            if (Length > (ulong)View.Length)
                return false;

            Stub = View.Slice(0, (int)Length);
            return true;
        }

        public static bool TryJoinView(ReadOnlySpan<byte> Message, int Header, LrpcMessageType Type, ReadOnlySpan<byte> View, out byte[]? Whole)
        {
            Whole = null;
            if (Message.Length < Header || !TryFindStubInView(Message.Slice(Header), Type, View, out ReadOnlySpan<byte> Stub))
                return false;

            int StubOffset = Header + StubOffsetOf(Type);
            Whole = new byte[StubOffset + Stub.Length];
            Message.Slice(0, StubOffset).CopyTo(Whole);
            Span<byte> Flags = Whole.AsSpan(Header + OffFlags);
            BinaryPrimitives.WriteUInt32LittleEndian(Flags, BinaryPrimitives.ReadUInt32LittleEndian(Flags) & ~StubInView);
            Stub.CopyTo(Whole.AsSpan(StubOffset));
            return true;
        }

        public static bool TrySplitView(ref byte[] Message, int Header, LrpcMessageType Type, out byte[]? View)
        {
            View = null;
            int StubOffset = Header + StubOffsetOf(Type);
            int MaxInline = Type == LrpcMessageType.Request ? MaxInlineRequestStub : MaxInlineResponseStub;
            if (Message.Length - StubOffset <= MaxInline || !IsMessage(Message.AsSpan(Header), Type, StubOffset - Header))
                return false;

            View = Message.AsSpan(StubOffset).ToArray();
            byte[] Short = new byte[StubOffset + sizeof(ulong)];
            Message.AsSpan(0, StubOffset).CopyTo(Short);
            Span<byte> Flags = Short.AsSpan(Header + OffFlags);
            BinaryPrimitives.WriteUInt32LittleEndian(Flags, BinaryPrimitives.ReadUInt32LittleEndian(Flags) | StubInView);
            BinaryPrimitives.WriteUInt64LittleEndian(Short.AsSpan(StubOffset), (ulong)View.Length);
            Message = Short;
            return true;
        }

        public static byte[] BuildFault(in LrpcMessage Request, uint Status)
        {
            return NewReply(Request, 0, LrpcMessageType.Fault, Status);
        }

        public static byte[] BuildBindPayload(Guid Interface, ushort Context, uint AssociationTick)
        {
            byte[] Payload = new byte[BindSize];
            Span<byte> Span = Payload;
            BinaryPrimitives.WriteUInt64LittleEndian(Span.Slice(OffMessageType), (ulong)LrpcMessageType.Bind);
            Interface.TryWriteBytes(Span.Slice(OffBindInterface, 16));
            BinaryPrimitives.WriteUInt32LittleEndian(Span.Slice(OffSyntaxMask), SyntaxNdr20);
            BinaryPrimitives.WriteUInt16LittleEndian(Span.Slice(OffBindNdr20Context), Context);
            BinaryPrimitives.WriteUInt32LittleEndian(Span.Slice(OffBindAssociationTick), AssociationTick);
            return Payload;
        }

        public static byte[] BuildRequestPayload(uint CallId, ushort Context, uint ProcNumber, Guid ObjectId, ReadOnlySpan<byte> StubData)
        {
            byte[] Payload = new byte[RequestPayloadStubOffset + StubData.Length];
            Span<byte> Span = Payload;
            BinaryPrimitives.WriteUInt64LittleEndian(Span.Slice(OffMessageType), (ulong)LrpcMessageType.Request);
            BinaryPrimitives.WriteUInt32LittleEndian(Span.Slice(OffCallId), CallId);
            BinaryPrimitives.WriteUInt32LittleEndian(Span.Slice(OffContext), Context);
            BinaryPrimitives.WriteUInt32LittleEndian(Span.Slice(OffProcNumber), ProcNumber);
            if (ObjectId != Guid.Empty)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Span.Slice(OffFlags), RequestObjectUuid);
                ObjectId.TryWriteBytes(Span.Slice(OffObjectUuid, 16));
            }
            StubData.CopyTo(Span.Slice(RequestPayloadStubOffset));
            return Payload;
        }

        // rpcrt4 reads any type but a fault as a bind answer, and turns a zero fault status into a protocol error.
        public static uint ParseBindAnswer(ReadOnlySpan<byte> Payload)
        {
            if (Payload.Length < MinFaultSize)
                return RpcSProtocolError;

            if (BinaryPrimitives.ReadUInt64LittleEndian(Payload) == (ulong)LrpcMessageType.Fault)
                return FaultStatus(Payload);

            if (Payload.Length < OffSyntaxMask + 4)
                return RpcSProtocolError;

            uint Accepted = BinaryPrimitives.ReadUInt32LittleEndian(Payload.Slice(OffSyntaxMask));
            if (Accepted == 0)
                return RpcSUnsupportedTransferSyntax;

            return Accepted == SyntaxNdr20 ? RpcOk : RpcSProtocolError;
        }

        public static uint ParseResponse(ReadOnlySpan<byte> Payload, ReadOnlySpan<byte> View, uint CallId, out ReadOnlySpan<byte> Stub)
        {
            Stub = default;
            if (Payload.Length < MinFaultSize)
                return RpcSProtocolError;

            if (BinaryPrimitives.ReadUInt64LittleEndian(Payload) != (ulong)LrpcMessageType.Response)
                return FaultStatus(Payload);

            if (Payload.Length < ResponsePayloadStubOffset || BinaryPrimitives.ReadUInt32LittleEndian(Payload.Slice(OffCallId)) != CallId)
                return RpcSProtocolError;

            if ((BinaryPrimitives.ReadUInt32LittleEndian(Payload.Slice(OffFlags)) & StubInView) != 0)
                return TryFindStubInView(Payload, LrpcMessageType.Response, View, out Stub) ? RpcOk : RpcSProtocolError;

            Stub = Payload.Slice(ResponsePayloadStubOffset);
            return RpcOk;
        }

        public static byte[] EchoHeader(byte[] Request)
        {
            byte[] Reply = new byte[HeaderSize];
            Array.Copy(Request, Reply, Math.Min(HeaderSize, Request.Length));
            return Reply;
        }

        private static uint FaultStatus(ReadOnlySpan<byte> Payload)
        {
            uint Status = BinaryPrimitives.ReadUInt32LittleEndian(Payload.Slice(OffStatus));
            return Status != 0 ? Status : RpcSProtocolError;
        }

        private static byte[] NewReply(in LrpcMessage Request, int StubLength, LrpcMessageType Type, uint Status)
        {
            byte[] Reply = new byte[StubDataOffset + StubLength];
            Array.Copy(Request.Raw, Reply, Math.Min(HeaderSize, Request.Raw.Length));

            Span<byte> Payload = Reply.AsSpan(HeaderSize);
            BinaryPrimitives.WriteUInt64LittleEndian(Payload.Slice(OffMessageType, 8), (ulong)Type);
            BinaryPrimitives.WriteUInt32LittleEndian(Payload.Slice(OffStatus, 4), Status);
            BinaryPrimitives.WriteUInt32LittleEndian(Payload.Slice(OffCallId, 4), Request.CallId);
            return Reply;
        }

        private static uint ReadPayloadU32(ReadOnlySpan<byte> Payload, int Offset)
        {
            return Payload.Length < Offset + 4 ? 0 : BinaryPrimitives.ReadUInt32LittleEndian(Payload.Slice(Offset, 4));
        }
    }

    // The response stub is in the shared scratch buffer, so it is valid only during the call.
    internal delegate void LrpcCallDone(uint Status, ReadOnlySpan<byte> Response);

    // A client of a guest rpcrt4 server. It binds NDR 2.0 only and calls back like AlpcHost.
    internal sealed class LrpcClient
    {
        private readonly BinaryEmulator Instance;
        private readonly AlpcConnection Connection;
        private readonly uint AssociationTick;
        private ushort NextContext;
        private uint NextCallId;

        private LrpcClient(BinaryEmulator Instance, AlpcConnection Connection)
        {
            this.Instance = Instance;
            this.Connection = Connection;
            AssociationTick = (uint)Instance.EmulatedTickCount64;
        }

        // An endpoint that starts with a backslash is a full port path, as AppContainer servers use.
        internal static string GetPortName(string Endpoint)
        {
            string Name = Endpoint.Contains('\\') ? Unescape(Endpoint) : Endpoint;
            return Name.StartsWith('\\') ? Name : "\\RPC Control\\" + Name;
        }

        // rpcrt4 names dynamic endpoints the same way (LRPC_ADDRESS::ServerSetupAddress).
        internal static string NewDynamicEndpoint() => "LRPC-" + RandomNumberGenerator.GetHexString(18, lowercase: true);

        private static string Unescape(string Endpoint)
        {
            Span<char> Name = Endpoint.Length <= 256 ? stackalloc char[Endpoint.Length] : new char[Endpoint.Length];
            int Length = 0;
            int Index = 0;
            while (Index < Endpoint.Length)
            {
                if (Endpoint[Index] == '\\' && Index + 1 < Endpoint.Length)
                    Index++;
                Name[Length++] = Endpoint[Index++];
            }

            return new string(Name.Slice(0, Length));
        }

        internal static uint Connect(BinaryEmulator Instance, string PortName, ulong ProcessId, ulong ThreadId, WinToken Token, SecurityImpersonationLevel Level,
            Action<uint> Connected, out LrpcClient Client)
        {
            Client = null;
            WinPort Port = NtConnectPort.FindPortByName(Instance, PortName);
            if (Port?.IsServer != true)
                Port = AlpcMessaging.FindSessionPort(Instance, PortName);

            if (Port == null)
                return LrpcPacket.RpcSServerUnavailable;

            AlpcHost Host = new AlpcHost
            {
                ProcessId = ProcessId,
                ThreadId = ThreadId,
                Connected = Status => Connected(Status == NTSTATUS.STATUS_SUCCESS ? LrpcPacket.RpcOk : LrpcPacket.RpcSServerUnavailable),
            };

            AlpcSecurityContext Identity = new AlpcSecurityContext { Token = Token, Qos = new SecurityQos(Level, DynamicTracking: false, EffectiveOnly: false) };
            if (AlpcMessaging.ConnectHost(Instance, Port, Host, Identity, out AlpcConnection Connection) != NTSTATUS.STATUS_SUCCESS)
                return LrpcPacket.RpcSServerUnavailable;

            Client = new LrpcClient(Instance, Connection);
            return LrpcPacket.RpcOk;
        }

        // Bound gets the status and the presentation context that Call takes.
        internal uint Bind(Guid Interface, Action<uint, ushort> Bound)
        {
            ushort Context = NextContext++;
            byte[] Payload = LrpcPacket.BuildBindPayload(Interface, Context, AssociationTick);
            return Send(Payload, (Status, Answer, _) => Bound(Status == NTSTATUS.STATUS_SUCCESS ? LrpcPacket.ParseBindAnswer(Answer) : LrpcPacket.RpcSCallFailedDne, Context));
        }

        internal uint Call(ushort Context, uint ProcNumber, Guid ObjectId, ReadOnlySpan<byte> StubData, LrpcCallDone Done)
        {
            uint CallId = ++NextCallId;
            byte[] Payload = LrpcPacket.BuildRequestPayload(CallId, Context, ProcNumber, ObjectId, StubData);
            return Send(Payload, (Status, Answer, View) =>
            {
                ReadOnlySpan<byte> Stub = default;
                uint Result = Status == NTSTATUS.STATUS_SUCCESS ? LrpcPacket.ParseResponse(Answer, View, CallId, out Stub) : LrpcPacket.RpcSCallFailedDne;
                Done(Result, Stub);
            });
        }

        // Binds and calls still waiting end with RPC_S_CALL_FAILED_DNE.
        internal void Close()
        {
            AlpcMessaging.CloseClient(Instance, Connection);
        }

        private uint Send(byte[] Payload, HostReplyHandler OnAnswer)
        {
            AlpcCarriedView View = LrpcPacket.TrySplitView(ref Payload, 0, LrpcMessageType.Request, out byte[]? Stub) ? new AlpcCarriedView(Stub, Secure: true) : default;
            return AlpcMessaging.SendHost(Instance, Connection, Payload, View, OnAnswer) == NTSTATUS.STATUS_SUCCESS ? LrpcPacket.RpcOk : LrpcPacket.RpcSCallFailedDne;
        }
    }
}
