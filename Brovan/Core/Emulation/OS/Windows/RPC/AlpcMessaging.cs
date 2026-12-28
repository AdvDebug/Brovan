using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Brovan.Core.Emulation.OS.Windows.RPC;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal class AlpcReceiveQueue
    {
        internal readonly Queue<AlpcMessage> Pending = new Queue<AlpcMessage>();
        internal readonly List<AlpcWait> Receivers = new List<AlpcWait>();
        internal WinIoCompletion CompletionPort;
        internal ulong CompletionKey;

        // Room held for deferred answers, so that queueing them later cannot fail.
        internal int Reserved;
    }

    internal sealed class AlpcServerQueue : AlpcReceiveQueue
    {
        // Received, but not yet accepted or replied to.
        internal readonly Dictionary<uint, AlpcMessage> Delivered = new Dictionary<uint, AlpcMessage>();
        internal readonly HashSet<AlpcConnection> Connections = new HashSet<AlpcConnection>();
    }

    internal enum AlpcConnectionState : byte
    {
        Connecting,
        Connected,
        Closed,
    }

    internal sealed class AlpcConnection
    {
        internal WinPort ConnectionPort;
        // Null for a client that Brovan runs.
        internal WinPort ClientPort;
        internal AlpcConnectionState State;
        // NT: the server communication port can still reach the client after the connection port closes.
        internal bool ClientReachable;
        internal bool ClientDisconnected;
        internal ulong PortContext;
        internal object HostServerState;
        internal ulong TokenId;
        internal uint ClosedCallbackId;
        internal uint NextSequence;
        internal uint NextClientSequence;
        internal AlpcWait ConnectWait;
        // Set for a connect without ALPC_MSGFLG_SYNC_REQUEST.
        internal AlpcMessage AsyncConnect;
        internal bool ConnectRefused;
        internal AlpcMessage PendingConnectReply;
        internal uint PendingReplyThread;
        internal AlpcHost Host;
        internal AlpcRemotePeer Remote;
        internal readonly List<AlpcMessage> AwaitingReply = new List<AlpcMessage>();
        internal int DeliveredDatagrams;
        internal int DeliveredRequests;

        internal AlpcSecurityContext Client;
        internal ulong ClientAuthenticationId;
        internal bool AllowImpersonation;
    }

    internal sealed class AlpcSecurityContext
    {
        internal WinToken Token { get; init; }
        internal SecurityQos Qos { get; init; }

        internal WinPort Owner;
        internal ServedClient? Served;
        internal ulong Handle;
        internal int Messages;
        internal bool Deleted;
    }

    internal sealed class ServedClient
    {
        internal int Handles = 1;
        internal readonly LrpcBindingTable Bindings = new LrpcBindingTable();
        internal readonly LrpcContextTable Contexts = new LrpcContextTable();
        internal readonly AlpcViewTable Views = new AlpcViewTable();
        // Answers to requests whose sender does not wait.
        internal AlpcReceiveQueue? Queue;
        internal uint Sequence = 1;
        internal bool Disconnected;
    }

    internal sealed class AlpcHandleBlob
    {
        internal uint CallbackId;
        internal ServedClient Owner;

        // Handles in the receiving process that the blob owns. They hold the objects until the receiver releases the message.
        internal HeldHandle[] Handles;
    }

    // What a reply takes over from its request. An LRPC bind's type flags 0x4000 give reply type 0x4002.
    internal readonly record struct AlpcRequestFacts(ushort TypeFlags, uint CallbackId, ulong MessageContext);

    // A client that Brovan runs. Its callbacks run under KernelLock in the guest server thread's syscall.
    internal sealed class AlpcHost
    {
        internal ulong ProcessId { get; init; }
        internal ulong ThreadId { get; init; }
        internal Action<NTSTATUS> Connected;
    }

    // The reply is in the shared scratch buffer, so it is valid only during the call.
    internal delegate void HostReplyHandler(NTSTATUS Status, ReadOnlySpan<byte> Reply, ReadOnlySpan<byte> View);

    internal sealed class DeferredAnswer
    {
        internal WinPort Port { get; init; }
        internal ServedClient Client { get; init; }
        internal AlpcRequestFacts Facts { get; init; }
        internal bool Waits { get; init; }

        internal AlpcWait Wait;
        internal bool Ended;

        // Runs once when the answer ends without Send.
        internal Action Abandoned;

        internal bool Send(BinaryEmulator Instance, byte[] Reply) => AlpcMessaging.SendDeferredAnswer(Instance, this, Reply);
    }

    // A server that Brovan runs, under KernelLock. It answers a client of this process in the client's syscall and a
    // client of another process in this process's pump.
    internal abstract class AlpcHostServer
    {
        internal ulong ProcessId { get; init; }
        internal ulong ThreadId { get; init; }

        // Receive takes and gives whole RPC messages, also those whose stub travels in a view.
        internal virtual bool SpeaksLrpc => false;

        // State goes to AlpcConnection.HostServerState when the server accepts.
        internal abstract bool Connect(BinaryEmulator Instance, AlpcConnection Connection, ReadOnlySpan<byte> Data, out byte[] Reply, out object State);

        internal abstract NTSTATUS Receive(BinaryEmulator Instance, AlpcConnection Connection, ReadOnlySpan<byte> Data, bool WaitsForReply, out byte[] Reply);

        internal abstract void Disconnected(BinaryEmulator Instance, AlpcConnection Connection);

        // The message keeps Data without a copy, and the client cannot reply to it.
        internal bool Send(BinaryEmulator Instance, AlpcConnection Connection, byte[] Data) => AlpcMessaging.SendFromHostServer(Instance, this, Connection, Data);
    }

    // Serves host code of other processes, and keeps a request until it has the answer. A client of its own process is refused.
    internal abstract class AlpcLaterServer : AlpcHostServer
    {
        // Of each direction of a channel.
        internal abstract int RingBytes { get; }

        // Request is null when the client waits for no answer. Data is valid only during the call.
        internal abstract void Receive(BinaryEmulator Instance, AlpcConnection Connection, AlpcHostRequest Request, ReadOnlySpan<byte> Data);

        internal sealed override NTSTATUS Receive(BinaryEmulator Instance, AlpcConnection Connection, ReadOnlySpan<byte> Data, bool WaitsForReply, out byte[] Reply)
        {
            Reply = null;
            return NTSTATUS.STATUS_NOT_SUPPORTED;
        }
    }

    internal sealed class AlpcHostRequest
    {
        private readonly AlpcLaterServer Server;
        private readonly AlpcConnection Connection;
        private readonly uint Id;

        internal bool IsAnswered { get; private set; }

        internal AlpcHostRequest(AlpcLaterServer Server, AlpcConnection Connection, uint Id)
        {
            this.Server = Server;
            this.Connection = Connection;
            this.Id = Id;
        }

        // False when the client is gone or was answered before.
        internal bool Answer(ReadOnlySpan<byte> Reply)
        {
            if (IsAnswered)
                return false;

            IsAnswered = true;
            return AlpcMessaging.AnswerLater(Server, Connection, Id, Reply);
        }
    }

    internal sealed class AlpcMessage
    {
        internal ushort Type;
        internal ushort TypeFlags;
        internal byte[] Data;
        internal AlpcCarriedView View;
        internal ulong ProcessId;
        internal ulong ThreadId;
        internal uint MessageId;
        internal uint CallbackId;
        internal uint Sequence;
        internal ulong MessageContext;
        internal AlpcRequestFacts AnswerFacts;
        internal AlpcConnection Connection;
        internal AlpcWait ReplyWait;
        internal HostReplyHandler HostReply;
        internal WinToken SenderToken;
        internal AlpcSecurityContext SecurityContext;
        internal bool RemoteWaits;
        internal uint RemoteRequestId;

        internal bool WaitsForReply => ReplyWait != null || HostReply != null || RemoteWaits;
    }

    internal enum AlpcWaitKind : byte
    {
        Receive,
        Connect,
        Reply,
    }

    internal sealed class AlpcWait : ParkedIoRequest
    {
        internal AlpcWaitKind Kind;
        internal WinPort Port;
        internal ulong PortHandlePtr;
        internal ObjectHandleFlags PortHandleFlags;
        internal ulong MessagePtr;
        internal ulong BufferLength;
        internal ulong BufferLengthPtr;
        internal ulong AttributesPtr;
        internal AlpcViewTable Views;

        // The waiting call uses the x86 message header.
        internal bool Narrow;

        internal DeferredAnswer Answer;

        internal override WinFile File => null;

        internal override void Expired()
        {
            if (Answer != null)
                AlpcMessaging.NoteExpiredAnswer();
        }

        internal override string WaitLabel => Kind switch
        {
            AlpcWaitKind.Receive => "alpc-receive",
            AlpcWaitKind.Connect => "alpc-connect",
            _ => "alpc-reply",
        };
    }

    internal static partial class AlpcMessaging
    {
        // NT: PORT_MESSAGE on x64.
        internal const int HeaderSize = 0x28;
        internal const int OffDataLength = 0x00;
        internal const int OffTotalLength = 0x02;
        private const int OffType = 0x04;
        private const int OffDataInfoOffset = 0x06;
        private const int OffProcessId = 0x08;
        private const int OffThreadId = 0x10;
        internal const int OffMessageId = 0x18;
        private const int OffCallbackId = 0x20;
        private const int HeaderSize32 = 0x18;
        private const int OffProcessId32 = 0x08;
        private const int OffThreadId32 = 0x0C;
        private const int OffMessageId32 = 0x10;
        private const int OffCallbackId32 = 0x14;
        private const ushort ThirtyTwoBitMessage = 0x1000;
        private const int MaxDataLength = 0xFFFF - HeaderSize;

        private const ushort LpcRequest = 1;
        private const ushort LpcReply = 2;
        private const ushort LpcDatagram = 3;
        private const ushort LpcPortClosed = 5;
        private const ushort LpcConnectionRequest = 10;
        private const ushort LpcConnectionReply = 11;
        private const ushort LpcCanceled = 12;
        private const ushort LpcContinuationRequired = 0x2000;
        private static readonly byte[] PortClosedData = new byte[8];

        // NT: ALPC_MESSAGE_*_ATTRIBUTE and their x64 sizes, in buffer order.
        private const uint SecurityAttribute = 0x80000000;
        private const uint ViewAttribute = 0x40000000;
        private const uint ContextAttribute = 0x20000000;
        internal const uint HandleAttribute = 0x10000000;
        private const uint TokenAttribute = 0x08000000;
        private const uint DirectAttribute = 0x04000000;
        private const uint WorkOnBehalfAttribute = 0x02000000;
        internal const int AttributeHeaderSize = 8;
        internal const int HandleAttributeSize = 0x18;

        // ALPC_HANDLE_ATTR32 is Flags, Handle, ObjectType and DesiredAccess as ULONGs (AlpcpCaptureHandleAttribute32).
        internal const int HandleAttributeSize32 = 0x10;
        internal const uint IndirectHandleFlag = 0x40000;
        private const int SecurityAttributeSize = 0x18;
        private const int SecurityAttributeSize32 = 0x0C;
        private static readonly (uint Flag, int Size)[] AttributeSizes =
        {
            (SecurityAttribute, SecurityAttributeSize), (ViewAttribute, ViewAttributeSize), (ContextAttribute, 0x20), (HandleAttribute, HandleAttributeSize),
            (TokenAttribute, 0x18), (DirectAttribute, 0x08), (WorkOnBehalfAttribute, 0x08),
        };

        // The x86 sizes come from AlpcGetHeaderSize in the x86 ntdll.
        private static readonly (uint Flag, int Size)[] AttributeSizes32 =
        {
            (SecurityAttribute, SecurityAttributeSize32), (ViewAttribute, ViewAttributeSize32), (ContextAttribute, 0x14), (HandleAttribute, HandleAttributeSize32),
            (TokenAttribute, 0x18), (DirectAttribute, 0x04), (WorkOnBehalfAttribute, 0x08),
        };

        // NT writes only PortContext, MessageContext and Sequence back to a WOW64 caller.
        private const int ContextExposedSize32 = 0x0C;

        // ALPC_CONTEXT_ATTR: PortContext, then MessageContext.
        private const int ContextMessageOffset = 0x08;
        private const ushort ReplyTypeFlagsMask = 0xFF00;

        private const int MaxQueuedMessages = 0x4000;
        private const int MaxReceivers = 0x400;

        private const uint ReleaseMessageFlag = 0x10000;
        internal const uint SyncRequestFlag = 0x20000;
        private const int MaxSecurityContexts = 0x10000;
        private const int MaxResourceReserves = 0x10000;
        private const uint ReserveIdFlag = 0x80000000;
        private const uint ReserveIdMask = 0x7FFFFFFF;

        // ALPC_SECURITY_ATTR holds Flags, the QoS pointer and the context handle, each in a pointer-sized slot.
        private const int SecurityQosField = 1;
        private const int SecurityContextHandleField = 2;

        private const uint ReleaseContextFlag = 0x10000;
        private const uint CreateHandleFlag = 0x20000;
        private const uint SecurityAttributeFlags = ReleaseContextFlag | CreateHandleFlag;
        private const ulong CaptureOnSend = unchecked((ulong)-2L);

        // NT: ALPC_PORT_ATTRIBUTES on x64.
        private const int PortAttributesSize = 0x48;
        private const int PortAttributesSize32 = 0x2C;
        // WOW64 grows an x86 MaxMessageLength by the header difference (whNtAlpcConnectPort).
        private const ulong MaxMessageLengthGrowth32 = HeaderSize - HeaderSize32;
        private const int OffPortAttributesQos = 4;
        private const int OffPortAttributesMaxMessageLength = 0x10;
        private const ulong MaxMessageLengthLimit = 0xFFFF;
        private const uint AllowImpersonationFlag = 0x10000;
        private const uint AcceptRequestsFlag = 0x20000;
        private const uint WaitablePortFlag = 0x40000;
        private const uint KernelOnlyPortFlag = 0x100000;

        private const int ImpersonateLevelShift = 2;
        private const ulong ImpersonateLevelGiven = 2;

        private static uint NextMessageId;
        private static uint NextCallbackId;

        private static readonly List<DeferredAnswer> DeferredAnswers = new List<DeferredAnswer>();
        private static int ExpiredAnswers;

        internal static bool HasDeferredAnswers => DeferredAnswers.Count != 0;

        internal static bool Owns(WinPort Port) => Port.Queue != null || Port.Connection != null;

        internal static bool Is32(BinaryEmulator Instance) => Instance.WinHelper.PointerSize == 4;

        // NT gives a WOW64 call that sets this flag the x64 message header (AlpcpProbeAndCaptureMessageHeader).
        // Its message attributes keep the x86 layout (AlpcpCaptureAttributes).
        private const uint Wow64WideLayoutFlag = 0x40000000;

        internal static bool NarrowCall(BinaryEmulator Instance, uint Flags) => Is32(Instance) && (Flags & Wow64WideLayoutFlag) == 0;

        internal static int GuestHeaderSize(bool Narrow) => Narrow ? HeaderSize32 : HeaderSize;

        // Handler ports take the x64 message, so an x86 header is widened the way NT widens it.
        internal static NTSTATUS TryReadSentMessage(BinaryEmulator Instance, ulong MessagePtr, bool Narrow, out byte[] Message)
        {
            Message = null;
            if (!Narrow)
            {
                Span<byte> Header = stackalloc byte[HeaderSize];
                if (!Instance.ReadMemory(MessagePtr, Header))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                ushort TotalLength = BinaryPrimitives.ReadUInt16LittleEndian(Header.Slice(OffTotalLength));
                if (TotalLength < HeaderSize)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (!Instance.IsRegionMapped(MessagePtr, TotalLength))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Message = Instance.ReadMemory(MessagePtr, TotalLength);
                return Message != null ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            Span<byte> Small = stackalloc byte[HeaderSize32];
            if (!Instance.ReadMemory(MessagePtr, Small))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ushort DataLength = BinaryPrimitives.ReadUInt16LittleEndian(Small.Slice(OffDataLength));
            if (DataLength > MaxDataLength)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Message = new byte[HeaderSize + DataLength];
            Span<byte> Wide = Message;
            BinaryPrimitives.WriteUInt16LittleEndian(Wide.Slice(OffDataLength), DataLength);
            BinaryPrimitives.WriteUInt16LittleEndian(Wide.Slice(OffTotalLength), (ushort)(HeaderSize + DataLength));
            Small.Slice(OffType, 4).CopyTo(Wide.Slice(OffType));
            BinaryPrimitives.WriteUInt64LittleEndian(Wide.Slice(OffProcessId), BinaryPrimitives.ReadUInt32LittleEndian(Small.Slice(OffProcessId32)));
            BinaryPrimitives.WriteUInt64LittleEndian(Wide.Slice(OffThreadId), BinaryPrimitives.ReadUInt32LittleEndian(Small.Slice(OffThreadId32)));
            BinaryPrimitives.WriteUInt32LittleEndian(Wide.Slice(OffMessageId), BinaryPrimitives.ReadUInt32LittleEndian(Small.Slice(OffMessageId32)));
            BinaryPrimitives.WriteUInt64LittleEndian(Wide.Slice(OffCallbackId), BinaryPrimitives.ReadUInt32LittleEndian(Small.Slice(OffCallbackId32)));

            if (DataLength != 0 && !Instance.ReadMemory(MessagePtr + HeaderSize32, Wide.Slice(HeaderSize)))
            {
                Message = null;
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT narrows the x64 header for a WOW64 receiver (AlpcpReceiveMessage).
        internal static bool WriteReceivedForm(BinaryEmulator Instance, ulong MessagePtr, ReadOnlySpan<byte> Message, bool Narrow)
        {
            if (!Narrow || Message.Length < HeaderSize)
                return Instance.WriteMemory(MessagePtr, Message);

            ushort DataInfoOffset = BinaryPrimitives.ReadUInt16LittleEndian(Message.Slice(OffDataInfoOffset));
            Span<byte> Small = stackalloc byte[HeaderSize32];
            BinaryPrimitives.WriteUInt16LittleEndian(Small.Slice(OffDataLength), (ushort)(Message.Length - HeaderSize));
            BinaryPrimitives.WriteUInt16LittleEndian(Small.Slice(OffTotalLength), (ushort)(Message.Length - HeaderSize + HeaderSize32));
            BinaryPrimitives.WriteUInt16LittleEndian(Small.Slice(OffType), (ushort)(BinaryPrimitives.ReadUInt16LittleEndian(Message.Slice(OffType)) | ThirtyTwoBitMessage));
            BinaryPrimitives.WriteUInt16LittleEndian(Small.Slice(OffDataInfoOffset), DataInfoOffset != 0 ? (ushort)(DataInfoOffset - (HeaderSize - HeaderSize32)) : (ushort)0);
            BinaryPrimitives.WriteUInt32LittleEndian(Small.Slice(OffProcessId32), (uint)BinaryPrimitives.ReadUInt64LittleEndian(Message.Slice(OffProcessId)));
            BinaryPrimitives.WriteUInt32LittleEndian(Small.Slice(OffThreadId32), (uint)BinaryPrimitives.ReadUInt64LittleEndian(Message.Slice(OffThreadId)));
            BinaryPrimitives.WriteUInt32LittleEndian(Small.Slice(OffMessageId32), BinaryPrimitives.ReadUInt32LittleEndian(Message.Slice(OffMessageId)));
            BinaryPrimitives.WriteUInt32LittleEndian(Small.Slice(OffCallbackId32), BinaryPrimitives.ReadUInt32LittleEndian(Message.Slice(OffCallbackId)));

            return Instance.WriteMemory(MessagePtr, Small)
                && (Message.Length == HeaderSize || Instance.WriteMemory(MessagePtr + HeaderSize32, Message.Slice(HeaderSize)));
        }

        internal static ulong ReceivedLength(int Length, bool Narrow)
            => (ulong)(Narrow && Length >= HeaderSize ? Length - HeaderSize + HeaderSize32 : Length);

        internal static NTSTATUS SendWaitReceive(BinaryEmulator Instance, WinPort Port, uint Flags, ulong SendMessagePtr, ulong SendAttributesPtr, ulong ReceiveMessagePtr, ulong BufferLengthPtr, ulong ReceiveAttributesPtr, ulong TimeoutPtr)
        {
            bool Narrow = NarrowCall(Instance, Flags);
            return Port.IsClientEnd
                ? SendGuest(Instance, Port, SendMessagePtr, SendAttributesPtr, ReceiveMessagePtr, BufferLengthPtr, ReceiveAttributesPtr, TimeoutPtr, Narrow)
                : ServerSendWaitReceive(Instance, Port, Flags, SendMessagePtr, SendAttributesPtr, ReceiveMessagePtr, BufferLengthPtr, ReceiveAttributesPtr, TimeoutPtr, Narrow);
        }

        // NT: NtWaitForWorkViaWorkerFactory sends the message a thread pool callback left, and ignores the result.
        internal static void SendDeferred(BinaryEmulator Instance, ulong PortHandle, uint Flags, ulong MessagePtr)
        {
            WinPort Port = Instance.WinHelper.HandleManager.GetObjectByHandle<WinPort>(PortHandle);
            if (Port == null)
                return;

            if (!Owns(Port))
            {
                Utils.LogError($"[-] ALPC: a thread pool callback leaves a message for \"{Port.Name}\", a port Brovan serves.");
                return;
            }

            SendWaitReceive(Instance, Port, Flags, MessagePtr, 0, 0, 0, 0, 0);
        }

        internal static WinPort CreateConnectionPort(string Name, uint Flags)
        {
            return new WinPort { Name = Name, Queue = new AlpcServerQueue(), WaitSemaphore = WaitSemaphoreFor(Flags) };
        }

        internal static WinPort CreateHostPort(string Name, AlpcHostServer Server)
        {
            return new WinPort { Name = Name, Queue = new AlpcServerQueue(), HostServer = Server };
        }

        private static WinSemaphore WaitSemaphoreFor(uint Flags)
        {
            return (Flags & WaitablePortFlag) != 0 ? new WinSemaphore { MaximumCount = int.MaxValue } : null;
        }

        internal static NTSTATUS TryReadPortFlags(BinaryEmulator Instance, ulong PortAttributesPtr, out uint Flags)
        {
            Flags = 0;
            return PortAttributesPtr == 0 || Instance.WinHelper.TryReadUInt32(PortAttributesPtr, out Flags) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        internal static NTSTATUS AssociateCompletionPort(BinaryEmulator Instance, WinPort Port, ulong CompletionKey, ulong CompletionHandle)
        {
            NTSTATUS Status = AssociateCompletionPort(Instance, Port.Queue, CompletionKey, CompletionHandle);
            if (Status == NTSTATUS.STATUS_SUCCESS && Instance.WinHelper.HasPendingConnectReplies)
                DeliverConnectReplyForRoute(Instance, Port, Port.Queue.CompletionPort);
            return Status;
        }

        internal static NTSTATUS AssociateCompletionPort(BinaryEmulator Instance, AlpcReceiveQueue Queue, ulong CompletionKey, ulong CompletionHandle)
        {
            if (CompletionHandle == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // NT: a port keeps the completion port it got first (AlpcpAssociateIoCompletionPort).
            if (Queue.CompletionPort != null)
                return NTSTATUS.STATUS_PORT_ALREADY_SET;

            WinIoCompletion Completion = Instance.WinHelper.HandleManager.GetObjectByHandle<WinIoCompletion>(CompletionHandle);
            if (Completion == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            Queue.CompletionPort = Completion;
            Queue.CompletionKey = CompletionKey;

            // One completion for each message already pending on the port.
            for (int Index = 0; Index < Queue.Pending.Count; Index++)
                Completion.Post(new WinIoCompletionEntry { KeyContext = CompletionKey, IoStatus = NTSTATUS.STATUS_SUCCESS });

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS ConnectGuest(BinaryEmulator Instance, WinPort ConnectionPort, ulong PortHandlePtr, ObjectHandleFlags PortHandleFlags, ulong PortAttributesPtr, uint Flags, ulong MessagePtr, ulong BufferLengthPtr, ulong SendAttributesPtr, ulong TimeoutPtr)
        {
            NTSTATUS CaptureStatus = CaptureConnectingClient(Instance, PortAttributesPtr, out AlpcSecurityContext Client, out bool AllowImpersonation, out uint PortFlags);
            if (CaptureStatus != NTSTATUS.STATUS_SUCCESS)
                return CaptureStatus;

            ulong BufferLength = 0;
            if (BufferLengthPtr != 0 && !Instance.WinHelper.TryReadPointer(BufferLengthPtr, out BufferLength))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            bool Narrow = NarrowCall(Instance, Flags);
            byte[] Data = Array.Empty<byte>();
            if (MessagePtr != 0)
            {
                NTSTATUS ReadStatus = TryReadMessage(Instance, MessagePtr, Narrow, out _, out Data, out _);
                if (ReadStatus != NTSTATUS.STATUS_SUCCESS)
                    return ReadStatus;
            }

            if (!Instance.WinHelper.TryReadTimeout(TimeoutPtr, out long? Timeout))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (ConnectionPort.Disconnected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            if (!ConnectionPort.IsRemote && IsFull(ConnectionPort.Queue))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            AlpcConnection Connection = NewConnection(Instance, ConnectionPort, Client, AllowImpersonation, Host: null);
            Connection.ClientPort = new WinPort
            {
                Connection = Connection,
                IsClientEnd = true,
                Queue = new AlpcReceiveQueue(),
                AcceptsRequests = (PortFlags & AcceptRequestsFlag) != 0,
                WaitSemaphore = WaitSemaphoreFor(PortFlags),
            };

            NTSTATUS SecurityStatus = TryFindSecurityAttribute(Instance, SendAttributesPtr, out ulong SecurityAttributePtr);
            AlpcSecurityContext SecurityContext = null;
            if (SecurityStatus == NTSTATUS.STATUS_SUCCESS && SecurityAttributePtr != 0)
                SecurityStatus = CaptureSendSecurity(Instance, Connection.ClientPort, SecurityAttributePtr, out SecurityContext);

            if (SecurityStatus != NTSTATUS.STATUS_SUCCESS)
            {
                EndConnection(Instance, Connection, SecurityStatus);
                return SecurityStatus;
            }

            AlpcWait Wait = new AlpcWait
            {
                Kind = AlpcWaitKind.Connect,
                Port = Connection.ClientPort,
                PortHandlePtr = PortHandlePtr,
                PortHandleFlags = PortHandleFlags,
                MessagePtr = MessagePtr,
                BufferLength = BufferLength,
                BufferLengthPtr = BufferLengthPtr,
                Narrow = Narrow,
            };

            AlpcMessage Request = NewMessage(Instance, Connection, LpcConnectionRequest, Data);
            AttachContext(Request, SecurityContext);
            bool Synchronous = (Flags & SyncRequestFlag) != 0;
            if (ConnectionPort.HostServer != null)
                return ConnectHostServer(Instance, ConnectionPort.HostServer, Wait, Request, Synchronous);

            if (!Synchronous)
                return ConnectGuestAsync(Instance, ConnectionPort, Connection, Wait, Request, PortFlags);

            if (ConnectionPort.IsRemote)
                return ConnectRemote(Instance, ConnectionPort, Connection, Wait, Request, PortFlags, Timeout);

            Connection.ConnectWait = Wait;
            Enqueue(Instance, ConnectionPort, Request);
            Instance.WinHelper.ParkForIoRequest(Wait, Instance.WinHelper.Deadline100ns(Timeout));
            return NTSTATUS.STATUS_PENDING;
        }

        // NT returns at once. The accept queues the connection reply on the client port, and a refusal is a state of that port.
        private static NTSTATUS ConnectGuestAsync(BinaryEmulator Instance, WinPort ConnectionPort, AlpcConnection Connection, AlpcWait Wait, AlpcMessage Request, uint PortFlags)
        {
            Connection.AsyncConnect = Request;
            if (ConnectionPort.IsRemote)
            {
                NTSTATUS Status = ConnectRemote(Instance, ConnectionPort, Connection, null, Request, PortFlags, null);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
            }
            else
            {
                Enqueue(Instance, ConnectionPort, Request);
            }

            return TryWritePortHandle(Instance, Wait, out _) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        private static void QueueConnectAnswer(BinaryEmulator Instance, AlpcConnection Connection, ushort Type, ReadOnlySpan<byte> Data, ulong ProcessId, ulong ThreadId)
        {
            AlpcMessage Request = Connection.AsyncConnect;
            Enqueue(Instance, Connection.ClientPort, new AlpcMessage
            {
                Type = Type,
                Data = Data.ToArray(),
                ProcessId = ProcessId,
                ThreadId = ThreadId,
                MessageId = Request.MessageId,
                CallbackId = Request.CallbackId,
                Sequence = ++Connection.NextClientSequence,
                Connection = Connection,
            });
        }

        // A handler port accepts every connect, so its connection reply carries no data.
        internal static void QueueHandlerConnectReply(BinaryEmulator Instance, WinPort Port, ulong HandleKey)
        {
            ServedClient Client = ClientOfHandle(Port, HandleKey);
            Enqueue(Instance, Client.Queue ??= new AlpcReceiveQueue(), null, new AlpcMessage
            {
                Type = LpcConnectionReply,
                Data = Array.Empty<byte>(),
                ProcessId = Instance.WinHelper.PID,
                ThreadId = CurrentThreadId(Instance),
                MessageId = TakeId(ref NextMessageId),
                Sequence = ++Client.Sequence,
            });
        }

        // NT: a connect that the server port loses without an answer ends with LPC_CANCELED.
        private static void CancelAsyncConnect(BinaryEmulator Instance, AlpcConnection Connection) =>
            QueueConnectAnswer(Instance, Connection, LpcCanceled, default, Connection.AsyncConnect.ProcessId, Connection.AsyncConnect.ThreadId);

        // NT posts a completion only to a completion port the client port has now, and every later receive fails.
        private static void RefuseAsyncConnect(BinaryEmulator Instance, AlpcConnection Connection)
        {
            Connection.ConnectRefused = true;
            AlpcReceiveQueue Queue = Connection.ClientPort.Queue;
            Queue.CompletionPort?.Post(new WinIoCompletionEntry { KeyContext = Queue.CompletionKey, IoStatus = NTSTATUS.STATUS_SUCCESS });

            bool Woke = false;
            foreach (AlpcWait Receiver in Queue.Receivers)
                Woke |= FinishIfLive(Receiver, NTSTATUS.STATUS_PORT_CONNECTION_REFUSED);
            Queue.Receivers.Clear();
            if (Woke)
                Instance.WakeSignal.Bump();
        }

        private static NTSTATUS ConnectHostServer(BinaryEmulator Instance, AlpcHostServer Server, AlpcWait Wait, AlpcMessage Request, bool Synchronous)
        {
            bool Accepted = TryAcceptHostServer(Instance, Server, Request.Connection, Request.Data, out byte[] Reply);
            ReleaseContext(Request);
            if (!Accepted)
                return Synchronous ? NTSTATUS.STATUS_PORT_CONNECTION_REFUSED : CompleteAsyncConnect(Instance, Wait, Request, null, Request.ProcessId, Request.ThreadId);

            return Synchronous
                ? CompleteConnect(Instance, Wait, Request, Reply, Server.ProcessId, Server.ThreadId)
                : CompleteAsyncConnect(Instance, Wait, Request, Reply, Server.ProcessId, Server.ThreadId);
        }

        private static bool TryAcceptHostServer(BinaryEmulator Instance, AlpcHostServer Server, AlpcConnection Connection, ReadOnlySpan<byte> Data, out byte[] Reply)
        {
            bool Accepted = false;
            Reply = null;
            object State = null;
            try
            {
                Accepted = Server.Connect(Instance, Connection, Data, out Reply, out State);
            }
            catch (Exception Error)
            {
                LogServerFailure(Connection, Error);
            }

            if (!Accepted)
            {
                EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_CONNECTION_REFUSED);
                return false;
            }

            Connection.State = AlpcConnectionState.Connected;
            Connection.ClientReachable = true;
            Connection.HostServerState = State;
            Reply ??= Array.Empty<byte>();
            return true;
        }

        private static NTSTATUS ReceiveHostServer(BinaryEmulator Instance, AlpcHostServer Server, AlpcConnection Connection, ReadOnlySpan<byte> Data, in AlpcCarriedView View,
            bool WaitsForReply, out byte[] Reply, out AlpcCarriedView ReplyView)
        {
            NTSTATUS Status = NTSTATUS.STATUS_UNSUCCESSFUL;
            Reply = null;
            ReplyView = default;
            if (!View.IsEmpty)
            {
                if (!Server.SpeaksLrpc || !LrpcPacket.TryJoinView(Data, 0, LrpcMessageType.Request, View.Data, out byte[]? Whole))
                {
                    Utils.LogError($"[-] ALPC: Brovan's server of \"{Connection.ConnectionPort.Name}\" does not take the view of 0x{View.Length:X} bytes a client sent.");
                    return NTSTATUS.STATUS_NOT_SUPPORTED;
                }

                Data = Whole;
            }

            try
            {
                Status = Server.Receive(Instance, Connection, Data, WaitsForReply, out Reply);
            }
            catch (Exception Error)
            {
                LogServerFailure(Connection, Error);
            }

            if (Status == NTSTATUS.STATUS_SUCCESS && WaitsForReply && Reply == null)
            {
                Utils.LogError($"[-] ALPC: Brovan's server of \"{Connection.ConnectionPort.Name}\" left a request without a reply.");
                Status = NTSTATUS.STATUS_UNSUCCESSFUL;
            }

            if (Reply != null && Server.SpeaksLrpc && LrpcPacket.TrySplitView(ref Reply, 0, LrpcMessageType.Response, out byte[]? Stub))
                ReplyView = new AlpcCarriedView(Stub, Secure: true);
            return Status;
        }

        // Host.Connected runs when the server accepts or refuses, or when the connection ends first.
        internal static NTSTATUS ConnectHost(BinaryEmulator Instance, WinPort ConnectionPort, AlpcHost Host, AlpcSecurityContext Client, out AlpcConnection Connection)
        {
            Connection = null;
            if (ConnectionPort.HostServer != null)
            {
                Utils.LogError($"[-] ALPC: Brovan's client cannot connect to \"{ConnectionPort.Name}\", which Brovan serves itself.");
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            if (ConnectionPort.Disconnected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            if (!ConnectionPort.IsRemote && IsFull(ConnectionPort.Queue))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            Connection = NewConnection(Instance, ConnectionPort, Client, AllowImpersonation: true, Host);
            AlpcMessage Request = NewMessage(Instance, Connection, LpcConnectionRequest, Array.Empty<byte>());
            if (ConnectionPort.IsRemote)
            {
                NTSTATUS Status = ConnectRemote(Instance, ConnectionPort, Connection, null, Request, 0, null);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    Connection = null;
                return Status;
            }

            Enqueue(Instance, ConnectionPort, Request);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // OnReply runs with the server's reply, or with the failure that ends the request.
        internal static NTSTATUS SendHost(BinaryEmulator Instance, AlpcConnection Connection, byte[] Data, in AlpcCarriedView View, HostReplyHandler OnReply)
        {
            if (Connection.State != AlpcConnectionState.Connected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            if (Data.Length > MaxDataLength)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Connection.Remote == null && (IsFull(Connection.ConnectionPort.Queue) || !HasRoomForView(View.Length)))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            AlpcMessage Message = NewMessage(Instance, Connection, LpcRequest, Data);
            Message.Sequence = ++Connection.NextSequence;
            Message.HostReply = OnReply;
            Message.View = View;
            if (Connection.Remote != null)
                return SendRemote(Instance, Connection, Message, WaitsForReply: true, Timeout: null);

            Connection.AwaitingReply.Add(Message);
            Enqueue(Instance, Connection.ConnectionPort, Message);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // For a message without an answer to a server that answers later, which is never refused for want of room.
        internal static bool PostHost(BinaryEmulator Instance, AlpcConnection Connection, byte[] Data)
        {
            if (Connection.State != AlpcConnectionState.Connected || Connection.Remote?.Waiting == null || Data.Length > MaxDataLength)
                return false;

            AlpcMessage Message = NewMessage(Instance, Connection, LpcRequest, Data);
            Message.Sequence = ++Connection.NextSequence;
            return SendRemote(Instance, Connection, Message, WaitsForReply: false, Timeout: null) == NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS CreateSecurityContext(BinaryEmulator Instance, ulong PortHandle, uint Flags, ulong AttributePtr)
        {
            if (Flags != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            if ((AttributePtr & (PointerSize - 1)) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            // NT probes the attribute for write before the capture.
            Span<byte> Attribute = stackalloc byte[PointerSize == 8 ? SecurityAttributeSize : SecurityAttributeSize32];
            if (!Instance.ReadMemory(AttributePtr, Attribute) || !Instance.WriteMemory(AttributePtr, Attribute))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Span<byte> Qos = stackalloc byte[SecurityQos.Size];
            if (!TryReadAttributeQos(Instance, Attribute, PointerSize, ref Qos))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(PortHandle, AccessMask.None, out WinPort Port, out ulong PortKey, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = CaptureForAttribute(Instance, Port, Qos, out AlpcSecurityContext Context);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return InsertContext(Instance, Port, ServedClientOf(Port, PortKey), Context, AttributePtr + SecurityContextHandleField * PointerSize);
        }

        private static bool TryReadAttributeQos(BinaryEmulator Instance, ReadOnlySpan<byte> Attribute, uint PointerSize, ref Span<byte> Qos)
        {
            ulong QosPtr = WinSysHelper.ReadPointerField(Attribute, SecurityQosField, PointerSize);
            if (QosPtr == 0)
                Qos = default;
            return QosPtr == 0 || Instance.ReadMemory(QosPtr, Qos);
        }

        private static NTSTATUS InsertContext(BinaryEmulator Instance, WinPort Port, ServedClient? Served, AlpcSecurityContext Context, ulong HandlePtr)
        {
            Port.SecurityContexts ??= new Dictionary<ulong, AlpcSecurityContext>();
            if (Port.SecurityContexts.Count >= MaxSecurityContexts)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            Context.Owner = Port;
            Context.Served = Served;
            Context.Handle = ++Port.NextSecurityContext;
            Port.SecurityContexts[Context.Handle] = Context;
            if (Instance.WinHelper.WritePointer(HandlePtr, Context.Handle))
                return NTSTATUS.STATUS_SUCCESS;

            Port.SecurityContexts.Remove(Context.Handle);
            return NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        private static AlpcSecurityContext FindContext(WinPort Port, ulong Handle, ServedClient? Served = null)
        {
            return Port.SecurityContexts != null && Port.SecurityContexts.TryGetValue(Handle, out AlpcSecurityContext Context)
                && Context.Served == Served ? Context : null;
        }

        // NT keeps a deleted context in the table until the last queued message that carries it goes (AlpcpDeleteBlob).
        private static bool DeleteContext(AlpcSecurityContext Context)
        {
            if (Context.Deleted)
                return false;

            Context.Deleted = true;
            RemoveIfUnused(Context);
            return true;
        }

        private static NTSTATUS TryFindSecurityAttribute(BinaryEmulator Instance, ulong SendAttributesPtr, out ulong AttributePtr)
        {
            AttributePtr = 0;
            if (SendAttributesPtr == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if (!Instance.WinHelper.TryReadUInt64(SendAttributesPtr, out ulong Header))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (((uint)(Header >> 32) & SecurityAttribute) != 0)
                AttributePtr = SendAttributesPtr + AttributeOffset(Instance, (uint)Header, SecurityAttribute);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void AttachContext(AlpcMessage Message, AlpcSecurityContext Context)
        {
            Message.SecurityContext = Context;
            if (Context != null)
                Context.Messages++;
        }

        private static void ReleaseContext(AlpcMessage Message)
        {
            AlpcSecurityContext Context = Message.SecurityContext;
            if (Context == null)
                return;

            Message.SecurityContext = null;
            Context.Messages--;
            RemoveIfUnused(Context);
        }

        private static void RemoveIfUnused(AlpcSecurityContext Context)
        {
            if (Context.Deleted && Context.Messages == 0)
                Context.Owner.SecurityContexts.Remove(Context.Handle);
        }

        // A served port is one object, so a handle stands for one client and its duplicates share that client.
        internal static ServedClient ServedClientOf(WinPort Port, ulong HandleKey)
        {
            return Port.Handler == null ? null : ClientOfHandle(Port, HandleKey);
        }

        internal static void ShareServedClient(WinPort Port, ulong SourceKey, ulong DuplicateKey)
        {
            if (Port.Handler == null)
                return;

            ServedClient Client = ClientOfHandle(Port, SourceKey);
            Client.Handles++;
            Port.ServedClients[DuplicateKey] = Client;
        }

        // At guest end, while cleanup jobs can still start: no answer owed is sent, and every context a handler port
        // gave out runs down.
        internal static void EndServedClients(BinaryEmulator Instance)
        {
            AbandonAllDeferredAnswers(Instance);

            HashSet<WinPort> Seen = new HashSet<WinPort>();
            foreach (KeyValuePair<ulong, IHandleObject> Entry in Instance.WinHelper.HandleManager.SnapshotHandles())
            {
                if (Entry.Value is not WinPort { ServedClients: not null } Port || !Seen.Add(Port))
                    continue;

                foreach (ServedClient Client in Port.ServedClients.Values)
                    Client.Contexts.RunDown(Instance);
            }
        }

        private static void AbandonAllDeferredAnswers(BinaryEmulator Instance)
        {
            while (DeferredAnswers.Count != 0)
                AbandonDeferredAnswer(Instance, DeferredAnswers[DeferredAnswers.Count - 1], WakeSender: false);
        }

        internal static void ReleaseServedClient(BinaryEmulator Instance, WinPort Port, ulong HandleKey)
        {
            if (Port.ServedClients == null || !Port.ServedClients.Remove(HandleKey, out ServedClient Client) || --Client.Handles > 0)
                return;

            for (int Index = DeferredAnswers.Count - 1; Index >= 0; Index--)
            {
                if (Index < DeferredAnswers.Count && DeferredAnswers[Index].Client == Client)
                    AbandonDeferredAnswer(Instance, DeferredAnswers[Index], WakeSender: true);
            }

            Client.Contexts.RunDown(Instance);
            Client.Views.Release(Instance);

            if (Client.Queue != null && EndReceivers(Client.Queue))
                Instance.WakeSignal.Bump();

            if (Port.HandleBlobs != null)
            {
                foreach (KeyValuePair<uint, AlpcHandleBlob> Entry in Port.HandleBlobs)
                {
                    if (Entry.Value.Owner != Client)
                        continue;

                    Port.HandleBlobs.Remove(Entry.Key);
                    CloseOwnedHandles(Instance, Entry.Value);
                }
            }

            if (Port.SecurityContexts == null)
                return;

            foreach (KeyValuePair<ulong, AlpcSecurityContext> Entry in Port.SecurityContexts)
            {
                if (Entry.Value.Served == Client)
                    Port.SecurityContexts.Remove(Entry.Key);
            }
        }

        // NT: a disconnect ends the client's waiting requests. Answers already queued stay receivable.
        private static void EndWaitingAnswers(BinaryEmulator Instance, ServedClient Client)
        {
            for (int Index = DeferredAnswers.Count - 1; Index >= 0; Index--)
            {
                if (Index < DeferredAnswers.Count && DeferredAnswers[Index] is { Waits: true } Answer && Answer.Client == Client)
                    AbandonDeferredAnswer(Instance, Answer, WakeSender: true, NTSTATUS.STATUS_MESSAGE_LOST);
            }
        }

        // NT keeps a reply's handles only for a receiver that asks for the handle attribute (AlpcpReceiveSynchronousReply).
        internal static void DeliverReplyHandles(BinaryEmulator Instance, PortReply Reply, ReadOnlySpan<byte> Delivered, bool Written, ulong AttributesPtr,
            uint AllocatedAttributes, uint ValidAttributes)
        {
            List<ulong> Handles = Reply.Handles;
            if (Handles is not { Count: > 0 })
                return;

            uint MessageId = 0;
            uint CallbackId = 0;
            if (Delivered.Length >= HeaderSize)
                ReadMessageIds(Delivered, out MessageId, out CallbackId);

            if (!Written || Reply.Client == null || MessageId == 0 || AttributesPtr == 0 || (AllocatedAttributes & HandleAttribute) == 0
                || !CanKeepHandleBlob(Reply.Port, MessageId, Reply.Client) || !TryPublishHandleAttribute(Instance, AttributesPtr, AllocatedAttributes, ValidAttributes, Handles.Count))
            {
                CloseAttachedHandles(Instance, Reply);
                return;
            }

            HeldHandle[] Held = new HeldHandle[Handles.Count];
            for (int Index = 0; Index < Held.Length; Index++)
            {
                ulong Handle = Handles[Index];
                Held[Index] = new HeldHandle(Handle, Instance.WinHelper.HandleManager.GetObjectByHandle(Handle),
                    Instance.WinHelper.HandleManager.GetPermissionsByHandle(Handle));
                Instance.WinHelper.HandleManager.MarkHeld(Handle);
            }

            Reply.Handles = null;
            Reply.Port.HandleBlobs ??= new Dictionary<uint, AlpcHandleBlob>();
            if (Reply.Port.HandleBlobs.Remove(MessageId, out AlpcHandleBlob Replaced))
                CloseOwnedHandles(Instance, Replaced);
            Reply.Port.HandleBlobs[MessageId] = new AlpcHandleBlob { CallbackId = CallbackId, Owner = Reply.Client, Handles = Held };
        }

        // A reply takes the id of its request when that is not 0, so an id can name another client's kept reply.
        private static bool CanKeepHandleBlob(WinPort Port, uint MessageId, ServedClient Client)
        {
            if (Port.HandleBlobs == null)
                return true;

            bool Replaces = Port.HandleBlobs.TryGetValue(MessageId, out AlpcHandleBlob Kept);
            if (Replaces && Kept.Owner != Client)
                return false;

            if (Port.HandleBlobs.Count - (Replaces ? 1 : 0) < MemoryBudget.AlpcHandleBlobs)
                return true;

            if (!Port.HandleBlobLimitLogged)
                Utils.LogError($"[-] ALPC: the clients of \"{Port.Name}\" keep {Port.HandleBlobs.Count} replies with handles they have not released; later replies go without their handles.");
            Port.HandleBlobLimitLogged = true;
            return false;
        }

        // An ALPC_HANDLE_ATTR with no handle of its own, only the number of handles to query.
        private static bool TryPublishHandleAttribute(BinaryEmulator Instance, ulong AttributesPtr, uint AllocatedAttributes, uint ValidAttributes, int HandleCount)
        {
            bool Narrow = Is32(Instance);
            Span<byte> Attribute = stackalloc byte[HandleAttributeSize];
            Attribute = Attribute.Slice(0, Narrow ? HandleAttributeSize32 : HandleAttributeSize);
            Attribute.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Attribute.Slice(Narrow ? 0x08 : 0x10), (uint)HandleCount);
            return Instance.WriteMemory(AttributesPtr + AttributeOffset(Instance, AllocatedAttributes, HandleAttribute), Attribute)
                && Instance.WinHelper.WriteUInt32(AttributesPtr + 4, ValidAttributes | HandleAttribute);
        }

        // The checks and their order follow AlpcpLookupMessage.
        internal static NTSTATUS LookupMessage(WinPort Port, ulong HandleKey, uint MessageId, uint CallbackId, out AlpcMessage Message, out AlpcHandleBlob Blob)
        {
            Message = null;
            Blob = null;
            if (Port.Handler != null)
            {
                if (Port.HandleBlobs == null || !Port.HandleBlobs.TryGetValue(MessageId, out AlpcHandleBlob Kept) || (CallbackId != 0 && Kept.CallbackId != CallbackId))
                    return NTSTATUS.STATUS_INVALID_MESSAGE;

                if (Kept.Owner != Port.ServedClients?.GetValueOrDefault(HandleKey))
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                Blob = Kept;
                return NTSTATUS.STATUS_SUCCESS;
            }

            AlpcServerQueue Queue = Port.ServerQueue ?? Port.Connection?.ConnectionPort.ServerQueue;
            if (Queue == null || !Queue.Delivered.TryGetValue(MessageId, out AlpcMessage Received) || (CallbackId != 0 && Received.CallbackId != CallbackId))
                return NTSTATUS.STATUS_INVALID_MESSAGE;

            bool OnConnectionPort = Port.ServerQueue != null && Received.Type == LpcConnectionRequest;
            if (!OnConnectionPort && Received.Connection != (Port.IsClientEnd ? null : Port.Connection))
                return NTSTATUS.STATUS_ACCESS_DENIED;

            Message = Received;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT opens a new handle at each query.
        internal static bool TryOpenHandle(BinaryEmulator Instance, in HeldHandle Held, out ulong Handle)
        {
            Handle = 0;
            if (!Instance.WinHelper.StillHolds(Held))
                return false;

            Handle = Instance.WinHelper.OpenObjectHandle(Held.Object, Held.Access).Handle;
            return true;
        }

        // NT releases a kept message when a send names its message id (AlpcpSendMessage).
        internal static bool TryReleaseHandleBlob(BinaryEmulator Instance, WinPort Port, ulong HandleKey, uint MessageId)
        {
            if (LookupMessage(Port, HandleKey, MessageId, 0, out _, out AlpcHandleBlob Blob) != NTSTATUS.STATUS_SUCCESS || Blob == null)
                return false;

            Port.HandleBlobs.Remove(MessageId);
            CloseOwnedHandles(Instance, Blob);
            return true;
        }

        internal static void CloseAttachedHandles(BinaryEmulator Instance, PortReply Reply)
        {
            if (Reply?.Handles == null)
                return;

            foreach (ulong Handle in Reply.Handles)
                Instance.WinHelper.CloseHandle(Handle);
            Reply.Handles = null;
        }

        private static void CloseOwnedHandles(BinaryEmulator Instance, AlpcHandleBlob Blob)
        {
            foreach (HeldHandle Held in Blob.Handles)
                Instance.WinHelper.Release(Held);
        }

        internal static AlpcReceiveQueue? ServedQueueOf(WinPort Port, ulong HandleKey) => Port.ServedClients?.GetValueOrDefault(HandleKey)?.Queue;

        internal static AlpcReceiveQueue EnsureServedQueue(WinPort Port, ulong HandleKey) => ClientOfHandle(Port, HandleKey).Queue ??= new AlpcReceiveQueue();

        private static ServedClient ClientOfHandle(WinPort Port, ulong HandleKey)
        {
            Port.ServedClients ??= new Dictionary<ulong, ServedClient>();
            ref ServedClient Client = ref CollectionsMarshal.GetValueRefOrAddDefault(Port.ServedClients, HandleKey, out _);
            Client ??= new ServedClient();
            return Client;
        }

        internal static NTSTATUS DeleteSecurityContext(BinaryEmulator Instance, ulong PortHandle, uint Flags, ulong ContextHandle)
        {
            if (Flags != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(PortHandle, AccessMask.None, out WinPort Port, out ulong PortKey, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            AlpcSecurityContext Context = FindContext(Port, ContextHandle, Port.ServedClients?.GetValueOrDefault(PortKey));
            if (Context == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            return DeleteContext(Context) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_DELETE_PENDING;
        }

        // NT: AlpcpCreateReserve sets the high bit on the handle table entry ID.
        internal static NTSTATUS CreateResourceReserve(BinaryEmulator Instance, ulong PortHandle, uint Flags, ulong MessageSize, ulong ReserveIdPtr)
        {
            if (Flags != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Probed = Instance.WinHelper.ProbeForWrite(ReserveIdPtr, 4);
            if (Probed != NTSTATUS.STATUS_SUCCESS)
                return Probed;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(PortHandle, AccessMask.None, out WinPort Port, out _, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (MessageSize > MaxDataLength)
                return NTSTATUS.STATUS_BUFFER_OVERFLOW;
            if (MessageSize < HeaderSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            if (Port.Disconnected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            Port.Reserves ??= new HashSet<uint>();
            if (Port.Reserves.Count >= MaxResourceReserves)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            uint Reserve;
            do
                Reserve = Port.NextReserve = (Port.NextReserve + 1) & ReserveIdMask;
            while (Reserve == 0 || Port.Reserves.Contains(Reserve));

            Span<byte> Id = stackalloc byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(Id, Reserve | ReserveIdFlag);
            if (!Instance.WriteMemory(ReserveIdPtr, Id))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Port.Reserves.Add(Reserve);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS DeleteResourceReserve(BinaryEmulator Instance, ulong PortHandle, uint Flags, uint ReserveId)
        {
            if (Flags != 0 || (ReserveId & ReserveIdFlag) == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(PortHandle, AccessMask.None, out WinPort Port, out _, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            return Port.Reserves != null && Port.Reserves.Remove(ReserveId & ReserveIdMask) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_HANDLE;
        }

        internal static NTSTATUS TryReadMessageIds(BinaryEmulator Instance, ulong MessagePtr, out uint MessageId, out uint CallbackId)
        {
            MessageId = 0;
            CallbackId = 0;
            if ((MessagePtr & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            // NT reads the ids where the 0x1000 type flag says the header was written (AlpcpCaptureIdMessage).
            Span<byte> Header = stackalloc byte[HeaderSize];
            if (!Instance.ReadMemory(MessagePtr, Header.Slice(0, HeaderSize32)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!IsThirtyTwoBitHeader(Header) && !Instance.ReadMemory(MessagePtr + HeaderSize32, Header.Slice(HeaderSize32)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            ReadMessageIds(Header, out MessageId, out CallbackId);
            return MessageId == 0 ? NTSTATUS.STATUS_INVALID_PARAMETER : NTSTATUS.STATUS_SUCCESS;
        }

        private static bool IsThirtyTwoBitHeader(ReadOnlySpan<byte> Header) => (BinaryPrimitives.ReadUInt16LittleEndian(Header.Slice(OffType)) & ThirtyTwoBitMessage) != 0;

        internal static uint MessageIdOf(ReadOnlySpan<byte> Message)
        {
            uint MessageId = 0;
            if (Message.Length >= HeaderSize)
                ReadMessageIds(Message, out MessageId, out _);
            return MessageId;
        }

        internal static void ReadMessageIds(ReadOnlySpan<byte> Header, out uint MessageId, out uint CallbackId)
        {
            bool ThirtyTwoBit = IsThirtyTwoBitHeader(Header);
            MessageId = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(ThirtyTwoBit ? OffMessageId32 : OffMessageId));
            CallbackId = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(ThirtyTwoBit ? OffCallbackId32 : OffCallbackId));
        }

        internal static NTSTATUS ImpersonateClient(BinaryEmulator Instance, ulong PortHandle, ulong MessagePtr, ulong Flags)
        {
            uint MessageId = 0;
            uint CallbackId = 0;
            if (MessagePtr != 0)
            {
                NTSTATUS ReadStatus = TryReadMessageIds(Instance, MessagePtr, out MessageId, out CallbackId);
                if (ReadStatus != NTSTATUS.STATUS_SUCCESS)
                    return ReadStatus;
            }

            ulong RequestedLevel = Flags >> ImpersonateLevelShift;
            if (RequestedLevel > (ulong)SecurityImpersonationLevel.SecurityDelegation)
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            bool LevelGiven = RequestedLevel != 0 || (Flags & ImpersonateLevelGiven) != 0;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(PortHandle, AccessMask.None, out WinPort Port, out ulong PortKey, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            AlpcConnection Connection = Port.IsClientEnd ? null : Port.Connection;
            AlpcSecurityContext Context;
            WinToken ClientToken;
            if (MessagePtr == 0)
            {
                if (Connection == null || Connection.State != AlpcConnectionState.Connected || !Connection.AllowImpersonation || Connection.Client.Qos.DynamicTracking)
                    return NTSTATUS.STATUS_ACCESS_DENIED;
                Context = Connection.Client;
                ClientToken = Context.Token;
            }
            else
            {
                Status = LookupMessage(Port, PortKey, MessageId, CallbackId, out AlpcMessage Message, out _);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                // A reply that a handler port keeps for its client is not a request to impersonate.
                if (Message == null)
                    return NTSTATUS.STATUS_INVALID_MESSAGE;

                // NT: a connection request gives only the security context that was sent with it.
                if (Message.SecurityContext == null && (Connection == null || !Connection.AllowImpersonation))
                    return NTSTATUS.STATUS_ACCESS_DENIED;

                Context = Message.SecurityContext ?? Connection.Client;
                ClientToken = MessageToken(Message, Connection);
            }

            SecurityImpersonationLevel Level = Context.Qos.Level;
            if (LevelGiven)
            {
                if (RequestedLevel > (ulong)Level)
                    return NTSTATUS.STATUS_ACCESS_DENIED;
                Level = (SecurityImpersonationLevel)RequestedLevel;
            }

            if (ClientToken == null)
                return NTSTATUS.STATUS_ACCESS_DENIED;

            WindowsThreadState State = WinEmulatedThread.GetState(Instance.CurrentThread);
            SecurityImpersonationLevel Permitted = NtQueryInformationToken.PermittedImpersonationLevel(Instance, ClientToken, Level);
            State.ImpersonationToken = ClientToken.Duplicate(TokenType.Impersonation, Permitted, Context.Qos.EffectiveOnly);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS Accept(BinaryEmulator Instance, WinPort ConnectionPort, ulong PortHandlePtr, ObjectHandleFlags PortHandleFlags, uint Flags, ulong PortAttributesPtr, ulong PortContext, ulong MessagePtr, bool AcceptConnection)
        {
            if (MessagePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS FlagsStatus = TryReadPortFlags(Instance, PortAttributesPtr, out uint PortFlags);
            if (FlagsStatus != NTSTATUS.STATUS_SUCCESS)
                return FlagsStatus;

            NTSTATUS ReadStatus = TryReadAnswer(Instance, MessagePtr, NarrowCall(Instance, Flags), out uint MessageId, out Span<byte> Data);
            if (ReadStatus != NTSTATUS.STATUS_SUCCESS)
                return ReadStatus;

            AlpcServerQueue Queue = ConnectionPort.ServerQueue;
            if (!Queue.Delivered.TryGetValue(MessageId, out AlpcMessage Request) || Request.Type != LpcConnectionRequest)
                return NTSTATUS.STATUS_INVALID_MESSAGE;

            AlpcConnection Connection = Request.Connection;
            if (!AcceptConnection)
            {
                Queue.Delivered.Remove(MessageId);
                ReleaseContext(Request);
                if (Connection.Remote != null)
                    RefuseRemoteConnect(Connection, NTSTATUS.STATUS_PORT_CONNECTION_REFUSED);
                else if (Connection.AsyncConnect != null && Connection.State == AlpcConnectionState.Connecting)
                    RefuseAsyncConnect(Instance, Connection);
                EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_CONNECTION_REFUSED);
                ReleasePeer(Connection);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (PortHandlePtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            AlpcWait Wait = Connection.ConnectWait;
            bool ClientWaits = Connection.Host != null || Connection.Remote != null || Connection.AsyncConnect != null
                ? Connection.State == AlpcConnectionState.Connecting
                : Wait != null && Wait.IsLive;
            if (!ClientWaits)
            {
                Queue.Delivered.Remove(MessageId);
                ReleaseContext(Request);
                EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_DISCONNECTED);
                ReleasePeer(Connection);
                return NTSTATUS.STATUS_PORT_DISCONNECTED;
            }

            WinHandle Handle = Instance.WinHelper.OpenObjectHandle(new WinPort { Connection = Connection, WaitSemaphore = WaitSemaphoreFor(PortFlags) }, AccessMask.StandardRightsAll, PortHandleFlags);
            if (!Instance.WinHelper.WritePointer(PortHandlePtr, Handle.Handle))
            {
                Instance.WinHelper.CloseHandle(Handle.Handle);
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            if (Connection.Remote != null && !SendFrame(Connection, new Frame(FrameConnectReply, 0, 0, Connection.Remote.ConnectRequestId,
                    Connection.Remote.ConnectCallbackId, 0, 0, Instance.WinHelper.PID, CurrentThreadId(Instance), 0, default, Data)))
            {
                Instance.WinHelper.CloseHandle(Handle.Handle);
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            Queue.Delivered.Remove(MessageId);
            ReleaseContext(Request);
            Connection.PortContext = PortContext;
            Connection.State = AlpcConnectionState.Connected;
            Connection.ClientReachable = Connection.ClientPort != null || Connection.Remote != null;
            Connection.ConnectWait = null;
            if (Connection.Host != null)
                RunConnected(Connection.Host, NTSTATUS.STATUS_SUCCESS);
            else if (Connection.AsyncConnect != null)
                QueueConnectAnswer(Instance, Connection, LpcConnectionReply, Data, Instance.WinHelper.PID, CurrentThreadId(Instance));
            else if (Connection.Remote == null)
                Wait.Complete(Instance, CompleteConnect(Instance, Wait, Request, Data, Instance.WinHelper.PID, CurrentThreadId(Instance)));

            return NTSTATUS.STATUS_SUCCESS;
        }

        // Runs when the last handle to the port closes.
        internal static void PortClosed(BinaryEmulator Instance, WinPort Port)
        {
            Port.Views.Release(Instance);
            AlpcConnection Connection = Port.Connection;
            if (Connection != null)
            {
                if (Port.IsClientEnd)
                    CloseClient(Instance, Connection);
                else
                    CloseServer(Instance, Connection);
                return;
            }

            AlpcServerQueue Queue = Port.ServerQueue;
            if (Queue == null)
                return;

            Withdraw(Port);
            bool Woke = EndReceivers(Queue);
            foreach (AlpcMessage Received in Queue.Delivered.Values)
                ReleaseContext(Received);

            // A host callback can end other connections of this queue.
            int OpenCount = Queue.Connections.Count;
            AlpcConnection[] Open = ArrayPool<AlpcConnection>.Shared.Rent(OpenCount);
            Queue.Connections.CopyTo(Open);
            Queue.Connections.Clear();
            Queue.Delivered.Clear();

            // NT: a connect that the port never took is lost with it.
            try
            {
                for (int Index = 0; Index < OpenCount; Index++)
                {
                    AlpcConnection Ended = Open[Index];
                    if (Ended.Remote != null && Ended.State == AlpcConnectionState.Connecting)
                    {
                        RefuseRemoteConnect(Ended, NTSTATUS.STATUS_MESSAGE_LOST);
                        ReleasePeer(Ended);
                    }
                    else if (Ended.AsyncConnect != null && Ended.State == AlpcConnectionState.Connecting)
                    {
                        CancelAsyncConnect(Instance, Ended);
                    }

                    DropConnectReply(Instance, Ended);
                    Woke |= EndWaits(Ended, NTSTATUS.STATUS_MESSAGE_LOST, NTSTATUS.STATUS_PORT_DISCONNECTED);
                }
            }
            finally
            {
                ArrayPool<AlpcConnection>.Shared.Return(Open, clearArray: true);
            }

            if (Woke)
                Instance.WakeSignal.Bump();
        }

        private static bool EndReceivers(AlpcReceiveQueue Queue)
        {
            bool Woke = false;
            foreach (AlpcWait Receiver in Queue.Receivers)
                Woke |= FinishIfLive(Receiver, NTSTATUS.STATUS_PORT_DISCONNECTED);

            foreach (AlpcMessage Queued in Queue.Pending)
            {
                ReleaseContext(Queued);
                QueuedViewBytes -= Queued.View.Length;
            }

            Queue.Receivers.Clear();
            Queue.Pending.Clear();
            Queue.CompletionPort = null;
            return Woke;
        }

        internal static ulong AttributeOffset(BinaryEmulator Instance, uint Allocated, uint Flag)
        {
            ulong Offset = AttributeHeaderSize;
            foreach ((uint Bit, int Size) in Is32(Instance) ? AttributeSizes32 : AttributeSizes)
            {
                if (Bit == Flag)
                    break;
                if ((Allocated & Bit) != 0)
                    Offset += (ulong)Size;
            }

            return Offset;
        }

        private static NTSTATUS SendGuest(BinaryEmulator Instance, WinPort ClientPort, ulong SendMessagePtr, ulong SendAttributesPtr, ulong ReceiveMessagePtr, ulong BufferLengthPtr, ulong ReceiveAttributesPtr, ulong TimeoutPtr,
            bool Narrow)
        {
            AlpcConnection Connection = ClientPort.Connection;
            if (SendMessagePtr == 0 && ReceiveMessagePtr != 0 && Connection.ConnectRefused)
                return NTSTATUS.STATUS_PORT_CONNECTION_REFUSED;

            if (SendMessagePtr == 0)
                return ReceiveMessagePtr == 0 ? NTSTATUS.STATUS_SUCCESS : ReceivePort(Instance, ClientPort, ReceiveMessagePtr, BufferLengthPtr, ReceiveAttributesPtr, TimeoutPtr, Narrow);

            if (Connection.PendingConnectReply != null || (Connection.AsyncConnect != null && Connection.State == AlpcConnectionState.Connecting))
                return NTSTATUS.STATUS_LPC_REQUESTS_NOT_ALLOWED;

            if (Connection.State != AlpcConnectionState.Connected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            ulong SecurityAttributePtr = 0;
            ulong SendHeader = 0;
            if (SendAttributesPtr != 0)
            {
                if (!Instance.WinHelper.TryReadUInt64(SendAttributesPtr, out SendHeader))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                uint SendValid = (uint)(SendHeader >> 32);

                if ((SendValid & HandleAttribute) != 0)
                {
                    Utils.LogError($"[-] ALPC: a client of \"{Connection.ConnectionPort.Name}\" sends attributes 0x{SendValid:X8}; handles do not travel between ports.");
                    return NTSTATUS.STATUS_NOT_SUPPORTED;
                }

                if ((SendValid & SecurityAttribute) != 0)
                    SecurityAttributePtr = SendAttributesPtr + AttributeOffset(Instance, (uint)SendHeader, SecurityAttribute);
            }

            NTSTATUS ReadStatus = TryReadMessage(Instance, SendMessagePtr, Narrow, out uint EndedMessageId, out byte[] Data, out ushort TypeFlags);
            if (ReadStatus != NTSTATUS.STATUS_SUCCESS)
                return ReadStatus;

            if (EndedMessageId != 0)
                return EndClientMessage(Instance, ClientPort, EndedMessageId, SendAttributesPtr, SendHeader);

            bool WaitsForReply = ReceiveMessagePtr != 0;
            ulong BufferLength = 0;
            if (WaitsForReply)
            {
                if (BufferLengthPtr == 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (!Instance.WinHelper.TryReadPointer(BufferLengthPtr, out BufferLength))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            if (!Instance.WinHelper.TryReadTimeout(TimeoutPtr, out long? Timeout))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            AlpcHostServer HostServer = Connection.ConnectionPort.HostServer;
            NTSTATUS ContextStatus = ReadMessageContext(Instance, SendAttributesPtr, SendHeader, out ulong MessageContext);
            if (ContextStatus != NTSTATUS.STATUS_SUCCESS)
                return ContextStatus;

            if ((!Connection.ConnectionPort.IsRemote && IsFull(Connection.ConnectionPort.Queue)) || (HostServer != null && !WaitsForReply && IsFull(ClientPort.Queue)))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            NTSTATUS ViewStatus = CaptureView(Instance, ClientPort.Views, SendAttributesPtr, SendHeader, Connection, Data.Length, out AlpcSentView SentView);
            if (ViewStatus != NTSTATUS.STATUS_SUCCESS)
                return ViewStatus;

            AlpcSecurityContext SecurityContext = null;
            if (SecurityAttributePtr != 0)
            {
                NTSTATUS SecurityStatus = CaptureSendSecurity(Instance, ClientPort, SecurityAttributePtr, out SecurityContext);
                if (SecurityStatus != NTSTATUS.STATUS_SUCCESS)
                    return SecurityStatus;
            }

            AlpcMessage Message = NewMessage(Instance, Connection, LpcRequest, Data);
            Message.Sequence = ++Connection.NextSequence;
            Message.AnswerFacts = new AlpcRequestFacts(TypeFlags, Message.CallbackId, MessageContext);
            AttachContext(Message, SecurityContext);
            Message.View = SentView.Carried;
            if (WaitsForReply)
            {
                Message.ReplyWait = new AlpcWait
                {
                    Kind = AlpcWaitKind.Reply,
                    MessagePtr = ReceiveMessagePtr,
                    BufferLength = BufferLength,
                    BufferLengthPtr = BufferLengthPtr,
                    AttributesPtr = ReceiveAttributesPtr,
                    Views = ClientPort.Views,
                    Narrow = Narrow,
                };
            }

            if (HostServer != null || Connection.Remote != null)
            {
                NTSTATUS Sent = HostServer != null ? SendHostServer(Instance, HostServer, Message) : SendRemote(Instance, Connection, Message, WaitsForReply, Timeout);
                ReleaseSentView(Instance, ClientPort.Views, SentView, Sent);
                return Sent;
            }

            if (WaitsForReply)
                Connection.AwaitingReply.Add(Message);

            Enqueue(Instance, Connection.ConnectionPort, Message);
            ReleaseSentView(Instance, ClientPort.Views, SentView);
            if (!WaitsForReply)
                return NTSTATUS.STATUS_SUCCESS;

            Instance.WinHelper.ParkForIoRequest(Message.ReplyWait, Instance.WinHelper.Deadline100ns(Timeout));
            return NTSTATUS.STATUS_PENDING;
        }

        // NT: a send with a message id never starts a request. It answers or ends the message the port received under that id.
        private static NTSTATUS EndClientMessage(BinaryEmulator Instance, WinPort ClientPort, uint MessageId, ulong AttributesPtr, ulong AttributeHeader)
        {
            NTSTATUS Status = CaptureView(Instance, ClientPort.Views, AttributesPtr, AttributeHeader, null, 0, out AlpcSentView SentView);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (!EndMessage(Instance, ClientPort.Views, MessageId, SentView))
                return NTSTATUS.STATUS_INVALID_MESSAGE;

            ReleaseSentView(Instance, ClientPort.Views, SentView);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS SendHostServer(BinaryEmulator Instance, AlpcHostServer Server, AlpcMessage Message)
        {
            AlpcRequestFacts Facts = Message.AnswerFacts;
            AlpcWait Wait = Message.ReplyWait;
            NTSTATUS Status = ReceiveHostServer(Instance, Server, Message.Connection, Message.Data, Message.View, Wait != null, out byte[] Reply, out AlpcCarriedView ReplyView);
            ReleaseContext(Message);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Wait == null)
            {
                WinPort ClientPort = Message.Connection.ClientPort;
                if (Reply != null && HasAnswerRoute(ClientPort.Queue, ClientPort.WaitSemaphore) && HasRoomForView(ReplyView.Length))
                    QueueReply(Instance, ClientPort.Queue, ClientPort.WaitSemaphore, Facts, Reply, ReplyView, Server.ProcessId, Server.ThreadId, ++Message.Connection.NextClientSequence);
                return NTSTATUS.STATUS_SUCCESS;
            }

            return WriteReply(Instance, Wait, LpcReply, Facts.TypeFlags, Message, Reply, ReplyView, Server.ProcessId, Server.ThreadId);
        }

        internal static NTSTATUS QueueHandlerReply(BinaryEmulator Instance, WinPort Port, ulong HandleKey, AlpcReceiveQueue Queue, in AlpcRequestFacts Facts, byte[] Reply)
            => QueueClientReply(Instance, Port, ClientOfHandle(Port, HandleKey), Queue, Facts, Reply);

        private static NTSTATUS QueueClientReply(BinaryEmulator Instance, WinPort Port, ServedClient Client, AlpcReceiveQueue Queue, in AlpcRequestFacts Facts, byte[] Reply)
        {
            AlpcCarriedView View = SplitResponse(Port, ref Reply);
            if (!HasRoomForView(View.Length))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            if (Reply.Length < HeaderSize || Reply.Length - HeaderSize > MaxDataLength)
            {
                Utils.LogError($"[-] ALPC: the handler of \"{Port.Name}\" answered a send that does not wait with {Reply.Length} bytes.");
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            QueueReply(Instance, Queue, null, Facts, Reply.AsSpan(HeaderSize).ToArray(), View, BinaryPrimitives.ReadUInt64LittleEndian(Reply.AsSpan(OffProcessId)),
                BinaryPrimitives.ReadUInt64LittleEndian(Reply.AsSpan(OffThreadId)), ++Client.Sequence);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static DeferredAnswer TakeDeferredAnswer(WinPort Port, ServedClient Client, in AlpcRequestFacts Facts, bool Waits)
        {
            if (Client == null || (!Waits && Client.Queue == null))
                return null;

            DeferredAnswer Answer = new DeferredAnswer { Port = Port, Client = Client, Facts = Facts, Waits = Waits };
            if (!Waits)
                Client.Queue.Reserved++;
            DeferredAnswers.Add(Answer);
            return Answer;
        }

        // True when the reply reached the client: queued for it, or written into the waiting receive.
        internal static bool SendDeferredAnswer(BinaryEmulator Instance, DeferredAnswer Answer, byte[] Reply)
        {
            if (!EndDeferredAnswer(Answer))
                return false;

            if (!Answer.Waits)
            {
                return Answer.Client.Handles > 0
                    && QueueClientReply(Instance, Answer.Port, Answer.Client, Answer.Client.Queue, Answer.Facts, Reply) == NTSTATUS.STATUS_SUCCESS;
            }

            AlpcWait Wait = Answer.Wait;
            if (Wait == null || !Wait.IsLive)
                return false;

            AlpcCarriedView View = SplitResponse(Answer.Port, ref Reply);
            NTSTATUS Written = NtAlpcSendWaitReceivePort.WriteHandlerReply(Instance, Reply, Wait.MessagePtr, Wait.BufferLength, Wait.BufferLengthPtr, Wait.Narrow);
            if (Written == NTSTATUS.STATUS_SUCCESS && !WriteReplyAttributes(Instance, Wait.Views, View, MessageIdOf(Reply), Wait.AttributesPtr, out _))
                Written = NTSTATUS.STATUS_ACCESS_VIOLATION;
            Wait.Complete(Instance, Written);
            return Written == NTSTATUS.STATUS_SUCCESS;
        }

        internal static void AbandonDeferredAnswer(BinaryEmulator Instance, DeferredAnswer Answer, bool WakeSender,
            NTSTATUS WakeStatus = NTSTATUS.STATUS_PORT_DISCONNECTED)
        {
            if (!EndDeferredAnswer(Answer))
                return;

            if (WakeSender && Answer.Wait != null && Answer.Wait.IsLive)
                Answer.Wait.Complete(Instance, WakeStatus);

            Answer.Abandoned?.Invoke();
        }

        internal static bool HasExpiredAnswers => Volatile.Read(ref ExpiredAnswers) != 0;

        internal static void NoteExpiredAnswer() => Volatile.Write(ref ExpiredAnswers, 1);

        // NT cancels the message of a synchronous send whose wait timed out, so the server's answer goes nowhere.
        internal static void AbandonExpiredAnswers(BinaryEmulator Instance)
        {
            if (Interlocked.Exchange(ref ExpiredAnswers, 0) == 0)
                return;

            for (int Index = DeferredAnswers.Count - 1; Index >= 0; Index--)
            {
                if (Index < DeferredAnswers.Count && DeferredAnswers[Index] is { Waits: true, Wait.Completed: true } Answer)
                    AbandonDeferredAnswer(Instance, Answer, WakeSender: false);
            }
        }

        internal static void EndThreadAnswers(BinaryEmulator Instance, uint ThreadId)
        {
            for (int Index = DeferredAnswers.Count - 1; Index >= 0; Index--)
            {
                if (Index < DeferredAnswers.Count && DeferredAnswers[Index].Wait?.Thread?.ThreadId == ThreadId)
                    AbandonDeferredAnswer(Instance, DeferredAnswers[Index], WakeSender: false);
            }
        }

        private static bool EndDeferredAnswer(DeferredAnswer Answer)
        {
            if (Answer.Ended)
                return false;

            Answer.Ended = true;
            DeferredAnswers.Remove(Answer);
            if (!Answer.Waits)
                Answer.Client.Queue.Reserved--;
            return true;
        }

        private static void QueueReply(BinaryEmulator Instance, AlpcReceiveQueue Queue, WinSemaphore WaitSemaphore, in AlpcRequestFacts Facts, byte[] Data,
            in AlpcCarriedView View, ulong ProcessId, ulong ThreadId, uint Sequence)
        {
            Enqueue(Instance, Queue, WaitSemaphore, new AlpcMessage
            {
                Type = LpcReply,
                TypeFlags = Facts.TypeFlags,
                Data = Data,
                View = View,
                ProcessId = ProcessId,
                ThreadId = ThreadId,
                MessageId = TakeId(ref NextMessageId),
                CallbackId = Facts.CallbackId,
                MessageContext = Facts.MessageContext,
                Sequence = Sequence,
            });
        }

        internal static uint SequenceOf(WinPort Port, ulong HandleKey)
        {
            if (Port.Connection is AlpcConnection Connection)
                return Port.IsClientEnd ? Connection.NextClientSequence : Connection.NextSequence;
            return Port.Handler != null ? Port.ServedClients?.GetValueOrDefault(HandleKey)?.Sequence ?? 1 : 0;
        }

        internal static ulong PortContextOf(WinPort Port) => Port.Connection != null && !Port.IsClientEnd ? Port.Connection.PortContext : 0;

        internal static bool IsDisconnected(WinPort Port, ulong HandleKey) => Port.ServedClients?.GetValueOrDefault(HandleKey)?.Disconnected == true;

        internal static bool QueuesAnswers(WinPort Port) => Port.IsClientEnd;

        // A send with no route for its answer gets none, as a one-way call does, so unclaimed answers do not pile up.
        internal static bool HasAnswerRoute(AlpcReceiveQueue Queue, WinSemaphore? WaitSemaphore)
        {
            if (Queue.CompletionPort != null || WaitSemaphore != null)
                return true;

            for (int Index = 0; Index < Queue.Receivers.Count; Index++)
            {
                if (Queue.Receivers[Index].IsLive)
                    return true;
            }

            return false;
        }

        internal static uint NewCallbackId() => TakeId(ref NextCallbackId);

        internal static uint NewMessageId() => TakeId(ref NextMessageId);

        internal static ushort TypeFlagsOf(ReadOnlySpan<byte> Header) => (ushort)(BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(OffType)) & ReplyTypeFlagsMask);

        internal static NTSTATUS ReadMessageContext(BinaryEmulator Instance, ulong SendAttributesPtr, ulong AttributeHeader, out ulong MessageContext)
        {
            MessageContext = 0;
            uint Allocated = (uint)AttributeHeader;
            uint Valid = (uint)(AttributeHeader >> 32);
            ulong MessageField = (ulong)Instance.WinHelper.PointerSize;
            if (SendAttributesPtr != 0 && (Valid & ContextAttribute) != 0
                && !Instance.WinHelper.TryReadPointer(SendAttributesPtr + AttributeOffset(Instance, Allocated, ContextAttribute) + MessageField, out MessageContext))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS ServerSendWaitReceive(BinaryEmulator Instance, WinPort Port, uint Flags, ulong SendMessagePtr, ulong SendAttributesPtr, ulong ReceiveMessagePtr, ulong BufferLengthPtr, ulong ReceiveAttributesPtr, ulong TimeoutPtr,
            bool Narrow)
        {
            if (SendMessagePtr != 0)
            {
                NTSTATUS SendStatus = ServerSend(Instance, Port, Flags, SendMessagePtr, SendAttributesPtr, ReceiveMessagePtr != 0, Narrow);
                if (SendStatus != NTSTATUS.STATUS_SUCCESS)
                    return SendStatus;
            }

            if (ReceiveMessagePtr == 0)
                return NTSTATUS.STATUS_SUCCESS;

            if (!Port.IsServer)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            return ReceivePort(Instance, Port, ReceiveMessagePtr, BufferLengthPtr, ReceiveAttributesPtr, TimeoutPtr, Narrow);
        }

        // NT: a send replies to the request with the same message id, and a zero id sends the client a new message.
        private static NTSTATUS ServerSend(BinaryEmulator Instance, WinPort Port, uint Flags, ulong MessagePtr, ulong AttributesPtr, bool WaitsForReply, bool Narrow)
        {
            NTSTATUS ReadStatus = TryReadAnswer(Instance, MessagePtr, Narrow, out uint MessageId, out Span<byte> Data);
            if (ReadStatus != NTSTATUS.STATUS_SUCCESS)
                return ReadStatus;

            if (Port.Disconnected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            ulong AttributeHeader = 0;
            if (AttributesPtr != 0 && !Instance.WinHelper.TryReadUInt64(AttributesPtr, out AttributeHeader))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            AlpcConnection Connection = Port.Connection;
            AlpcServerQueue Queue = Port.ServerQueue ?? Connection.ConnectionPort.ServerQueue;
            bool Starts = MessageId == 0 && Connection != null;
            AlpcConnection Target = Starts ? Connection : Queue != null && Queue.Delivered.TryGetValue(MessageId, out AlpcMessage Request) ? Request.Connection : null;
            if (Target == null)
                return NTSTATUS.STATUS_INVALID_MESSAGE;

            NTSTATUS Status = CaptureView(Instance, Port.Views, AttributesPtr, AttributeHeader, Target, Data.Length, out AlpcSentView SentView);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // The request leaves the table with its reply, so a reply that found no room could not be sent again.
            if (SentView.View == null && Target.Remote != null && WaitsForRoom(Instance, Target.Remote, Data.Length, 0, out Status))
                return Status;

            Status = Starts ? SendToClient(Instance, Connection, Flags, Data, SentView.Carried, WaitsForReply) : Reply(Instance, Queue, MessageId, Data, SentView);
            ReleaseSentView(Instance, Port.Views, SentView, Status);
            return Status;
        }

        private static NTSTATUS SendToClient(BinaryEmulator Instance, AlpcConnection Connection, uint Flags, ReadOnlySpan<byte> Data, in AlpcCarriedView View, bool WaitsForReply)
        {
            if (Connection.Remote != null && !WaitsForReply && (Flags & ReleaseMessageFlag) != 0)
                return SendRemoteDatagram(Connection, Data, View, Instance.WinHelper.PID, CurrentThreadId(Instance));

            WinPort ClientPort = Connection.ClientPort;
            if (ClientPort == null || WaitsForReply)
            {
                Utils.LogError($"[-] ALPC: the server of \"{Connection.ConnectionPort.Name}\" sends {(WaitsForReply ? "a request" : "a message")} to {(ClientPort == null ? "Brovan's client" : "its client")}, which ports of this process do not deliver.");
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            }

            return PostToClient(Instance, Connection, (Flags & ReleaseMessageFlag) != 0, Data.ToArray(), View, Instance.WinHelper.PID, CurrentThreadId(Instance));
        }

        internal static bool SendFromHostServer(BinaryEmulator Instance, AlpcHostServer Server, AlpcConnection Connection, byte[] Data)
        {
            NTSTATUS Status = Data.Length > MaxDataLength ? NTSTATUS.STATUS_INVALID_PARAMETER
                : Connection.Remote != null ? SendRemoteDatagram(Connection, Data, default, Server.ProcessId, Server.ThreadId)
                : PostToClient(Instance, Connection, true, Data, default, Server.ProcessId, Server.ThreadId);
            if (Status == NTSTATUS.STATUS_SUCCESS)
                return true;

            Utils.LogError($"[-] ALPC: Brovan's server of \"{Connection.ConnectionPort.Name}\" could not send {Data.Length} bytes to its client: 0x{(uint)Status:X8}.");
            return false;
        }

        private static NTSTATUS PostToClient(BinaryEmulator Instance, AlpcConnection Connection, bool Released, byte[] Data, in AlpcCarriedView View, ulong ProcessId, ulong ThreadId)
        {
            WinPort ClientPort = Connection.ClientPort;
            if (!Connection.ClientReachable)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            if (!ClientPort.AcceptsRequests)
                return NTSTATUS.STATUS_LPC_REQUESTS_NOT_ALLOWED;

            if (IsFull(ClientPort.Queue))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            FlushConnectReply(Instance, Connection);
            Enqueue(Instance, ClientPort, new AlpcMessage
            {
                Type = Released ? LpcDatagram : LpcRequest,
                TypeFlags = Released ? (ushort)0 : LpcContinuationRequired,
                Data = Data,
                View = View,
                ProcessId = ProcessId,
                ThreadId = ThreadId,
                MessageId = TakeId(ref NextMessageId),
                CallbackId = TakeId(ref NextCallbackId),
                Sequence = ++Connection.NextClientSequence,
                Connection = Connection,
            });
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS ReceivePort(BinaryEmulator Instance, WinPort Port, ulong ReceiveMessagePtr, ulong BufferLengthPtr, ulong ReceiveAttributesPtr, ulong TimeoutPtr,
            bool Narrow) =>
            ReceiveFrom(Instance, Port.Queue, Port.Views, Port.WaitSemaphore, ReceiveMessagePtr, BufferLengthPtr, ReceiveAttributesPtr, TimeoutPtr, Narrow);

        internal static NTSTATUS ReceiveFrom(BinaryEmulator Instance, AlpcReceiveQueue Queue, AlpcViewTable Views, WinSemaphore WaitSemaphore, ulong ReceiveMessagePtr,
            ulong BufferLengthPtr, ulong ReceiveAttributesPtr, ulong TimeoutPtr, bool Narrow)
        {
            if (BufferLengthPtr == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!Instance.WinHelper.TryReadPointer(BufferLengthPtr, out ulong BufferLength))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (!Instance.WinHelper.TryReadTimeout(TimeoutPtr, out long? Timeout))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Queue.Pending.Count > 0)
            {
                AlpcMessage Message = Queue.Pending.Peek();
                int ViewBytes = Message.View.Length;
                NTSTATUS Status = WriteReceived(Instance, Queue, Views, Message, ReceiveMessagePtr, BufferLength, BufferLengthPtr, ReceiveAttributesPtr, Narrow);
                if (Status == NTSTATUS.STATUS_SUCCESS)
                {
                    Queue.Pending.Dequeue();
                    QueuedViewBytes -= ViewBytes;
                }

                return Status;
            }

            // NT: a receive never waits on a port that has a completion port or is waitable.
            if (Queue.CompletionPort != null || WaitSemaphore != null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            long Deadline = Instance.WinHelper.Deadline100ns(Timeout);
            if (BinaryEmulator.IsDeadlineExpired(Deadline, Instance.ElapsedPerformanceCounts))
                return NTSTATUS.STATUS_TIMEOUT;

            Queue.Receivers.RemoveAll(Receiver => !Receiver.IsLive);
            if (Queue.Receivers.Count >= MaxReceivers)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            AlpcWait Wait = new AlpcWait
            {
                Kind = AlpcWaitKind.Receive,
                MessagePtr = ReceiveMessagePtr,
                BufferLength = BufferLength,
                BufferLengthPtr = BufferLengthPtr,
                AttributesPtr = ReceiveAttributesPtr,
                Views = Views,
                Narrow = Narrow,
            };

            Queue.Receivers.Add(Wait);
            Instance.WinHelper.ParkForIoRequest(Wait, Deadline);
            return NTSTATUS.STATUS_PENDING;
        }

        private static AlpcConnection NewConnection(BinaryEmulator Instance, WinPort ConnectionPort, AlpcSecurityContext Client, bool AllowImpersonation, AlpcHost Host)
        {
            WinToken ClientToken = Client.Token;
            AlpcConnection Connection = new AlpcConnection
            {
                ConnectionPort = ConnectionPort,
                State = AlpcConnectionState.Connecting,
                TokenId = NtAllocateLocallyUniqueId.Allocate(),
                ClosedCallbackId = TakeId(ref NextCallbackId),
                Host = Host,
                Client = Client,
                ClientAuthenticationId = NtQueryInformationToken.AuthenticationIdOf(ClientToken ?? Instance.WinHelper.OwnProcess.GetPrimaryToken()),
                AllowImpersonation = AllowImpersonation,
            };

            if (!ConnectionPort.IsRemote)
                ConnectionPort.ServerQueue.Connections.Add(Connection);
            return Connection;
        }

        // NT captures a static client at connect, but not a dynamic one (AlpcpCreateClientPort).
        private static NTSTATUS CaptureConnectingClient(BinaryEmulator Instance, ulong PortAttributesPtr, out AlpcSecurityContext Client, out bool AllowImpersonation, out uint Flags)
        {
            Client = null;
            AllowImpersonation = true;
            Flags = 0;
            SecurityQos Qos = new SecurityQos(SecurityImpersonationLevel.SecurityAnonymous, DynamicTracking: true, EffectiveOnly: true);
            if (PortAttributesPtr != 0)
            {
                bool Narrow = Is32(Instance);
                Span<byte> Attributes = stackalloc byte[PortAttributesSize];
                Attributes = Attributes.Slice(0, Narrow ? PortAttributesSize32 : PortAttributesSize);
                if (!Instance.ReadMemory(PortAttributesPtr, Attributes))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Flags = BinaryPrimitives.ReadUInt32LittleEndian(Attributes);
                ulong MaxMessageLength = Narrow
                    ? BinaryPrimitives.ReadUInt32LittleEndian(Attributes.Slice(OffPortAttributesMaxMessageLength)) + MaxMessageLengthGrowth32
                    : BinaryPrimitives.ReadUInt64LittleEndian(Attributes.Slice(OffPortAttributesMaxMessageLength));
                if (MaxMessageLength < HeaderSize || MaxMessageLength > MaxMessageLengthLimit || (Flags & KernelOnlyPortFlag) != 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                NTSTATUS Status = SecurityQos.Read(Attributes.Slice(OffPortAttributesQos, SecurityQos.Size), out Qos);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;

                AllowImpersonation = (Flags & AllowImpersonationFlag) != 0;
            }

            if (!Qos.DynamicTracking)
                return CaptureClient(Instance, Qos, out Client);

            Client = new AlpcSecurityContext { Token = NtQueryInformationToken.EffectiveToken(Instance), Qos = Qos };
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS CaptureForAttribute(BinaryEmulator Instance, WinPort Port, ReadOnlySpan<byte> RawQos, out AlpcSecurityContext Context)
        {
            Context = null;
            SecurityQos Qos = Port.Connection?.Client.Qos ?? default;
            if (!RawQos.IsEmpty)
            {
                NTSTATUS Status = SecurityQos.Read(RawQos, out Qos);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
            }

            return CaptureClient(Instance, Qos, out Context);
        }

        private static NTSTATUS CaptureClient(BinaryEmulator Instance, SecurityQos Requested, out AlpcSecurityContext Context)
        {
            Context = null;
            bool EffectiveOnly = Requested.EffectiveOnly;
            WinToken Token = NtQueryInformationToken.CallerImpersonationToken(Instance);
            if (Token != null)
            {
                if (Requested.Level > Token.ImpersonationLevel || Token.ImpersonationLevel < SecurityImpersonationLevel.SecurityImpersonation)
                    return NTSTATUS.STATUS_BAD_IMPERSONATION_LEVEL;

                EffectiveOnly |= Token.EffectiveOnly;
            }
            else
            {
                Token = Instance.WinHelper.OwnProcess?.GetPrimaryToken();
            }

            Context = new AlpcSecurityContext
            {
                Token = Requested.DynamicTracking ? Token : Token?.Duplicate(TokenType.Impersonation, Requested.Level, EffectiveOnly),
                Qos = Requested with { EffectiveOnly = EffectiveOnly },
            };
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS CaptureSendSecurity(BinaryEmulator Instance, WinPort ClientPort, ulong AttributePtr, out AlpcSecurityContext Context)
        {
            Context = null;
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;
            Span<byte> Attribute = stackalloc byte[SecurityAttributeSize];
            Attribute = Attribute.Slice(0, PointerSize == 8 ? SecurityAttributeSize : SecurityAttributeSize32);
            if (!Instance.ReadMemory(AttributePtr, Attribute))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            uint Flags = BinaryPrimitives.ReadUInt32LittleEndian(Attribute);

            // NT sign-extends an x86 context handle, so -2 still captures on send (AlpcpCaptureSecurityAttribute32).
            ulong Handle = PointerSize == 8
                ? WinSysHelper.ReadPointerField(Attribute, SecurityContextHandleField, PointerSize)
                : (ulong)(long)BinaryPrimitives.ReadInt32LittleEndian(Attribute.Slice(SecurityContextHandleField * 4));
            Span<byte> Qos = stackalloc byte[SecurityQos.Size];
            if (!TryReadAttributeQos(Instance, Attribute, PointerSize, ref Qos))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if ((Flags & ~SecurityAttributeFlags) != 0 || (Flags & SecurityAttributeFlags) == SecurityAttributeFlags)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Handle != CaptureOnSend)
            {
                Context = FindContext(ClientPort, Handle);
                if (Context == null)
                    return NTSTATUS.STATUS_INVALID_HANDLE;

                if ((Flags & ReleaseContextFlag) != 0)
                {
                    DeleteContext(Context);
                    Context = null;
                }

                return NTSTATUS.STATUS_SUCCESS;
            }

            if ((Flags & ReleaseContextFlag) != 0)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            NTSTATUS Status = CaptureForAttribute(Instance, ClientPort, Qos, out Context);
            if (Status != NTSTATUS.STATUS_SUCCESS || (Flags & CreateHandleFlag) == 0)
                return Status;

            return InsertContext(Instance, ClientPort, Served: null, Context, AttributePtr + SecurityContextHandleField * PointerSize);
        }

        private static AlpcMessage NewMessage(BinaryEmulator Instance, AlpcConnection Connection, ushort Type, byte[] Data)
        {
            return new AlpcMessage
            {
                Type = Type,
                TypeFlags = LpcContinuationRequired,
                Data = Data,
                ProcessId = Connection.Host?.ProcessId ?? Instance.WinHelper.PID,
                ThreadId = Connection.Host?.ThreadId ?? CurrentThreadId(Instance),
                MessageId = TakeId(ref NextMessageId),
                CallbackId = TakeId(ref NextCallbackId),
                Connection = Connection,
                SenderToken = Connection.Client.Qos.DynamicTracking ? NtQueryInformationToken.EffectiveToken(Instance) : null,
            };
        }

        // ALPC stops traffic on disconnect and notifies the peer on close.
        internal static NTSTATUS DisconnectPort(BinaryEmulator Instance, ulong PortHandle, uint Flags)
        {
            if ((Flags & ~1u) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.ReferenceObjectByHandle(PortHandle, AccessMask.None, out WinPort Port, out ulong PortKey, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Port.Handler != null)
            {
                ServedClient Client = ClientOfHandle(Port, PortKey);
                if (Client.Disconnected)
                    return NTSTATUS.STATUS_PORT_DISCONNECTED;
                Client.Disconnected = true;
                EndWaitingAnswers(Instance, Client);
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (Port.Disconnected)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;
            Port.Disconnected = true;

            AlpcConnection Connection = Port.Connection;
            if (Connection != null && Port.IsClientEnd)
            {
                if (Connection.State == AlpcConnectionState.Connected)
                    Connection.ClientDisconnected = true;
                EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_DISCONNECTED, NTSTATUS.STATUS_MESSAGE_LOST);
            }
            else if (Connection != null)
            {
                // NT: the client's waiting requests stay until the server end closes.
                EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_DISCONNECTED, KeepReplies: true);
            }

            // NT: a listening port's disconnect refuses new connects and leaves its connections alone.
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static void CloseClient(BinaryEmulator Instance, AlpcConnection Connection)
        {
            bool NotifyServer = Connection.State == AlpcConnectionState.Connected || Connection.ClientDisconnected;
            DropConnectReply(Instance, Connection);
            Connection.ClientReachable = false;
            EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_DISCONNECTED);
            if (Connection.ClientPort != null && EndReceivers(Connection.ClientPort.Queue))
                Instance.WakeSignal.Bump();

            if (Connection.Remote != null)
            {
                ReleasePeer(Connection);
                return;
            }

            if (!NotifyServer)
                return;

            AlpcHostServer Server = Connection.ConnectionPort.HostServer;
            if (Server == null)
            {
                Enqueue(Instance, Connection.ConnectionPort, ClosedMessage(Connection, ++Connection.NextSequence));
                return;
            }

            EndHostServerClient(Instance, Server, Connection);
        }

        private static void EndHostServerClient(BinaryEmulator Instance, AlpcHostServer Server, AlpcConnection Connection)
        {
            try
            {
                Server.Disconnected(Instance, Connection);
            }
            catch (Exception Error)
            {
                LogServerFailure(Connection, Error);
            }

            Connection.HostServerState = null;
        }

        internal static void CloseServer(BinaryEmulator Instance, AlpcConnection Connection)
        {
            bool NotifyClient = Connection.ClientReachable;
            Connection.ClientReachable = false;
            if (Connection.Remote == null && Connection.AsyncConnect != null && Connection.State == AlpcConnectionState.Connecting)
                CancelAsyncConnect(Instance, Connection);

            EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_DISCONNECTED, NTSTATUS.STATUS_MESSAGE_LOST);
            DropDelivered(Connection);
            if (Connection.Remote != null)
                ReleasePeer(Connection);
            else if (NotifyClient)
                Enqueue(Instance, Connection.ClientPort, ClosedMessage(Connection, ++Connection.NextClientSequence));
        }

        // NT: the requests the server end received close with it, so a later reply finds no message.
        private static void DropDelivered(AlpcConnection Connection)
        {
            AlpcServerQueue Queue = Connection.ConnectionPort.ServerQueue;
            int Delivered = Connection.DeliveredDatagrams + Connection.DeliveredRequests;
            if (Queue == null || Delivered == 0)
                return;

            foreach (KeyValuePair<uint, AlpcMessage> Entry in Queue.Delivered)
            {
                if (Entry.Value.Connection != Connection || Entry.Value.Type == LpcConnectionRequest)
                    continue;

                Queue.Delivered.Remove(Entry.Key);
                ReleaseContext(Entry.Value);
                if (--Delivered == 0)
                    break;
            }

            Connection.DeliveredDatagrams = 0;
            Connection.DeliveredRequests = 0;
        }

        private static AlpcMessage ClosedMessage(AlpcConnection Connection, uint Sequence)
        {
            return new AlpcMessage
            {
                Type = LpcPortClosed,
                Data = PortClosedData,
                MessageId = TakeId(ref NextMessageId),
                CallbackId = Connection.ClosedCallbackId,
                Sequence = Sequence,
                Connection = Connection,
            };
        }

        private static void EndConnection(BinaryEmulator Instance, AlpcConnection Connection, NTSTATUS Status,
            NTSTATUS ReplyStatus = NTSTATUS.STATUS_PORT_DISCONNECTED, bool KeepReplies = false)
        {
            if (Connection.State == AlpcConnectionState.Closed)
            {
                if (!KeepReplies && EndReplies(Connection, ReplyStatus))
                    Instance.WakeSignal.Bump();
                return;
            }

            AlpcServerQueue Queue = Connection.ConnectionPort.ServerQueue;
            if (!Connection.ConnectionPort.IsRemote)
                Queue.Connections.Remove(Connection);
            int Datagrams = Connection.DeliveredDatagrams;
            if (Datagrams != 0)
            {
                foreach (KeyValuePair<uint, AlpcMessage> Entry in Queue.Delivered)
                {
                    if (Entry.Value.Connection != Connection || !IsDatagram(Entry.Value))
                        continue;

                    Queue.Delivered.Remove(Entry.Key);
                    ReleaseContext(Entry.Value);
                    if (--Datagrams == 0)
                        break;
                }

                Connection.DeliveredDatagrams = 0;
            }

            if (EndWaits(Connection, Status, ReplyStatus, KeepReplies))
                Instance.WakeSignal.Bump();
        }

        // A port holds a message from its send until it is received and then accepted, replied to or released.
        internal static bool IsFull(AlpcReceiveQueue Queue) => Queue.Pending.Count + Queue.Reserved + ((Queue as AlpcServerQueue)?.Delivered.Count ?? 0) >= MaxQueuedMessages;

        private static bool IsDatagram(AlpcMessage Message) => Message.Type == LpcRequest && !Message.WaitsForReply;

        // Host callbacks run after the state change, so a send from one of them fails as disconnected.
        private static bool EndWaits(AlpcConnection Connection, NTSTATUS Status, NTSTATUS ReplyStatus, bool KeepReplies = false)
        {
            bool WasConnecting = Connection.State == AlpcConnectionState.Connecting;
            Connection.State = AlpcConnectionState.Closed;
            bool Woke = FinishIfLive(Connection.ConnectWait, Status);
            Connection.ConnectWait = null;
            if (WasConnecting && Connection.Host != null)
                RunConnected(Connection.Host, Status);

            if (!KeepReplies)
                Woke |= EndReplies(Connection, ReplyStatus);
            return Woke;
        }

        // A host callback can close the connection again, so the entries leave the list before any of them runs.
        private static bool EndReplies(AlpcConnection Connection, NTSTATUS ReplyStatus)
        {
            int Count = Connection.AwaitingReply.Count;
            if (Count == 0)
                return false;

            AlpcMessage[] Ended = ArrayPool<AlpcMessage>.Shared.Rent(Count);
            Connection.AwaitingReply.CopyTo(Ended);
            Connection.AwaitingReply.Clear();
            bool Woke = false;
            try
            {
                for (int Index = 0; Index < Count; Index++)
                {
                    AlpcMessage Waiting = Ended[Index];
                    if (Waiting.HostReply != null)
                        RunHost(Waiting.HostReply, ReplyStatus, default, default);
                    else
                        Woke |= FinishIfLive(Waiting.ReplyWait, ReplyStatus);
                }
            }
            finally
            {
                ArrayPool<AlpcMessage>.Shared.Return(Ended, clearArray: true);
            }

            return Woke;
        }

        private static void Enqueue(BinaryEmulator Instance, WinPort Port, AlpcMessage Message) => Enqueue(Instance, Port.Queue, Port.WaitSemaphore, Message);

        private static void Enqueue(BinaryEmulator Instance, AlpcReceiveQueue Queue, WinSemaphore WaitSemaphore, AlpcMessage Message)
        {
            while (Queue.Receivers.Count > 0)
            {
                AlpcWait Receiver = Queue.Receivers[0];
                Queue.Receivers.RemoveAt(0);
                if (!Receiver.IsLive)
                    continue;

                NTSTATUS Status = WriteReceived(Instance, Queue, Receiver.Views, Message, Receiver.MessagePtr, Receiver.BufferLength, Receiver.BufferLengthPtr, Receiver.AttributesPtr, Receiver.Narrow);
                Receiver.Complete(Instance, Status);
                if (Status == NTSTATUS.STATUS_SUCCESS)
                    return;
            }

            Queue.Pending.Enqueue(Message);
            QueuedViewBytes += Message.View.Length;
            Queue.CompletionPort?.Post(new WinIoCompletionEntry { KeyContext = Queue.CompletionKey, IoStatus = NTSTATUS.STATUS_SUCCESS });

            WaitSemaphore?.ReleaseUpToMaximum(1);
        }

        private static NTSTATUS Reply(BinaryEmulator Instance, AlpcServerQueue Queue, uint MessageId, ReadOnlySpan<byte> Data, in AlpcSentView SentView)
        {
            if (!Queue.Delivered.Remove(MessageId, out AlpcMessage Request))
                return NTSTATUS.STATUS_INVALID_MESSAGE;

            AlpcCarriedView View = SentView.Carried;
            EndMessage(Instance, Request.Connection.ConnectionPort.Views, MessageId, SentView);
            if (IsDatagram(Request))
            {
                Request.Connection.DeliveredDatagrams--;
                ReleaseContext(Request);
                return QueueAnswer(Instance, Request, Data, View);
            }

            if (!Request.WaitsForReply)
            {
                Queue.Delivered.Add(MessageId, Request);
                return NTSTATUS.STATUS_INVALID_MESSAGE;
            }

            if (Request.Type == LpcRequest)
                Request.Connection.DeliveredRequests--;
            ReleaseContext(Request);

            // NT: the client end's disconnect or close cancelled the request.
            if (!Request.Connection.AwaitingReply.Remove(Request))
                return NTSTATUS.STATUS_REQUEST_CANCELED;

            AlpcWait Wait = Request.ReplyWait;
            if (Request.HostReply != null)
                RunHost(Request.HostReply, NTSTATUS.STATUS_SUCCESS, Data, View.Data);
            else if (Request.RemoteWaits)
                return SendFrameStatus(Request.Connection, new Frame(FrameReply, 0, 0, Request.RemoteRequestId, 0, 0, 0, Instance.WinHelper.PID, CurrentThreadId(Instance), 0, default, Data) { View = View });
            else if (Wait.IsLive)
                Wait.Complete(Instance, WriteReply(Instance, Wait, LpcReply, 0, Request, Data, View, Instance.WinHelper.PID, CurrentThreadId(Instance)));

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT queues the answer to a request that did not wait on the client port, even when the port has no route for it.
        private static NTSTATUS QueueAnswer(BinaryEmulator Instance, AlpcMessage Request, ReadOnlySpan<byte> Data, in AlpcCarriedView View)
        {
            AlpcConnection Connection = Request.Connection;
            WinPort ClientPort = Connection.ClientPort;
            if (Connection.Remote != null && Connection.ClientReachable)
            {
                AlpcRequestFacts Facts = Request.AnswerFacts;
                return SendFrameStatus(Connection, new Frame(FrameAnswer, 0, Facts.TypeFlags, Request.RemoteRequestId, Facts.CallbackId, 0, Facts.MessageContext,
                    Instance.WinHelper.PID, CurrentThreadId(Instance), 0, default, Data) { View = View });
            }

            if (!Connection.ClientReachable || ClientPort == null)
                return NTSTATUS.STATUS_SUCCESS;

            if (IsFull(ClientPort.Queue))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            FlushConnectReply(Instance, Connection);
            QueueReply(Instance, ClientPort.Queue, ClientPort.WaitSemaphore, Request.AnswerFacts, Data.ToArray(), View, Instance.WinHelper.PID,
                CurrentThreadId(Instance), ++Connection.NextClientSequence);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS CompleteConnect(BinaryEmulator Instance, AlpcWait Wait, AlpcMessage Request, ReadOnlySpan<byte> Data, ulong ProcessId, ulong ThreadId)
        {
            if (!TryWritePortHandle(Instance, Wait, out WinHandle Handle))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = Wait.MessagePtr != 0 ? WriteReply(Instance, Wait, LpcConnectionReply, 0, Request, Data, default, ProcessId, ThreadId) : NTSTATUS.STATUS_SUCCESS;
            // A synchronous connection reply still counts toward SequenceNo.
            if (Status == NTSTATUS.STATUS_SUCCESS)
                Request.Connection.NextClientSequence++;
            else
                Instance.WinHelper.CloseHandle(Handle.Handle);
            return Status;
        }

        private static bool TryWritePortHandle(BinaryEmulator Instance, AlpcWait Wait, out WinHandle Handle)
        {
            Handle = Instance.WinHelper.OpenObjectHandle(Wait.Port, AccessMask.StandardRightsAll, Wait.PortHandleFlags);
            if (Instance.WinHelper.WritePointer(Wait.PortHandlePtr, Handle.Handle))
                return true;

            Instance.WinHelper.CloseHandle(Handle.Handle);
            return false;
        }

        // NT returns from a connect without ALPC_MSGFLG_SYNC_REQUEST at once. The answer arrives when a thread waits where it
        // can see it, but not on a lock, or when the connecting thread yields, sleeps or ends.
        private static NTSTATUS CompleteAsyncConnect(BinaryEmulator Instance, AlpcWait Wait, AlpcMessage Request, byte[] Data, ulong ProcessId, ulong ThreadId)
        {
            if (!TryWritePortHandle(Instance, Wait, out _))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            AlpcConnection Connection = Request.Connection;
            Connection.PendingConnectReply = new AlpcMessage
            {
                Type = Data != null ? LpcConnectionReply : LpcCanceled,
                Data = Data ?? Array.Empty<byte>(),
                ProcessId = ProcessId,
                ThreadId = ThreadId,
                MessageId = Request.MessageId,
                CallbackId = Request.CallbackId,
                Sequence = ++Connection.NextClientSequence,
                Connection = Connection,
            };
            Connection.PendingReplyThread = (uint)Instance.CurrentThreadId;
            Instance.WinHelper.AddPendingConnectReply(Connection);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static void DeliverConnectReplies(BinaryEmulator Instance, uint ThreadId)
        {
            IReadOnlyList<AlpcConnection> Pending = Instance.WinHelper.PendingConnectReplies;
            for (int Index = 0; Index < Pending.Count;)
            {
                AlpcConnection Connection = Pending[Index];
                if (Connection.PendingReplyThread != ThreadId)
                {
                    Index++;
                    continue;
                }

                Instance.WinHelper.RemovePendingConnectReplyAt(Index);
                DeliverConnectReply(Instance, Connection);
            }
        }

        internal static void DeliverConnectRepliesTo(BinaryEmulator Instance, EmulatedThread Thread)
        {
            IReadOnlyList<AlpcConnection> Pending = Instance.WinHelper.PendingConnectReplies;
            for (int Index = 0; Index < Pending.Count;)
            {
                AlpcConnection Connection = Pending[Index];
                if (!HasParkedListener(Instance, Connection.ClientPort, Thread))
                {
                    Index++;
                    continue;
                }

                Instance.WinHelper.RemovePendingConnectReplyAt(Index);
                DeliverConnectReply(Instance, Connection);
            }
        }

        internal static void DeliverConnectReplyForRoute(BinaryEmulator Instance, WinPort Port, WinIoCompletion Completion)
        {
            IReadOnlyList<AlpcConnection> Pending = Instance.WinHelper.PendingConnectReplies;
            for (int Index = 0; Index < Pending.Count; Index++)
            {
                AlpcConnection Connection = Pending[Index];
                if (Connection.ClientPort != Port)
                    continue;

                if (Instance.HasParkedTaker(Completion))
                {
                    Instance.WinHelper.RemovePendingConnectReplyAt(Index);
                    DeliverConnectReply(Instance, Connection);
                }

                return;
            }
        }

        // This checks the same routes that Enqueue takes.
        private static bool HasParkedListener(BinaryEmulator Instance, WinPort Port, EmulatedThread Thread)
        {
            List<AlpcWait> Receivers = Port.Queue.Receivers;
            for (int i = 0; i < Receivers.Count; i++)
            {
                if (Receivers[i].IsLive)
                    return true;
            }

            WindowsThreadState State = WinEmulatedThread.GetState(Thread);
            foreach (ref readonly WaitEntry Entry in State.ParkedObjects)
            {
                if (Entry.Object == Port)
                    return true;
            }

            WinIoCompletion Taken = Instance.CompletionTakenBy(Thread);
            return Taken != null && (Port.Queue.CompletionPort == Taken || Instance.HasWaitPacketOn(Port, Taken));
        }

        private static void DeliverConnectReply(BinaryEmulator Instance, AlpcConnection Connection)
        {
            AlpcMessage Reply = Connection.PendingConnectReply;
            Connection.PendingConnectReply = null;
            if (Reply.Type == LpcCanceled)
                RefuseAsyncConnect(Instance, Connection);
            else
                Enqueue(Instance, Connection.ClientPort, Reply);
        }

        private static void FlushConnectReply(BinaryEmulator Instance, AlpcConnection Connection)
        {
            if (Connection.PendingConnectReply == null)
                return;

            Instance.WinHelper.RemovePendingConnectReply(Connection);
            DeliverConnectReply(Instance, Connection);
        }

        private static void DropConnectReply(BinaryEmulator Instance, AlpcConnection Connection)
        {
            if (Connection.PendingConnectReply == null)
                return;

            Connection.PendingConnectReply = null;
            Instance.WinHelper.RemovePendingConnectReply(Connection);
        }

        // The reply and the connect answer write the length they produce.
        private static NTSTATUS WriteReply(BinaryEmulator Instance, AlpcWait Wait, ushort Type, ushort TypeFlags, AlpcMessage Request, ReadOnlySpan<byte> Data,
            in AlpcCarriedView View, ulong ProcessId, ulong ThreadId)
        {
            ulong Total = (ulong)(GuestHeaderSize(Wait.Narrow) + Data.Length);
            if (Total > Wait.BufferLength)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            NTSTATUS Status = WriteMessage(Instance, Wait.MessagePtr, Type, TypeFlags, Data, ProcessId, ThreadId, Request.MessageId, Request.CallbackId, Wait.Narrow);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Wait.BufferLengthPtr != 0 && !Instance.WinHelper.WritePointer(Wait.BufferLengthPtr, Total))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return WriteReplyAttributes(Instance, Wait.Views, View, Request.MessageId, Wait.AttributesPtr, out _) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        // NT: a receive leaves the length alone unless the buffer is too small.
        private static NTSTATUS WriteReceived(BinaryEmulator Instance, AlpcReceiveQueue ReceiveQueue, AlpcViewTable Views, AlpcMessage Message, ulong MessagePtr, ulong BufferLength, ulong BufferLengthPtr, ulong AttributesPtr,
            bool Narrow)
        {
            ulong Total = (ulong)(GuestHeaderSize(Narrow) + Message.Data.Length);
            if (Total > BufferLength)
                return Instance.WinHelper.WritePointer(BufferLengthPtr, Total) ? NTSTATUS.STATUS_BUFFER_TOO_SMALL : NTSTATUS.STATUS_ACCESS_VIOLATION;

            NTSTATUS Status = WriteMessage(Instance, MessagePtr, Message.Type, Message.TypeFlags, Message.Data, Message.ProcessId, Message.ThreadId, Message.MessageId, Message.CallbackId, Narrow);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            AlpcServerQueue Queue = ReceiveQueue as AlpcServerQueue;
            if (AttributesPtr != 0 && !WriteReceivedAttributes(Instance, Views, Message, AttributesPtr, ToServer: Queue != null))
            {
                Views.EndMessage(Instance, Message.MessageId, GivesBack: true);
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            Message.View = default;
            if (Queue != null && (Message.Type == LpcConnectionRequest || Message.Type == LpcRequest))
            {
                Queue.Delivered[Message.MessageId] = Message;
                Message.Data = Array.Empty<byte>();
                if (IsDatagram(Message))
                    Message.Connection.DeliveredDatagrams++;
                else if (Message.Type == LpcRequest)
                    Message.Connection.DeliveredRequests++;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: a connection request carries only the token attribute. A client port has no port context.
        // NT: AlpcpExposeTokenAttribute and impersonation take the message's security context token, else the sender token
        // that dynamic tracking carries, else the token the connection captured.
        private static WinToken MessageToken(AlpcMessage Message, AlpcConnection Connection)
            => Message.SecurityContext?.Token ?? Message.SenderToken ?? Connection.Client.Token;

        private static bool WriteReceivedAttributes(BinaryEmulator Instance, AlpcViewTable Views, AlpcMessage Message, ulong AttributesPtr, bool ToServer)
        {
            if (!Instance.WinHelper.TryReadUInt32(AttributesPtr, out uint Allocated))
                return false;

            Span<byte> Buffer = stackalloc byte[0x20];
            uint Valid = 0;
            if (!TryExposeView(Instance, Views, Message.View, Message.MessageId, AttributesPtr, Allocated, ref Valid, out _))
                return false;

            if ((Allocated & ContextAttribute) != 0 && Message.Type != LpcConnectionRequest)
            {
                ulong PortContext = ToServer ? Message.Connection.PortContext : 0;
                Buffer.Clear();
                Span<byte> Context = Buffer;
                if (Is32(Instance))
                {
                    Context = Buffer.Slice(0, ContextExposedSize32);
                    BinaryPrimitives.WriteUInt32LittleEndian(Context.Slice(0x00), (uint)PortContext);
                    BinaryPrimitives.WriteUInt32LittleEndian(Context.Slice(0x04), (uint)Message.MessageContext);
                    BinaryPrimitives.WriteUInt32LittleEndian(Context.Slice(0x08), Message.Sequence);
                }
                else
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(Context.Slice(0x00), PortContext);
                    BinaryPrimitives.WriteUInt64LittleEndian(Context.Slice(ContextMessageOffset), Message.MessageContext);
                    BinaryPrimitives.WriteUInt32LittleEndian(Context.Slice(0x10), Message.Sequence);
                    BinaryPrimitives.WriteUInt32LittleEndian(Context.Slice(0x14), Message.MessageId);
                    BinaryPrimitives.WriteUInt32LittleEndian(Context.Slice(0x18), Message.CallbackId);
                }

                if (!Instance.WriteMemory(AttributesPtr + AttributeOffset(Instance, Allocated, ContextAttribute), Context))
                    return false;
                Valid |= ContextAttribute;
            }

            if ((Allocated & TokenAttribute) != 0 && ToServer)
            {
                WinToken Token = MessageToken(Message, Message.Connection);
                Buffer.Clear();
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x00), Token?.TokenId ?? Message.Connection.TokenId);
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x08),
                    Token != null ? NtQueryInformationToken.AuthenticationIdOf(Token) : Message.Connection.ClientAuthenticationId);
                BinaryPrimitives.WriteUInt64LittleEndian(Buffer.Slice(0x10), Token?.Revision.ModifiedId ?? 0);
                if (!Instance.WriteMemory(AttributesPtr + AttributeOffset(Instance, Allocated, TokenAttribute), Buffer.Slice(0, 0x18)))
                    return false;
                Valid |= TokenAttribute;
            }

            return Instance.WinHelper.WriteUInt32(AttributesPtr + 4, Valid);
        }

        private static NTSTATUS WriteMessage(BinaryEmulator Instance, ulong MessagePtr, ushort Type, ushort TypeFlags, ReadOnlySpan<byte> Data, ulong ProcessId, ulong ThreadId, uint MessageId, uint CallbackId,
            bool Narrow)
        {
            int Size = GuestHeaderSize(Narrow);
            Span<byte> Header = stackalloc byte[HeaderSize];
            Header = Header.Slice(0, Size);
            Header.Clear();
            BinaryPrimitives.WriteUInt16LittleEndian(Header.Slice(OffDataLength), (ushort)Data.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(Header.Slice(OffTotalLength), (ushort)(Size + Data.Length));
            if (Narrow)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(Header.Slice(OffType), (ushort)(Type | TypeFlags | ThirtyTwoBitMessage));
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(OffProcessId32), (uint)ProcessId);
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(OffThreadId32), (uint)ThreadId);
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(OffMessageId32), MessageId);
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(OffCallbackId32), CallbackId);
            }
            else
            {
                BinaryPrimitives.WriteUInt16LittleEndian(Header.Slice(OffType), (ushort)(Type | TypeFlags));
                BinaryPrimitives.WriteUInt64LittleEndian(Header.Slice(OffProcessId), ProcessId);
                BinaryPrimitives.WriteUInt64LittleEndian(Header.Slice(OffThreadId), ThreadId);
                BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(OffMessageId), MessageId);
                BinaryPrimitives.WriteUInt64LittleEndian(Header.Slice(OffCallbackId), CallbackId);
            }

            if (!Instance.WriteMemory(MessagePtr, Header) || (Data.Length != 0 && !Instance.WriteMemory(MessagePtr + (ulong)Size, Data)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS TryReadHeader(BinaryEmulator Instance, ulong MessagePtr, bool Narrow, out uint MessageId, out ushort DataLength, out ushort TypeFlags)
        {
            MessageId = 0;
            DataLength = 0;
            TypeFlags = 0;

            Span<byte> Header = stackalloc byte[HeaderSize];
            Header = Header.Slice(0, Narrow ? HeaderSize32 : HeaderSize);
            if (!Instance.ReadMemory(MessagePtr, Header))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // NT rebuilds the total length of a WOW64 header from its data length.
            ushort Length = BinaryPrimitives.ReadUInt16LittleEndian(Header.Slice(OffDataLength));
            ushort TotalLength = Narrow ? (ushort)(HeaderSize + Length) : BinaryPrimitives.ReadUInt16LittleEndian(Header.Slice(OffTotalLength));
            if (Length > MaxDataLength || TotalLength < HeaderSize + Length)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            MessageId = BinaryPrimitives.ReadUInt32LittleEndian(Header.Slice(Narrow ? OffMessageId32 : OffMessageId));
            DataLength = Length;
            TypeFlags = TypeFlagsOf(Header);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS TryReadMessage(BinaryEmulator Instance, ulong MessagePtr, bool Narrow, out uint MessageId, out byte[] Data, out ushort TypeFlags)
        {
            Data = Array.Empty<byte>();
            NTSTATUS Status = TryReadHeader(Instance, MessagePtr, Narrow, out MessageId, out ushort DataLength, out TypeFlags);
            if (Status != NTSTATUS.STATUS_SUCCESS || DataLength == 0)
                return Status;

            Data = new byte[DataLength];
            return Instance.ReadMemory(MessagePtr + (ulong)GuestHeaderSize(Narrow), Data) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        // Data points into the shared scratch buffer, so it is valid only until the syscall returns.
        private static NTSTATUS TryReadAnswer(BinaryEmulator Instance, ulong MessagePtr, bool Narrow, out uint MessageId, out Span<byte> Data)
        {
            Data = Span<byte>.Empty;
            NTSTATUS Status = TryReadHeader(Instance, MessagePtr, Narrow, out MessageId, out ushort DataLength, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS || DataLength == 0)
                return Status;

            Data = Instance.WinHelper.Shared.GetSpan(DataLength);
            return Instance.ReadMemory(MessagePtr + (ulong)GuestHeaderSize(Narrow), Data) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_ACCESS_VIOLATION;
        }

        // The caller bumps WakeSignal once after all the waits it ends.
        private static bool FinishIfLive(AlpcWait Wait, NTSTATUS Status)
        {
            if (Wait == null || !Wait.IsLive)
                return false;

            Wait.Finish(Status);
            return true;
        }

        // A failure in Brovan's own client is not the guest server's, so its syscall still succeeds.
        private static void RunHost(HostReplyHandler Callback, NTSTATUS Status, ReadOnlySpan<byte> Data, ReadOnlySpan<byte> View)
        {
            try
            {
                Callback(Status, Data, View);
            }
            catch (Exception Error)
            {
                LogHostFailure(Status, Error);
            }
        }

        private static void RunConnected(AlpcHost Host, NTSTATUS Status)
        {
            Action<NTSTATUS> Connected = Host.Connected;
            Host.Connected = null;
            try
            {
                Connected(Status);
            }
            catch (Exception Error)
            {
                LogHostFailure(Status, Error);
            }
        }

        private static void LogHostFailure(NTSTATUS Status, Exception Error)
        {
            Utils.LogError($"[-] ALPC: Brovan's client failed on an answer with status 0x{(uint)Status:X8}: {Error}");
        }

        private static void LogServerFailure(AlpcConnection Connection, Exception Error)
        {
            Utils.LogError($"[-] ALPC: Brovan's server of \"{Connection.ConnectionPort.Name}\" failed: {Error}");
        }

        private static ulong CurrentThreadId(BinaryEmulator Instance) => (ulong)(uint)Instance.CurrentThreadId;

        private static uint TakeId(ref uint Next)
        {
            if (++Next == 0)
                Next = 1;
            return Next;
        }
    }
}
