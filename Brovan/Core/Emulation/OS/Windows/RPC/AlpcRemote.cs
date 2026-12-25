using System.Buffers.Binary;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed unsafe class AlpcSessionPort : IDisposable
    {
        internal const string Extension = ".port";

        private const uint Magic = 0x52504C41;
        private const uint FormatVersion = 2;
        private const int ClaimAttempts = 2;

        // Marks a deleted file, so a process that still maps it never takes it over.
        private const ulong GoneHolder = ulong.MaxValue;

        private const int MagicOffset = 0x00;
        private const int VersionOffset = 0x04;
        private const int RingBytesOffset = 0x08;
        private const int OwnerSlotOffset = 0x0C;
        private const int OwnerHolderOffset = 0x10;
        private const int NameLengthOffset = 0x18;
        private const int IsForHostOffset = 0x1C;
        private const int NameOffset = 0x20;
        private const int MaxNameBytes = 0x200;
        private const int MarkerHolderOffset = 0x220;
        private const int LanesOffset = 0x240;
        private const int LaneBlockBytes = 0xC0;
        private const int LaneCapacity = 0x400;
        private const int LaneStride = LaneBlockBytes + LaneCapacity;
        private const int FileBytes = LanesOffset + GuestSession.SlotCount * LaneStride;

        // A connect entry holds the channel id, the sender's holder and its slot.
        internal const int EntryBytes = 20;

        internal readonly string Name;
        private readonly string Location;
        private SessionMapping Mapping;

        private AlpcSessionPort(string Name, string Location, SessionMapping Mapping)
        {
            this.Name = Name;
            this.Location = Location;
            this.Mapping = Mapping;
        }

        internal int OwnerSlot => (int)Mapping.ReadUInt32(OwnerSlotOffset);

        internal ulong OwnerHolder => Mapping.ReadUInt64(OwnerHolderOffset);

        // 0 leaves the size to the client.
        internal int RingBytes => (int)Mapping.ReadUInt32(RingBytesOffset);

        // Only host code may connect.
        internal bool IsForHost => Mapping.ReadUInt32(IsForHostOffset) != 0;

        private ulong MarkerHolder => Mapping.ReadUInt64(MarkerHolderOffset);

        internal bool IsMarked => MarkerHolder != 0;

        internal SessionRing Lane(int SenderSlot)
        {
            int Block = LanesOffset + SenderSlot * LaneStride;
            return new SessionRing(Mapping.Base, Block, Block + LaneBlockBytes, LaneCapacity);
        }

        private static string PathOf(string Name) => SessionNames.InstancePath(SessionNames.AlpcPorts, Name, 0, Extension);

        internal static AlpcSessionPort TryOpenLive(string Name)
        {
            if (Name.Length * 2 > MaxNameBytes)
                return null;

            string Location = PathOf(Name);
            if (!File.Exists(Location))
                return null;

            SessionMapping Mapping = SessionMapping.OpenFile(Location, FileMode.Open, FileBytes);
            if (Mapping == null)
                return null;

            AlpcSessionPort Record = new AlpcSessionPort(Name, Location, Mapping);
            ulong Owner = Record.OwnerHolder;
            if (Record.IsFormatted() && Record.NameMatches() && Record.MarkerHolder == 0 && Owner != GuestSession.OwnHolder
                && GuestSession.IsHolderAliveCached(Owner) && (uint)Record.OwnerSlot < GuestSession.SlotCount)
                return Record;

            Record.Dispose();
            return null;
        }

        // Null with Collision false means the session could not take the record, and the port stays local.
        internal static AlpcSessionPort TryClaim(string Name, int OwnSlot, AlpcLaterServer Server, out bool Collision)
        {
            Collision = false;
            if (Name.Length * 2 > MaxNameBytes)
                return null;

            SessionNames.EnsureDirectory(SessionNames.AlpcPorts);
            string Location = PathOf(Name);
            for (int Attempt = 0; Attempt < ClaimAttempts; Attempt++)
            {
                SessionMapping Mapping = SessionMapping.OpenFile(Location, FileMode.OpenOrCreate, FileBytes);
                if (Mapping == null)
                    return null;

                AlpcSessionPort Record = new AlpcSessionPort(Name, Location, Mapping);
                Claim Result = Record.TryTakeOwner();
                if (Result == Claim.Taken)
                {
                    Record.Format(OwnSlot, Server);
                    return Record;
                }

                if (Result == Claim.Marked)
                {
                    Record.Remove();
                    continue;
                }

                Record.Dispose();
                if (Result == Claim.Collision)
                {
                    Collision = true;
                    return null;
                }
            }

            return null;
        }

        private enum Claim
        {
            Taken,
            Collision,
            Marked,
            Deleting,
        }

        private Claim TryTakeOwner()
        {
            ref ulong Owner = ref Mapping.UInt64At(OwnerHolderOffset);
            while (true)
            {
                if (MarkerHolder != 0)
                    return TryTakeMark(Mapping) ? Claim.Marked : Claim.Deleting;

                ulong Seen = Volatile.Read(ref Owner);
                bool Stale = Seen == 0 ? IsFormatted() : !GuestSession.IsHolderAliveCached(Seen);
                if (Seen != 0 && !Stale)
                    return Claim.Collision;

                if (Stale)
                {
                    if (TryMark(Mapping))
                        return Claim.Marked;
                }
                else if (Interlocked.CompareExchange(ref Owner, GuestSession.OwnHolder, 0) == 0)
                {
                    return Claim.Taken;
                }
            }
        }

        private void Format(int OwnSlot, AlpcLaterServer Server)
        {
            Mapping.WriteUInt32(RingBytesOffset, (uint)(Server?.RingBytes ?? 0));
            Mapping.WriteUInt32(IsForHostOffset, Server != null ? 1u : 0);
            System.Runtime.InteropServices.MemoryMarshal.AsBytes(Name.AsSpan()).CopyTo(new Span<byte>(Mapping.Base + NameOffset, MaxNameBytes));
            Mapping.WriteUInt32(NameLengthOffset, (uint)(Name.Length * 2));
            Mapping.WriteUInt32(OwnerSlotOffset, (uint)OwnSlot);
            Mapping.WriteUInt32(VersionOffset, FormatVersion);

            // The magic goes last, so no reader takes the record before it is complete.
            Mapping.WriteUInt32(MagicOffset, Magic);
        }

        internal bool TryWithdraw() => OwnerHolder == GuestSession.OwnHolder && TryMark(Mapping);

        private static bool TryMark(SessionMapping Mapping)
            => Interlocked.CompareExchange(ref Mapping.UInt64At(MarkerHolderOffset), GuestSession.OwnHolder, 0) == 0;

        private static bool TryTakeMark(SessionMapping Mapping)
        {
            ref ulong Marker = ref Mapping.UInt64At(MarkerHolderOffset);
            ulong Seen = Volatile.Read(ref Marker);
            return Seen != 0 && Seen != GoneHolder && !GuestSession.IsHolderAliveCached(Seen)
                && Interlocked.CompareExchange(ref Marker, GuestSession.OwnHolder, Seen) == Seen;
        }

        // Only the process that holds the marker may call this, so a delete by name never removes a newer record.
        internal void Remove()
        {
            DeleteMarked(Mapping, Location);
            Mapping = null;
        }

        private static void DeleteMarked(SessionMapping Mapping, string Location)
        {
            SessionNames.Delete(Location);
            Mapping.WriteUInt64(MarkerHolderOffset, GoneHolder);
            Mapping.Dispose();
        }

        internal static void RemoveIfAbandoned(string Location)
        {
            SessionMapping Mapping = SessionMapping.OpenFile(Location, FileMode.Open, FileBytes);
            if (Mapping == null)
                return;

            bool Taken;
            if (Mapping.ReadUInt64(MarkerHolderOffset) != 0)
            {
                Taken = TryTakeMark(Mapping);
            }
            else
            {
                ulong Owner = Mapping.ReadUInt64(OwnerHolderOffset);
                Taken = Mapping.ReadUInt32(MagicOffset) == Magic && !GuestSession.IsHolderAliveCached(Owner) && TryMark(Mapping);
            }

            if (Taken)
                DeleteMarked(Mapping, Location);
            else
                Mapping.Dispose();
        }

        private bool IsFormatted()
            => Mapping.ReadUInt32(MagicOffset) == Magic && Mapping.ReadUInt32(VersionOffset) == FormatVersion;

        private bool NameMatches()
        {
            uint Length = Mapping.ReadUInt32(NameLengthOffset);
            if (Length > MaxNameBytes || (Length & 1) != 0)
                return false;

            ReadOnlySpan<char> Stored = new ReadOnlySpan<char>(Mapping.Base + NameOffset, (int)Length / 2);
            return Stored.Equals(Name.AsSpan(), StringComparison.OrdinalIgnoreCase);
        }

        public void Dispose()
        {
            Mapping?.Dispose();
            Mapping = null;
        }
    }

    internal sealed unsafe class AlpcChannel
    {
        internal const string Extension = ".chan";

        private const uint Magic = 0x43504C41;
        private const uint FormatVersion = 3;

        private const int MagicOffset = 0x00;
        private const int VersionOffset = 0x04;
        private const int CapacityOffset = 0x08;
        private const int ClientHolderOffset = 0x10;
        private const int ServerHolderOffset = 0x18;
        private const int ToServerBlock = 0x40;
        private const int ToClientBlock = 0x100;
        private const int ToServerWritersOffset = 0x1C0;
        private const int ToClientWritersOffset = 0x1C8;
        private const int DataOffset = 0x200;

        // A frame with a token of the largest form fits into the smallest ring.
        private const int MinCapacity = 0x20000;
        private const int MaxCapacity = 0x100000;

        // In place of the holder of an end that is closed. 0 is an end that nobody took yet.
        private const ulong ClosedEnd = ulong.MaxValue;

        internal readonly ulong Id;
        private readonly string Location;
        private SessionMapping Mapping;
        private readonly int Capacity;

        private AlpcChannel(ulong Id, string Location, SessionMapping Mapping, int Capacity)
        {
            this.Id = Id;
            this.Location = Location;
            this.Mapping = Mapping;
            this.Capacity = Capacity;
        }

        internal SessionRing ToServer => new SessionRing(Mapping.Base, ToServerBlock, DataOffset, Capacity);

        internal SessionRing ToClient => new SessionRing(Mapping.Base, ToClientBlock, DataOffset + Capacity, Capacity);

        private static string PathOf(ulong Id) => Path.Combine(SessionNames.DirectoryOf(SessionNames.AlpcChannels), Id.ToString("x16") + Extension);

        internal static AlpcChannel Create(ulong Id, int RequestedCapacity)
        {
            int Capacity = (int)Math.Clamp(System.Numerics.BitOperations.RoundUpToPowerOf2((uint)RequestedCapacity), MinCapacity, MaxCapacity);
            SessionNames.EnsureDirectory(SessionNames.AlpcChannels);
            string Location = PathOf(Id);
            SessionMapping Mapping = SessionMapping.OpenFile(Location, FileMode.CreateNew, DataOffset + 2L * Capacity);
            if (Mapping == null)
                return null;

            AlpcChannel Channel = new AlpcChannel(Id, Location, Mapping, Capacity);
            Mapping.WriteUInt32(CapacityOffset, (uint)Capacity);
            Mapping.WriteUInt64(ClientHolderOffset, GuestSession.OwnHolder);
            Mapping.WriteUInt32(VersionOffset, FormatVersion);
            Mapping.WriteUInt32(MagicOffset, Magic);
            return Channel;
        }

        internal static AlpcChannel OpenServerEnd(ulong Id, ulong ExpectedClient)
        {
            string Location = PathOf(Id);
            if (!File.Exists(Location))
                return null;

            SessionMapping Head = SessionMapping.OpenFile(Location, FileMode.Open, DataOffset);
            if (Head == null)
                return null;

            uint MagicValue = Head.ReadUInt32(MagicOffset);
            uint Version = Head.ReadUInt32(VersionOffset);
            uint Capacity = Head.ReadUInt32(CapacityOffset);
            ulong Client = Head.ReadUInt64(ClientHolderOffset);
            Head.Dispose();

            if (MagicValue != Magic || Version != FormatVersion || Client != ExpectedClient
                || Capacity < MinCapacity || Capacity > MaxCapacity || !System.Numerics.BitOperations.IsPow2(Capacity))
                return null;

            SessionMapping Mapping = SessionMapping.OpenFile(Location, FileMode.Open, DataOffset + 2L * Capacity);
            if (Mapping == null)
                return null;

            AlpcChannel Channel = new AlpcChannel(Id, Location, Mapping, (int)Capacity);
            if (Interlocked.CompareExchange(ref Mapping.UInt64At(ServerHolderOffset), GuestSession.OwnHolder, 0) != 0)
            {
                Mapping.Dispose();
                return null;
            }

            return Channel;
        }

        internal void Release(bool ClientEnd)
        {
            if (Mapping == null)
                return;

            // Each end closes its own word before it reads the other, so at least one end of two that leave together
            // deletes the file.
            Interlocked.Exchange(ref Mapping.UInt64At(ClientEnd ? ClientHolderOffset : ServerHolderOffset), ClosedEnd);
            ulong Other = Mapping.ReadUInt64(ClientEnd ? ServerHolderOffset : ClientHolderOffset);
            Mapping.Dispose();
            Mapping = null;

            if (!IsHeld(Other))
                SessionNames.Delete(Location);
        }

        private ulong* WritersOf(bool ToServer) => (ulong*)(Mapping.Base + (ToServer ? ToServerWritersOffset : ToClientWritersOffset));

        // True when the reader can have made room since the last mark, so the writer looks again.
        internal bool MarkWriter(bool ClientEnd) => SessionWaiters.Mark(WritersOf(ToServer: ClientEnd));

        internal void RingWriter(bool ClientEnd) => SessionWaiters.Ring(WritersOf(ToServer: !ClientEnd));

        internal bool IsClosed(bool ClientEnd) => Mapping.ReadUInt64(ClientEnd ? ClientHolderOffset : ServerHolderOffset) == ClosedEnd;

        private static bool IsHeld(ulong Holder) => Holder != ClosedEnd && GuestSession.IsHolderAliveCached(Holder);

        // A channel the client is still writing has no magic yet.
        internal static void RemoveIfAbandoned(string Location)
        {
            SessionMapping Head = SessionMapping.OpenFile(Location, FileMode.Open, DataOffset);
            if (Head == null)
                return;

            bool Abandoned;
            using (Head)
            {
                Abandoned = Head.ReadUInt32(MagicOffset) == Magic
                    && !IsHeld(Head.ReadUInt64(ClientHolderOffset))
                    && !IsHeld(Head.ReadUInt64(ServerHolderOffset));
            }

            if (Abandoned)
                SessionNames.Delete(Location);
        }
    }

    internal sealed class AlpcRemotePeer
    {
        internal AlpcChannel Channel;
        internal bool IsClient;
        internal int PeerSlot;
        internal ulong PeerHolder;
        internal bool Released;

        // The peer owns this pinned Windows process handle.
        internal System.Diagnostics.Process Host;

        // Set by the session watcher, which does not hold KernelLock.
        internal volatile bool PeerEnded;

        // Only the client end uses this.
        internal AlpcMessage ConnectRequest;

        // Only the server end uses these.
        internal uint ConnectRequestId;
        internal uint ConnectCallbackId;
        internal bool ClientAcceptsRequests;

        // The last token read from the other end.
        internal WinToken Token;

        // Frames that found no room, for a server that answers later and its clients. Null refuses such a frame.
        internal Queue<byte[]> Waiting;
        internal long WaitingBytes;

        private const int LongestReadPause = 5000;

        private byte[]? StagedView;
        private int StagedBytes;

        private uint SeenReadCursor;
        private long SeenReadTick = -1;

        // The last token sent, so a token travels again only when its TokenId or its revision changed. A privilege removal
        // keeps the ModifiedId, so the revision object is compared, not the ModifiedId.
        internal ulong SentTokenId;
        internal TokenRevision SentRevision;

        internal SessionRing Outbound => IsClient ? Channel.ToServer : Channel.ToClient;

        internal SessionRing Inbound => IsClient ? Channel.ToClient : Channel.ToServer;

        // The other end closed its port or its process is gone. What it wrote before can still lie in the ring.
        internal bool HasLeft => PeerEnded || Channel.IsClosed(ClientEnd: !IsClient);

        internal bool HasStagedView => StagedView != null;

        // The sender writes a whole message at once, so no view is larger than the ring.
        internal bool TryStageView(uint Total, uint Offset, ReadOnlySpan<byte> Bytes)
        {
            if (Offset == 0)
            {
                if (StagedView != null || Total == 0 || Total > (uint)Inbound.Capacity)
                    return false;

                StagedView = GC.AllocateUninitializedArray<byte>((int)Total);
                StagedBytes = 0;
            }

            if (StagedView == null || Total != (uint)StagedView.Length || Offset != (uint)StagedBytes || Bytes.IsEmpty || Bytes.Length > StagedView.Length - StagedBytes)
                return false;

            Bytes.CopyTo(StagedView.AsSpan(StagedBytes));
            StagedBytes += Bytes.Length;
            return true;
        }

        internal bool StillReads(long Tick)
        {
            uint Cursor = Outbound.ReadField(SessionRing.ReadCursorField);
            if (SeenReadTick < 0 || Cursor != SeenReadCursor)
            {
                SeenReadCursor = Cursor;
                SeenReadTick = Tick;
            }

            return Tick - SeenReadTick < LongestReadPause;
        }

        internal void ForgetReadPause() => SeenReadTick = -1;

        internal bool TryTakeView(out byte[]? View)
        {
            View = StagedView;
            StagedView = null;
            return View != null && StagedBytes == View.Length;
        }
    }

    internal static partial class AlpcMessaging
    {
        private const byte FrameConnect = 1;
        private const byte FrameConnectReply = 2;
        private const byte FrameConnectRefused = 3;
        private const byte FrameRequest = 4;
        private const byte FrameReply = 5;
        private const byte FrameAnswer = 6;
        private const byte FrameDatagram = 7;
        private const byte FrameFailed = 8;

        // A part of the view of the next frame of another kind. The request id holds the size of the view, and the
        // callback id the offset of the part.
        private const byte FrameView = 9;

        private const byte FrameWaits = 0x1;
        private const byte FrameSenderToken = 0x2;
        private const byte FrameContextToken = 0x4;
        private const byte FrameCarriesView = 0x8;
        private const byte FrameSecureView = 0x10;

        // Kind, flags, type flags, request id, callback id, status, message context, process id, thread id, the identity
        // length, the data length and the QoS word, then the identity and the data.
        private const int FrameHeaderBytes = 48;
        private const int MaxFrameBytes = FrameHeaderBytes + TokenTransfer.MaxFormBytes + MaxDataLength;

        private const uint QosLevelMask = 0x3;
        private const uint QosDynamic = 0x4;
        private const uint QosEffectiveOnly = 0x8;
        private const uint QosAllowImpersonation = 0x10;
        private const uint QosAcceptsRequests = 0x20;
        private const uint QosRequestContext = 0x40;
        private const int QosRequestShift = 8;

        private const int MaxFramesPerPass = 64;

        private static readonly List<AlpcConnection> RemoteConnections = new List<AlpcConnection>();
        private static readonly List<WinPort> PublishedPorts = new List<WinPort>();
        private static readonly List<AlpcRemotePeer> Watched = new List<AlpcRemotePeer>();
        private static readonly byte[] InboundFrame = new byte[MaxFrameBytes];
        private static readonly byte[] OutboundFrame = new byte[MaxFrameBytes];

        // Only the session watcher's thread uses it.
        private static readonly List<AlpcRemotePeer> WatchedSnapshot = new List<AlpcRemotePeer>();

        // Only the pump uses them, so a handler that ends a connection does not change the list the pump walks.
        private static readonly List<AlpcConnection> DrainSnapshot = new List<AlpcConnection>();
        private static readonly List<WinPort> AcceptSnapshot = new List<WinPort>();

        private readonly ref struct Frame
        {
            internal readonly byte Kind;
            internal readonly byte Flags;
            internal readonly ushort TypeFlags;
            internal readonly uint RequestId;
            internal readonly uint CallbackId;
            internal readonly uint Status;
            internal readonly ulong MessageContext;
            internal readonly ulong ProcessId;
            internal readonly ulong ThreadId;
            internal readonly uint Qos;
            internal readonly ReadOnlySpan<byte> Identity;
            internal readonly ReadOnlySpan<byte> Data;
            internal AlpcCarriedView View { get; init; }

            internal Frame(byte Kind, byte Flags, ushort TypeFlags, uint RequestId, uint CallbackId, uint Status, ulong MessageContext, ulong ProcessId,
                ulong ThreadId, uint Qos, ReadOnlySpan<byte> Identity, ReadOnlySpan<byte> Data)
            {
                this.Kind = Kind;
                this.Flags = Flags;
                this.TypeFlags = TypeFlags;
                this.RequestId = RequestId;
                this.CallbackId = CallbackId;
                this.Status = Status;
                this.MessageContext = MessageContext;
                this.ProcessId = ProcessId;
                this.ThreadId = ThreadId;
                this.Qos = Qos;
                this.Identity = Identity;
                this.Data = Data;
            }

            internal static Frame Signal(byte Kind, uint RequestId = 0, uint CallbackId = 0, NTSTATUS Status = NTSTATUS.STATUS_SUCCESS)
                => new Frame(Kind, 0, 0, RequestId, CallbackId, (uint)Status, 0, 0, 0, 0, default, default);

            // Bytes must be a private host copy, never memory that another process can still write.
            internal static bool TryParse(ReadOnlySpan<byte> Bytes, out Frame Parsed)
            {
                Parsed = default;
                if (Bytes.Length < FrameHeaderBytes)
                    return false;

                int IdentityLength = BinaryPrimitives.ReadUInt16LittleEndian(Bytes.Slice(40));
                int DataLength = BinaryPrimitives.ReadUInt16LittleEndian(Bytes.Slice(42));
                if (DataLength > MaxDataLength || FrameHeaderBytes + IdentityLength + DataLength != Bytes.Length)
                    return false;

                Parsed = new Frame(Bytes[0], Bytes[1], BinaryPrimitives.ReadUInt16LittleEndian(Bytes.Slice(2)), BinaryPrimitives.ReadUInt32LittleEndian(Bytes.Slice(4)),
                    BinaryPrimitives.ReadUInt32LittleEndian(Bytes.Slice(8)), BinaryPrimitives.ReadUInt32LittleEndian(Bytes.Slice(12)),
                    BinaryPrimitives.ReadUInt64LittleEndian(Bytes.Slice(16)), BinaryPrimitives.ReadUInt64LittleEndian(Bytes.Slice(24)),
                    BinaryPrimitives.ReadUInt64LittleEndian(Bytes.Slice(32)), BinaryPrimitives.ReadUInt32LittleEndian(Bytes.Slice(44)),
                    Bytes.Slice(FrameHeaderBytes, IdentityLength), Bytes.Slice(FrameHeaderBytes + IdentityLength, DataLength));
                return true;
            }
        }

        internal static bool HasRemoteWork => PublishedPorts.Count != 0 || RemoteConnections.Count != 0;

        internal static WinPort FindSessionPort(BinaryEmulator Instance, string Name, bool IsForHost = false)
        {
            if (GuestSession.OwnSlot < 0)
                return null;

            AlpcSessionPort Record = AlpcSessionPort.TryOpenLive(Name);
            string Shadow = Record == null ? Instance.WinHelper.GetShadowObjectName(Name) : null;
            if (Shadow != null)
                Record = AlpcSessionPort.TryOpenLive(Shadow);

            if (Record == null)
                return null;

            bool Fits = Record.IsForHost == IsForHost;
            Record.Dispose();
            return Fits ? new WinPort { Name = Record.Name, IsRemote = true } : null;
        }

        // NT allows one port per name in a session. A port that cannot be published stays local, and its create succeeds.
        internal static NTSTATUS Publish(WinPort Port)
        {
            if (string.IsNullOrEmpty(Port.Name))
                return NTSTATUS.STATUS_SUCCESS;

            int OwnSlot = GuestSession.OwnSlot;
            if (OwnSlot < 0)
            {
                Utils.LogError($"[-] ALPC: \"{Port.Name}\" stays local, because this process has no place in the session.");
                return NTSTATUS.STATUS_SUCCESS;
            }

            AlpcSessionPort Record = AlpcSessionPort.TryClaim(Port.Name, OwnSlot, Port.HostServer as AlpcLaterServer, out bool Collision);
            if (Collision)
                return NTSTATUS.STATUS_OBJECT_NAME_COLLISION;

            if (Record == null)
            {
                Utils.LogError($"[-] ALPC: \"{Port.Name}\" stays local, because the session cannot take its record.");
                return NTSTATUS.STATUS_SUCCESS;
            }

            Port.SessionRecord = Record;
            PublishedPorts.Add(Port);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static void Withdraw(WinPort Port)
        {
            AlpcSessionPort Record = Port.SessionRecord;
            if (Record == null)
                return;

            Port.SessionRecord = null;
            PublishedPorts.Remove(Port);
            if (!Record.TryWithdraw())
            {
                Record.Dispose();
                return;
            }

            // NT: a connect that the port never took is lost with it.
            for (int Slot = 0; Slot < GuestSession.SlotCount; Slot++)
            {
                SessionRing Lane = Record.Lane(Slot);
                while (TryTakeConnectEntry(Lane, Slot, out ulong ChannelId, out ulong Holder))
                {
                    if (TryOpenConnect(ChannelId, Holder, Slot, out AlpcRemotePeer Peer, out Frame Connect))
                        RefuseConnect(Peer, Connect, NTSTATUS.STATUS_MESSAGE_LOST);
                }
            }

            Record.Remove();
        }

        private static NTSTATUS ConnectRemote(BinaryEmulator Instance, WinPort ConnectionPort, AlpcConnection Connection, AlpcWait Wait, AlpcMessage Request,
            uint PortFlags, long? Timeout)
        {
            AlpcSecurityContext Sent = Request.SecurityContext;
            ReleaseContext(Request);

            // The record opens again here, so no connect that fails before this point holds its mapping.
            AlpcSessionPort Target = AlpcSessionPort.TryOpenLive(ConnectionPort.Name);
            if (Target == null)
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            try
            {
                if (RemoteConnections.Count >= MemoryBudget.AlpcRemoteConnections)
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                AlpcSecurityContext Client = Connection.Client;
                byte[] Identity = TokenTransfer.Write(Client.Token ?? Instance.WinHelper.OwnProcess.GetPrimaryToken());
                if (Identity == null)
                {
                    Utils.LogError($"[-] ALPC: the connect to \"{ConnectionPort.Name}\" fails, because the client's token does not fit the token form.");
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                }

                AlpcChannel Channel = AlpcChannel.Create(SessionIds.Next(SessionIdKind.AlpcChannel),
                    Target.RingBytes != 0 ? Target.RingBytes : MemoryBudget.AlpcChannelRingBytes);
                if (Channel == null)
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                AlpcRemotePeer Peer = new AlpcRemotePeer
                {
                    Channel = Channel,
                    IsClient = true,
                    PeerSlot = Target.OwnerSlot,
                    PeerHolder = Target.OwnerHolder,
                    ConnectRequest = Request,
                    Waiting = Target.IsForHost ? new Queue<byte[]>() : null,
                };

                uint Qos = (uint)Client.Qos.Level & QosLevelMask;
                if (Client.Qos.DynamicTracking)
                    Qos |= QosDynamic;
                if (Client.Qos.EffectiveOnly)
                    Qos |= QosEffectiveOnly;
                if (Connection.AllowImpersonation)
                    Qos |= QosAllowImpersonation;
                if ((PortFlags & AcceptRequestsFlag) != 0)
                    Qos |= QosAcceptsRequests;
                if (Sent != null)
                    Qos |= QosRequestContext | ContextQos(Sent) << QosRequestShift;

                Frame Connect = new Frame(FrameConnect, 0, 0, Request.MessageId, Request.CallbackId, 0, 0, Request.ProcessId, Request.ThreadId, Qos, Identity, Request.Data);
                Span<byte> Entry = stackalloc byte[AlpcSessionPort.EntryBytes];
                BinaryPrimitives.WriteUInt64LittleEndian(Entry, Channel.Id);
                BinaryPrimitives.WriteUInt64LittleEndian(Entry.Slice(8), GuestSession.OwnHolder);
                BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(16), (uint)GuestSession.OwnSlot);

                if (!TryWriteFrame(Peer.Outbound, Connect) || !Target.Lane(GuestSession.OwnSlot).TryWriteFrame(Entry))
                {
                    Channel.Release(ClientEnd: true);
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                }

                // The owner marks its record before it refuses the entries left in its lanes, so an entry written after
                // that is seen here.
                Interlocked.MemoryBarrier();
                if (Target.IsMarked)
                {
                    Channel.Release(ClientEnd: true);
                    return NTSTATUS.STATUS_MESSAGE_LOST;
                }

                Connection.Remote = Peer;
                Connection.ConnectWait = Wait;
                Track(Connection);
                SessionPump.Ring(Peer.PeerSlot);
                if (Wait == null)
                    return NTSTATUS.STATUS_SUCCESS;

                Instance.WinHelper.ParkForIoRequest(Wait, Instance.WinHelper.ParseRelativeDeadlineMs(Timeout));
                return NTSTATUS.STATUS_PENDING;
            }
            finally
            {
                Target.Dispose();
            }
        }

        private static NTSTATUS SendRemote(BinaryEmulator Instance, AlpcConnection Connection, AlpcMessage Message, bool WaitsForReply, long? Timeout)
        {
            AlpcRemotePeer Peer = Connection.Remote;
            if (Peer.Released)
            {
                ReleaseContext(Message);
                return NTSTATUS.STATUS_PORT_DISCONNECTED;
            }

            byte Flags = WaitsForReply ? FrameWaits : (byte)0;
            byte[] Identity = null;
            uint Qos = 0;
            WinToken Sender = null;
            TokenRevision SentRevision = null;
            if (Message.SecurityContext != null)
            {
                Identity = TokenTransfer.Write(Message.SecurityContext.Token);
                Flags |= FrameContextToken;
                Qos = ContextQos(Message.SecurityContext);
            }
            else if (Message.SenderToken is WinToken Token && Token.Revision is TokenRevision Revision
                && (Token.TokenId != Peer.SentTokenId || Revision != Peer.SentRevision))
            {
                Identity = TokenTransfer.Write(Token, Revision);
                Flags |= FrameSenderToken;
                Sender = Token;
                SentRevision = Revision;
            }

            ReleaseContext(Message);
            if ((Flags & (FrameContextToken | FrameSenderToken)) != 0 && Identity == null)
            {
                Utils.LogError("[-] ALPC: a message to a port in another process is not sent, because the sender's token does not fit the token form.");
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            }

            Frame Request = new Frame(FrameRequest, Flags, Message.AnswerFacts.TypeFlags, Message.MessageId, Message.CallbackId, 0, Message.AnswerFacts.MessageContext,
                Message.ProcessId, Message.ThreadId, Qos, Identity, Message.Data) { View = Message.View };
            if (!TrySend(Peer, Request, IsBounded: WaitsForReply))
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            if (Sender != null)
            {
                Peer.SentTokenId = Sender.TokenId;
                Peer.SentRevision = SentRevision;
            }

            SessionPump.Ring(Peer.PeerSlot);
            if (!WaitsForReply)
                return NTSTATUS.STATUS_SUCCESS;

            Message.View = default;
            Connection.AwaitingReply.Add(Message);
            if (Message.ReplyWait == null)
                return NTSTATUS.STATUS_SUCCESS;

            Instance.WinHelper.ParkForIoRequest(Message.ReplyWait, Instance.WinHelper.ParseRelativeDeadlineMs(Timeout));
            return NTSTATUS.STATUS_PENDING;
        }

        private static NTSTATUS SendRemoteDatagram(AlpcConnection Connection, ReadOnlySpan<byte> Data, in AlpcCarriedView View, ulong ProcessId, ulong ThreadId)
        {
            if (!Connection.ClientReachable)
                return NTSTATUS.STATUS_PORT_DISCONNECTED;

            if (!Connection.Remote.ClientAcceptsRequests)
                return NTSTATUS.STATUS_LPC_REQUESTS_NOT_ALLOWED;

            return SendFrameStatus(Connection, new Frame(FrameDatagram, 0, 0, 0, 0, 0, 0, ProcessId, ThreadId, 0, default, Data) { View = View });
        }

        private static bool SendFrame(AlpcConnection Connection, in Frame Outgoing)
        {
            AlpcRemotePeer Peer = Connection.Remote;
            if (Peer.Released || !TrySend(Peer, Outgoing, IsBounded: false))
                return false;

            SessionPump.Ring(Peer.PeerSlot);
            return true;
        }

        // The open requests bound the frames that are not.
        private static bool TrySend(AlpcRemotePeer Peer, in Frame Outgoing, bool IsBounded)
        {
            if (Peer.Waiting == null)
                return TryWriteFrame(Peer.Outbound, Outgoing);
            if (Peer.Waiting.Count == 0 && TryWriteFrame(Peer.Outbound, Outgoing))
                return true;

            if (!Outgoing.View.IsEmpty || !TryWriteBytes(Outgoing, Outgoing.Flags, out ReadOnlySpan<byte> Bytes)
                || Bytes.Length + SessionRing.FrameHeaderBytes > Peer.Outbound.Capacity
                || (IsBounded && Peer.WaitingBytes + Bytes.Length > MemoryBudget.AlpcWaitingBytes))
                return false;

            Peer.Waiting.Enqueue(Bytes.ToArray());
            Peer.WaitingBytes += Bytes.Length;
            WriteWaiting(Peer);
            return true;
        }

        private static void WriteWaiting(AlpcRemotePeer Peer)
        {
            bool Wrote = false;
            do
            {
                while (Peer.Waiting.TryPeek(out byte[] Frame) && Peer.Outbound.TryWriteFrame(Frame))
                {
                    Peer.Waiting.Dequeue();
                    Peer.WaitingBytes -= Frame.Length;
                    Wrote = true;
                }
            }
            while (Peer.Waiting.Count != 0 && Peer.Channel.MarkWriter(Peer.IsClient));

            if (Wrote)
                SessionPump.Ring(Peer.PeerSlot);
        }

        private static NTSTATUS SendFrameStatus(AlpcConnection Connection, in Frame Outgoing)
            => SendFrame(Connection, Outgoing) ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

        private static long RingBytes(int IdentityLength, int DataLength, int ViewLength)
        {
            long Parts = (ViewLength + MaxDataLength - 1L) / MaxDataLength;
            return (Parts + 1) * (SessionRing.FrameHeaderBytes + FrameHeaderBytes) + IdentityLength + DataLength + ViewLength;
        }

        // Views can fill the ring, so a send runs again until the other process has read enough. True ends the send with Status.
        private static bool WaitsForRoom(BinaryEmulator Instance, AlpcRemotePeer Peer, int DataLength, int ViewLength, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            if (Peer.Released)
                return false;

            SessionRing Ring = Peer.Outbound;
            long Needed = RingBytes(0, DataLength, ViewLength);

            // Only a client sends an identity, and it is seldom as large as the form can be.
            if (Peer.IsClient)
                Needed = Math.Max(Needed, Math.Min(Needed + TokenTransfer.MaxFormBytes, Ring.Capacity));
            if (Ring.IsBroken || Needed <= Ring.Free)
            {
                Peer.ForgetReadPause();
                return false;
            }

            Status = NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
            if (Needed <= Ring.Capacity && Peer.StillReads(Environment.TickCount64) && Instance.WinHelper.TryRetrySyscallAfterSlice(1))
            {
                Status = NTSTATUS.STATUS_PENDING;
                return true;
            }

            LogRefusedView(ViewLength, Ring);
            return true;
        }

        private static void LogRefusedView(int Length, in SessionRing Ring)
            => Utils.LogError($"[-] ALPC: a message with a view of 0x{Length:X} bytes for another process does not fit in its channel of 0x{Ring.Capacity:X} bytes, of which 0x{Ring.Free:X} are free.");

        private static bool TryWriteFrame(in SessionRing Ring, in Frame Outgoing)
        {
            if (Outgoing.View.IsEmpty)
                return TryWriteFrame(Ring, Outgoing, Outgoing.Flags);

            ReadOnlySpan<byte> View = Outgoing.View.Data;
            if (Ring.IsBroken || RingBytes(Outgoing.Identity.Length, Outgoing.Data.Length, View.Length) > Ring.Free)
            {
                LogRefusedView(View.Length, Ring);
                return false;
            }

            for (int Offset = 0; Offset < View.Length; Offset += MaxDataLength)
            {
                ReadOnlySpan<byte> Part = View.Slice(Offset, Math.Min(MaxDataLength, View.Length - Offset));
                if (!TryWriteFrame(Ring, new Frame(FrameView, 0, 0, (uint)View.Length, (uint)Offset, 0, 0, 0, 0, 0, default, Part), 0))
                    return false;
            }

            return TryWriteFrame(Ring, Outgoing, (byte)(Outgoing.Flags | FrameCarriesView | (Outgoing.View.Secure ? FrameSecureView : 0)));
        }

        private static bool TryWriteFrame(in SessionRing Ring, in Frame Outgoing, byte Flags)
            => TryWriteBytes(Outgoing, Flags, out ReadOnlySpan<byte> Bytes) && Ring.TryWriteFrame(Bytes);

        private static bool TryWriteBytes(in Frame Outgoing, byte Flags, out ReadOnlySpan<byte> Written)
        {
            Written = default;
            int Length = FrameHeaderBytes + Outgoing.Identity.Length + Outgoing.Data.Length;
            if (Outgoing.Identity.Length > ushort.MaxValue || Outgoing.Data.Length > MaxDataLength)
                return false;

            Span<byte> Bytes = OutboundFrame.AsSpan(0, Length);
            Bytes.Slice(0, FrameHeaderBytes).Clear();
            Bytes[0] = Outgoing.Kind;
            Bytes[1] = Flags;
            BinaryPrimitives.WriteUInt16LittleEndian(Bytes.Slice(2), Outgoing.TypeFlags);
            BinaryPrimitives.WriteUInt32LittleEndian(Bytes.Slice(4), Outgoing.RequestId);
            BinaryPrimitives.WriteUInt32LittleEndian(Bytes.Slice(8), Outgoing.CallbackId);
            BinaryPrimitives.WriteUInt32LittleEndian(Bytes.Slice(12), Outgoing.Status);
            BinaryPrimitives.WriteUInt64LittleEndian(Bytes.Slice(16), Outgoing.MessageContext);
            BinaryPrimitives.WriteUInt64LittleEndian(Bytes.Slice(24), Outgoing.ProcessId);
            BinaryPrimitives.WriteUInt64LittleEndian(Bytes.Slice(32), Outgoing.ThreadId);
            BinaryPrimitives.WriteUInt16LittleEndian(Bytes.Slice(40), (ushort)Outgoing.Identity.Length);
            BinaryPrimitives.WriteUInt16LittleEndian(Bytes.Slice(42), (ushort)Outgoing.Data.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(Bytes.Slice(44), Outgoing.Qos);
            Outgoing.Identity.CopyTo(Bytes.Slice(FrameHeaderBytes));
            Outgoing.Data.CopyTo(Bytes.Slice(FrameHeaderBytes + Outgoing.Identity.Length));
            Written = Bytes;
            return true;
        }

        internal static void DrainRemote(BinaryEmulator Instance)
        {
            if (PublishedPorts.Count != 0)
                AcceptConnectEntries(Instance);

            if (RemoteConnections.Count == 0)
                return;

            DrainSnapshot.AddRange(RemoteConnections);
            for (int Index = 0; Index < DrainSnapshot.Count; Index++)
            {
                AlpcConnection Connection = DrainSnapshot[Index];
                AlpcRemotePeer Peer = Connection.Remote;
                if (Peer == null || Peer.Released)
                    continue;

                if (Peer.Waiting is { Count: > 0 })
                    WriteWaiting(Peer);

                // Read before the frames, so nothing that the other end wrote is left behind.
                bool HasLeft = Peer.HasLeft;
                int Count = 0;
                while (Count < MaxFramesPerPass && !Peer.Released && Peer.Inbound.TryReadFrame(InboundFrame, out int Length))
                {
                    Count++;
                    if (Frame.TryParse(InboundFrame.AsSpan(0, Length), out Frame Incoming))
                        HandleFrame(Instance, Connection, Incoming);
                    else
                        Peer.Inbound.MarkBroken();
                }

                if (Peer.Released)
                    continue;

                if (Count != 0)
                    Peer.Channel.RingWriter(Peer.IsClient);
                if (Count == MaxFramesPerPass)
                    SessionPump.Rescan();
                else if (HasLeft || Peer.Inbound.IsBroken || Peer.Outbound.IsBroken)
                    EndPeer(Instance, Connection);
            }

            DrainSnapshot.Clear();
        }

        private static void AcceptConnectEntries(BinaryEmulator Instance)
        {
            AcceptSnapshot.AddRange(PublishedPorts);
            for (int Index = 0; Index < AcceptSnapshot.Count; Index++)
            {
                WinPort Port = AcceptSnapshot[Index];
                AlpcSessionPort Record = Port.SessionRecord;
                if (Record == null)
                    continue;

                for (int Slot = 0; Slot < GuestSession.Observed.SlotsEverTaken; Slot++)
                {
                    SessionRing Lane = Record.Lane(Slot);
                    while (TryTakeConnectEntry(Lane, Slot, out ulong ChannelId, out ulong Holder))
                        AcceptConnectEntry(Instance, Port, ChannelId, Holder, Slot);
                }
            }

            AcceptSnapshot.Clear();
        }

        private static bool TryTakeConnectEntry(SessionRing Lane, int Slot, out ulong ChannelId, out ulong Holder)
        {
            Span<byte> Entry = stackalloc byte[AlpcSessionPort.EntryBytes];
            while (Lane.TryReadFrame(Entry, out int Length))
            {
                if (Length != AlpcSessionPort.EntryBytes)
                {
                    Lane.MarkBroken();
                    break;
                }

                ChannelId = BinaryPrimitives.ReadUInt64LittleEndian(Entry);
                Holder = BinaryPrimitives.ReadUInt64LittleEndian(Entry.Slice(8));
                uint SenderSlot = BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(16));
                if (SenderSlot == (uint)Slot && GuestSession.IsHolderAliveCached(Holder))
                    return true;
            }

            ChannelId = 0;
            Holder = 0;
            return false;
        }

        private static bool TryOpenConnect(ulong ChannelId, ulong ClientHolder, int ClientSlot, out AlpcRemotePeer Peer, out Frame Connect)
        {
            Peer = null;
            Connect = default;
            AlpcChannel Channel = AlpcChannel.OpenServerEnd(ChannelId, ClientHolder);
            if (Channel == null)
                return false;

            Peer = new AlpcRemotePeer { Channel = Channel, PeerSlot = ClientSlot, PeerHolder = ClientHolder };
            if (Peer.Inbound.TryReadFrame(InboundFrame, out int Length) && Frame.TryParse(InboundFrame.AsSpan(0, Length), out Connect)
                && Connect.Kind == FrameConnect)
                return true;

            Channel.Release(ClientEnd: false);
            return false;
        }

        private static void RefuseConnect(AlpcRemotePeer Peer, in Frame Connect, NTSTATUS Status)
        {
            TryWriteFrame(Peer.Outbound, Frame.Signal(FrameConnectRefused, Connect.RequestId, Connect.CallbackId, Status));
            SessionPump.Ring(Peer.PeerSlot);
            Peer.Channel.Release(ClientEnd: false);
        }

        private static void RefuseRemoteConnect(AlpcConnection Connection, NTSTATUS Status)
            => SendFrame(Connection, Frame.Signal(FrameConnectRefused, Connection.Remote.ConnectRequestId, Connection.Remote.ConnectCallbackId, Status));

        private static void AcceptConnectEntry(BinaryEmulator Instance, WinPort Port, ulong ChannelId, ulong ClientHolder, int ClientSlot)
        {
            if (!TryOpenConnect(ChannelId, ClientHolder, ClientSlot, out AlpcRemotePeer Peer, out Frame Connect))
                return;

            if (Port.Disconnected)
            {
                RefuseConnect(Peer, Connect, NTSTATUS.STATUS_PORT_DISCONNECTED);
                return;
            }

            if (RemoteConnections.Count >= MemoryBudget.AlpcRemoteConnections || IsFull(Port.Queue))
            {
                RefuseConnect(Peer, Connect, NTSTATUS.STATUS_INSUFFICIENT_RESOURCES);
                return;
            }

            if (!TokenTransfer.TryRead(Connect.Identity, Connect.ProcessId, out WinToken Token))
            {
                RefuseConnect(Peer, Connect, NTSTATUS.STATUS_ACCESS_DENIED);
                return;
            }

            SecurityImpersonationLevel Level = (SecurityImpersonationLevel)(Connect.Qos & QosLevelMask);
            bool Dynamic = (Connect.Qos & QosDynamic) != 0;
            AlpcSecurityContext Client = new AlpcSecurityContext
            {
                Token = Token,
                Qos = new SecurityQos(Level, DynamicTracking: Dynamic, EffectiveOnly: (Connect.Qos & QosEffectiveOnly) != 0),
            };

            AlpcConnection Connection = NewConnection(Instance, Port, Client, (Connect.Qos & QosAllowImpersonation) != 0, Host: null);
            Peer.ConnectRequestId = Connect.RequestId;
            Peer.ConnectCallbackId = Connect.CallbackId;
            Peer.ClientAcceptsRequests = (Connect.Qos & QosAcceptsRequests) != 0;
            Peer.Token = Token;
            if (Port.HostServer is AlpcLaterServer)
                Peer.Waiting = new Queue<byte[]>();
            Connection.Remote = Peer;
            Track(Connection);

            if (Port.HostServer != null)
            {
                AcceptHostServerConnect(Instance, Port.HostServer, Connection, Connect.Data);
                return;
            }

            AlpcMessage Request = new AlpcMessage
            {
                Type = LpcConnectionRequest,
                TypeFlags = LpcContinuationRequired,
                Data = Connect.Data.ToArray(),
                ProcessId = Connect.ProcessId,
                ThreadId = Connect.ThreadId,
                MessageId = TakeId(ref NextMessageId),
                CallbackId = TakeId(ref NextCallbackId),
                Connection = Connection,
                SenderToken = Dynamic ? Token : null,
            };
            if ((Connect.Qos & QosRequestContext) != 0)
                AttachContext(Request, ContextOf(Token, Connect.Qos >> QosRequestShift));
            Enqueue(Instance, Port, Request);
        }

        private static uint ContextQos(AlpcSecurityContext Context)
            => ((uint)Context.Qos.Level & QosLevelMask) | (Context.Qos.EffectiveOnly ? QosEffectiveOnly : 0);

        private static AlpcSecurityContext ContextOf(WinToken Token, uint Qos) => new AlpcSecurityContext
        {
            Token = Token,
            Qos = new SecurityQos((SecurityImpersonationLevel)(Qos & QosLevelMask), DynamicTracking: false, EffectiveOnly: (Qos & QosEffectiveOnly) != 0),
        };

        private static void AcceptHostServerConnect(BinaryEmulator Instance, AlpcHostServer Server, AlpcConnection Connection, ReadOnlySpan<byte> Data)
        {
            if (!TryAcceptHostServer(Instance, Server, Connection, Data, out byte[] Reply))
            {
                RefuseRemoteConnect(Connection, NTSTATUS.STATUS_PORT_CONNECTION_REFUSED);
                ReleasePeer(Connection);
                return;
            }

            SendFrame(Connection, new Frame(FrameConnectReply, 0, 0, Connection.Remote.ConnectRequestId, Connection.Remote.ConnectCallbackId, 0, 0,
                Server.ProcessId, Server.ThreadId, 0, default, Reply));
        }

        internal static bool AnswerLater(AlpcLaterServer Server, AlpcConnection Connection, uint RequestId, ReadOnlySpan<byte> Reply)
            => Connection.State == AlpcConnectionState.Connected
                && SendFrame(Connection, new Frame(FrameReply, 0, 0, RequestId, 0, 0, 0, Server.ProcessId, Server.ThreadId, 0, default, Reply));

        private static void ServeLater(BinaryEmulator Instance, AlpcLaterServer Server, AlpcConnection Connection, in Frame Incoming, bool Waits)
        {
            AlpcHostRequest Request = Waits ? new AlpcHostRequest(Server, Connection, Incoming.RequestId) : null;
            NTSTATUS Status = NTSTATUS.STATUS_NOT_SUPPORTED;
            if (Incoming.View.IsEmpty)
            {
                try
                {
                    Server.Receive(Instance, Connection, Request, Incoming.Data);
                    return;
                }
                catch (Exception Error)
                {
                    LogServerFailure(Connection, Error);
                    Status = NTSTATUS.STATUS_UNSUCCESSFUL;
                }
            }

            if (Request is { IsAnswered: false })
                SendFrame(Connection, Frame.Signal(FrameFailed, Incoming.RequestId, Status: Status));
        }

        // The clients learn it as they learn that a guest closed its port.
        internal static void CloseHostPort(BinaryEmulator Instance, WinPort Port)
        {
            Withdraw(Port);
            foreach (AlpcConnection Connection in Port.ServerQueue.Connections.ToArray())
                CloseServer(Instance, Connection);
        }

        private static void ServeHostServerRequest(BinaryEmulator Instance, AlpcHostServer Server, AlpcConnection Connection, in Frame Incoming, bool Waits)
        {
            if (Server is AlpcLaterServer Later)
            {
                ServeLater(Instance, Later, Connection, Incoming, Waits);
                return;
            }

            NTSTATUS Status = ReceiveHostServer(Instance, Server, Connection, Incoming.Data, Incoming.View, Waits, out byte[] Reply, out AlpcCarriedView ReplyView);
            if (Waits)
            {
                if (Status == NTSTATUS.STATUS_SUCCESS)
                {
                    Status = SendFrameStatus(Connection, new Frame(FrameReply, 0, 0, Incoming.RequestId, 0, 0, 0, Server.ProcessId, Server.ThreadId, 0, default, Reply)
                    {
                        View = ReplyView,
                    });
                }

                if (Status != NTSTATUS.STATUS_SUCCESS)
                    SendFrame(Connection, Frame.Signal(FrameFailed, Incoming.RequestId, Status: Status));
                return;
            }

            if (Status == NTSTATUS.STATUS_SUCCESS && Reply != null)
                SendFrame(Connection, new Frame(FrameAnswer, 0, Incoming.TypeFlags, Incoming.RequestId, Incoming.CallbackId, 0, Incoming.MessageContext,
                    Server.ProcessId, Server.ThreadId, 0, default, Reply) { View = ReplyView });
        }

        private static void HandleFrame(BinaryEmulator Instance, AlpcConnection Connection, Frame Incoming)
        {
            AlpcRemotePeer Peer = Connection.Remote;
            if (Incoming.Kind == FrameView)
            {
                if (!Peer.TryStageView(Incoming.RequestId, Incoming.CallbackId, Incoming.Data))
                    Peer.Inbound.MarkBroken();
                return;
            }

            byte[]? View = null;
            if ((Incoming.Flags & FrameCarriesView) != 0 ? !Peer.TryTakeView(out View) : Peer.HasStagedView)
            {
                Peer.Inbound.MarkBroken();
                return;
            }

            if (View != null)
                Incoming = Incoming with { View = new AlpcCarriedView(View, (Incoming.Flags & FrameSecureView) != 0) };

            if (Peer.IsClient)
                HandleClientFrame(Instance, Connection, Peer, Incoming);
            else
                HandleServerFrame(Instance, Connection, Peer, Incoming);
        }

        private static void HandleClientFrame(BinaryEmulator Instance, AlpcConnection Connection, AlpcRemotePeer Peer, in Frame Incoming)
        {
            switch (Incoming.Kind)
            {
                case FrameConnectReply:
                {
                    if (Connection.Host != null && Connection.State == AlpcConnectionState.Connecting)
                    {
                        Connection.State = AlpcConnectionState.Connected;
                        Connection.ClientReachable = true;
                        RunConnected(Connection.Host, NTSTATUS.STATUS_SUCCESS);
                        return;
                    }

                    if (Connection.AsyncConnect != null && Connection.State == AlpcConnectionState.Connecting)
                    {
                        Connection.State = AlpcConnectionState.Connected;
                        Connection.ClientReachable = true;
                        QueueConnectAnswer(Instance, Connection, LpcConnectionReply, Incoming.Data, Incoming.ProcessId, Incoming.ThreadId);
                        return;
                    }

                    AlpcWait Wait = Connection.ConnectWait;
                    if (Connection.State != AlpcConnectionState.Connecting || Wait == null || !Wait.IsLive)
                    {
                        // The connect gave up first.
                        EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_DISCONNECTED);
                        ReleasePeer(Connection);
                        return;
                    }

                    Connection.State = AlpcConnectionState.Connected;
                    Connection.ClientReachable = true;
                    Connection.ConnectWait = null;
                    Wait.Complete(Instance, CompleteConnect(Instance, Wait, Peer.ConnectRequest, Incoming.Data, Incoming.ProcessId, Incoming.ThreadId));
                    return;
                }

                case FrameConnectRefused:
                    if (Connection.AsyncConnect != null && Connection.State == AlpcConnectionState.Connecting)
                    {
                        if ((NTSTATUS)Incoming.Status == NTSTATUS.STATUS_PORT_CONNECTION_REFUSED)
                            RefuseAsyncConnect(Instance, Connection);
                        else
                            CancelAsyncConnect(Instance, Connection);
                    }
                    EndConnection(Instance, Connection, (NTSTATUS)Incoming.Status);
                    ReleasePeer(Connection);
                    return;

                case FrameReply:
                case FrameFailed:
                {
                    AlpcMessage Request = TakeAwaiting(Connection, Incoming.RequestId);
                    if (Request?.HostReply != null)
                    {
                        bool Replied = Incoming.Kind == FrameReply;
                        RunHost(Request.HostReply, Replied ? NTSTATUS.STATUS_SUCCESS : (NTSTATUS)Incoming.Status, Replied ? Incoming.Data : default, Incoming.View.Data);
                        return;
                    }

                    AlpcWait Wait = Request?.ReplyWait;
                    if (Wait == null || !Wait.IsLive)
                        return;

                    NTSTATUS Status = Incoming.Kind == FrameFailed
                        ? (NTSTATUS)Incoming.Status
                        : WriteReply(Instance, Wait, LpcReply, 0, Request, Incoming.Data, Incoming.View, Incoming.ProcessId, Incoming.ThreadId);
                    Wait.Complete(Instance, Status);
                    return;
                }

                case FrameAnswer:
                {
                    WinPort ClientPort = Connection.ClientPort;
                    if (!Connection.ClientReachable || ClientPort == null || IsFull(ClientPort.Queue) || !HasRoomForView(Incoming.View.Length))
                        return;

                    FlushConnectReply(Instance, Connection);
                    QueueReply(Instance, ClientPort.Queue, ClientPort.WaitSemaphore, new AlpcRequestFacts(Incoming.TypeFlags, Incoming.CallbackId, Incoming.MessageContext),
                        Incoming.Data.ToArray(), Incoming.View, Incoming.ProcessId, Incoming.ThreadId, ++Connection.NextClientSequence);
                    return;
                }

                case FrameDatagram:
                {
                    WinPort ClientPort = Connection.ClientPort;
                    if (!Connection.ClientReachable || ClientPort == null || !ClientPort.AcceptsRequests || IsFull(ClientPort.Queue) || !HasRoomForView(Incoming.View.Length))
                        return;

                    FlushConnectReply(Instance, Connection);
                    Enqueue(Instance, ClientPort, new AlpcMessage
                    {
                        Type = LpcDatagram,
                        Data = Incoming.Data.ToArray(),
                        View = Incoming.View,
                        ProcessId = Incoming.ProcessId,
                        ThreadId = Incoming.ThreadId,
                        MessageId = TakeId(ref NextMessageId),
                        CallbackId = TakeId(ref NextCallbackId),
                        Sequence = ++Connection.NextClientSequence,
                        Connection = Connection,
                    });
                    return;
                }

                default:
                    Peer.Inbound.MarkBroken();
                    return;
            }
        }

        private static void HandleServerFrame(BinaryEmulator Instance, AlpcConnection Connection, AlpcRemotePeer Peer, in Frame Incoming)
        {
            switch (Incoming.Kind)
            {
                case FrameRequest:
                {
                    bool Waits = (Incoming.Flags & FrameWaits) != 0;
                    NTSTATUS Failure = Connection.State != AlpcConnectionState.Connected ? NTSTATUS.STATUS_PORT_DISCONNECTED
                        : IsFull(Connection.ConnectionPort.Queue) || !HasRoomForView(Incoming.View.Length) ? NTSTATUS.STATUS_INSUFFICIENT_RESOURCES
                        : NTSTATUS.STATUS_SUCCESS;
                    WinToken Sender = null;
                    AlpcSecurityContext Context = null;
                    if (Failure == NTSTATUS.STATUS_SUCCESS && !TryReadSender(Peer, Incoming, out Sender, out Context))
                        Failure = NTSTATUS.STATUS_ACCESS_DENIED;

                    if (Failure != NTSTATUS.STATUS_SUCCESS)
                    {
                        if (Waits)
                            SendFrame(Connection, Frame.Signal(FrameFailed, Incoming.RequestId, Status: Failure));
                        return;
                    }

                    if (Connection.ConnectionPort.HostServer is AlpcHostServer Server)
                    {
                        ServeHostServerRequest(Instance, Server, Connection, Incoming, Waits);
                        return;
                    }

                    AlpcMessage Message = new AlpcMessage
                    {
                        Type = LpcRequest,
                        TypeFlags = LpcContinuationRequired,
                        Data = Incoming.Data.ToArray(),
                        View = Incoming.View,
                        ProcessId = Incoming.ProcessId,
                        ThreadId = Incoming.ThreadId,
                        MessageId = TakeId(ref NextMessageId),
                        CallbackId = TakeId(ref NextCallbackId),
                        Sequence = ++Connection.NextSequence,
                        AnswerFacts = new AlpcRequestFacts(Incoming.TypeFlags, Incoming.CallbackId, Incoming.MessageContext),
                        Connection = Connection,
                        SenderToken = Sender,
                        SecurityContext = Context,
                        RemoteWaits = Waits,
                        RemoteRequestId = Incoming.RequestId,
                    };

                    if (Context != null)
                        Context.Messages++;
                    if (Waits)
                        Connection.AwaitingReply.Add(Message);
                    Enqueue(Instance, Connection.ConnectionPort, Message);
                    return;
                }

                default:
                    Peer.Inbound.MarkBroken();
                    return;
            }
        }

        private static bool TryReadSender(AlpcRemotePeer Peer, in Frame Incoming, out WinToken Sender, out AlpcSecurityContext Context)
        {
            Sender = null;
            Context = null;
            if ((Incoming.Flags & FrameContextToken) != 0)
            {
                if (!TokenTransfer.TryRead(Incoming.Identity, Incoming.ProcessId, out WinToken ContextToken))
                    return false;

                Context = ContextOf(ContextToken, Incoming.Qos);
                return true;
            }

            if ((Incoming.Flags & FrameSenderToken) != 0)
            {
                if (!TokenTransfer.TryRead(Incoming.Identity, Incoming.ProcessId, out WinToken Token))
                    return false;

                Peer.Token = Token;
            }

            Sender = Peer.Token;
            return true;
        }

        private static AlpcMessage TakeAwaiting(AlpcConnection Connection, uint RequestId)
        {
            List<AlpcMessage> Awaiting = Connection.AwaitingReply;
            for (int Index = 0; Index < Awaiting.Count; Index++)
            {
                if (Awaiting[Index].MessageId != RequestId)
                    continue;

                AlpcMessage Request = Awaiting[Index];
                Awaiting.RemoveAt(Index);
                return Request;
            }

            return null;
        }

        private static void EndClient(BinaryEmulator Instance, AlpcConnection Connection)
        {
            bool NotifyServer = Connection.State == AlpcConnectionState.Connected || Connection.ClientDisconnected;
            EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_DISCONNECTED);
            if (NotifyServer)
            {
                if (Connection.ConnectionPort.HostServer is AlpcHostServer Server)
                    EndHostServerClient(Instance, Server, Connection);
                else
                    Enqueue(Instance, Connection.ConnectionPort, ClosedMessage(Connection, ++Connection.NextSequence));
            }

            ReleasePeer(Connection);
        }

        // NT: a request the server received and never answered is lost with its end (STATUS_MESSAGE_LOST), and a client without one
        // learns of the end only when it sends next.
        private static void EndPeer(BinaryEmulator Instance, AlpcConnection Connection)
        {
            if (Connection.Remote.IsClient)
            {
                Connection.ClientReachable = false;
                if (Connection.AsyncConnect != null && Connection.State == AlpcConnectionState.Connecting)
                    CancelAsyncConnect(Instance, Connection);
                EndConnection(Instance, Connection, NTSTATUS.STATUS_PORT_DISCONNECTED, NTSTATUS.STATUS_MESSAGE_LOST);
                ReleasePeer(Connection);
            }
            else
            {
                EndClient(Instance, Connection);
            }
        }

        internal static void Track(AlpcConnection Connection)
        {
            AlpcRemotePeer Peer = Connection.Remote;
            Peer.Host = GuestSession.OpenWatchedHolder(Peer.PeerHolder);
            RemoteConnections.Add(Connection);
            lock (Watched)
                Watched.Add(Peer);

            // Recheck exits that raced with registration.
            GuestSession.WatchMembersAgain();
        }

        internal static void ReleasePeer(AlpcConnection Connection)
        {
            AlpcRemotePeer Peer = Connection.Remote;
            if (Peer == null || Peer.Released)
                return;

            Peer.Released = true;
            Peer.TryTakeView(out _);
            RemoteConnections.Remove(Connection);
            lock (Watched)
                Watched.Remove(Peer);
            Peer.Channel.Release(Peer.IsClient);
            SessionPump.Ring(Peer.PeerSlot);
            Peer.Host?.Dispose();
            Peer.Host = null;
        }

        // The session watcher marks PeerEnded. Only the pump releases ended peers here.
        internal static bool PollRemotePeers()
        {
            lock (Watched)
            {
                if (Watched.Count == 0)
                    return false;

                WatchedSnapshot.AddRange(Watched);
            }

            // A liveness probe can ask the host, so it runs outside the lock that guest syscalls take.
            bool Ended = false;
            bool Ending = false;
            foreach (AlpcRemotePeer Peer in WatchedSnapshot)
            {
                if (Peer.PeerEnded)
                    continue;

                if (GuestSession.IsHolderAliveCached(Peer.PeerHolder))
                {
                    Ending |= GuestSession.IsSlotEnding(Peer.PeerSlot);
                    continue;
                }

                Peer.PeerEnded = true;
                Ended = true;
            }

            WatchedSnapshot.Clear();
            if (Ended)
                SessionPump.Ring(GuestSession.OwnSlot);

            return Ending;
        }

        internal static void ReleaseRemote(BinaryEmulator Instance)
        {
            AbandonAllDeferredAnswers(Instance);

            foreach (WinPort Port in PublishedPorts.ToArray())
                Withdraw(Port);

            foreach (AlpcConnection Connection in RemoteConnections.ToArray())
                ReleasePeer(Connection);

            QueuedViewBytes = 0;
        }
    }
}
