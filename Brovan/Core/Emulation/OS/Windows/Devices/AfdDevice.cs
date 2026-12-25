using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Numerics;
using System.Security;
using System.Threading;
using Brovan.Core.Emulation;
using Brovan.Core.Emulation.OS.SharedHelpers;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Core.Helpers.BinaryHelpers;

namespace Brovan.Core.Emulation.OS.Windows
{
    internal sealed class AfdDevice : IDisposable, IWinDeviceFile
    {
        private const int FsctlAfdBase = 0x12;

        private const int AFD_BIND = 0;
        private const int AFD_CONNECT = 1;
        private const int AFD_START_LISTEN = 2;
        private const int AFD_WAIT_FOR_LISTEN = 3;
        private const int AFD_ACCEPT = 4;
        private const int AFD_RECEIVE = 5;
        private const int AFD_RECEIVE_DATAGRAM = 6;
        private const int AFD_SEND = 7;
        private const int AFD_SEND_DATAGRAM = 8;
        private const int AFD_POLL = 9;
        private const int AFD_PARTIAL_DISCONNECT = 10;
        private const int AFD_GET_ADDRESS = 11;
        private const int AFD_QUERY_HANDLES = 13;
        private const int AFD_SET_INFO = 14;
        private const int AFD_GET_REMOTE_ADDRESS = 15;
        private const int AFD_GET_CONTEXT = 16;
        private const int AFD_SET_CONTEXT = 17;
        private const int AFD_GET_INFORMATION = 30;
        private const int AFD_SUPER_ACCEPT = 32;
        private const int AFD_EVENT_SELECT = 33;
        private const int AFD_ENUM_NETWORK_EVENTS = 34;
        private const int AFD_ROUTING_INTERFACE_QUERY = 42;
        private const int AFD_ADDRESS_LIST_QUERY = 44;
        private const int AFD_ADDRESS_LIST_CHANGE = 45;
        private const int AFD_TRANSPORT_IOCTL = 47;
        private const int AFD_SUPER_CONNECT = 49;

        private const uint MethodNeither = 3;
        private const uint IoctlAfdConnect = ((uint)FsctlAfdBase << 12) | ((uint)AFD_CONNECT << 2) | MethodNeither;

        private const int TransportLevelOffset = 4;
        private const int TransportIoctlCodeOffset = 8;
        private const int TransportBufferOffset = 0x10;
        private const uint TransportSetOption = 1;
        private const uint TransportGetOption = 2;
        private const uint IocInOut = 0xC0000000;
        private const uint IocWs2 = 0x08000000;
        private const uint SioAddressListSort = IocInOut | IocWs2 | 25;
        private const uint IpProtoIpv6 = 41;
        private const uint Ipv6V6Only = 27;

        private const uint SuperConnectMinInput = 0xC;
        private const int SuperConnectAddressOffset = 10;

        private const uint AFD_POLL_RECEIVE = 1u << 0;
        private const uint AFD_POLL_SEND = 1u << 2;
        private const uint AFD_POLL_DISCONNECT = 1u << 3;
        private const uint AFD_POLL_ABORT = 1u << 4;
        private const uint AFD_POLL_LOCAL_CLOSE = 1u << 5;
        private const uint AFD_POLL_CONNECT = 1u << 6;
        private const uint AFD_POLL_ACCEPT = 1u << 7;
        private const uint AFD_POLL_CONNECT_FAIL = 1u << 8;

        // AFD_POLL_INFO
        private const int PollHeaderSize = 16;
        private const int PollCountOffset = 8;
        private const int PollExclusiveOffset = 12;
        private const uint MaxPollHandles = 0x6666661;

        private const uint StreamReadEvents = AFD_POLL_RECEIVE | AFD_POLL_DISCONNECT | AFD_POLL_ABORT;

        private const uint PollReadEvents = StreamReadEvents | AFD_POLL_ACCEPT;
        private const uint PollWriteEvents = AFD_POLL_SEND | AFD_POLL_CONNECT;

        private const uint AFD_INFO_BLOCKING_MODE = 2;
        private const uint AFD_INFO_MAX_SEND_SIZE = 3;
        private const uint AFD_INFO_SENDS_PENDING = 4;
        private const uint AFD_INFO_MAX_PATH_SEND_SIZE = 5;
        private const uint AFD_INFO_RECEIVE_WINDOW_SIZE = 6;
        private const uint AFD_INFO_SEND_WINDOW_SIZE = 7;
        private const uint AFD_INFO_CONNECT_TIME = 8;
        private const uint AFD_INFO_GROUP_ID_AND_TYPE = 10;
        private const uint AFD_INFO_REPORT_PORT_UNREACHABLE = 11;
        private const uint AFD_INFO_DELIVERY_STATUS = 14;
        private const uint AfdInfoSize = 0x10;
        private const uint MaxDatagramBytesV4 = 65507;
        private const uint MaxDatagramBytesV6 = 65527;

        private const uint MaxContextBytes = 0x10000;
        private const uint AFD_OVERLAPPED = 0x2;
        private const uint TDI_RECEIVE_PEEK = 0x80;

        private const uint AFD_DISCONNECT_SEND = 0x1;
        private const uint AFD_DISCONNECT_RECV = 0x2;
        private const uint AFD_DISCONNECT_ABORT = 0x4;
        private const uint AfdDisconnectInfoSize = 0x10;

        private const uint WaitForListenMinOutput = 12;

        private const int SendCopyBytes = 64 * 1024;
        private const int MaxDatagramBytes = 65535;
        private const int MaxDroppedDatagrams = 64;

        private BrovanSocket? _socket;
        private NetworkAccessPolicy _policy;
        private bool IsListening;
        private bool _nonBlocking;
        private bool _connectPending;
        private NTSTATUS _connectFailure;
        private bool _v6Only = true;
        private bool _reportsUnreachable = true;

        private bool _superAcceptTarget;
        private byte[]? _context;
        private long _connectedAt;
        private IPEndPoint? _connectingTo;
        private long _boundAt;
        private bool _chosePort;

        private readonly Dictionary<int, (BrovanSocket Socket, long At)> _PendingAccepted = new();
        private int _listenSequence;

        private readonly EndpointEvents _events = new();

        // Readiness the host keeps showing until the guest acts on it.
        private uint _reported;

        private NTSTATUS _abortStatus;
        private IPEndPoint? _abortedName;
        private bool _receiveShut;

        // A datagram socket of the host has no shutdown that lasts, so the endpoint keeps it.
        private bool _sendShut;

        private readonly EndpointWaits _waits = new();
        private ReadArm? _readArm;
        private bool _selectReads;

        private int WinAf = 2;
        private int WinType = 1;
        private int WinProtocol = 6;

        public AfdDevice(byte[]? EaBuffer = null)
        {
            if (EaBuffer != null && EaBuffer.Length > 0)
                TryParseCreationData(EaBuffer);
        }

        public void Closed(BinaryEmulator Instance, WinFile File)
        {
            Instance.WinHelper.AfdRequests.EndpointClosed(Instance, this);
            Dispose();
        }

        public void Dispose()
        {
            _readArm?.Release();
            _readArm = null;
            try { _socket?.Dispose(); } catch { }
            _socket = null;

            foreach ((BrovanSocket Accepted, long _) in _PendingAccepted.Values)
                Accepted.Dispose();

            _PendingAccepted.Clear();
        }

        private void ReleaseSocket(BinaryEmulator Instance)
        {
            CloseHostSocket(Instance);
            _connectedAt = 0;
            _reported = 0;
            _abortStatus = NTSTATUS.STATUS_SUCCESS;
            _abortedName = null;
            _receiveShut = false;
            _sendShut = false;
        }

        // Dispose blocks while the watcher's Select holds the socket.
        private void CloseHostSocket(BinaryEmulator Instance)
        {
            BrovanSocket? Released = _socket;
            _socket = null;
            _readArm?.Release();
            _readArm = null;
            _selectReads = false;
            if (Released != null)
                Instance.WinHelper.AfdRequests.ReleaseSocket(this, Released);
        }

        private static IEnumerable<AfdDevice> EndpointsOf(BinaryEmulator Instance)
        {
            foreach (WinFile File in Instance.WinHelper.WinFiles)
            {
                if (File.Handler?.Target is AfdDevice Endpoint)
                    yield return Endpoint;
            }
        }

        /// <returns>The number to go on from, or 0 at the end.</returns>
        internal static int ListEndpoints(BinaryEmulator Instance, ProtocolType Protocol, int First, int Room, List<SessionEndpoint> Into)
        {
            int Seen = 0;
            foreach (AfdDevice Endpoint in EndpointsOf(Instance))
            {
                if (Endpoint._socket is not { } Socket || (Socket.SocketType == SocketType.Stream) != (Protocol == ProtocolType.Tcp))
                    continue;

                if (Seen++ >= First)
                {
                    if (Room == 0)
                        return Seen - 1;

                    if (Endpoint.TryDescribe(Socket, Endpoint._connectedAt != 0 ? Endpoint._connectedAt : Endpoint._boundAt, Endpoint.IsListening, out SessionEndpoint Own))
                    {
                        Into.Add(Own);
                        Room--;
                    }
                }

                foreach ((BrovanSocket Socket, long At) Unclaimed in Endpoint._PendingAccepted.Values)
                {
                    if (Seen++ < First)
                        continue;

                    if (Room == 0)
                        return Seen - 1;

                    if (Endpoint.TryDescribe(Unclaimed.Socket, Unclaimed.At, Listening: false, out SessionEndpoint Waiting))
                    {
                        Into.Add(Waiting);
                        Room--;
                    }
                }
            }

            return 0;
        }

        private bool TryDescribe(BrovanSocket Socket, long At, bool Listening, out SessionEndpoint Described)
        {
            const uint StateClosed = 1;
            const uint StateListen = 2;
            const uint StateSynSent = 3;

            Described = default;
            try
            {
                if (!Socket.IsBound || Socket.LocalEndPoint is not IPEndPoint Local)
                    return false;

                IPEndPoint? Remote = null;
                bool Stream = Socket.SocketType == SocketType.Stream;
                if (Stream)
                {
                    Described.State = Listening ? StateListen : Socket.TcpState;
                    if (Described.State == 0 && _connectPending)
                        Described.State = StateSynSent;

                    if (Described.State is 0 or StateClosed)
                        return false;
                }

                if (!Listening && Socket.Connected)
                    Remote = Socket.RemoteEndPoint as IPEndPoint;
                else if (!Listening && Stream)
                    Remote = _connectingTo;

                Described.CreatedAt = At;
                Described.ChosenPort = _chosePort;
                Described.DualStack = !_v6Only && Local.Address.Equals(IPAddress.IPv6Any);
                Span<byte> Names = Described.Names;
                WriteName(Local, Stream, Names);
                if (Remote != null)
                    WriteName(Remote, Stream, Names.Slice(SessionEndpoint.NameBytes));
                else if (Stream)
                    Names.Slice(0, sizeof(ushort)).CopyTo(Names.Slice(SessionEndpoint.NameBytes));

                return true;
            }
            catch (Exception Ex) when (Ex is SocketException or ObjectDisposedException or SecurityException)
            {
                return false;
            }
        }

        // NT: TCP names an IPv4 connection of an IPv6 socket by its IPv4 addresses, and UDP by the mapped ones.
        private static void WriteName(IPEndPoint Name, bool Unmap, Span<byte> Into)
        {
            if (Unmap && Name.Address.IsIPv4MappedToIPv6)
                Name = new IPEndPoint(Name.Address.MapToIPv4(), Name.Port);

            BuildHostSockaddr(Name).CopyTo(Into);
        }

        private static int DecodeRequest(uint Ioctl) => (int)((Ioctl >> 2) & 0x03FF);

        // NT: AfdIoctlTable, the transfer method of each request.
        private static ReadOnlySpan<byte> AfdRequestMethods => new byte[]
        {
            3, 3, 3, 0, 0, 3, 3, 3, 3, 0, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 0, 0,
            0, 0, 3, 0, 3, 3, 0, 3, 0, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 2, 3, 3, 3, 3, 3, 3, 3, 3, 3, 3, 0, 3, 3, 3, 3, 3, 3
        };

        private static bool IsAfdRequest(uint Ioctl)
        {
            int Request = DecodeRequest(Ioctl);
            return Request < AfdRequestMethods.Length && Ioctl == (((uint)FsctlAfdBase << 12) | ((uint)Request << 2) | AfdRequestMethods[Request]);
        }

        private static ushort Swap16(ushort Value) => (ushort)(((Value & 0x00FF) << 8) | ((Value & 0xFF00) >> 8));

        private static AddressFamily TranslateWinAf(int WinAf)
        {
            return WinAf switch
            {
                2 => AddressFamily.InterNetwork,
                23 => AddressFamily.InterNetworkV6,
                _ => AddressFamily.Unspecified
            };
        }

        // A raw socket has no endpoint the policy can hold it to.
        private static SocketType TranslateWinType(int WinType)
        {
            return WinType switch
            {
                1 => SocketType.Stream,
                2 => SocketType.Dgram,
                _ => SocketType.Unknown
            };
        }

        private static ProtocolType TranslateWinProtocol(int WinProtocol)
        {
            return WinProtocol switch
            {
                6 => ProtocolType.Tcp,
                17 => ProtocolType.Udp,
                _ => ProtocolType.Unspecified
            };
        }

        private static bool IsSupportedSocketShape(SocketType Type, ProtocolType Protocol)
        {
            return Type switch
            {
                SocketType.Stream => Protocol is ProtocolType.Tcp or ProtocolType.Unspecified,
                SocketType.Dgram => Protocol is ProtocolType.Udp or ProtocolType.Unspecified,
                _ => false
            };
        }

        private void EnsureSocket()
        {
            if (_socket != null || IsAborted())
                return;

            AddressFamily Family = TranslateWinAf(WinAf);
            SocketType Type = TranslateWinType(WinType);
            ProtocolType Protocol = TranslateWinProtocol(WinProtocol);

            if (Family == AddressFamily.Unspecified)
                Family = AddressFamily.InterNetwork;

            if (Type == SocketType.Unknown && WinType == 0)
                Type = SocketType.Stream;

            if (!IsSupportedSocketShape(Type, Protocol))
                throw new NotSupportedException("The requested socket type is not available to the guest.");

            // A handler runs under the kernel lock, so no host socket call may wait.
            _socket = new BrovanSocket(Family, Type, Protocol, _policy) { Blocking = false };

            // Linux hosts default to dual-mode sockets, NT to V6-only.
            if (Family == AddressFamily.InterNetworkV6)
                _socket.DualMode = !_v6Only;

            if (Protocol == ProtocolType.Tcp)
            {
                try { _socket.NoDelay = true; } catch { }
            }

            if (Type == SocketType.Dgram && !_reportsUnreachable)
                _socket.ReportUnreachable(false);
        }

        private void TryParseCreationData(byte[] Ea)
        {
            try
            {
                if (Ea.Length < 0x2C)
                    return;

                WinAf = BitConverter.ToInt32(Ea, 0x20);
                WinType = BitConverter.ToInt32(Ea, 0x24);
                WinProtocol = BitConverter.ToInt32(Ea, 0x28);
            }
            catch
            {
            }
        }

        // InputBuffer can be pooled, so only Length bounds the guest data.
        private static IPEndPoint? ParseSockaddr(byte[] Data, uint Length, int Offset)
        {
            uint Available = Math.Min(Length, (uint)Data.Length);
            if (Offset < 0 || Available < (uint)Offset + 4)
                return null;

            short Family = BitConverter.ToInt16(Data, Offset + 0);

            if (Family == 2)
            {
                if (Available < (uint)Offset + 16)
                    return null;

                ushort PortNetwork = BitConverter.ToUInt16(Data, Offset + 2);
                ushort Port = Swap16(PortNetwork);

                return new IPEndPoint(new IPAddress(Data.AsSpan(Offset + 4, 4)), Port);
            }

            if (Family == 23)
            {
                if (Available < (uint)Offset + 28)
                    return null;

                ushort PortNetwork = BitConverter.ToUInt16(Data, Offset + 2);
                ushort Port = Swap16(PortNetwork);

                return new IPEndPoint(new IPAddress(Data.AsSpan(Offset + 8, 16), ReadU32(Data, Offset + 24)), Port);
            }

            return null;
        }

        /// <returns>False with the status of the request, which can be parked.</returns>
        private static bool TryScopeToHost(BinaryEmulator Instance, IPEndPoint Name, bool Local, out NTSTATUS Status)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            IPAddress Address = Name.Address;
            if (Address.AddressFamily != AddressFamily.InterNetworkV6 || Address.ScopeId == 0)
                return true;

            if (!Address.IsIPv6LinkLocal)
            {
                Name.Address = GuestNetworkInterfaces.WithoutScope(Address);
                if (!IPAddress.IsLoopback(Name.Address) && !Name.Address.Equals(IPAddress.IPv6Any))
                    return true;

                Status = NTSTATUS.STATUS_INVALID_ADDRESS_COMPONENT;
                return false;
            }

            if (!Instance.WinHelper.TryGetNetwork(out GuestNetworkSnapshot Network, out Status))
                return false;

            if (Network.TryGetHostScope(Address, Address.ScopeId, out long HostScope))
            {
                Address.ScopeId = HostScope;
                return true;
            }

            Status = Local ? NTSTATUS.STATUS_INVALID_ADDRESS_COMPONENT : NTSTATUS.STATUS_NETWORK_UNREACHABLE;
            return false;
        }

        // The host numbers its interfaces, and the guest knows them all as its one adapter.
        private static byte[] BuildHostSockaddr(IPEndPoint Name)
        {
            if (Name.AddressFamily == AddressFamily.InterNetworkV6 && Name.Address.ScopeId != 0)
                Name = new IPEndPoint(new IPAddress(Name.Address.GetAddressBytes(), GuestNetworkInterfaces.AdapterIndex), Name.Port);

            return BuildSockaddr(Name);
        }

        private static byte[] BuildSockaddr(IPEndPoint EndPoint)
        {
            if (EndPoint.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] BufferData = new byte[16];
                BinaryPrimitives.WriteInt16LittleEndian(BufferData.AsSpan(0, 2), 2);

                ushort Port = (ushort)EndPoint.Port;
                BufferData[2] = (byte)((Port >> 8) & 0xFF);
                BufferData[3] = (byte)(Port & 0xFF);

                EndPoint.Address.TryWriteBytes(BufferData.AsSpan(4, 4), out _);
                return BufferData;
            }

            if (EndPoint.AddressFamily == AddressFamily.InterNetworkV6)
            {
                byte[] BufferData = new byte[28];
                BinaryPrimitives.WriteInt16LittleEndian(BufferData.AsSpan(0, 2), 23);

                ushort Port = (ushort)EndPoint.Port;
                BufferData[2] = (byte)((Port >> 8) & 0xFF);
                BufferData[3] = (byte)(Port & 0xFF);

                EndPoint.Address.TryWriteBytes(BufferData.AsSpan(8, 16), out _);

                if (EndPoint.Address.ScopeId != 0)
                    BinaryPrimitives.WriteUInt32LittleEndian(BufferData.AsSpan(24, 4), (uint)EndPoint.Address.ScopeId);

                return BufferData;
            }

            return Array.Empty<byte>();
        }

        private static ulong ReadPtr(BinaryEmulator Emulator, byte[] Data, int Offset)
        {
            if (Emulator._binary.Architecture == BinaryArchitecture.x64)
                return BitConverter.ToUInt64(Data, Offset);

            return BitConverter.ToUInt32(Data, Offset);
        }

        private static uint ReadU32(byte[] Data, int Offset)
        {
            if (Data.Length < Offset + 4)
                return 0;

            return BitConverter.ToUInt32(Data, Offset);
        }

        private static uint GuestInputLength(in DeviceData Data) =>
            Data.InputBuffer == null ? 0u : Math.Min(Data.InputLength, (uint)Data.InputBuffer.Length);

        private static uint GuestOutputLength(in DeviceData Data) =>
            Data.OutputBuffer == null ? 0u : Math.Min(Data.OutputLength, (uint)Data.OutputBuffer.Length);

        private const int SockaddrIn6Bytes = 28;

        private static int SockaddrBytes(AddressFamily Family) => Family == AddressFamily.InterNetworkV6 ? SockaddrIn6Bytes : 16;

        // NT: a buffer too short for the remote sockaddr leaves the connection queued.
        private bool TryTakeQueued(BinaryEmulator Instance, uint Available, int HeaderBytes, out BrovanSocket? Accepted, out IPEndPoint? Remote, out NTSTATUS Status)
        {
            Accepted = null;
            Remote = null;
            Status = NTSTATUS.STATUS_SUCCESS;
            BrovanSocket? Socket = _socket;
            if (Socket == null)
            {
                Status = NTSTATUS.STATUS_INVALID_PARAMETER;
                return true;
            }

            try
            {
                if (!Socket.Poll(0, SelectMode.SelectRead))
                    return false;
            }
            catch (Exception Ex)
            {
                Utils.LogError($"AFD accept failed on the host: {Ex.Message}");
                Status = NTSTATUS.STATUS_UNSUCCESSFUL;
                return true;
            }

            if (Available < HeaderBytes + SockaddrBytes(Socket.AddressFamily))
            {
                Status = NTSTATUS.STATUS_BUFFER_TOO_SMALL;
                return true;
            }

            _reported &= ~AFD_POLL_ACCEPT;
            EndPoint? From;
            try
            {
                Accepted = Socket.Accept();
                From = Accepted.RemoteEndPoint;
            }
            catch (Exception Ex)
            {
                if (Ex is not SocketException)
                    Utils.LogError($"AFD accept failed on the host: {Ex.Message}");
                Accepted?.Dispose();
                Accepted = null;
                return false;
            }

            if (From is not IPEndPoint FromIp || !IsEndpointAllowed(Instance, FromIp))
            {
                Accepted.Dispose();
                Accepted = null;
                Status = NTSTATUS.STATUS_NETWORK_UNREACHABLE;
                return true;
            }

            Remote = FromIp;
            return true;
        }

        private static bool IsEndpointAllowed(BinaryEmulator Instance, EndPoint EndPointValue)
        {
            return Instance.Settings.GetNetworkPolicy().IsEndpointAllowed(EndPointValue);
        }

        private static bool IsSocketRemoteAllowed(BinaryEmulator Instance, BrovanSocket Socket, bool RequireKnownRemote)
        {
            NetworkAccessPolicy Policy = Instance.Settings.GetNetworkPolicy();
            if (!Policy.HasAnyAccess())
                return false;

            EndPoint? RemoteEndPoint = null;
            try
            {
                RemoteEndPoint = Socket.RemoteEndPoint;
            }
            catch (SocketException)
            {
            }
            catch (ObjectDisposedException)
            {
                return false;
            }

            if (RemoteEndPoint != null)
                return Policy.IsEndpointAllowed(RemoteEndPoint);

            return !RequireKnownRemote || Policy.Mode == NetworkAccessMode.Full;
        }

        private NTSTATUS IoctlBind(ref DeviceData Data, BinaryEmulator Instance)
        {
            EnsureSocket();
            if (_socket == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            uint InputLength = GuestInputLength(in Data);
            if (Data.InputBuffer == null || InputLength < 4 + 16)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            IPEndPoint? IpEndPoint = ParseSockaddr(Data.InputBuffer, InputLength, 4);
            if (IpEndPoint == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!TryScopeToHost(Instance, IpEndPoint, Local: true, out NTSTATUS Status))
                return Status;

            if (!Instance.Settings.GetNetworkPolicy().IsLocalBindAllowed(IpEndPoint))
                return NTSTATUS.STATUS_NETWORK_UNREACHABLE;

            try
            {
                _socket.Bind(IpEndPoint);
                _boundAt = Instance.GetEmulatedSystemTimeFileTimeUtc();
                _chosePort = IpEndPoint.Port != 0;
                Instance.WinHelper.AfdRequests.Reselect(Instance, this);
                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (SocketException Ex)
            {
                return MapSocketError(Ex.SocketErrorCode);
            }
            catch (Exception Ex)
            {
                Utils.LogError($"AFD bind failed on the host: {Ex.Message}");
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }
        }

        // AFD ignores ConnectEndpoint on the endpoint itself.
        private NTSTATUS IoctlConnect(ref DeviceData Data, BinaryEmulator Instance)
        {
            NTSTATUS Status = CheckConnectLengths(in Data, Instance);
            return Status == NTSTATUS.STATUS_SUCCESS ? StartConnect(this, ref Data, Instance) : Status;
        }

        private NTSTATUS IoctlListen(ref DeviceData Data, BinaryEmulator Instance)
        {
            EnsureSocket();
            if (_socket == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            if (!Instance.Settings.GetNetworkPolicy().HasAnyAccess())
                return NTSTATUS.STATUS_NETWORK_UNREACHABLE;

            if (Instance.Settings.GetNetworkPolicy().Mode != NetworkAccessMode.Full)
            {
                if (_socket.LocalEndPoint is not IPEndPoint LocalEndPoint || !IsEndpointAllowed(Instance, LocalEndPoint))
                    return NTSTATUS.STATUS_NETWORK_UNREACHABLE;
            }

            if (Data.InputBuffer == null || GuestInputLength(in Data) < 8)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            int Backlog = (int)ReadU32(Data.InputBuffer, 4);
            if (Backlog <= 0)
                Backlog = 16;

            try
            {
                _socket.Listen(Backlog);
            }
            catch (Exception Ex)
            {
                if (Ex is not SocketException)
                    Utils.LogError($"AFD listen failed on the host: {Ex.Message}");
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            IsListening = true;
            Instance.WinHelper.AfdRequests.Recheck(Instance, this);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: AfdWaitForListen.
        private NTSTATUS IoctlWaitForListen(ref DeviceData Data, BinaryEmulator Instance)
        {
            if (Data.OutputLength < WaitForListenMinOutput || !IsListening)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            PendingRequests Requests = Instance.WinHelper.AfdRequests;
            if (!Requests.HasAccept(this) && Data.OutputBuffer != null)
            {
                Span<byte> Response = stackalloc byte[ListenResponseMaxBytes];
                if (TryListenResponse(Instance, Data.OutputLength, Response, out NTSTATUS Status, out int Length))
                {
                    Requests.Reselect(Instance, this);
                    if (Status == NTSTATUS.STATUS_SUCCESS)
                    {
                        Response.Slice(0, Length).CopyTo(Data.OutputBuffer);
                        Data.Information = (ulong)Length;
                    }

                    return Status;
                }
            }

            Data.Information = 0;
            return Requests.Pend(Instance, new PendingAccept(Instance, in Data, this));
        }

        private const int ListenResponseMaxBytes = 4 + SockaddrIn6Bytes;

        // NT: AfdServiceWaitForListen.
        private bool TryListenResponse(BinaryEmulator Instance, uint OutputLength, Span<byte> Response, out NTSTATUS Status, out int Length)
        {
            Length = 0;
            if (!TryTakeQueued(Instance, OutputLength, 4, out BrovanSocket? Accepted, out IPEndPoint? Remote, out Status))
                return false;

            if (Accepted == null || Remote == null)
                return true;

            // NT: the sequence skips 0.
            int Sequence = ++_listenSequence;
            if (Sequence == 0)
                Sequence = ++_listenSequence;

            _PendingAccepted[Sequence] = (Accepted, Instance.GetEmulatedSystemTimeFileTimeUtc());
            byte[] SockAddr = BuildHostSockaddr(Remote);
            BinaryPrimitives.WriteInt32LittleEndian(Response, Sequence);
            SockAddr.CopyTo(Response.Slice(4));
            Length = 4 + SockAddr.Length;
            return true;
        }

        private bool TryTakeListen(BinaryEmulator Instance, PendingAccept Listen, out NTSTATUS Status, out ulong Information)
        {
            Information = 0;
            Span<byte> Response = stackalloc byte[ListenResponseMaxBytes];
            if (!TryListenResponse(Instance, Listen.OutputLength, Response, out Status, out int Length))
                return false;

            if (Status != NTSTATUS.STATUS_SUCCESS)
                return true;

            if (!Instance.WriteMemory(Listen.Output, Response.Slice(0, Length)))
            {
                if (_PendingAccepted.Remove(BinaryPrimitives.ReadInt32LittleEndian(Response), out (BrovanSocket Socket, long At) Orphan))
                    Orphan.Socket.Dispose();

                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return true;
            }

            Information = (ulong)Length;
            return true;
        }

        private NTSTATUS IoctlAccept(ref DeviceData Data, BinaryEmulator Instance)
        {
            EnsureSocket();
            if (_socket == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            if (Data.InputBuffer == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            int MinSize = Instance._binary.Architecture == BinaryArchitecture.x64 ? 16 : 12;
            if (GuestInputLength(in Data) < MinSize)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            int Sequence = BitConverter.ToInt32(Data.InputBuffer, 4);
            ulong AcceptHandle = ReadPtr(Instance, Data.InputBuffer, 8);

            if (!_PendingAccepted.TryGetValue(Sequence, out (BrovanSocket Socket, long At) Accepted))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            WinFile? AcceptFile = Instance.WinHelper.GetFileByHandle(AcceptHandle, AccessMask.GiveTemp);
            if (AcceptFile == null || AcceptFile.Handler == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (AcceptFile.Handler.Target is not AfdDevice TargetEndpoint)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            _PendingAccepted.Remove(Sequence);
            Consume(AFD_POLL_ACCEPT);
            Instance.WinHelper.AfdRequests.Reselect(Instance, this);
            TargetEndpoint.Adopt(Instance, Accepted.Socket, Accepted.At);
            Instance.WinHelper.AfdRequests.Recheck(Instance, TargetEndpoint);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private void Adopt(BinaryEmulator Instance, BrovanSocket Accepted, long At)
        {
            Accepted.Blocking = false;
            ReleaseSocket(Instance);
            _socket = Accepted;
            IsListening = false;
            _connectedAt = At;
        }

        // AFD_SUPER_ACCEPT_INFO: SanActive, FixAddressAlignment, accept handle, then receive, local and remote lengths.
        // Output: received data, then the local and remote address areas.
        private NTSTATUS IoctlSuperAccept(ref DeviceData Data, BinaryEmulator Instance)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            int LengthsOffset = 2 * PointerSize;
            if (Data.InputBuffer == null || GuestInputLength(in Data) < LengthsOffset + 12)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            bool FixAddressAlignment = Data.InputBuffer[1] != 0;
            ulong AcceptHandle = ReadPtr(Instance, Data.InputBuffer, PointerSize);
            uint ReceiveLength = ReadU32(Data.InputBuffer, LengthsOffset);
            uint LocalLength = ReadU32(Data.InputBuffer, LengthsOffset + 4);
            uint RemoteLength = ReadU32(Data.InputBuffer, LengthsOffset + 8);
            uint OutputLength = Data.OutputLength;

            if (!IsListening || RemoteLength < 8 || LocalLength == 1 || OutputLength < ReceiveLength ||
                OutputLength - ReceiveLength < LocalLength || OutputLength - ReceiveLength - LocalLength < RemoteLength)
                return IsListening ? NTSTATUS.STATUS_BUFFER_TOO_SMALL : NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Data.UserBuffer == 0)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            WinFile? AcceptFile = Instance.WinHelper.GetFileByHandle(AcceptHandle, AccessMask.GiveTemp);
            if (AcceptFile?.Handler?.Target is not AfdDevice Target)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Target._superAcceptTarget || ReferenceEquals(Target, this) || Target.IsListening || Target._connectPending ||
                Target.WinType != WinType || Target.IsAborted() || (Target._socket != null && (Target._socket.IsBound || Target._socket.Connected)))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Target._superAcceptTarget = true;
            Data.Information = 0;
            return Instance.WinHelper.AfdRequests.Pend(Instance, new PendingAccept(Instance, in Data, this, Target, FixAddressAlignment, ReceiveLength, LocalLength, RemoteLength));
        }

        // TRANSPORT_ADDRESS: the address count and AddressLength, then the sockaddr from its family field on.
        private const int TransportAddressHeaderBytes = 6;

        private bool TryTakeConnection(BinaryEmulator Instance, PendingAccept Accept, out NTSTATUS Status)
        {
            if (!TryTakeQueued(Instance, Accept.RemoteLength, TransportAddressHeaderBytes, out BrovanSocket? Accepted, out IPEndPoint? RemoteIp, out Status))
                return false;

            if (Accepted == null || RemoteIp == null)
                return true;

            if (Accepted.LocalEndPoint is not IPEndPoint LocalIp)
            {
                try { Accepted.Dispose(); } catch { }
                Status = NTSTATUS.STATUS_NETWORK_UNREACHABLE;
                return true;
            }

            if (!WriteAcceptAddresses(Instance, Accept, LocalIp, RemoteIp))
            {
                try { Accepted.Dispose(); } catch { }
                Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                return true;
            }

            Consume(AFD_POLL_ACCEPT);
            Accept.Target.Adopt(Instance, Accepted, Instance.GetEmulatedSystemTimeFileTimeUtc());
            return true;
        }

        // Local area: TDI_ADDRESS_INFO. Remote area: TRANSPORT_ADDRESS. FixAddressAlignment puts each sockaddr at the
        // start of its area with its length in the last two bytes, the local one sized less the 10 byte TDI header.
        private static bool WriteAcceptAddresses(BinaryEmulator Instance, PendingAccept Accept, IPEndPoint Local, IPEndPoint Remote)
        {
            const int TdiAddressInfoHeaderBytes = 4 + TransportAddressHeaderBytes;

            ulong LocalArea = Accept.Output + Accept.ReceiveLength;
            ulong RemoteArea = LocalArea + Accept.LocalLength;
            byte[] LocalAddress = BuildHostSockaddr(Local);
            byte[] RemoteAddress = BuildHostSockaddr(Remote);
            Span<byte> Area = stackalloc byte[TdiAddressInfoHeaderBytes + 28];

            if (Accept.FixAddressAlignment)
            {
                if (Accept.LocalLength != 0)
                {
                    int Copied = (int)Math.Min((uint)LocalAddress.Length, Accept.LocalLength > TdiAddressInfoHeaderBytes ? Accept.LocalLength - TdiAddressInfoHeaderBytes : 0);
                    BinaryPrimitives.WriteUInt16LittleEndian(Area, (ushort)Copied);
                    if ((Copied != 0 && !Instance.WriteMemory(LocalArea, LocalAddress.AsSpan(0, Copied))) ||
                        !Instance.WriteMemory(LocalArea + Accept.LocalLength - 2, Area.Slice(0, 2)))
                        return false;
                }

                BinaryPrimitives.WriteUInt16LittleEndian(Area, (ushort)RemoteAddress.Length);
                return Instance.WriteMemory(RemoteArea, RemoteAddress) && Instance.WriteMemory(RemoteArea + Accept.RemoteLength - 2, Area.Slice(0, 2));
            }

            if (Accept.LocalLength != 0)
            {
                int Length = WriteTransportAddress(Area.Slice(4), LocalAddress) + 4;
                BinaryPrimitives.WriteUInt32LittleEndian(Area, 0);
                if (!Instance.WriteMemory(LocalArea, Area.Slice(0, (int)Math.Min((uint)Length, Accept.LocalLength))))
                    return false;
            }

            return Instance.WriteMemory(RemoteArea, Area.Slice(0, WriteTransportAddress(Area, RemoteAddress)));
        }

        private static int WriteTransportAddress(Span<byte> Into, byte[] SockAddr)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(Into, 1);
            BinaryPrimitives.WriteUInt16LittleEndian(Into.Slice(4), (ushort)(SockAddr.Length - 2));
            SockAddr.CopyTo(Into.Slice(TransportAddressHeaderBytes));
            return TransportAddressHeaderBytes + SockAddr.Length;
        }

        // One buffer needs no array.
        internal readonly struct TransferBuffers
        {
            private readonly ulong FirstAddress;
            private readonly (ulong Address, uint Length)[]? Segments;
            private readonly int Count;
            internal readonly uint Total;

            internal TransferBuffers(ulong Address, uint Length)
            {
                FirstAddress = Address;
                Segments = null;
                Count = 0;
                Total = Length;
            }

            internal TransferBuffers((ulong Address, uint Length)[] Segments, int Count, uint Total)
            {
                FirstAddress = 0;
                this.Segments = Segments;
                this.Count = Count;
                this.Total = Total;
            }

            internal void Release()
            {
                if (Segments != null)
                    ArrayPool<(ulong Address, uint Length)>.Shared.Return(Segments);
            }

            // Valid only while the kernel lock is held.
            internal ReadOnlySpan<byte> HostView(BinaryEmulator Instance, uint Offset, int Length)
                => Segments != null ? default : Instance.WinHelper.HostView(FirstAddress + Offset, Length);

            internal bool Read(BinaryEmulator Instance, uint Offset, Span<byte> Into)
            {
                if (Segments == null)
                    return Instance._emulator.ReadMemory(FirstAddress + Offset, Into, (uint)Into.Length);

                int Done = 0;
                for (int i = 0; i < Count && Done < Into.Length; i++)
                {
                    (ulong Address, uint Length) = Segments[i];
                    if (Offset >= Length)
                    {
                        Offset -= Length;
                        continue;
                    }

                    int Take = (int)Math.Min(Length - Offset, (uint)(Into.Length - Done));
                    if (!Instance._emulator.ReadMemory(Address + Offset, Into.Slice(Done, Take), (uint)Take))
                        return false;

                    Done += Take;
                    Offset = 0;
                }

                return Done == Into.Length;
            }

            internal bool Write(BinaryEmulator Instance, ReadOnlySpan<byte> From)
            {
                if (Segments == null)
                    return Instance.WriteMemory(FirstAddress, From);

                int Done = 0;
                for (int i = 0; i < Count && Done < From.Length; i++)
                {
                    (ulong Address, uint Length) = Segments[i];
                    int Take = (int)Math.Min(Length, (uint)(From.Length - Done));
                    if (Take != 0 && !Instance.WriteMemory(Address, From.Slice(Done, Take)))
                        return false;

                    Done += Take;
                }

                return Done == From.Length;
            }
        }

        private const uint MaxTransferBuffers = 1024;

        // AFD_RECV_INFO and AFD_SEND_INFO: WSABUF array, count, AFD flags, TDI flags.
        private static NTSTATUS ReadTransferInfo(in DeviceData Data, BinaryEmulator Instance, out TransferBuffers Buffers, out uint AfdFlags, out uint TdiFlags)
        {
            Buffers = default;
            AfdFlags = 0;
            TdiFlags = 0;

            if (Data.InputBuffer == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            int PtrSize = Instance.WinHelper.PointerSize;
            int HeaderSize = PtrSize + 4 + 4 + 4;
            if (GuestInputLength(in Data) < HeaderSize)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            ulong WsaBufArrayPtr = ReadPtr(Instance, Data.InputBuffer, 0);
            uint BufferCount = ReadU32(Data.InputBuffer, PtrSize);

            if (WsaBufArrayPtr == 0 || BufferCount == 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (BufferCount > MaxTransferBuffers)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            int EntrySize = 2 * PtrSize;
            Span<byte> Entries = Instance.WinHelper.Shared.GetSpan(BufferCount * (uint)EntrySize).Slice(0, (int)BufferCount * EntrySize);
            if (!Instance.ReadMemory(WsaBufArrayPtr, Entries))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong Total = 0;
            for (int i = 0; i < (int)BufferCount; i++)
            {
                (ulong Address, uint Length) = ReadWsabuf(Entries, i, PtrSize);

                if (Length != 0 && Address == 0)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                if (Length != 0 && !Instance.IsRegionMapped(Address, Length))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Total += Length;
                if (Total > int.MaxValue)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            if (BufferCount == 1)
            {
                Buffers = new TransferBuffers(ReadWsabuf(Entries, 0, PtrSize).Address, (uint)Total);
            }
            else
            {
                (ulong Address, uint Length)[] Segments = ArrayPool<(ulong Address, uint Length)>.Shared.Rent((int)BufferCount);
                for (int i = 0; i < (int)BufferCount; i++)
                    Segments[i] = ReadWsabuf(Entries, i, PtrSize);

                Buffers = new TransferBuffers(Segments, (int)BufferCount, (uint)Total);
            }

            AfdFlags = ReadU32(Data.InputBuffer, PtrSize + 4);
            TdiFlags = ReadU32(Data.InputBuffer, PtrSize + 8);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static (ulong Address, uint Length) ReadWsabuf(ReadOnlySpan<byte> Entries, int Index, int PtrSize)
        {
            ReadOnlySpan<byte> Entry = Entries.Slice(Index * 2 * PtrSize, 2 * PtrSize);
            ulong Address = PtrSize == 8 ? BinaryPrimitives.ReadUInt64LittleEndian(Entry.Slice(8)) : BinaryPrimitives.ReadUInt32LittleEndian(Entry.Slice(4));
            return (Address, BinaryPrimitives.ReadUInt32LittleEndian(Entry));
        }

        // The sender's address goes to Address, cut to Room, and its length to LengthPointer.
        internal readonly record struct SenderName(ulong Address, uint Room, ulong LengthPointer);

        // AFD_RECV_DATAGRAM_INFO: the fields of AFD_RECV_INFO, then the address and address length pointers.
        private NTSTATUS IoctlReceiveDatagram(ref DeviceData Data, BinaryEmulator Instance)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            int NameOffset = PointerSize == 8 ? 0x18 : 0x10;
            if (_socket is not { SocketType: SocketType.Dgram, IsBound: true } || Data.InputBuffer == null || GuestInputLength(in Data) < NameOffset + 2 * PointerSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            SenderName Sender = default;
            ulong LengthPointer = ReadPtr(Instance, Data.InputBuffer, NameOffset + PointerSize);
            if (LengthPointer != 0)
            {
                Span<byte> Room = stackalloc byte[sizeof(uint)];
                if (!Instance.ReadMemory(LengthPointer, Room))
                    return NTSTATUS.STATUS_ACCESS_VIOLATION;

                Sender = new SenderName(ReadPtr(Instance, Data.InputBuffer, NameOffset), BinaryPrimitives.ReadUInt32LittleEndian(Room), LengthPointer);
            }

            return Receive(ref Data, Instance, in Sender);
        }

        // AFD_SEND_DATAGRAM_INFO: the fields of AFD_SEND_INFO, then a TDI request whose remote address comes last.
        private NTSTATUS IoctlSendDatagram(ref DeviceData Data, BinaryEmulator Instance)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            int NameOffset = PointerSize == 8 ? 0x58 : 0x30;
            if (_socket is not { SocketType: SocketType.Dgram, IsBound: true } || Data.InputBuffer == null || GuestInputLength(in Data) < NameOffset + 2 * PointerSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Length = Math.Min(ReadU32(Data.InputBuffer, NameOffset), SockaddrIn6Bytes);
            byte[] Name = Instance.WinHelper.Shared.GetBuffer(SockaddrIn6Bytes);
            if (Length != 0 && !Instance.ReadMemory(ReadPtr(Instance, Data.InputBuffer, NameOffset + PointerSize), Name.AsSpan(0, (int)Length)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (Length < sizeof(ushort))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            IPEndPoint? To = ParseSockaddr(Name, Length, 0);
            if (To == null)
                return NTSTATUS.STATUS_INVALID_ADDRESS;

            if (!TryScopeToHost(Instance, To, Local: false, out NTSTATUS Status))
                return Status;

            return IsEndpointAllowed(Instance, To) ? Send(ref Data, Instance, To) : NTSTATUS.STATUS_NETWORK_UNREACHABLE;
        }

        private NTSTATUS IoctlSend(ref DeviceData Data, BinaryEmulator Instance) => Send(ref Data, Instance, null);

        private NTSTATUS Send(ref DeviceData Data, BinaryEmulator Instance, IPEndPoint? To)
        {
            EnsureSocket();
            NTSTATUS Status = ReadTransferInfo(in Data, Instance, out TransferBuffers Buffers, out uint AfdFlags, out _);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            bool Pended = false;
            try
            {
                if (IsAborted())
                    return _abortStatus;

                if (_socket == null)
                    return NTSTATUS.STATUS_UNSUCCESSFUL;

                if (_sendShut)
                    return NTSTATUS.STATUS_PIPE_DISCONNECTED;

                if (To == null && !IsSocketRemoteAllowed(Instance, _socket, true))
                    return NTSTATUS.STATUS_NETWORK_UNREACHABLE;

                if (To == null && Buffers.Total == 0)
                {
                    _socket.Send(ReadOnlySpan<byte>.Empty, SocketFlags.None, out SocketError EmptyError);
                    return EmptyError == SocketError.Success ? NTSTATUS.STATUS_SUCCESS : MapSocketError(EmptyError);
                }

                PendingRequests Requests = Instance.WinHelper.AfdRequests;
                int Sent = 0;
                if (!Requests.HasTransfer(this, Send: true) && TrySend(Instance, in Buffers, To, ref Sent, out Status))
                {
                    Data.Information = (ulong)Sent;
                    return Status;
                }

                if (_nonBlocking)
                {
                    Consume(AFD_POLL_SEND);
                    Requests.Reselect(Instance, this);
                }

                // AFD takes all of a blocking or overlapped send.
                if (_nonBlocking && (AfdFlags & AFD_OVERLAPPED) == 0)
                {
                    if (Sent == 0)
                        return NTSTATUS.STATUS_DEVICE_NOT_READY;

                    Data.Information = (ulong)Sent;
                    return NTSTATUS.STATUS_SUCCESS;
                }

                Status = Requests.Pend(Instance, new PendingTransfer(Instance, in Data, this, Send: true, Peek: false, Buffers, Sent) { To = To });
                Pended = Status == NTSTATUS.STATUS_PENDING;
                return Status;
            }
            finally
            {
                if (!Pended)
                    Buffers.Release();
            }
        }

        private static bool TrySendTo(BinaryEmulator Instance, BrovanSocket Socket, in TransferBuffers Buffers, IPEndPoint To, ref int Sent, out NTSTATUS Status)
        {
            int Length = (int)Buffers.Total;
            if (Length > MaxDatagramBytes)
            {
                Status = NTSTATUS.STATUS_INVALID_BUFFER_SIZE;
                return true;
            }

            ReadOnlySpan<byte> Payload = Length == 0 ? default : Buffers.HostView(Instance, 0, Length);
            if (Payload.Length != Length)
            {
                Span<byte> Copy = Instance.WinHelper.Shared.GetSpan((uint)Length).Slice(0, Length);
                if (!Buffers.Read(Instance, 0, Copy))
                {
                    Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                    return true;
                }

                Payload = Copy;
            }

            Sent = Socket.SendTo(Payload, To, out SocketError Error);
            Status = MapSocketError(Error);
            if (Error == SocketError.Success)
                NetworkTrafficPcapCapture.RecordOutbound(Socket, Payload, To);

            return Error != SocketError.WouldBlock;
        }

        private bool TrySend(BinaryEmulator Instance, in TransferBuffers Buffers, IPEndPoint? To, ref int Sent, out NTSTATUS Status)
        {
            BrovanSocket? Socket = _socket;
            if (Socket == null)
            {
                Status = NTSTATUS.STATUS_INVALID_CONNECTION;
                return true;
            }

            if (IsAborted())
            {
                Status = _abortStatus;
                return true;
            }

            if (To != null)
                return TrySendTo(Instance, Socket, in Buffers, To, ref Sent, out Status);

            uint Length = Buffers.Total;
            SocketError Error = SocketError.Success;
            while ((uint)Sent < Length)
            {
                int Chunk = (int)Math.Min(Length - (uint)Sent, (uint)NtReadFile.IoChunkBytes);
                ReadOnlySpan<byte> Payload = Buffers.HostView(Instance, (uint)Sent, Chunk);
                if (Payload.IsEmpty)
                {
                    Chunk = Math.Min(Chunk, SendCopyBytes);
                    Span<byte> Copy = Instance.WinHelper.Shared.GetSpan((uint)Chunk).Slice(0, Chunk);
                    if (!Buffers.Read(Instance, (uint)Sent, Copy))
                    {
                        Status = Sent == 0 ? NTSTATUS.STATUS_ACCESS_VIOLATION : NTSTATUS.STATUS_SUCCESS;
                        return true;
                    }

                    Payload = Copy;
                }

                int Moved = Socket.Send(Payload, SocketFlags.None, out Error);
                if (Moved > 0)
                {
                    NetworkTrafficPcapCapture.RecordOutbound(Socket, Payload.Slice(0, Moved));
                    Sent += Moved;
                }

                if (Error != SocketError.Success || Moved < Chunk)
                    break;
            }

            Status = NTSTATUS.STATUS_SUCCESS;
            if ((uint)Sent < Length && (Error == SocketError.Success || Error == SocketError.WouldBlock))
                return false;

            NoteAbort(Error);
            if (Sent == 0 && Error != SocketError.Success)
                Status = MapSocketError(Error);

            return true;
        }

        private NTSTATUS IoctlReceive(ref DeviceData Data, BinaryEmulator Instance) => Receive(ref Data, Instance, default);

        private NTSTATUS Receive(ref DeviceData Data, BinaryEmulator Instance, in SenderName Sender)
        {
            EnsureSocket();
            NTSTATUS Status = ReadTransferInfo(in Data, Instance, out TransferBuffers Buffers, out uint AfdFlags, out uint TdiFlags);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            bool Peek = (TdiFlags & TDI_RECEIVE_PEEK) != 0;
            bool Pended = false;
            try
            {
                if (IsAborted())
                    return _abortStatus;

                if (_socket == null)
                    return NTSTATUS.STATUS_UNSUCCESSFUL;

                if (_receiveShut && _socket.SocketType == SocketType.Dgram)
                    return NTSTATUS.STATUS_PIPE_DISCONNECTED;

                if (_socket.SocketType == SocketType.Stream && !IsSocketRemoteAllowed(Instance, _socket, true))
                    return NTSTATUS.STATUS_NETWORK_UNREACHABLE;

                PendingRequests Requests = Instance.WinHelper.AfdRequests;
                if (!Requests.HasTransfer(this, Send: false) && TryReceive(Instance, in Buffers, Peek, in Sender, out Status, out ulong Received))
                {
                    Requests.Reselect(Instance, this);
                    Data.Information = Received;
                    return Status;
                }

                Requests.Rearm(this);

                // AFD fails a receive that finds no data on a non-blocking endpoint unless it is overlapped.
                if (_nonBlocking && (AfdFlags & AFD_OVERLAPPED) == 0)
                    return NTSTATUS.STATUS_DEVICE_NOT_READY;

                Status = Requests.Pend(Instance, new PendingTransfer(Instance, in Data, this, Send: false, Peek, Buffers, 0) { Sender = Sender });
                Pended = Status == NTSTATUS.STATUS_PENDING;
                return Status;
            }
            finally
            {
                if (!Pended)
                    Buffers.Release();
            }
        }

        private bool TryReceiveDatagram(BinaryEmulator Instance, BrovanSocket Socket, in TransferBuffers Buffers, bool Peek, in SenderName Sender, out NTSTATUS Status, out ulong Received)
        {
            Status = NTSTATUS.STATUS_SUCCESS;
            Received = 0;
            Span<byte> Datagram = Instance.WinHelper.Shared.GetSpan(MaxDatagramBytes).Slice(0, MaxDatagramBytes);
            for (int Dropped = 0; Dropped < MaxDroppedDatagrams && (Socket.Poll(0, SelectMode.SelectRead) || Socket.HasUnreachable); Dropped++)
            {
                if (!Socket.TryReceiveFrom(Datagram, Peek ? SocketFlags.Peek : SocketFlags.None, out int Count, out IPEndPoint? From, out SocketError Error))
                    continue;

                if (Error == SocketError.WouldBlock)
                    return false;

                // A Linux host calls an unreachable port refused.
                if (Error == SocketError.ConnectionRefused)
                    Error = SocketError.ConnectionReset;

                if (Error == SocketError.ConnectionReset && !_reportsUnreachable)
                    continue;

                int Kept = (int)Math.Min((uint)Count, Buffers.Total);
                Status = Error != SocketError.Success ? MapSocketError(Error) : Kept < Count ? NTSTATUS.STATUS_BUFFER_OVERFLOW : NTSTATUS.STATUS_SUCCESS;
                if ((Kept != 0 && !Buffers.Write(Instance, Datagram.Slice(0, Kept))) || (From != null && !WriteSender(Instance, in Sender, From)))
                {
                    Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                    return true;
                }

                if (!Peek && Error == SocketError.Success)
                    NetworkTrafficPcapCapture.RecordInbound(Socket, Datagram.Slice(0, Count), From);

                Received = (ulong)Kept;
                return true;
            }

            return false;
        }

        private static bool WriteSender(BinaryEmulator Instance, in SenderName Sender, IPEndPoint From)
        {
            if (Sender.LengthPointer == 0)
                return true;

            byte[] Name = BuildHostSockaddr(From);
            int Kept = (int)Math.Min(Sender.Room, (uint)Name.Length);
            return (Kept == 0 || Instance.WriteMemory(Sender.Address, Name.AsSpan(0, Kept))) &&
                Instance.WinHelper.WriteUInt32(Sender.LengthPointer, (uint)Name.Length);
        }

        private bool TryReceive(BinaryEmulator Instance, in TransferBuffers Buffers, bool Peek, in SenderName Sender, out NTSTATUS Status, out ulong Received)
        {
            Received = 0;
            BrovanSocket? Socket = _socket;
            if (Socket == null)
            {
                Status = NTSTATUS.STATUS_INVALID_CONNECTION;
                return true;
            }

            if (IsAborted())
            {
                Status = _abortStatus;
                return true;
            }

            Consume(AFD_POLL_RECEIVE);
            if (Socket.SocketType == SocketType.Dgram)
                return TryReceiveDatagram(Instance, Socket, in Buffers, Peek, in Sender, out Status, out Received);

            int Want = (int)Math.Min(Buffers.Total, (uint)NtReadFile.IoChunkBytes);
            byte[] RecvBuffer = Instance.WinHelper.Shared.GetBuffer((uint)Math.Max(Want, 1));
            SocketError Error;
            int Count = 0;
            // A zero-length receive waits for data and leaves it queued. Linux answers a zero-byte receive at once.
            if (Want == 0)
                Socket.Receive(RecvBuffer.AsSpan(0, 1), SocketFlags.Peek, out Error);
            else
                Count = Socket.Receive(RecvBuffer.AsSpan(0, Want), Peek ? SocketFlags.Peek : SocketFlags.None, out Error);

            Status = NTSTATUS.STATUS_SUCCESS;
            if (Error == SocketError.WouldBlock)
                return false;

            if (Error != SocketError.Success)
            {
                NoteAbort(Error);
                Status = MapSocketError(Error);
                return true;
            }

            if (Count > 0)
            {
                if (!Buffers.Write(Instance, RecvBuffer.AsSpan(0, Count)))
                {
                    Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                    return true;
                }

                if (!Peek)
                    NetworkTrafficPcapCapture.RecordInbound(Socket, RecvBuffer.AsSpan(0, Count));
            }

            Received = (ulong)Count;
            return true;
        }

        private NTSTATUS IoctlPartialDisconnect(in DeviceData Data, BinaryEmulator Instance)
        {
            if (Data.InputBuffer == null || GuestInputLength(in Data) < AfdDisconnectInfoSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint DisconnectType = ReadU32(Data.InputBuffer, 0);
            if (_socket?.SocketType == SocketType.Dgram)
            {
                _receiveShut |= (DisconnectType & AFD_DISCONNECT_RECV) != 0;
                _sendShut |= (DisconnectType & AFD_DISCONNECT_SEND) != 0;
                return NTSTATUS.STATUS_SUCCESS;
            }

            if (IsAborted())
                return NTSTATUS.STATUS_SUCCESS;

            if (_socket == null || !_socket.Connected)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            try
            {
                if ((DisconnectType & AFD_DISCONNECT_ABORT) != 0)
                {
                    _abortedName = _socket.LocalEndPoint as IPEndPoint;
                    _socket.LingerState = new LingerOption(true, 0);
                    _abortStatus = NTSTATUS.STATUS_CONNECTION_ABORTED;
                    Instance.WinHelper.AfdRequests.ConnectionAborted(Instance, this);
                    return NTSTATUS.STATUS_SUCCESS;
                }

                if ((DisconnectType & AFD_DISCONNECT_RECV) != 0)
                {
                    _socket.Shutdown(SocketShutdown.Receive);
                    _receiveShut = true;
                }

                if ((DisconnectType & AFD_DISCONNECT_SEND) != 0)
                    _socket.Shutdown(SocketShutdown.Send);

                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (SocketException Ex)
            {
                return MapSocketError(Ex.SocketErrorCode);
            }
        }

        private NTSTATUS IoctlSetInfo(in DeviceData Data)
        {
            if (Data.InputBuffer == null || GuestInputLength(in Data) < AfdInfoSize)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            bool Enabled = Data.InputBuffer[8] != 0;
            switch (ReadU32(Data.InputBuffer, 0))
            {
                case AFD_INFO_BLOCKING_MODE:
                    _nonBlocking = Enabled;
                    break;

                case AFD_INFO_REPORT_PORT_UNREACHABLE:
                    _reportsUnreachable = Enabled;
                    if (_socket?.SocketType == SocketType.Dgram)
                        _socket.ReportUnreachable(Enabled);
                    break;
            }

            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: AfdInitializeData doubles the default windows on a server.
        private static uint DefaultWindowBytes => WindowsVersionInfo.ProductTypeWinNt == 1 ? 0x10000u : 0x20000u;

        // AFD_INFORMATION: the type, then the value at +8.
        private NTSTATUS IoctlGetInformation(ref DeviceData Data, BinaryEmulator Instance)
        {
            if (Data.InputBuffer == null || GuestInputLength(in Data) < AfdInfoSize || Data.OutputBuffer == null || GuestOutputLength(in Data) < AfdInfoSize)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            uint Type = ReadU32(Data.InputBuffer, 0);
            uint Value;
            switch (Type)
            {
                case AFD_INFO_SENDS_PENDING:
                    Value = 0;
                    break;

                case AFD_INFO_RECEIVE_WINDOW_SIZE:
                case AFD_INFO_SEND_WINDOW_SIZE:
                    Value = DefaultWindowBytes;
                    break;

                case AFD_INFO_CONNECT_TIME:
                    Value = _connectedAt == 0 ? uint.MaxValue : (uint)((Instance.GetEmulatedSystemTimeFileTimeUtc() - _connectedAt) / 10000000);
                    break;

                case AFD_INFO_MAX_SEND_SIZE:
                case AFD_INFO_MAX_PATH_SEND_SIZE:
                    Value = TranslateWinType(WinType) == SocketType.Stream ? uint.MaxValue
                        : TranslateWinAf(WinAf) == AddressFamily.InterNetworkV6 ? MaxDatagramBytesV6 : MaxDatagramBytesV4;
                    break;

                case AFD_INFO_GROUP_ID_AND_TYPE:
                case AFD_INFO_DELIVERY_STATUS:
                    if ((Instance.Settings.Flags & LogFlags.General) != 0)
                        Instance.TriggerEventMessage($"[!] AFD information type not implemented: {Type}.", LogFlags.General);
                    return NTSTATUS.STATUS_NOT_IMPLEMENTED;

                default:
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            Span<byte> Output = Data.OutputBuffer.AsSpan(0, (int)AfdInfoSize);
            Output.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Output, Type);
            BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(8), Value);
            Data.Information = AfdInfoSize;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: no TDI address or connection object here, so both handles are -1.
        private static NTSTATUS IoctlQueryHandles(ref DeviceData Data, BinaryEmulator Instance)
        {
            const uint QueryAddressHandle = 1;
            const uint QueryConnectionHandle = 2;

            int Bytes = 2 * Instance.WinHelper.PointerSize;
            if (Data.InputBuffer == null || GuestInputLength(in Data) < 4 || Data.OutputBuffer == null || GuestOutputLength(in Data) < Bytes)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            uint Flags = ReadU32(Data.InputBuffer, 0);
            if (Flags == 0 || (Flags & ~(QueryAddressHandle | QueryConnectionHandle)) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Data.OutputBuffer.AsSpan(0, Bytes).Fill(0xFF);
            Data.Information = (ulong)Bytes;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: the output buffer marks the remote address inside the context.
        private NTSTATUS IoctlSetContext(in DeviceData Data)
        {
            uint Size = GuestInputLength(in Data);
            if (Data.UserBuffer != 0)
            {
                ulong Offset = Data.UserBuffer - Data.InputPointer;
                if (Data.UserBuffer < Data.InputPointer || Offset > 0xFFFF || Data.OutputLength > 0xFFFF ||
                    Data.OutputLength > Size || Offset > Size - Data.OutputLength)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;
            }

            if (Size > MaxContextBytes)
                return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

            if (Size != 0)
                _context = Data.InputBuffer.AsSpan(0, (int)Size).ToArray();
            else if (_context != null)
                _context = Array.Empty<byte>();

            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS IoctlGetContext(ref DeviceData Data)
        {
            if (_context == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Room = GuestOutputLength(in Data);
            int Copied = (int)Math.Min(Room, (uint)_context.Length);
            if (Copied != 0)
                _context.AsSpan(0, Copied).CopyTo(Data.OutputBuffer);

            Data.Information = (ulong)_context.Length;
            return Room < _context.Length ? NTSTATUS.STATUS_BUFFER_OVERFLOW : NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS IoctlGetAddress(ref DeviceData Data)
        {
            EnsureSocket();
            if (_socket == null && _abortedName == null)
                return NTSTATUS.STATUS_UNSUCCESSFUL;

            uint OutputLength = GuestOutputLength(in Data);
            if (Data.OutputBuffer == null || OutputLength < 2)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            try
            {
                if ((_abortedName ?? _socket!.LocalEndPoint) is not IPEndPoint LocalEndPoint)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                byte[] SockAddr = BuildHostSockaddr(LocalEndPoint);

                if (SockAddr.Length == 0)
                    return NTSTATUS.STATUS_NOT_SUPPORTED;

                if (OutputLength < SockAddr.Length)
                    return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

                Array.Clear(Data.OutputBuffer, 0, (int)OutputLength);
                Buffer.BlockCopy(SockAddr, 0, Data.OutputBuffer, 0, SockAddr.Length);
                Data.Information = (ulong)SockAddr.Length;
                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (Exception Ex)
            {
                Utils.LogError($"AFD address query failed on the host: {Ex.Message}");
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }
        }

        private NTSTATUS IoctlTransport(ref DeviceData Data, BinaryEmulator Instance)
        {
            if (Data.InputBuffer == null || GuestInputLength(in Data) < TransportBufferOffset + 2 * Instance.WinHelper.PointerSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            uint Code = ReadU32(Data.InputBuffer, TransportIoctlCodeOffset);
            // No route table to sort with. A failure keeps the list for ws2_32, a zeroed reply empties it.
            if (Code == SioAddressListSort)
                return NTSTATUS.STATUS_NOT_SUPPORTED;

            if (ReadU32(Data.InputBuffer, TransportLevelOffset) == IpProtoIpv6 && Code == Ipv6V6Only)
            {
                uint Type = ReadU32(Data.InputBuffer, 0);
                if (Type == TransportSetOption)
                    return SetV6Only(in Data, Instance);

                if (Type == TransportGetOption)
                    return GetV6Only(ref Data);
            }

            return ReplyZeroed(ref Data);
        }

        // tcpip keeps IPV6_V6ONLY for any family and fixes it at bind.
        private NTSTATUS SetV6Only(in DeviceData Data, BinaryEmulator Instance)
        {
            ulong ValuePtr = ReadPtr(Instance, Data.InputBuffer, TransportBufferOffset);
            ulong ValueLength = ReadPtr(Instance, Data.InputBuffer, TransportBufferOffset + Instance.WinHelper.PointerSize);

            Span<byte> Value = stackalloc byte[sizeof(uint)];
            Value.Clear();
            int Copied = (int)Math.Min(ValueLength, sizeof(uint));
            if (Copied != 0 && !Instance.ReadMemory(ValuePtr, Value.Slice(0, Copied)))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            if (ValueLength < sizeof(uint))
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            if (_socket != null && _socket.IsBound)
                return NTSTATUS.STATUS_ADDRESS_ALREADY_ASSOCIATED;

            _v6Only = BinaryPrimitives.ReadUInt32LittleEndian(Value) != 0;
            if (_socket?.AddressFamily == AddressFamily.InterNetworkV6)
                _socket.DualMode = !_v6Only;

            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS GetV6Only(ref DeviceData Data)
        {
            if (GuestOutputLength(in Data) < sizeof(uint))
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            BinaryPrimitives.WriteUInt32LittleEndian(Data.OutputBuffer.AsSpan(0, sizeof(uint)), _v6Only ? 1u : 0u);
            Data.Information = sizeof(uint);
            return NTSTATUS.STATUS_SUCCESS;
        }

        private NTSTATUS IoctlGetRemoteAddress(ref DeviceData Data)
        {
            if (_socket == null || !_socket.Connected)
                return NTSTATUS.STATUS_INVALID_CONNECTION;

            IPEndPoint? Remote;
            try
            {
                Remote = _socket.RemoteEndPoint as IPEndPoint;
            }
            catch (SocketException)
            {
                return NTSTATUS.STATUS_INVALID_CONNECTION;
            }

            byte[] SockAddr = Remote == null ? Array.Empty<byte>() : BuildHostSockaddr(Remote);
            if (SockAddr.Length == 0)
                return NTSTATUS.STATUS_INVALID_CONNECTION;

            if (GuestOutputLength(in Data) < SockAddr.Length)
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            Buffer.BlockCopy(SockAddr, 0, Data.OutputBuffer, 0, SockAddr.Length);
            Data.Information = (ulong)SockAddr.Length;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: a socket that does not block registers for its network events and gets STATUS_DEVICE_NOT_READY.
        private NTSTATUS IoctlAddressListChange(in DeviceData Data, BinaryEmulator Instance)
        {
            int Pointer = Instance.WinHelper.PointerSize;
            int LengthOffset = 2 * Pointer;
            int FlagsOffset = LengthOffset + 8;
            if (Data.InputBuffer == null || GuestInputLength(in Data) < (Pointer == 8 ? 0x20u : 0x18u) || ReadU32(Data.InputBuffer, LengthOffset) < sizeof(ushort))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Span<byte> Family = stackalloc byte[sizeof(ushort)];
            if (!Instance.ReadMemory(ReadPtr(Instance, Data.InputBuffer, Pointer), Family))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // Loopback alone never changes its addresses.
            bool Waits = !_nonBlocking || (ReadU32(Data.InputBuffer, FlagsOffset) & AFD_OVERLAPPED) != 0;
            return Waits || Instance.Settings.GetNetworkPolicy().ReachesBeyondLoopback() ? ReportUnmodeled(Instance, AFD_ADDRESS_LIST_CHANGE) : NTSTATUS.STATUS_DEVICE_NOT_READY;
        }

        // NT still counts and sizes the entries that do not fit (AfdAddressListQuery).
        private NTSTATUS IoctlAddressListQuery(ref DeviceData Data, BinaryEmulator Instance)
        {
            if (GuestInputLength(in Data) < 2 || Data.OutputLength < sizeof(uint))
                return NTSTATUS.STATUS_INVALID_PARAMETER;
            if ((Data.InputPointer & 1) != 0 || (Data.UserBuffer & 3) != 0)
                return NTSTATUS.STATUS_DATATYPE_MISALIGNMENT;

            NTSTATUS Status = Instance.WinHelper.ProbeForWrite(Data.UserBuffer, Data.OutputLength);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;
            if (!Instance.WinHelper.TryGetNetwork(out GuestNetworkSnapshot Network, out NTSTATUS Parked))
                return Parked;

            // The IOCTL is METHOD_NEITHER, so AFD writes the caller's buffer directly.
            Data.OutputBuffer = Array.Empty<byte>();

            ushort Family = BinaryPrimitives.ReadUInt16LittleEndian(Data.InputBuffer);
            Status = NTSTATUS.STATUS_SUCCESS;
            uint Count = 0;
            uint Used = sizeof(uint);
            for (int Pass = 0; Pass < 2; Pass++)
            {
                bool Ipv6 = Pass == 1;
                bool Mapped = !Ipv6 && Family == (ushort)AddressFamily.InterNetworkV6 && !_v6Only;
                if (!Mapped && Family != (ushort)(Ipv6 ? AddressFamily.InterNetworkV6 : AddressFamily.InterNetwork))
                    continue;

                Guid Module = Ipv6 ? NsiDevice.Ipv6ModuleGuid : NsiDevice.Ipv4ModuleGuid;
                foreach (NsiDevice.NsiRow Unicast in NsiDevice.RowsOf(Instance, Network, Module, NsiDevice.ObjectUnicastAddress))
                {
                    GuestNetworkInterface Interface = NsiDevice.FindInterface(Network, BinaryPrimitives.ReadUInt64LittleEndian(Unicast.Key));
                    ReadOnlySpan<byte> Address = Unicast.Key.AsSpan(sizeof(ulong), Ipv6 ? 16 : 4);
                    if (Interface == null || (Interface.IsLoopback && NsiDevice.IsBelowSubnetScope(Address)))
                        continue;

                    // A TA_ADDRESS is its length, then the sockaddr from its family on.
                    IPAddress Local = Ipv6 ? new IPAddress(Address, BinaryPrimitives.ReadUInt32LittleEndian(Unicast.Dynamic)) : new IPAddress(Address);
                    byte[] Sockaddr = BuildSockaddr(new IPEndPoint(Mapped ? Local.MapToIPv6() : Local, 0));
                    byte[] Entry = new byte[sizeof(ushort) + Sockaddr.Length];
                    BinaryPrimitives.WriteUInt16LittleEndian(Entry, (ushort)(Sockaddr.Length - sizeof(ushort)));
                    Sockaddr.CopyTo(Entry, sizeof(ushort));
                    if (Status == NTSTATUS.STATUS_SUCCESS)
                    {
                        if (Used + (uint)Entry.Length > Data.OutputLength)
                            Status = NTSTATUS.STATUS_BUFFER_OVERFLOW;
                        else if (!Instance.WriteMemory(Data.UserBuffer + Used, Entry))
                            return NTSTATUS.STATUS_ACCESS_VIOLATION;
                    }

                    Count++;
                    Used += (uint)Entry.Length;
                }
            }

            if (!Instance.WinHelper.WriteUInt32(Data.UserBuffer, Count))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Data.Information = Used;
            return Status;
        }

        private static NTSTATUS IoctlRoutingInterfaceQuery(ref DeviceData Data, BinaryEmulator Instance)
        {
            const int MinInput = 0xC;
            const int AddressOffset = 4;
            const int Ipv4AddressLength = 14;
            const int Ipv6AddressLength = 26;

            uint InputLength = GuestInputLength(in Data);
            if (InputLength < MinInput)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ReadOnlySpan<byte> Input = Data.InputBuffer.AsSpan(0, (int)InputLength);
            ushort Length = BinaryPrimitives.ReadUInt16LittleEndian(Input.Slice(AddressOffset));
            if (BinaryPrimitives.ReadInt32LittleEndian(Input) != 1 || InputLength < Length + 8u)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            // The TA_ADDRESS body from its type on is a sockaddr.
            ReadOnlySpan<byte> Target = Input.Slice(AddressOffset + 2);
            ushort Family = BinaryPrimitives.ReadUInt16LittleEndian(Target);
            if (Family != (ushort)AddressFamily.InterNetwork && Family != (ushort)AddressFamily.InterNetworkV6)
                return NTSTATUS.STATUS_NOT_SUPPORTED;
            bool Ipv6 = Family == (ushort)AddressFamily.InterNetworkV6;
            if (Length < (Ipv6 ? Ipv6AddressLength : Ipv4AddressLength))
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            if (!Instance.WinHelper.TryGetNetwork(out GuestNetworkSnapshot Network, out NTSTATUS Parked))
                return Parked;

            Data.OutputBuffer = Array.Empty<byte>();
            ReadOnlySpan<byte> Destination = Target.Slice(Ipv6 ? 8 : 4, Ipv6 ? 16 : 4);
            bool Mapped = Ipv6 && Destination.Slice(0, 10).IndexOfAnyExcept((byte)0) < 0 && Destination[10] == 0xFF && Destination[11] == 0xFF;
            bool Route6 = Ipv6 && !Mapped;
            byte[] Key = new byte[Route6 ? NsiDevice.BestRouteKeySize6 : NsiDevice.BestRouteKeySize4];
            BinaryPrimitives.WriteUInt32LittleEndian(Key, NsiDevice.DefaultCompartmentId);
            if (Mapped)
            {
                Destination.Slice(12).CopyTo(Key.AsSpan(4));
                Target.Slice(24, sizeof(uint)).CopyTo(Key.AsSpan(8));
            }
            else
            {
                Destination.CopyTo(Key.AsSpan(4));
                if (Ipv6)
                    Target.Slice(24, sizeof(uint)).CopyTo(Key.AsSpan(20));
            }

            Guid Module = Route6 ? NsiDevice.Ipv6ModuleGuid : NsiDevice.Ipv4ModuleGuid;
            NTSTATUS Status = NsiDevice.GetAllOf(Instance, Network, Module, NsiDevice.ObjectBestRoute, Key, out NsiDevice.NsiRow Route);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            // The best route row ends with the scope of the source address, then the address.
            int SourceOffset = Route6 ? NsiDevice.BestRouteSourceOffset6 : NsiDevice.BestRouteSourceOffset4;
            uint Scope = BinaryPrimitives.ReadUInt32LittleEndian(Route.Dynamic.AsSpan(SourceOffset - sizeof(uint)));
            IPAddress Source = Route6
                ? new IPAddress(Route.Dynamic.AsSpan(SourceOffset, 16), Scope)
                : new IPAddress(Route.Dynamic.AsSpan(SourceOffset, 4));
            if (Mapped)
            {
                Source = Source.MapToIPv6();
                Source.ScopeId = Scope;
            }

            byte[] Output = BuildSockaddr(new IPEndPoint(Source, 0));
            if (Output.Length > Data.OutputLength)
            {
                Data.Information = (ulong)Output.Length;
                return NTSTATUS.STATUS_BUFFER_OVERFLOW;
            }

            NTSTATUS Probed = Instance.WinHelper.ProbeForWrite(Data.UserBuffer, Data.OutputLength);
            if (Probed != NTSTATUS.STATUS_SUCCESS)
                return Probed;
            if (!Instance.WriteMemory(Data.UserBuffer, Output))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Data.Information = (ulong)Output.Length;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS ReplyZeroed(ref DeviceData Data)
        {
            uint OutputLength = GuestOutputLength(in Data);
            if (OutputLength != 0)
                Array.Clear(Data.OutputBuffer, 0, (int)OutputLength);

            Data.Information = OutputLength;
            return NTSTATUS.STATUS_SUCCESS;
        }

        // AFD_EVENT_SELECT_INFO: the event handle, then the events.
        private NTSTATUS IoctlEventSelect(in DeviceData Data, BinaryEmulator Instance)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            if (Data.InputBuffer == null || GuestInputLength(in Data) < 2 * PointerSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            ulong Handle = ReadPtr(Instance, Data.InputBuffer, 0);
            uint Events = ReadU32(Data.InputBuffer, PointerSize);
            if (Handle == 0 && Events != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.ReferenceOptionalObjectByHandle(Handle, AccessMask.EventModifyState, out WinEvent? Event);
            return Status == NTSTATUS.STATUS_SUCCESS ? Instance.WinHelper.AfdRequests.Select(Instance, this, Event, Events) : Status;
        }

        // AFD takes the event handle in place of the input buffer pointer.
        private NTSTATUS IoctlEnumNetworkEvents(ref DeviceData Data, BinaryEmulator Instance)
        {
            if (Data.OutputLength < EndpointEvents.OutputBytes)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Status = Instance.WinHelper.ReferenceOptionalObjectByHandle(Data.InputPointer, AccessMask.EventModifyState, out WinEvent? Event);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            if (Data.OutputBuffer == null)
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            Event?.SetState(false);
            _events.Take(Data.OutputBuffer.AsSpan(0, EndpointEvents.OutputBytes));
            Data.Information = EndpointEvents.OutputBytes;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private void Consume(uint Events)
        {
            _reported &= ~Events;
            _events.Forget(Events);
        }

        // A Linux host gives the error of a reset connection only once.
        private bool NoteAbort(SocketError Error)
        {
            if (Error is not (SocketError.ConnectionReset or SocketError.ConnectionAborted or SocketError.NetworkReset or SocketError.TimedOut
                or SocketError.HostUnreachable or SocketError.NetworkUnreachable or SocketError.NetworkDown or SocketError.HostDown))
                return false;

            _abortStatus = MapSocketError(Error);
            return true;
        }

        private bool IsAborted()
        {
            if (_abortStatus == NTSTATUS.STATUS_SUCCESS && _readArm != null)
                NoteAbort(_readArm.Error);

            return _abortStatus != NTSTATUS.STATUS_SUCCESS;
        }

        // The host shows data, the end of the stream and a reset all as readable.
        // NT: a waiting accept takes the connection and a waiting receive the data before a poll or a select sees it.
        private uint ReadableEvents(BrovanSocket Socket)
        {
            if (IsListening)
                return _waits.Accepts.Count == 0 && Socket.Poll(0, SelectMode.SelectRead) ? AFD_POLL_ACCEPT : 0;

            if (IsAborted())
                return AFD_POLL_ABORT;

            if (_receiveShut)
                return 0;

            uint DataEvent = _waits.Receives.Count == 0 && _waits.Accepts.Count == 0 ? AFD_POLL_RECEIVE : 0;
            if (Socket.SocketType != SocketType.Stream)
                return HasDatagram(Socket) ? DataEvent : 0;

            Span<byte> First = stackalloc byte[1];
            int Count = Socket.Receive(First, SocketFlags.Peek, out SocketError Error);
            if (Error == SocketError.Success)
                return Count != 0 ? DataEvent : AFD_POLL_DISCONNECT;

            return NoteAbort(Error) ? AFD_POLL_ABORT : 0;
        }

        private bool HasDatagram(BrovanSocket Socket)
        {
            for (int Dropped = 0; Dropped < MaxDroppedDatagrams && Socket.Poll(0, SelectMode.SelectRead); Dropped++)
            {
                if (!Socket.DropRefusedDatagram())
                    return true;
            }

            if (!Socket.HasUnreachable)
                return false;

            if (!_reportsUnreachable)
                Socket.DropUnreachable();

            return _reportsUnreachable;
        }

        private bool AwaitsRead(BrovanSocket Socket) =>
            (_reported & StreamReadEvents) == 0 && !_receiveShut &&
            (Socket.SocketType != SocketType.Stream || Socket.Connected || IsAborted());

        private byte SelectModes()
        {
            BrovanSocket? Socket = _socket;
            uint Selected = _events.Selected;
            if (Selected == 0 || Socket == null || _connectPending)
                return 0;

            if (IsListening)
                return (Selected & ~_reported & AFD_POLL_ACCEPT) != 0 ? HostSocketWatcher.WatchRead : (byte)0;

            if (Socket.SocketType == SocketType.Stream ? !Socket.Connected && !IsAborted() : !Socket.IsBound)
                return 0;

            byte Modes = 0;
            if ((Selected & StreamReadEvents) != 0 && AwaitsRead(Socket))
                Modes |= HostSocketWatcher.WatchRead;

            if ((Selected & ~_reported & AFD_POLL_SEND) != 0 && _waits.Sends.Count == 0)
                Modes |= HostSocketWatcher.WatchWrite;

            return Modes;
        }

        private void RecordReadiness()
        {
            byte Modes = SelectModes();
            if (Modes != 0)
                AskHost(_socket!, Modes);
        }

        private uint AskHost(BrovanSocket Socket, byte Modes)
        {
            uint Shown = 0;
            try
            {
                if ((Modes & HostSocketWatcher.WatchRead) != 0)
                    Shown = ReadableEvents(Socket);

                if ((Modes & HostSocketWatcher.WatchWrite) != 0 && Socket.Poll(0, SelectMode.SelectWrite))
                    Shown |= PollWriteEvents;
            }
            catch (Exception Ex)
            {
                Utils.LogError($"AFD readiness check failed on the host: {Ex.Message}");
                _abortStatus = NTSTATUS.STATUS_UNSUCCESSFUL;
                Shown = AFD_POLL_ABORT;
            }

            // NT: an abort also ends the wait for room to send.
            if ((Shown & AFD_POLL_ABORT) != 0)
                Shown |= AFD_POLL_SEND;

            Report(Shown & ~AFD_POLL_CONNECT);
            return Shown;
        }

        private void Report(uint Shown)
        {
            uint New = Shown & ~_reported;
            _reported |= New;
            _events.Record(New, NTSTATUS.STATUS_SUCCESS);
        }

        private NTSTATUS IoctlPoll(ref DeviceData Data, BinaryEmulator Instance)
        {
            uint InputLength = GuestInputLength(in Data);
            if (Data.InputBuffer == null || InputLength < PollHeaderSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            int PointerSize = Instance.WinHelper.PointerSize;
            uint Count = ReadU32(Data.InputBuffer, PollCountOffset);
            if (Count == 0 || (InputLength - PollHeaderSize) / (uint)PollEntrySize(PointerSize) < Count ||
                Data.OutputBuffer == null || Data.OutputLength < InputLength)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            long Timeout = BinaryPrimitives.ReadInt64LittleEndian(Data.InputBuffer.AsSpan(0, sizeof(long)));
            uint ExclusiveField = ReadU32(Data.InputBuffer, PollExclusiveOffset);
            bool Exclusive = (byte)ExclusiveField != 0;
            if (Exclusive && !IsInfinitePollTimeout(Timeout))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Count > MaxPollHandles)
                return NTSTATUS.STATUS_TOO_MANY_OPENED_FILES;

            Span<byte> Output = Data.OutputBuffer.AsSpan(0, PollOutputBytes((int)Count, PointerSize));
            int Ready = 0;
            for (int i = 0; i < (int)Count; i++)
            {
                NTSTATUS Status = ResolvePollEntry(Instance, Data.InputBuffer, i, out ulong Handle, out uint Events, out AfdDevice? Endpoint);
                if (Endpoint == null)
                    return Status;

                uint Triggered = Endpoint.CheckPollEvents(Events, out NTSTATUS EntryStatus);
                if (Triggered != 0)
                    WritePollEntry(Output, Ready++, Handle, Triggered, EntryStatus, PointerSize);
            }

            PendingRequests Requests = Instance.WinHelper.AfdRequests;
            if (Exclusive)
            {
                for (int i = 0; i < (int)Count; i++)
                {
                    ResolvePollEntry(Instance, Data.InputBuffer, i, out _, out _, out AfdDevice? Endpoint);
                    Requests.ReplaceExclusive(Instance, Endpoint!);
                }
            }

            if (Ready != 0 || Timeout == 0)
            {
                WritePollHeader(Output, Timeout, (uint)Ready, ExclusiveField);
                Data.Information = (ulong)PollOutputBytes(Ready, PointerSize);
                return NTSTATUS.STATUS_SUCCESS;
            }

            PollEntry[] Entries = new PollEntry[Count];
            for (int i = 0; i < Entries.Length; i++)
            {
                ResolvePollEntry(Instance, Data.InputBuffer, i, out ulong Handle, out uint Events, out AfdDevice? Endpoint);
                Entries[i] = new PollEntry(Handle, Events, Endpoint!);
            }

            long Deadline = IsInfinitePollTimeout(Timeout) ? -1 : Instance.CreateEmulatedDeadlineMilliseconds(PollTimeoutMs(Instance, Timeout));
            return Requests.Pend(Instance, new PendingPoll(Instance, in Data, Entries, Timeout, ExclusiveField, Exclusive, Deadline));
        }

        private static NTSTATUS ResolvePollEntry(BinaryEmulator Instance, byte[] Input, int Index, out ulong Handle, out uint Events, out AfdDevice? Endpoint)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            int Offset = PollHeaderSize + Index * PollEntrySize(PointerSize);
            Handle = ReadPtr(Instance, Input, Offset);
            Events = ReadU32(Input, Offset + PointerSize);
            return ResolveConnectEndpoint(Instance, Handle, out Endpoint);
        }

        private static bool IsInfinitePollTimeout(long Timeout) => (uint)((ulong)Timeout >> 32) == 0x7FFFFFFF;

        private static int PollEntrySize(int PointerSize) => PointerSize + 2 * sizeof(uint);

        private static int PollOutputBytes(int Entries, int PointerSize) => PollHeaderSize + Entries * PollEntrySize(PointerSize);

        private static void WritePollHeader(Span<byte> Output, long Timeout, uint Count, uint ExclusiveField)
        {
            BinaryPrimitives.WriteInt64LittleEndian(Output, Timeout);
            BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(PollCountOffset), Count);
            BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(PollExclusiveOffset), ExclusiveField);
        }

        private static void WritePollEntry(Span<byte> Output, int Index, ulong Handle, uint Triggered, NTSTATUS EntryStatus, int PointerSize)
        {
            Span<byte> Entry = Output.Slice(PollOutputBytes(Index, PointerSize), PollEntrySize(PointerSize));
            if (PointerSize == sizeof(ulong))
                BinaryPrimitives.WriteUInt64LittleEndian(Entry, Handle);
            else
                BinaryPrimitives.WriteUInt32LittleEndian(Entry, (uint)Handle);

            BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(PointerSize), Triggered);
            BinaryPrimitives.WriteUInt32LittleEndian(Entry.Slice(PointerSize + sizeof(uint)), (uint)EntryStatus);
        }

        private static int FillPollOutput(Span<byte> Output, PollEntry[] Entries, AfdDevice? Closing, int PointerSize)
        {
            int Ready = 0;
            for (int i = 0; i < Entries.Length; i++)
            {
                NTSTATUS EntryStatus = NTSTATUS.STATUS_SUCCESS;
                uint Triggered = Closing == null
                    ? Entries[i].Endpoint.CheckPollEvents(Entries[i].Events, out EntryStatus)
                    : ReferenceEquals(Entries[i].Endpoint, Closing) ? AFD_POLL_LOCAL_CLOSE : 0;

                if (Triggered != 0)
                    WritePollEntry(Output, Ready++, Entries[i].Handle, Triggered, EntryStatus, PointerSize);
            }

            return Ready;
        }

        private uint CheckPollEvents(uint Requested, out NTSTATUS EntryStatus)
        {
            EntryStatus = NTSTATUS.STATUS_SUCCESS;
            BrovanSocket? HostSocket = _socket;
            if (HostSocket == null)
                return IsAborted() ? Requested & (AFD_POLL_ABORT | PollWriteEvents) : 0;

            if (_connectPending)
                return 0;

            if ((int)_connectFailure < 0 && !HostSocket.Connected)
            {
                EntryStatus = _connectFailure;
                return Requested & AFD_POLL_CONNECT_FAIL;
            }

            byte Modes = (Requested & PollReadEvents) != 0 ? HostSocketWatcher.WatchRead : (byte)0;
            if ((Requested & PollWriteEvents) != 0)
                Modes |= HostSocketWatcher.WatchWrite;

            return Requested & AskHost(HostSocket, Modes);
        }

        // Wider modes would wake the watcher again and again on a socket that stays ready.
        private byte WatchModes(uint Requested)
        {
            BrovanSocket? HostSocket = _socket;
            if (HostSocket == null || _connectPending || ((int)_connectFailure < 0 && !HostSocket.Connected))
                return 0;

            byte Modes = 0;
            if (IsListening ? (Requested & AFD_POLL_ACCEPT) != 0 : (Requested & StreamReadEvents) != 0 && AwaitsRead(HostSocket))
                Modes |= HostSocketWatcher.WatchRead;

            if ((Requested & PollWriteEvents) != 0)
                Modes |= HostSocketWatcher.WatchWrite;

            return Modes;
        }

        private static int PollTimeoutMs(BinaryEmulator Instance, long Timeout)
        {
            return (int)Math.Min(Instance.WinHelper.TimeoutToMilliseconds(Timeout), int.MaxValue);
        }

        public NTSTATUS Handle(uint Ioctl, ref DeviceData Data, BinaryEmulator Instance)
        {
            NetworkAccessPolicy Policy = Instance.Settings.GetNetworkPolicy();
            if (!Policy.HasAnyAccess())
                return NTSTATUS.STATUS_NETWORK_UNREACHABLE;

            if (!IsAfdRequest(Ioctl))
                return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;

            _policy = Policy;

            int Request = DecodeRequest(Ioctl);

            try
            {
                return Request switch
                {
                    AFD_BIND => IoctlBind(ref Data, Instance),
                    AFD_CONNECT => IoctlConnect(ref Data, Instance),
                    AFD_START_LISTEN => IoctlListen(ref Data, Instance),
                    AFD_WAIT_FOR_LISTEN => IoctlWaitForListen(ref Data, Instance),
                    AFD_ACCEPT => IoctlAccept(ref Data, Instance),
                    AFD_SUPER_ACCEPT => IoctlSuperAccept(ref Data, Instance),
                    AFD_SEND => IoctlSend(ref Data, Instance),
                    AFD_RECEIVE => IoctlReceive(ref Data, Instance),
                    AFD_GET_ADDRESS => IoctlGetAddress(ref Data),
                    AFD_QUERY_HANDLES => IoctlQueryHandles(ref Data, Instance),
                    AFD_GET_REMOTE_ADDRESS => IoctlGetRemoteAddress(ref Data),
                    AFD_GET_CONTEXT => IoctlGetContext(ref Data),
                    AFD_SET_CONTEXT => IoctlSetContext(in Data),
                    AFD_GET_INFORMATION => IoctlGetInformation(ref Data, Instance),
                    AFD_SUPER_CONNECT => IoctlSuperConnect(ref Data, Instance),
                    AFD_POLL => IoctlPoll(ref Data, Instance),
                    AFD_SET_INFO => IoctlSetInfo(in Data),
                    AFD_PARTIAL_DISCONNECT => IoctlPartialDisconnect(in Data, Instance),
                    AFD_EVENT_SELECT => IoctlEventSelect(in Data, Instance),
                    AFD_ENUM_NETWORK_EVENTS => IoctlEnumNetworkEvents(ref Data, Instance),
                    AFD_RECEIVE_DATAGRAM => IoctlReceiveDatagram(ref Data, Instance),
                    AFD_SEND_DATAGRAM => IoctlSendDatagram(ref Data, Instance),
                    AFD_TRANSPORT_IOCTL => IoctlTransport(ref Data, Instance),
                    AFD_ROUTING_INTERFACE_QUERY => IoctlRoutingInterfaceQuery(ref Data, Instance),
                    AFD_ADDRESS_LIST_QUERY => IoctlAddressListQuery(ref Data, Instance),
                    AFD_ADDRESS_LIST_CHANGE => IoctlAddressListChange(in Data, Instance),
                    _ => ReportUnmodeled(Instance, Request)
                };
            }
            catch (Exception Ex)
            {
                Utils.LogError($"AFD request 0x{Request:X} failed on the host: {Ex.Message}");
                return NTSTATUS.STATUS_UNSUCCESSFUL;
            }
        }

        private static NTSTATUS ReportUnmodeled(BinaryEmulator Instance, int Request)
        {
            if ((Instance.Settings.Flags & LogFlags.General) != 0)
                Instance.TriggerEventMessage($"[!] AFD request not implemented: {Request}.", LogFlags.General);

            return NTSTATUS.STATUS_NOT_IMPLEMENTED;
        }

        internal static NTSTATUS HandleConnectHelper(uint Ioctl, ref DeviceData Data, BinaryEmulator Instance)
        {
            if (!Instance.Settings.GetNetworkPolicy().HasAnyAccess())
                return NTSTATUS.STATUS_NETWORK_UNREACHABLE;

            if (Ioctl != IoctlAfdConnect)
                return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;

            NTSTATUS Status = CheckConnectLengths(in Data, Instance);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Status = ResolveConnectEndpoint(Instance, ReadPtr(Instance, Data.InputBuffer, 2 * Instance.WinHelper.PointerSize), out AfdDevice? Endpoint);
            return Endpoint == null ? Status : StartConnect(Endpoint, ref Data, Instance);
        }

        private static NTSTATUS CheckConnectLengths(in DeviceData Data, BinaryEmulator Instance)
        {
            uint PointerSize = (uint)Instance.WinHelper.PointerSize;

            if (Data.OutputLength != 0 && Data.OutputLength < 2 * PointerSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Data.InputBuffer == null || GuestInputLength(in Data) < 3 * PointerSize)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS StartConnect(AfdDevice Endpoint, ref DeviceData Data, BinaryEmulator Instance)
        {
            int PointerSize = Instance.WinHelper.PointerSize;
            uint HeaderSize = 3 * (uint)PointerSize;
            uint InputLength = GuestInputLength(in Data);

            if (InputLength - HeaderSize < 2)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            IPEndPoint? Remote = ParseSockaddr(Data.InputBuffer, InputLength, (int)HeaderSize);
            if (Remote == null)
                return NTSTATUS.STATUS_INVALID_ADDRESS;

            if (Data.UserBuffer != 0 && !Instance.IsRegionMapped(Data.UserBuffer, 4))
                return NTSTATUS.STATUS_ACCESS_VIOLATION;

            // A root endpoint means a multipoint join, which uses another IOCTL.
            if (ReadPtr(Instance, Data.InputBuffer, PointerSize) != 0)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            BrovanSocket? Socket = Endpoint._socket;
            if (Endpoint._connectPending || Endpoint.IsListening || Socket == null || !Socket.IsBound ||
                (Socket.SocketType == SocketType.Stream && Socket.Connected))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (!TryScopeToHost(Instance, Remote, Local: false, out NTSTATUS Status))
                return Status;

            if (!IsEndpointAllowed(Instance, Remote))
                return NTSTATUS.STATUS_NETWORK_UNREACHABLE;

            if ((int)Endpoint._connectFailure < 0)
            {
                NTSTATUS Rebound = Endpoint.RebindAfterFailedConnect(Instance);
                if (Rebound != NTSTATUS.STATUS_SUCCESS)
                    return Rebound;

                Socket = Endpoint._socket!;
            }

            return new HostConnect(Instance, Endpoint, in Data, WritesStatus: true).Start(Socket, Remote);
        }

        private NTSTATUS IoctlSuperConnect(ref DeviceData Data, BinaryEmulator Instance)
        {
            uint InputLength = GuestInputLength(in Data);
            if (Data.InputBuffer == null || InputLength < SuperConnectMinInput)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            IPEndPoint? Remote = ParseSockaddr(Data.InputBuffer, InputLength, SuperConnectAddressOffset);
            if (Remote == null)
                return NTSTATUS.STATUS_INVALID_ADDRESS;

            if (!TryScopeToHost(Instance, Remote, Local: false, out NTSTATUS Status))
                return Status;

            HostConnect Connect = new HostConnect(Instance, this, in Data, WritesStatus: false);
            Status = Connect.CopySendData(in Data, Instance);

            if (Status == NTSTATUS.STATUS_SUCCESS)
                Status = CheckSuperConnectEndpoint();

            if (Status == NTSTATUS.STATUS_SUCCESS && !IsEndpointAllowed(Instance, Remote))
                Status = NTSTATUS.STATUS_NETWORK_UNREACHABLE;

            if (Status == NTSTATUS.STATUS_SUCCESS && (int)_connectFailure < 0)
                Status = RebindAfterFailedConnect(Instance);

            if (Status != NTSTATUS.STATUS_SUCCESS)
            {
                Connect.ReleaseSendData();
                return Status;
            }

            return Connect.Start(_socket!, Remote);
        }

        private NTSTATUS CheckSuperConnectEndpoint()
        {
            if (_connectPending || IsListening || _socket == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (_socket.Connected)
                return NTSTATUS.STATUS_CONNECTION_ACTIVE;

            return _socket.SocketType == SocketType.Stream && _socket.IsBound ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_INVALID_PARAMETER;
        }

        // tcpip fails this connect after it pends.
        private bool HasNoPathTo(BrovanSocket Socket, IPEndPoint Remote) =>
            _v6Only && Socket.AddressFamily == AddressFamily.InterNetworkV6 && Remote.Address.IsIPv4MappedToIPv6;

        // A host can replace a socket that failed to connect with an unbound one. AFD keeps the endpoint bound.
        private NTSTATUS RebindAfterFailedConnect(BinaryEmulator Instance)
        {
            try
            {
                EndPoint? Local = _socket?.LocalEndPoint;
                if (Local == null)
                    return NTSTATUS.STATUS_INVALID_PARAMETER;

                ReleaseSocket(Instance);
                EnsureSocket();
                _socket!.Bind(Local);
                return NTSTATUS.STATUS_SUCCESS;
            }
            catch (Exception Ex)
            {
                return Ex is SocketException SocketEx ? MapSocketError(SocketEx.SocketErrorCode) : NTSTATUS.STATUS_UNSUCCESSFUL;
            }
        }

        private static NTSTATUS ResolveConnectEndpoint(BinaryEmulator Instance, ulong Handle, out AfdDevice? Endpoint)
        {
            Endpoint = null;

            if (HandleManager.IsCurrentProcessPseudoHandle(Handle) || HandleManager.IsCurrentThreadPseudoHandle(Handle))
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

            if (!Instance.WinHelper.HandleManager.TryGetHandle(Handle, out HandleEntry Entry) || Entry.Object == null)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            if (Entry.Object is not WinFile File)
                return NTSTATUS.STATUS_OBJECT_TYPE_MISMATCH;

            if (File.Handler?.Target is not AfdDevice Device)
                return NTSTATUS.STATUS_INVALID_HANDLE;

            Endpoint = Device;
            return NTSTATUS.STATUS_SUCCESS;
        }

        private static NTSTATUS MapSocketError(SocketError Error) => Error switch
        {
            SocketError.Success => NTSTATUS.STATUS_SUCCESS,
            SocketError.ConnectionRefused => NTSTATUS.STATUS_CONNECTION_REFUSED,
            SocketError.TimedOut => NTSTATUS.STATUS_IO_TIMEOUT,
            SocketError.NetworkUnreachable => NTSTATUS.STATUS_NETWORK_UNREACHABLE,
            SocketError.HostUnreachable => NTSTATUS.STATUS_HOST_UNREACHABLE,
            SocketError.HostDown => NTSTATUS.STATUS_HOST_DOWN,
            SocketError.ConnectionReset => NTSTATUS.STATUS_CONNECTION_RESET,
            SocketError.ConnectionAborted => NTSTATUS.STATUS_CONNECTION_ABORTED,
            SocketError.AddressAlreadyInUse => NTSTATUS.STATUS_ADDRESS_ALREADY_EXISTS,
            SocketError.AddressNotAvailable => NTSTATUS.STATUS_INVALID_ADDRESS_COMPONENT,
            SocketError.AccessDenied => NTSTATUS.STATUS_ACCESS_DENIED,
            SocketError.OperationAborted => NTSTATUS.STATUS_CANCELLED,
            SocketError.Shutdown => NTSTATUS.STATUS_PIPE_DISCONNECTED,
            SocketError.MessageSize => NTSTATUS.STATUS_INVALID_BUFFER_SIZE,
            _ => NTSTATUS.STATUS_UNSUCCESSFUL
        };

        internal readonly struct PollEntry
        {
            internal readonly ulong Handle;
            internal readonly uint Events;
            internal readonly AfdDevice Endpoint;

            internal PollEntry(ulong Handle, uint Events, AfdDevice Endpoint)
            {
                this.Handle = Handle;
                this.Events = Events;
                this.Endpoint = Endpoint;
            }
        }

        internal sealed class PendingPoll : ParkedIoRequest
        {
            internal readonly WinPendingIo Io;
            internal readonly ulong Output;
            internal readonly PollEntry[] Entries;
            internal readonly long Timeout;
            internal readonly uint ExclusiveField;
            internal readonly bool Exclusive;
            internal readonly long Deadline;

            internal PendingPoll(BinaryEmulator Instance, in DeviceData Data, PollEntry[] Entries, long Timeout, uint ExclusiveField, bool Exclusive, long Deadline)
            {
                Io = WinPendingIo.Start(in Data, Instance.CurrentThreadId);
                Output = Data.UserBuffer;
                this.Entries = Entries;
                this.Timeout = Timeout;
                this.ExclusiveField = ExclusiveField;
                this.Exclusive = Exclusive;
                this.Deadline = Deadline;
            }

            internal override WinFile File => Io.File;

            internal override string WaitLabel => "afd-poll";
        }

        internal sealed class PendingTransfer : ParkedIoRequest
        {
            internal readonly WinPendingIo Io;
            internal readonly AfdDevice Endpoint;
            internal readonly bool Send;
            internal readonly bool Peek;
            internal readonly TransferBuffers Buffers;
            internal IPEndPoint? To { get; init; }
            internal SenderName Sender { get; init; }
            internal int Sent;

            // AfdBReceive gave it to the transport, not to the AFD queue.
            internal bool Posted;

            internal long Sequence;
            internal PendingTransfer? Previous;
            internal PendingTransfer? Next;

            internal PendingTransfer(BinaryEmulator Instance, in DeviceData Data, AfdDevice Endpoint, bool Send, bool Peek, in TransferBuffers Buffers, int Sent)
            {
                Io = WinPendingIo.Start(in Data, Instance.CurrentThreadId);
                this.Endpoint = Endpoint;
                this.Send = Send;
                this.Peek = Peek;
                this.Buffers = Buffers;
                this.Sent = Sent;
            }

            internal override WinFile File => Io.File;

            internal override string WaitLabel => Send ? "afd-send" : "afd-receive";
        }

        internal sealed class PendingAccept : ParkedIoRequest
        {
            internal readonly WinPendingIo Io;
            internal readonly AfdDevice Listener;

            // Null for AFD_WAIT_FOR_LISTEN.
            internal readonly AfdDevice? Target;
            internal readonly ulong Output;
            internal readonly uint OutputLength;
            internal readonly bool FixAddressAlignment;
            internal readonly uint ReceiveLength;
            internal readonly uint LocalLength;
            internal readonly uint RemoteLength;

            // The connection is in Target, and the request waits for its first data.
            internal bool Accepted;

            internal PendingAccept(BinaryEmulator Instance, in DeviceData Data, AfdDevice Listener, AfdDevice Target, bool FixAddressAlignment,
                uint ReceiveLength, uint LocalLength, uint RemoteLength)
                : this(Instance, in Data, Listener)
            {
                this.Target = Target;
                this.FixAddressAlignment = FixAddressAlignment;
                this.ReceiveLength = ReceiveLength;
                this.LocalLength = LocalLength;
                this.RemoteLength = RemoteLength;
            }

            internal PendingAccept(BinaryEmulator Instance, in DeviceData Data, AfdDevice Listener)
            {
                Io = WinPendingIo.Start(in Data, Instance.CurrentThreadId);
                Output = Data.UserBuffer;
                OutputLength = Data.OutputLength;
                this.Listener = Listener;
            }

            internal AfdDevice WaitsOn => Accepted ? Target! : Listener;

            internal override WinFile File => Io.File;

            internal override string WaitLabel => Target == null ? "afd-wait-listen" : Accepted ? "afd-accept-receive" : "afd-accept";
        }

        // NT: an endpoint records its events with or without a select, and a select on a recorded event signals at once.
        internal sealed class EndpointEvents
        {
            private const int EventCount = 13;

            // AFD_ENUM_NETWORK_EVENTS_INFO: the events, then one status for each event bit.
            internal const int OutputBytes = sizeof(uint) * (1 + EventCount);

            private readonly NTSTATUS[] Statuses = new NTSTATUS[EventCount];
            private WinEvent? Event;
            private uint Recorded;

            internal uint Selected { get; private set; }

            internal void Select(WinEvent? NewEvent, uint Events)
            {
                NewEvent?.MarkKept();
                Event?.ReleaseKept();
                Event = NewEvent;
                Selected = Events;
                if ((Recorded & Events) != 0)
                    Event?.SetState(true);
            }

            internal void Record(uint Events, NTSTATUS Status)
            {
                uint Before = Recorded;
                Recorded |= Events;
                SetStatuses(Events, Status);
                if ((Selected & Events & ~Before) != 0)
                    Event?.SetState(true);
            }

            internal void Forget(uint Events)
            {
                Recorded &= ~Events;
                SetStatuses(Events, NTSTATUS.STATUS_SUCCESS);
            }

            internal void Take(Span<byte> Output)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Output, Recorded & Selected);
                for (int i = 0; i < EventCount; i++)
                    BinaryPrimitives.WriteUInt32LittleEndian(Output.Slice(sizeof(uint) * (1 + i)), (uint)Statuses[i]);

                Recorded &= ~Selected;
            }

            private void SetStatuses(uint Events, NTSTATUS Status)
            {
                for (uint Left = Events; Left != 0; Left &= Left - 1)
                    Statuses[BitOperations.TrailingZeroCount(Left)] = Status;
            }
        }

        internal sealed class EndpointWaits
        {
            internal readonly List<PendingPoll> Polls = new();
            internal readonly List<PendingTransfer> Receives = new();
            internal readonly List<PendingTransfer> Sends = new();
            internal readonly List<PendingAccept> Accepts = new();

            internal PendingTransfer? FirstTransfer(int SkipReceives = 0, int SkipSends = 0)
            {
                PendingTransfer? Receive = SkipReceives < Receives.Count ? Receives[SkipReceives] : null;
                PendingTransfer? Send = SkipSends < Sends.Count ? Sends[SkipSends] : null;
                if (Receive == null)
                    return Send;

                return Send == null || Receive.Sequence < Send.Sequence ? Receive : Send;
            }
        }

        internal sealed class PendingRequests : IDisposable
        {
            private readonly List<PendingPoll> Polls = new();
            private readonly List<PendingAccept> Accepts = new();
            private readonly List<AfdDevice> ReadyEndpoints = new();
            private PendingTransfer? FirstTransfer;
            private PendingTransfer? LastTransfer;
            private HostSocketWatcher? Watcher;
            private long EarliestDeadline = -1;
            private long NextSequence;
            private int Selects;

            internal bool HasPending => Polls.Count != 0 || Accepts.Count != 0 || FirstTransfer != null || Selects != 0;

            internal bool HasWork => HasPending || (Watcher != null && Watcher.HasReady);

            internal int DelayMs(BinaryEmulator Instance)
            {
                if (Watcher is { HasReady: true })
                    return HostWorkDelay.Due;

                long Deadline = Volatile.Read(ref EarliestDeadline);
                return Deadline >= 0 ? HostWorkDelay.Until(Deadline, Instance.EmulatedTickCount64) : HostWorkDelay.Quiet;
            }

            internal NTSTATUS Pend(BinaryEmulator Instance, PendingPoll Poll)
            {
                if (!TryStartWatcher(Instance))
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                Polls.Add(Poll);
                if (Poll.Deadline >= 0 && (EarliestDeadline < 0 || Poll.Deadline < EarliestDeadline))
                    EarliestDeadline = Poll.Deadline;

                for (int i = 0; i < Poll.Entries.Length; i++)
                {
                    AfdDevice Endpoint = Poll.Entries[i].Endpoint;
                    List<PendingPoll> Subscribed = Endpoint._waits.Polls;
                    if (!Subscribed.Contains(Poll))
                        Subscribed.Add(Poll);

                    Watcher!.WatchAlso(Endpoint, Endpoint._socket, Endpoint.WatchModes(Poll.Entries[i].Events));
                }

                return Park(Instance, Poll, in Poll.Io);
            }

            internal NTSTATUS Pend(BinaryEmulator Instance, PendingTransfer Transfer)
            {
                if (!TryStartWatcher(Instance))
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                EndpointWaits Waits = Transfer.Endpoint._waits;
                Transfer.Posted = !Transfer.Send && !Transfer.Peek && Transfer.Buffers.Total != 0 && !HasQueuedReceive(Waits);
                Transfer.Sequence = NextSequence++;
                (Transfer.Send ? Waits.Sends : Waits.Receives).Add(Transfer);
                Link(Transfer);
                Watcher!.WatchAlso(Transfer.Endpoint, Transfer.Endpoint._socket, TransferModes(Transfer));
                return Park(Instance, Transfer, in Transfer.Io);
            }

            // NT: a waiting connection is taken on the next pass, so the call still pends.
            internal NTSTATUS Pend(BinaryEmulator Instance, PendingAccept Accept)
            {
                if (!TryStartWatcher(Instance))
                {
                    if (Accept.Target != null)
                        Accept.Target._superAcceptTarget = false;

                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;
                }

                Accepts.Add(Accept);
                Accept.Listener._waits.Accepts.Add(Accept);
                Watcher!.WatchAlso(Accept.Listener, Accept.Listener._socket, HostSocketWatcher.WatchRead);
                return Park(Instance, Accept, in Accept.Io);
            }

            internal NTSTATUS Select(BinaryEmulator Instance, AfdDevice Endpoint, WinEvent? Event, uint Events)
            {
                if (Events != 0 && !TryStartWatcher(Instance))
                    return NTSTATUS.STATUS_INSUFFICIENT_RESOURCES;

                SetSelect(Endpoint, Event, Events);
                Recheck(Instance, Endpoint);
                return NTSTATUS.STATUS_SUCCESS;
            }

            private void SetSelect(AfdDevice Endpoint, WinEvent? Event, uint Events)
            {
                Selects += (Events != 0 ? 1 : 0) - (Endpoint._events.Selected != 0 ? 1 : 0);
                Endpoint._events.Select(Event, Events);
            }

            private static bool IsWatched(AfdDevice Endpoint) => Endpoint._events.Selected != 0 || Endpoint._waits.Polls.Count != 0;

            // The guest's own request can change what the host socket shows.
            internal void Reselect(BinaryEmulator Instance, AfdDevice Endpoint)
            {
                if (IsWatched(Endpoint))
                    Recheck(Instance, Endpoint);
            }

            private static NTSTATUS Park(BinaryEmulator Instance, ParkedIoRequest Request, in WinPendingIo Io)
            {
                Io.Event?.MarkKept();
                if (Io.File.Synchronous)
                    Instance.WinHelper.ParkForIoRequest(Request);

                return NTSTATUS.STATUS_PENDING;
            }

            private bool TryStartWatcher(BinaryEmulator Instance)
            {
                Watcher ??= new HostSocketWatcher(Instance.WakeSignal);
                return Watcher.TryStart();
            }

            private static byte TransferModes(PendingTransfer Transfer) =>
                Transfer.Send ? HostSocketWatcher.WatchWrite : HostSocketWatcher.WatchRead;

            // AFD keeps the sends and the receives of one endpoint in order.
            internal bool HasTransfer(AfdDevice Endpoint, bool Send) => (Send ? Endpoint._waits.Sends : Endpoint._waits.Receives).Count != 0;

            internal bool HasAccept(AfdDevice Listener) => Listener._waits.Accepts.Count != 0;

            private static bool HasQueuedReceive(EndpointWaits Waits)
            {
                for (int i = 0; i < Waits.Receives.Count; i++)
                {
                    if (!Waits.Receives[i].Posted)
                        return true;
                }

                return false;
            }

            internal void Service(BinaryEmulator Instance)
            {
                if (Watcher != null && Watcher.HasReady)
                {
                    Watcher.TakeReady(ReadyEndpoints);
                    for (int i = 0; i < ReadyEndpoints.Count; i++)
                        Recheck(Instance, ReadyEndpoints[i]);

                    ReadyEndpoints.Clear();
                }

                if (EarliestDeadline >= 0 && BinaryEmulator.IsDeadlineExpired(EarliestDeadline, Instance.EmulatedTickCount64))
                    EndExpiredPolls(Instance);
            }

            internal void Recheck(BinaryEmulator Instance, AfdDevice Endpoint)
            {
                EndpointWaits Waits = Endpoint._waits;
                FinishInOrder(Instance, Waits.Receives);
                FinishInOrder(Instance, Waits.Sends);

                // Accepts on one listener complete in issue order.
                bool AcceptWaits = false;
                for (int i = 0; i < Waits.Accepts.Count;)
                {
                    PendingAccept Accept = Waits.Accepts[i];
                    if (AcceptWaits && !Accept.Accepted)
                    {
                        i++;
                        continue;
                    }

                    bool WasAccepted = Accept.Accepted;
                    if (TryFinish(Instance, Accept))
                    {
                        if (!WasAccepted && Accept.Target != null)
                            Recheck(Instance, Accept.Target);

                        continue;
                    }

                    if (Accept.Accepted && !WasAccepted)
                    {
                        Waits.Accepts.RemoveAt(i);
                        Accept.Target!._waits.Accepts.Add(Accept);
                        Watch(Accept.Target);
                        continue;
                    }

                    if (!Accept.Accepted)
                        AcceptWaits = true;

                    i++;
                }

                for (int i = 0; i < Waits.Polls.Count;)
                {
                    PendingPoll Poll = Waits.Polls[i];
                    if (!Instance.WinHelper.IsPendingIoLive(in Poll.Io))
                        Finish(Instance, Poll, NTSTATUS.STATUS_CANCELLED);
                    else if (!TryEndReady(Instance, Poll, null))
                        i++;
                }

                Endpoint.RecordReadiness();
                Watch(Endpoint);
            }

            private void FinishInOrder(BinaryEmulator Instance, List<PendingTransfer> Queue)
            {
                while (Queue.Count != 0 && TryFinish(Instance, Queue[0]))
                {
                }
            }

            internal void Rearm(AfdDevice Endpoint)
            {
                if (IsWatched(Endpoint))
                    Watch(Endpoint);
            }

            private void Watch(AfdDevice Endpoint)
            {
                if (Watcher == null)
                    return;

                byte Modes = Endpoint.SelectModes();
                EndpointWaits Waits = Endpoint._waits;
                for (int i = 0; i < Waits.Polls.Count; i++)
                {
                    PollEntry[] Entries = Waits.Polls[i].Entries;
                    for (int e = 0; e < Entries.Length; e++)
                    {
                        if (ReferenceEquals(Entries[e].Endpoint, Endpoint))
                            Modes |= Endpoint.WatchModes(Entries[e].Events);
                    }
                }

                if (Waits.Receives.Count != 0 || Waits.Accepts.Count != 0)
                    Modes |= HostSocketWatcher.WatchRead;

                if (Waits.Sends.Count != 0)
                    Modes |= HostSocketWatcher.WatchWrite;

                Watcher.Watch(Endpoint, Endpoint._socket, Modes);
            }

            private bool TryFinish(BinaryEmulator Instance, PendingAccept Accept)
            {
                if (!Instance.WinHelper.IsPendingIoLive(in Accept.Io))
                {
                    Retire(Instance, Accept, NTSTATUS.STATUS_CANCELLED, 0);
                    return true;
                }

                NTSTATUS Status;
                ulong Received;
                if (Accept.Target == null)
                {
                    if (!Accept.Listener.TryTakeListen(Instance, Accept, out Status, out Received))
                        return false;

                    Retire(Instance, Accept, Status, Received);
                    return true;
                }

                if (!Accept.Accepted)
                {
                    if (!Accept.Listener.TryTakeConnection(Instance, Accept, out Status))
                        return false;

                    if (Status != NTSTATUS.STATUS_SUCCESS || Accept.ReceiveLength == 0)
                    {
                        Retire(Instance, Accept, Status, 0);
                        return true;
                    }

                    Accept.Accepted = true;
                }

                try
                {
                    if (!Accept.Target.TryReceive(Instance, new TransferBuffers(Accept.Output, Accept.ReceiveLength), Peek: false, default, out Status, out Received))
                        return false;
                }
                catch (Exception Ex)
                {
                    Utils.LogError($"AFD {Accept.WaitLabel} failed on the host: {Ex.Message}");
                    Status = NTSTATUS.STATUS_UNSUCCESSFUL;
                    Received = 0;
                }

                Retire(Instance, Accept, Status, Received);
                return true;
            }

            private bool TryFinish(BinaryEmulator Instance, PendingTransfer Transfer)
            {
                if (!Instance.WinHelper.IsPendingIoLive(in Transfer.Io))
                {
                    Retire(Instance, Transfer, NTSTATUS.STATUS_CANCELLED, 0);
                    return true;
                }

                NTSTATUS Status;
                ulong Information;
                try
                {
                    if (Transfer.Send)
                    {
                        if (!Transfer.Endpoint.TrySend(Instance, in Transfer.Buffers, Transfer.To, ref Transfer.Sent, out Status))
                            return false;

                        Information = (ulong)Transfer.Sent;
                    }
                    else if (!Transfer.Endpoint.TryReceive(Instance, in Transfer.Buffers, Transfer.Peek, Transfer.Sender, out Status, out Information))
                    {
                        return false;
                    }
                }
                catch (Exception Ex)
                {
                    Utils.LogError($"AFD {Transfer.WaitLabel} failed on the host: {Ex.Message}");
                    Status = NTSTATUS.STATUS_UNSUCCESSFUL;
                    Information = 0;
                }

                Retire(Instance, Transfer, Status, Information);
                return true;
            }

            private void EndExpiredPolls(BinaryEmulator Instance)
            {
                long Tick = Instance.EmulatedTickCount64;
                long Next = -1;
                for (int i = 0; i < Polls.Count;)
                {
                    PendingPoll Poll = Polls[i];
                    if (BinaryEmulator.IsDeadlineExpired(Poll.Deadline, Tick))
                    {
                        Finish(Instance, Poll, NTSTATUS.STATUS_TIMEOUT);
                        continue;
                    }

                    if (Poll.Deadline >= 0 && (Next < 0 || Poll.Deadline < Next))
                        Next = Poll.Deadline;

                    i++;
                }

                EarliestDeadline = Next;
            }

            internal void ReplaceExclusive(BinaryEmulator Instance, AfdDevice Endpoint)
            {
                List<PendingPoll> Subscribed = Endpoint._waits.Polls;
                for (int i = 0; i < Subscribed.Count; i++)
                {
                    PendingPoll Replaced = Subscribed[i];
                    if (!Replaced.Exclusive)
                        continue;

                    Finish(Instance, Replaced, NTSTATUS.STATUS_SUCCESS);
                    return;
                }
            }

            // AfdBeginAbort
            internal void ConnectionAborted(BinaryEmulator Instance, AfdDevice Endpoint)
            {
                EndTransfers(Instance, Endpoint, Datagram: false);
                Endpoint.CloseHostSocket(Instance);
                Endpoint.Report(AFD_POLL_ABORT | AFD_POLL_SEND);
                Recheck(Instance, Endpoint);
            }

            private void EndTransfers(BinaryEmulator Instance, AfdDevice Endpoint, bool Datagram)
            {
                while (Endpoint._waits.FirstTransfer() is PendingTransfer Transfer)
                {
                    NTSTATUS Status = Datagram ? NTSTATUS.STATUS_CANCELLED :
                        Transfer.Posted ? NTSTATUS.STATUS_CONNECTION_ABORTED : NTSTATUS.STATUS_LOCAL_DISCONNECT;
                    Retire(Instance, Transfer, Status, 0);
                }
            }

            // AfdCleanupCore
            internal void EndpointClosed(BinaryEmulator Instance, AfdDevice Endpoint)
            {
                Endpoint._events.Record(AFD_POLL_LOCAL_CLOSE, NTSTATUS.STATUS_SUCCESS);
                SetSelect(Endpoint, null, 0);

                bool Datagram = Endpoint._socket?.SocketType == SocketType.Dgram;
                EndpointWaits Waits = Endpoint._waits;
                while (Waits.Polls.Count != 0)
                {
                    PendingPoll Poll = Waits.Polls[0];
                    if (!TryEndReady(Instance, Poll, Endpoint))
                    {
                        Forget(Poll);
                        Poll.Io.Event?.ReleaseKept();
                    }
                }

                EndTransfers(Instance, Endpoint, Datagram);
                for (int i = 0; i < Accepts.Count;)
                {
                    PendingAccept Accept = Accepts[i];
                    if (ReferenceEquals(Accept.WaitsOn, Endpoint) || ReferenceEquals(Accept.Target, Endpoint))
                        Retire(Instance, Accept, NTSTATUS.STATUS_CANCELLED, 0);
                    else
                        i++;
                }

                Endpoint.ReleaseSocket(Instance);
            }

            internal void ReleaseSocket(AfdDevice Endpoint, BrovanSocket Socket)
            {
                if (Watcher != null)
                    Watcher.Release(Endpoint, Socket);
                else
                    Socket.Dispose();
            }

            internal int Cancel(BinaryEmulator Instance, WinFile File, ulong IoStatusBlock, int ThreadId)
            {
                int Cancelled = 0;
                for (int i = 0; i < Polls.Count;)
                {
                    PendingPoll Poll = Polls[i];
                    if (Matches(in Poll.Io, File, IoStatusBlock, ThreadId))
                    {
                        Finish(Instance, Poll, NTSTATUS.STATUS_CANCELLED);
                        Cancelled++;
                    }
                    else
                    {
                        i++;
                    }
                }

                if (File.Handler?.Target is AfdDevice Endpoint)
                {
                    int Receive = 0;
                    int Send = 0;
                    while (Endpoint._waits.FirstTransfer(Receive, Send) is PendingTransfer Transfer)
                    {
                        if (Matches(in Transfer.Io, File, IoStatusBlock, ThreadId))
                        {
                            Retire(Instance, Transfer, NTSTATUS.STATUS_CANCELLED, 0);
                            Cancelled++;
                        }
                        else if (Transfer.Send)
                        {
                            Send++;
                        }
                        else
                        {
                            Receive++;
                        }
                    }
                }

                for (int i = 0; i < Accepts.Count;)
                {
                    PendingAccept Accept = Accepts[i];
                    if (Matches(in Accept.Io, File, IoStatusBlock, ThreadId))
                    {
                        Retire(Instance, Accept, NTSTATUS.STATUS_CANCELLED, 0);
                        Cancelled++;
                    }
                    else
                    {
                        i++;
                    }
                }

                return Cancelled;
            }

            internal static bool Matches(in WinPendingIo Io, WinFile File, ulong IoStatusBlock, int ThreadId) =>
                ReferenceEquals(Io.File, File) && (IoStatusBlock == 0 || Io.IoStatusBlock == IoStatusBlock) && (ThreadId < 0 || Io.ThreadId == ThreadId);

            internal void CancelThread(BinaryEmulator Instance, int ThreadId)
            {
                for (int i = 0; i < Polls.Count;)
                {
                    PendingPoll Poll = Polls[i];
                    if (Poll.Io.ThreadId == ThreadId && !WinSysHelper.CompletesToPort(in Poll.Io))
                        Finish(Instance, Poll, NTSTATUS.STATUS_CANCELLED);
                    else
                        i++;
                }

                PendingTransfer? Transfer = FirstTransfer;
                while (Transfer != null)
                {
                    PendingTransfer? Next = Transfer.Next;
                    if (Transfer.Io.ThreadId == ThreadId && !WinSysHelper.CompletesToPort(in Transfer.Io))
                        Retire(Instance, Transfer, NTSTATUS.STATUS_CANCELLED, 0);

                    Transfer = Next;
                }

                for (int i = 0; i < Accepts.Count;)
                {
                    PendingAccept Accept = Accepts[i];
                    if (Accept.Io.ThreadId == ThreadId && !WinSysHelper.CompletesToPort(in Accept.Io))
                        Retire(Instance, Accept, NTSTATUS.STATUS_CANCELLED, 0);
                    else
                        i++;
                }
            }

            public void Dispose() => Watcher?.Dispose();

            // The guest runs no more, so its requests end without an answer.
            internal void ReleaseAll(BinaryEmulator Instance)
            {
                while (Polls.Count != 0)
                {
                    PendingPoll Poll = Polls[Polls.Count - 1];
                    Forget(Poll);
                    Poll.Io.Event?.ReleaseKept();
                }

                while (FirstTransfer is PendingTransfer Transfer)
                {
                    Unlink(Transfer);
                    Transfer.Buffers.Release();
                    Transfer.Io.Event?.ReleaseKept();
                }

                foreach (PendingAccept Accept in Accepts)
                    Accept.Io.Event?.ReleaseKept();

                Accepts.Clear();
                foreach (AfdDevice Endpoint in EndpointsOf(Instance))
                {
                    SetSelect(Endpoint, null, 0);
                    Endpoint.ReleaseSocket(Instance);
                    Endpoint.Dispose();
                }
            }

            private bool TryEndReady(BinaryEmulator Instance, PendingPoll Poll, AfdDevice? Closing)
            {
                int PointerSize = Instance.WinHelper.PointerSize;
                Span<byte> Output = Instance.WinHelper.Shared.GetSpan((ulong)PollOutputBytes(Poll.Entries.Length, PointerSize));
                int Ready = FillPollOutput(Output, Poll.Entries, Closing, PointerSize);
                if (Ready == 0)
                    return false;

                Finish(Instance, Poll, NTSTATUS.STATUS_SUCCESS, Output, Ready);
                return true;
            }

            private void Finish(BinaryEmulator Instance, PendingPoll Poll, NTSTATUS Status) =>
                Finish(Instance, Poll, Status, Instance.WinHelper.Shared.GetSpan(PollHeaderSize), 0);

            private void Finish(BinaryEmulator Instance, PendingPoll Poll, NTSTATUS Status, Span<byte> Output, int Ready)
            {
                Forget(Poll);
                End(Instance, Poll, Status, Output, Ready);
            }

            private void Forget(PendingPoll Poll)
            {
                if (!Polls.Remove(Poll))
                    return;

                for (int i = 0; i < Poll.Entries.Length; i++)
                    Poll.Entries[i].Endpoint._waits.Polls.Remove(Poll);
            }

            private void Retire(BinaryEmulator Instance, PendingTransfer Transfer, NTSTATUS Status, ulong Information)
            {
                EndpointWaits Waits = Transfer.Endpoint._waits;
                if ((Transfer.Send ? Waits.Sends : Waits.Receives).Remove(Transfer))
                    Unlink(Transfer);

                End(Instance, Transfer, Status, Information);
            }

            private void Retire(BinaryEmulator Instance, PendingAccept Accept, NTSTATUS Status, ulong Information)
            {
                if (Accepts.Remove(Accept))
                {
                    Accept.Listener._waits.Accepts.Remove(Accept);
                    Accept.Target?._waits.Accepts.Remove(Accept);
                }

                End(Instance, Accept, Status, Information);
            }

            private void Link(PendingTransfer Transfer)
            {
                Transfer.Previous = LastTransfer;
                Transfer.Next = null;
                if (LastTransfer != null)
                    LastTransfer.Next = Transfer;
                else
                    FirstTransfer = Transfer;

                LastTransfer = Transfer;
            }

            private void Unlink(PendingTransfer Transfer)
            {
                if (Transfer.Previous != null)
                    Transfer.Previous.Next = Transfer.Next;
                else
                    FirstTransfer = Transfer.Next;

                if (Transfer.Next != null)
                    Transfer.Next.Previous = Transfer.Previous;
                else
                    LastTransfer = Transfer.Previous;

                Transfer.Previous = null;
                Transfer.Next = null;
            }

            // AFD sets Information on an error too, but copies no output.
            private static void End(BinaryEmulator Instance, PendingPoll Poll, NTSTATUS Status, Span<byte> Output, int Ready)
            {
                int Length = PollOutputBytes(Ready, Instance.WinHelper.PointerSize);
                if (((uint)Status >> 30) != 3 && Instance.WinHelper.IsPendingIoLive(in Poll.Io))
                {
                    WritePollHeader(Output, Poll.Timeout, (uint)Ready, Poll.ExclusiveField);
                    if (!Instance.WriteMemory(Poll.Output, Output.Slice(0, Length)))
                    {
                        Status = NTSTATUS.STATUS_ACCESS_VIOLATION;
                        Length = 0;
                    }
                }

                Poll.Complete(Instance, Status);
                Instance.WinHelper.CompletePendingIo(in Poll.Io, Status, (ulong)Length);
                Poll.Io.Event?.ReleaseKept();
            }

            private static void End(BinaryEmulator Instance, PendingTransfer Transfer, NTSTATUS Status, ulong Information)
            {
                if (((uint)Status >> 30) == 3)
                    Information = 0;

                Transfer.Complete(Instance, Status);
                Transfer.Buffers.Release();
                Instance.WinHelper.CompletePendingIo(in Transfer.Io, Status, Information);
                Transfer.Io.Event?.ReleaseKept();
            }

            private static void End(BinaryEmulator Instance, PendingAccept Accept, NTSTATUS Status, ulong Information)
            {
                if (((uint)Status >> 30) == 3)
                    Information = 0;

                if (Accept.Target != null)
                    Accept.Target._superAcceptTarget = false;

                Accept.Complete(Instance, Status);
                Instance.WinHelper.CompletePendingIo(in Accept.Io, Status, Information);
                Accept.Io.Event?.ReleaseKept();
            }
        }

        // NT: data, end of stream and an abort all report as receive readiness.
        private bool TryArmRead(HostSocketWatcher Watcher, BrovanSocket Socket)
        {
            if (_selectReads || IsListening || Socket.SocketType != SocketType.Stream || !Socket.Connected)
                return false;

            if (_readArm == null || !ReferenceEquals(_readArm.Socket, Socket))
            {
                _readArm?.Release();
                _readArm = new ReadArm(Watcher, this, Socket);
            }

            if (!_readArm.TryStart(out bool CompletedAtOnce))
            {
                _readArm = null;
                _selectReads = true;
                return false;
            }

            if (CompletedAtOnce)
            {
                // Unless select agrees, this wait would end again on every pass.
                bool Readable;
                try
                {
                    Readable = Socket.Poll(0, SelectMode.SelectRead);
                }
                catch (Exception Ex) when (Ex is SocketException or ObjectDisposedException)
                {
                    Readable = false;
                }

                if (!Readable)
                {
                    _readArm.Release();
                    _readArm = null;
                    _selectReads = true;
                    return false;
                }

                Watcher.Publish(this);
            }

            return true;
        }

        // A zero-byte receive ends on data, end of stream or an error and leaves the data queued, so the
        // connection takes no Select slot.
        private sealed class ReadArm
        {
            private const int Idle = 0;
            private const int InFlight = 1;
            private const int Released = 2;

            private readonly HostSocketWatcher Watcher;
            private readonly AfdDevice Endpoint;
            internal readonly BrovanSocket Socket;
            private readonly SocketAsyncEventArgs Args = new();
            private int State;
            private volatile SocketError LastError;

            internal SocketError Error => LastError;

            internal ReadArm(HostSocketWatcher Watcher, AfdDevice Endpoint, BrovanSocket Socket)
            {
                this.Watcher = Watcher;
                this.Endpoint = Endpoint;
                this.Socket = Socket;
                Args.SetBuffer(Array.Empty<byte>(), 0, 0);
                Args.UserToken = this;
                Args.Completed += OnCompleted;
            }

            internal bool TryStart(out bool CompletedAtOnce)
            {
                CompletedAtOnce = false;
                if (Interlocked.CompareExchange(ref State, InFlight, Idle) != Idle)
                    return true;

                try
                {
                    if (Socket.ReceiveAsync(Args))
                        return true;
                }
                catch (Exception Ex)
                {
                    Utils.LogError($"AFD host receive wait failed: {Ex.Message}");
                    Volatile.Write(ref State, Released);
                    Args.Dispose();
                    return false;
                }

                LastError = Args.SocketError;
                Volatile.Write(ref State, Idle);
                CompletedAtOnce = true;
                return true;
            }

            private static void OnCompleted(object? Sender, SocketAsyncEventArgs Completed)
            {
                ReadArm Arm = (ReadArm)Completed.UserToken!;
                Arm.LastError = Completed.SocketError;
                if (Interlocked.CompareExchange(ref Arm.State, Idle, InFlight) == InFlight)
                    Arm.Watcher.Publish(Arm.Endpoint);
                else
                    Arm.Args.Dispose();
            }

            // A wait in flight ends when its socket is disposed and frees Args then.
            internal void Release()
            {
                if (Interlocked.Exchange(ref State, Released) == Idle)
                    Args.Dispose();
            }
        }

        // Host thread. Touch only host sockets, this state and the wake counter.
        internal sealed class HostSocketWatcher : IDisposable
        {
            internal const byte WatchRead = 1;
            internal const byte WatchWrite = 2;

            // .NET refuses a longer list. The wake socket takes one slot of the read list.
            private const int MaxSelectSockets = 65535;

            private readonly object Gate = new();
            private readonly WakeSignal Wake;
            private readonly Dictionary<AfdDevice, (BrovanSocket Socket, byte Modes)> Armed = new();
            private readonly Dictionary<Socket, AfdDevice> Selecting = new();
            private readonly List<BrovanSocket> Orphans = new();
            private readonly List<AfdDevice> Ready = new();
            private volatile bool ReadyPending;
            private bool InSelect;
            private bool Stopping;
            private bool OverflowReported;
            private volatile bool StartFailed;
            private Socket? WakeReceiver;
            private Socket? WakeSender;
            private Thread? Worker;

            private readonly List<Socket> ReadList = new();
            private readonly List<Socket> WriteList = new();
            private readonly List<Socket> ErrorList = new();
            private readonly List<BrovanSocket> Closing = new();
            private readonly List<AfdDevice> Overflow = new();
            private readonly byte[] WakeBytes = new byte[64];

            internal HostSocketWatcher(WakeSignal Wake) => this.Wake = Wake;

            internal bool HasReady => ReadyPending;

            // A datagram to itself wakes Select when the set changes.
            internal bool TryStart()
            {
                if (StartFailed || Stopping)
                    return false;

                if (Worker != null)
                    return true;

                try
                {
                    WakeReceiver = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { Blocking = false };
                    WakeReceiver.Bind(new IPEndPoint(IPAddress.Loopback, 0));
                    WakeSender = new Socket(AddressFamily.InterNetwork, SocketType.Dgram, ProtocolType.Udp) { Blocking = false };
                    WakeSender.Connect(WakeReceiver.LocalEndPoint!);
                }
                catch (SocketException Ex)
                {
                    Utils.LogError($"AFD socket watcher has no loopback wake socket: {Ex.Message}");
                    WakeReceiver?.Dispose();
                    WakeSender?.Dispose();
                    WakeReceiver = null;
                    WakeSender = null;
                    StartFailed = true;
                    return false;
                }

                Worker = new Thread(Run) { IsBackground = true, Name = "AFD socket watcher" };
                Worker.Start();
                return true;
            }

            internal void Watch(AfdDevice Endpoint, BrovanSocket? Socket, byte Modes) => Arm(Endpoint, Socket, Modes, false);

            internal void WatchAlso(AfdDevice Endpoint, BrovanSocket? Socket, byte Modes) => Arm(Endpoint, Socket, Modes, true);

            private void Arm(AfdDevice Endpoint, BrovanSocket? Socket, byte Modes, bool Merge)
            {
                bool ReadArmed = Socket != null && (Modes & WatchRead) != 0 && Endpoint.TryArmRead(this, Socket);

                bool Signal;
                lock (Gate)
                {
                    bool Known = Armed.TryGetValue(Endpoint, out (BrovanSocket Socket, byte Modes) Current) && ReferenceEquals(Current.Socket, Socket);
                    if (Merge && Known)
                        Modes |= Current.Modes;

                    if (ReadArmed)
                        Modes &= unchecked((byte)~WatchRead);

                    if (Socket == null || Modes == 0)
                    {
                        if (!Merge || ReadArmed)
                            Armed.Remove(Endpoint);

                        return;
                    }

                    if (Known && Current.Modes == Modes)
                        return;

                    Armed[Endpoint] = (Socket, Modes);
                    Signal = InSelect;
                }

                if (Signal)
                    SignalWorker();
            }

            internal void Publish(AfdDevice Endpoint)
            {
                lock (Gate)
                {
                    if (Stopping)
                        return;

                    Ready.Add(Endpoint);
                    ReadyPending = true;
                }

                Wake.Bump();
            }

            internal void Release(AfdDevice Endpoint, BrovanSocket Socket)
            {
                bool Deferred;
                lock (Gate)
                {
                    if (Armed.TryGetValue(Endpoint, out (BrovanSocket Socket, byte Modes) Current) && ReferenceEquals(Current.Socket, Socket))
                        Armed.Remove(Endpoint);

                    Deferred = InSelect && Selecting.ContainsKey(Socket.Selectable);
                    if (Deferred)
                        Orphans.Add(Socket);
                }

                if (Deferred)
                    SignalWorker();
                else
                    Socket.Dispose();
            }

            internal void TakeReady(List<AfdDevice> Into)
            {
                lock (Gate)
                {
                    Into.AddRange(Ready);
                    Ready.Clear();
                    ReadyPending = false;
                }
            }

            private void SignalWorker() => WakeSender!.Send(WakeBytes.AsSpan(0, 1), SocketFlags.None, out _);

            private void Run()
            {
                while (true)
                {
                    bool Overflowed;
                    lock (Gate)
                    {
                        if (Stopping)
                            break;

                        ReadList.Clear();
                        WriteList.Clear();
                        ErrorList.Clear();
                        Selecting.Clear();
                        Overflow.Clear();
                        ReadList.Add(WakeReceiver!);
                        foreach (KeyValuePair<AfdDevice, (BrovanSocket Socket, byte Modes)> Watched in Armed)
                        {
                            if (Selecting.Count == MaxSelectSockets)
                            {
                                Overflow.Add(Watched.Key);
                                continue;
                            }

                            Socket Host = Watched.Value.Socket.Selectable;
                            Selecting[Host] = Watched.Key;
                            if ((Watched.Value.Modes & WatchRead) != 0)
                            {
                                ReadList.Add(Host);
                                // Select ends for the unreachable port of a datagram, and Linux gives it only as an error.
                                if (Host.SocketType == SocketType.Dgram)
                                    ErrorList.Add(Host);
                            }
                            if ((Watched.Value.Modes & WatchWrite) != 0)
                                WriteList.Add(Host);
                        }

                        Overflowed = Overflow.Count != 0;
                        if (Overflowed)
                        {
                            for (int i = 0; i < Overflow.Count; i++)
                            {
                                Armed.Remove(Overflow[i]);
                                Ready.Add(Overflow[i]);
                            }

                            ReadyPending = true;
                            if (!OverflowReported)
                            {
                                OverflowReported = true;
                                Utils.LogError($"AFD socket watcher: more than {MaxSelectSockets} sockets wait in select, the rest are polled.");
                            }
                        }

                        InSelect = true;
                    }

                    if (Overflowed)
                        Wake.Bump();

                    bool Failed = false;
                    try
                    {
                        Socket.Select(ReadList, WriteList, ErrorList, -1);
                    }
                    catch (Exception Ex) when (Ex is SocketException or ObjectDisposedException)
                    {
                        Utils.LogError($"AFD socket watcher: Select failed: {Ex.Message}");
                        Failed = true;
                    }

                    bool Published;
                    lock (Gate)
                    {
                        InSelect = false;
                        int Before = Ready.Count;
                        if (Failed && Armed.Count == 0)
                        {
                            // Only the wake socket was in the set, so it is broken.
                            Utils.LogError("AFD socket watcher stopped.");
                            StartFailed = true;
                            Closing.AddRange(Orphans);
                            Orphans.Clear();
                            break;
                        }

                        if (Failed)
                        {
                            foreach (AfdDevice Endpoint in Armed.Keys)
                                Ready.Add(Endpoint);

                            Armed.Clear();
                        }
                        else
                        {
                            PublishReady(ReadList);
                            PublishReady(WriteList);
                            PublishReady(ErrorList);
                        }

                        Published = Ready.Count != Before;
                        if (Published)
                            ReadyPending = true;

                        Closing.AddRange(Orphans);
                        Orphans.Clear();
                    }

                    if (!Failed && ReadList.Contains(WakeReceiver!))
                    {
                        while (WakeReceiver!.Receive(WakeBytes, 0, WakeBytes.Length, SocketFlags.None, out SocketError Error) > 0 && Error == SocketError.Success)
                        {
                        }
                    }

                    for (int i = 0; i < Closing.Count; i++)
                        Closing[i].Dispose();

                    Closing.Clear();

                    if (Published)
                        Wake.Bump();
                }

                for (int i = 0; i < Closing.Count; i++)
                    Closing[i].Dispose();

                Closing.Clear();
            }

            private void PublishReady(List<Socket> Selected)
            {
                for (int i = 0; i < Selected.Count; i++)
                {
                    if (!Selecting.TryGetValue(Selected[i], out AfdDevice? Endpoint))
                        continue;

                    if (Armed.TryGetValue(Endpoint, out (BrovanSocket Socket, byte Modes) Current) && ReferenceEquals(Current.Socket.Selectable, Selected[i]))
                    {
                        Armed.Remove(Endpoint);
                        Ready.Add(Endpoint);
                    }
                }
            }

            // A worker that does not stop may still be inside Select, so its sockets stay open.
            public void Dispose()
            {
                Thread? Running;
                lock (Gate)
                {
                    Stopping = true;
                    Running = Worker;
                }

                if (Running == null)
                    return;

                SignalWorker();
                if (!Running.Join(1000))
                {
                    Utils.LogError("AFD socket watcher did not stop.");
                    return;
                }

                for (int i = 0; i < Orphans.Count; i++)
                    Orphans[i].Dispose();

                Orphans.Clear();
                WakeReceiver!.Dispose();
                WakeSender!.Dispose();
            }
        }

        internal sealed class HostConnects
        {
            private readonly ConcurrentQueue<HostConnect> Finished = new();

            // Under KernelLock, as the count of them.
            private readonly List<HostConnect> Running = new();

            internal int InFlight => Running.Count;

            internal bool HasFinished => !Finished.IsEmpty;

            internal void Begin(HostConnect Connect) => Running.Add(Connect);

            internal void Publish(HostConnect Connect) => Finished.Enqueue(Connect);

            internal int Cancel(BinaryEmulator Instance, WinFile File, ulong IoStatusBlock, int ThreadId)
            {
                int Cancelled = 0;
                foreach (HostConnect Connect in Running)
                {
                    if (Connect.TryCancel(Instance, File, IoStatusBlock, ThreadId))
                        Cancelled++;
                }

                return Cancelled;
            }

            internal void CompleteFinished(BinaryEmulator Instance)
            {
                while (Finished.TryDequeue(out HostConnect? Connect))
                {
                    Running.Remove(Connect);
                    Connect.Complete(Instance);
                }
            }
        }

        internal sealed class HostConnect
        {
            private readonly HostConnects Owner;
            private readonly WakeSignal Wake;
            private readonly AfdDevice Endpoint;
            private readonly WinPendingIo Io;
            private readonly ulong StatusBuffer;
            private BrovanSocket? Socket;
            private SocketAsyncEventArgs? Args;
            private SocketError Result;
            private byte[]? SendData;
            private int SendLength;
            private bool SendDataPooled;
            private int Sent;

            // AfdConnect writes its status at the start of the output buffer. ConnectEx puts its send data there.
            internal HostConnect(BinaryEmulator Instance, AfdDevice Endpoint, in DeviceData Data, bool WritesStatus)
            {
                Owner = Instance.WinHelper.AfdConnects;
                Wake = Instance.WakeSignal;
                this.Endpoint = Endpoint;
                Io = WinPendingIo.Start(in Data, Instance.CurrentThreadId);
                StatusBuffer = WritesStatus ? Data.UserBuffer : 0;
            }

            // AFD copies the send data when the request starts.
            internal NTSTATUS CopySendData(in DeviceData Data, BinaryEmulator Instance)
            {
                if (Data.OutputLength == 0)
                    return NTSTATUS.STATUS_SUCCESS;

                SendLength = (int)Data.OutputLength;
                SendDataPooled = Data.OutputLength <= MemoryBudget.PooledIoBytes;
                SendData = SendDataPooled ? ArrayPool<byte>.Shared.Rent(SendLength) : new byte[SendLength];

                if (Instance.ReadMemory(Data.UserBuffer, SendData.AsSpan(0, SendLength)))
                    return NTSTATUS.STATUS_SUCCESS;

                ReleaseSendData();
                return NTSTATUS.STATUS_ACCESS_VIOLATION;
            }

            internal void ReleaseSendData()
            {
                if (SendData != null && SendDataPooled)
                    ArrayPool<byte>.Shared.Return(SendData);

                SendData = null;
                SendLength = 0;
            }

            internal NTSTATUS Start(BrovanSocket Socket, IPEndPoint Remote)
            {
                this.Socket = Socket;

                if (Endpoint.HasNoPathTo(Socket, Remote))
                {
                    Begin(Remote);
                    Result = SocketError.AddressNotAvailable;
                    Finish();
                    return NTSTATUS.STATUS_PENDING;
                }

                Args = new SocketAsyncEventArgs { RemoteEndPoint = Remote, UserToken = this };
                Args.Completed += OnHostCompleted;

                bool Pending;
                try
                {
                    Pending = Socket.ConnectAsync(Args);
                }
                catch (Exception Ex)
                {
                    Args.Dispose();
                    ReleaseSendData();
                    return Ex is SocketException SocketEx ? MapSocketError(SocketEx.SocketErrorCode) : NTSTATUS.STATUS_UNSUCCESSFUL;
                }

                Begin(Remote);
                if (!Pending)
                    OnHostCompleted(null, Args);

                return NTSTATUS.STATUS_PENDING;
            }

            private void Begin(IPEndPoint Remote)
            {
                Io.Event?.MarkKept();
                Endpoint._connectPending = true;
                Endpoint._connectingTo = Remote;
                Endpoint._connectFailure = NTSTATUS.STATUS_SUCCESS;
                Endpoint._events.Forget(AFD_POLL_CONNECT_FAIL);
                Owner.Begin(this);
            }

            private bool Cancelled;

            // The host ends a connect only with its socket, so the endpoint gets a new one at the same address.
            internal bool TryCancel(BinaryEmulator Instance, WinFile File, ulong IoStatusBlock, int ThreadId)
            {
                if (Cancelled || !PendingRequests.Matches(in Io, File, IoStatusBlock, ThreadId) || !ReferenceEquals(Endpoint._socket, Socket))
                    return false;

                Cancelled = true;
                NTSTATUS Status = Endpoint.RebindAfterFailedConnect(Instance);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    Utils.LogError($"AFD: the endpoint of a cancelled connect has no address any more: 0x{(uint)Status:X8}.");
                return true;
            }

            // Host thread. Touch only the host socket, the queue and the wake counter.
            private static void OnHostCompleted(object? Sender, SocketAsyncEventArgs Completed)
            {
                HostConnect Connect = (HostConnect)Completed.UserToken!;
                if (!Connect.TrySendMore(Completed))
                    Connect.Finish();
            }

            // AFD completes ConnectEx once its send data is buffered on the new connection.
            private bool TrySendMore(SocketAsyncEventArgs Completed)
            {
                while (true)
                {
                    Result = Completed.SocketError;
                    if (Result != SocketError.Success)
                        return false;

                    if (Completed.LastOperation == SocketAsyncOperation.Send)
                    {
                        if (Completed.BytesTransferred <= 0)
                        {
                            Result = SocketError.ConnectionAborted;
                            return false;
                        }

                        Sent += Completed.BytesTransferred;
                    }

                    if (Sent >= SendLength)
                        return false;

                    try
                    {
                        Completed.SetBuffer(SendData, Sent, SendLength - Sent);
                        if (Socket!.SendAsync(Completed))
                            return true;
                    }
                    catch (ObjectDisposedException)
                    {
                        Result = SocketError.OperationAborted;
                        return false;
                    }
                    catch (Exception Ex)
                    {
                        Utils.LogError($"AFD connect send failed: {Ex}");
                        Result = SocketError.OperationAborted;
                        return false;
                    }
                }
            }

            private void Finish()
            {
                Owner.Publish(this);
                Wake.Bump();
            }

            internal void Complete(BinaryEmulator Instance)
            {
                NTSTATUS Status = Cancelled ? NTSTATUS.STATUS_CANCELLED : MapSocketError(Result);
                Endpoint._connectPending = false;
                Endpoint._connectingTo = null;
                Endpoint._connectFailure = (int)Status < 0 ? Status : NTSTATUS.STATUS_SUCCESS;
                if ((int)Status >= 0)
                    Endpoint._connectedAt = Instance.GetEmulatedSystemTimeFileTimeUtc();

                Endpoint._events.Record((int)Status < 0 ? AFD_POLL_CONNECT_FAIL : AFD_POLL_CONNECT, Status);
                if (StatusBuffer != 0 && Instance.WinHelper.IsPendingIoLive(in Io))
                    Instance.WinHelper.WriteUInt32(StatusBuffer, (uint)Status);

                if (Sent > 0 && Socket != null)
                    NetworkTrafficPcapCapture.RecordOutbound(Socket, SendData.AsSpan(0, Sent));

                Instance.WinHelper.CompletePendingIo(in Io, Status, (int)Status < 0 ? 0ul : (ulong)Sent);
                Io.Event?.ReleaseKept();
                ReleaseSendData();
                Args?.Dispose();
                Instance.WinHelper.AfdRequests.Recheck(Instance, Endpoint);
            }
        }
    }

    internal sealed class AfdEndpointDevice : IWinDevice
    {
        public string DeviceName => "\\Device\\Afd\\Endpoint";

        public NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler)
        {
            AfdDevice Device = new AfdDevice(EaBuffer);
            InternalPath = DevicePath + "\\" + Guid.NewGuid().ToString("N");
            Handler = Device.Handle;
            return NTSTATUS.STATUS_SUCCESS;
        }
    }

    internal sealed class AfdAsyncConnectHelperDevice : IWinDevice
    {
        public string DeviceName => "\\Device\\Afd\\AsyncConnectHlp";

        public NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler)
        {
            InternalPath = DevicePath;
            Handler = AfdDevice.HandleConnectHelper;
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
