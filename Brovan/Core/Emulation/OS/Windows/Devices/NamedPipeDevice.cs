using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Text;
using System.Threading;

namespace Brovan.Core.Emulation.OS.Windows
{
    // Keeps no data of its own, because an end inherited by another process must see every unread byte.
    internal sealed class GuestNamedPipe : IDisposable, IWinDeviceFile
    {
        internal const string DeviceName = "\\Device\\NamedPipe";

        internal const uint FSCTL_PIPE_DISCONNECT = 0x00110004;
        internal const uint FSCTL_PIPE_LISTEN = 0x00110008;
        internal const uint FSCTL_PIPE_PEEK = 0x0011400C;
        internal const uint FSCTL_PIPE_WAIT = 0x00110018;
        internal const uint FSCTL_PIPE_IMPERSONATE = 0x0011001C;
        private const uint FSCTL_PIPE_GET_PIPE_ATTRIBUTE = 0x00110028;
        private const uint FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE = 0x00110030;
        private const uint FSCTL_PIPE_GET_HANDLE_ATTRIBUTE = 0x00110038;
        internal const uint FSCTL_PIPE_TRANSCEIVE = 0x0011C017;

        internal const uint FILE_PIPE_BYTE_STREAM_MODE = 0;
        internal const uint FILE_PIPE_MESSAGE_MODE = 1;
        internal const uint FILE_PIPE_QUEUE_OPERATION = 0;
        internal const uint FILE_PIPE_COMPLETE_OPERATION = 1;

        private const uint PipeStateDisconnected = 1;
        private const uint PipeStateListening = 2;
        private const uint PipeStateConnected = 3;
        private const uint PipeStateClosing = 4;

        private const uint PipeEndClient = 0;
        private const uint PipeEndServer = 1;

        private const uint PipeConfigurationFullDuplex = 2;
        private const uint PipeConfigurationInbound = 0;
        private const uint HostStreamQuotaBytes = 4096;

        // FILE_PIPE_WAIT_FOR_BUFFER. Name follows the BOOLEAN on its own two byte alignment.
        private const int WaitNameLengthOffset = 8;
        private const int WaitTimeoutSpecifiedOffset = 12;
        private const int WaitNameOffset = 14;

        private const int PeekHeaderBytes = 0x10;

        internal const int MaxMessageBytes = GuestPipeChannel.MaxFrameBytes;

        private const int PollSliceMilliseconds = 1;

        private static int AnonymousCounter;

        internal readonly GuestPipeChannel Channel;

        internal string GuestPath { get; }

        internal bool IsRoot { get; }

        internal bool IsDirectory => Channel == null;

        internal bool IsServer => Channel != null && Channel.IsServer;

        internal uint ReadMode { get; set; }

        internal uint CompletionMode { get; set; }

        internal ulong InboundClaim;
        internal ulong OutboundClaim;

        internal uint PipeType => Channel == null ? FILE_PIPE_BYTE_STREAM_MODE : Channel.PipeType;

        internal uint MaximumInstances => Channel == null ? 1 : Channel.MaximumInstances;

        internal uint InboundQuota => Channel == null ? 0 : Channel.InboundQuota;

        internal uint OutboundQuota => Channel == null ? 0 : Channel.OutboundQuota;

        internal bool BlockingMode => CompletionMode != FILE_PIPE_COMPLETE_OPERATION;

        private GuestNamedPipe(string GuestPath, bool IsRoot)
        {
            this.GuestPath = GuestPath;
            this.IsRoot = IsRoot;
        }

        private GuestNamedPipe(string GuestPath, GuestPipeChannel Channel, uint ReadMode, uint CompletionMode)
        {
            this.GuestPath = GuestPath;
            this.Channel = Channel;
            this.ReadMode = ReadMode;
            this.CompletionMode = CompletionMode;
        }

        internal static GuestNamedPipe CreateRoot(string GuestPath) => new GuestNamedPipe(GuestPath, true);

        // NT: no name opens relative to an npfs prefix.
        internal static GuestNamedPipe CreatePrefix(string GuestPath) => new GuestNamedPipe(GuestPath, false);

        private const string AnonymousPrefix = DeviceName + "\\Win32Pipes.";

        // NT gives an anonymous pipe no name. The backing file still needs a unique one.
        internal static string NextAnonymousPath()
        {
            uint Counter = (uint)Interlocked.Increment(ref AnonymousCounter);
            return $"{AnonymousPrefix}{Environment.ProcessId:x8}.{Counter:x8}";
        }

        // NT: NpQueryNameInfo. The name starts after the device.
        internal string QueryName => IsAnonymous ? string.Empty : IsRoot ? "\\" : GuestPath.Substring(DeviceName.Length);

        // NT: npfs has no query by name, so the I/O manager opens the client end and closes it again.
        internal static bool TryQueryAttributes(BinaryEmulator Instance, string ObjectName, out NTSTATUS Status)
        {
            const string DosPrefix = "\\??\\pipe\\";
            Status = NTSTATUS.STATUS_SUCCESS;
            string Name = ObjectName.StartsWith(DosPrefix, StringComparison.OrdinalIgnoreCase) ? ObjectName.Substring(DosPrefix.Length)
                : ObjectName.StartsWith(DeviceName + "\\", StringComparison.OrdinalIgnoreCase) ? ObjectName.Substring(DeviceName.Length + 1) : string.Empty;
            if (Name.Length == 0)
                return false;

            Status = TryCreateClient(Instance.WinHelper.TranslatePipeAlias(DeviceName + "\\" + Name), PipeProcess.Of(Instance), out GuestNamedPipe Client);
            Client?.Dispose();
            return true;
        }

        internal static bool TryGetListedName(string GuestPath, out string Name)
        {
            bool Listed = GuestPath.StartsWith(DeviceName + "\\", StringComparison.OrdinalIgnoreCase) && !GuestPath.StartsWith(AnonymousPrefix, StringComparison.Ordinal);
            Name = Listed ? GuestPath.Substring(DeviceName.Length + 1) : null;
            return Listed;
        }

        // Both ends of an anonymous pipe carry the path it was given, also in another process.
        internal bool IsAnonymous => GuestPath.StartsWith(AnonymousPrefix, StringComparison.Ordinal);

        internal static NTSTATUS TryCreateServer(string GuestPath, uint PipeType, uint ReadMode, uint CompletionMode,
            uint MaximumInstances, uint InboundQuota, uint OutboundQuota, PipeOrigin Origin, bool MustBeFirst, out GuestNamedPipe Pipe, out bool IsFirst)
        {
            Pipe = null;

            NTSTATUS Status = GuestPipeChannel.TryCreateServer(GuestPath, PipeType, MaximumInstances, InboundQuota, OutboundQuota, Origin, MustBeFirst, out GuestPipeChannel Channel, out IsFirst);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Pipe = new GuestNamedPipe(GuestPath, Channel, ReadMode, CompletionMode);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS TryCreateClient(string GuestPath, PipeProcess Opener, out GuestNamedPipe Pipe)
        {
            Pipe = null;

            NTSTATUS Status = GuestPipeChannel.TryConnectClient(GuestPath, Opener, out GuestPipeChannel Channel);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Pipe = new GuestNamedPipe(GuestPath, Channel, FILE_PIPE_BYTE_STREAM_MODE, FILE_PIPE_QUEUE_OPERATION);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT opens the client end of one instance by an empty name relative to its server end.
        internal static NTSTATUS TryCreateClientOf(GuestNamedPipe Server, PipeProcess Opener, out GuestNamedPipe Pipe)
        {
            Pipe = null;

            if (Server?.Channel == null || !Server.IsServer)
                return NTSTATUS.STATUS_OBJECT_NAME_INVALID;

            NTSTATUS Status = GuestPipeChannel.TryConnectInstance(Server.Channel.BackingPath, Server.Channel.GuestName, Opener, out GuestPipeChannel Channel);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Pipe = new GuestNamedPipe(Server.GuestPath, Channel, FILE_PIPE_BYTE_STREAM_MODE, FILE_PIPE_QUEUE_OPERATION);
            return NTSTATUS.STATUS_SUCCESS;
        }

        internal static NTSTATUS TryAttach(string GuestPath, string BackingPath, bool Server, uint Generation, uint ReadMode, uint CompletionMode, out GuestNamedPipe Pipe)
        {
            Pipe = null;

            NTSTATUS Status = GuestPipeChannel.TryOpenEnd(BackingPath, Server, Generation, out GuestPipeChannel Channel);
            if (Status != NTSTATUS.STATUS_SUCCESS)
                return Status;

            Pipe = new GuestNamedPipe(GuestPath, Channel, ReadMode, CompletionMode);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // False when the root is no pipe handle. Under the device root a name names a pipe, and an empty name
        // under a server end names that instance.
        internal static bool TryResolveRelative(BinaryEmulator Instance, ulong RootDirectory, string Name, out string GuestPath, out GuestNamedPipe Server)
        {
            GuestPath = null;
            Server = null;

            if (RootDirectory == 0)
                return false;

            GuestNamedPipe Root = Instance.WinHelper.HandleManager.GetObjectByHandle<WinFile>(RootDirectory)?.Pipe;
            if (Root == null)
                return false;

            if (Root.IsRoot)
            {
                if (!string.IsNullOrEmpty(Name))
                    GuestPath = Instance.WinHelper.TranslatePipeAlias(DeviceName + "\\" + Name.TrimStart('\\'));
                return true;
            }

            if (string.IsNullOrEmpty(Name) && Root.IsServer)
            {
                Server = Root;
                GuestPath = Root.GuestPath;
            }

            return true;
        }

        internal static bool IsPipePath(string DevicePath)
        {
            if (DevicePath == null || !DevicePath.StartsWith(DeviceName, StringComparison.OrdinalIgnoreCase))
                return false;

            return DevicePath.Length == DeviceName.Length || DevicePath[DeviceName.Length] == '\\';
        }

        internal uint State
        {
            get
            {
                if (IsRoot)
                    return PipeStateListening;

                if (Channel == null || Channel.Disconnected)
                    return PipeStateDisconnected;

                if (Channel.Connected)
                    return Channel.PeerClosed ? PipeStateClosing : PipeStateConnected;

                return Channel.Listening ? PipeStateListening : PipeStateDisconnected;
            }
        }

        internal NTSTATUS UsableStatus(bool Writing)
        {
            if (IsDirectory)
                return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;

            if (Channel.Disconnected)
                return NTSTATUS.STATUS_PIPE_DISCONNECTED;

            if (Writing && Channel.OutboundBroken)
                return NTSTATUS.STATUS_PIPE_BROKEN;

            // NT lets a client read what the server wrote before it closed.
            if (IsServer && !Channel.Connected)
                return Channel.Listening ? NTSTATUS.STATUS_PIPE_LISTENING : NTSTATUS.STATUS_PIPE_DISCONNECTED;

            if (Writing && Channel.PeerClosed)
                return NTSTATUS.STATUS_PIPE_CLOSING;

            return NTSTATUS.STATUS_SUCCESS;
        }

        internal NTSTATUS HandleControl(uint ControlCode, ref DeviceData Data, BinaryEmulator Instance)
        {
            switch (ControlCode)
            {
                case FSCTL_PIPE_WAIT:
                    return Wait(ref Data, Instance);

                case FSCTL_PIPE_DISCONNECT:
                    return Disconnect(Instance, Data.File);

                case FSCTL_PIPE_IMPERSONATE:
                    return NTSTATUS.STATUS_SUCCESS;

                case FSCTL_PIPE_PEEK:
                    return Peek(ref Data);

                case FSCTL_PIPE_GET_PIPE_ATTRIBUTE:
                case FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE:
                case FSCTL_PIPE_GET_HANDLE_ATTRIBUTE:
                    return GetAttribute(ControlCode, ref Data);

                default:
                    return NTSTATUS.STATUS_INVALID_DEVICE_REQUEST;
            }
        }

        // NT: NpGetAttribute. A handle has only the attributes it was given.
        private NTSTATUS GetAttribute(uint ControlCode, ref DeviceData Data)
        {
            if (Data.InputLength == 0 || Data.InputBuffer[Data.InputLength - 1] != 0 || Channel == null)
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            if (Channel.Disconnected)
                return NTSTATUS.STATUS_PIPE_DISCONNECTED;

            bool OfPipe = ControlCode == FSCTL_PIPE_GET_PIPE_ATTRIBUTE;
            PipeProcess Process = OfPipe ? Channel.ServerProcess :
                ControlCode == FSCTL_PIPE_GET_CONNECTION_ATTRIBUTE ? Channel.ClientProcess : default;
            if (Process.ProcessId == 0)
                return NTSTATUS.STATUS_NOT_FOUND;

            ReadOnlySpan<byte> Name = Data.InputBuffer.AsSpan(0, (int)Data.InputLength);
            Name = Name.Slice(0, Name.IndexOf((byte)0));
            uint Value;
            if (Name.SequenceEqual(OfPipe ? "ServerProcessId"u8 : "ClientProcessId"u8))
                Value = Process.ProcessId;
            else if (Name.SequenceEqual(OfPipe ? "ServerSessionId"u8 : "ClientSessionId"u8))
                Value = Process.SessionId;
            else
                return NTSTATUS.STATUS_NOT_FOUND;

            if (Data.OutputLength < sizeof(uint))
                return NTSTATUS.STATUS_BUFFER_TOO_SMALL;

            BinaryPrimitives.WriteUInt32LittleEndian(Data.OutputBuffer, Value);
            Data.Information = sizeof(uint);
            return NTSTATUS.STATUS_SUCCESS;
        }

        // NT: NpWaitForNamedPipe. The name has to exist when the wait starts. The wait goes on when it disappears later.
        private NTSTATUS Wait(ref DeviceData Data, BinaryEmulator Instance)
        {
            if (Channel != null)
                return NTSTATUS.STATUS_ILLEGAL_FUNCTION;

            if (!TryReadWaitName(Data.InputBuffer, Data.InputLength, out string Name))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            WinSysHelper WinHelper = Instance.WinHelper;
            PipeAvailability Found = GuestPipeChannel.FindServer(WinHelper.TranslatePipeAlias(DeviceName + "\\" + Name), out long DefaultTimeout);
            if (Found == PipeAvailability.Listening)
                return NTSTATUS.STATUS_SUCCESS;

            if (Found == PipeAvailability.Absent && !WinHelper.InPipeWait(Data.FileHandle))
                return NTSTATUS.STATUS_OBJECT_NAME_NOT_FOUND;

            long Timeout = Data.InputBuffer[WaitTimeoutSpecifiedOffset] != 0 ? BinaryPrimitives.ReadInt64LittleEndian(Data.InputBuffer) : DefaultTimeout;
            WinPendingIo? SyncIo = Data.File.Synchronous
                ? WinHelper.SynchronousIo(Data.File, Data.Event, Data.ApcRoutine, Data.ApcContext, Data.IoStatusBlock)
                : null;
            return WinHelper.TryContinuePipeWait(Data.FileHandle, WinHelper.TimeoutToMilliseconds(Timeout), PollSliceMilliseconds, SyncIo)
                ? NTSTATUS.STATUS_PENDING
                : NTSTATUS.STATUS_IO_TIMEOUT;
        }

        private static bool TryReadWaitName(byte[] InputBuffer, uint InputLength, out string Name)
        {
            Name = null;

            if (InputBuffer == null || InputLength < WaitNameOffset)
                return false;

            uint NameBytes = BinaryPrimitives.ReadUInt32LittleEndian(InputBuffer.AsSpan(WaitNameLengthOffset));
            if (NameBytes == 0 || NameBytes > InputLength - WaitNameOffset)
                return false;

            Name = Encoding.Unicode.GetString(InputBuffer, WaitNameOffset, (int)NameBytes).Trim('\\');
            return Name.Length != 0;
        }

        private NTSTATUS Disconnect(BinaryEmulator Instance, WinFile File)
        {
            if (Channel == null || Channel.Disconnected)
                return NTSTATUS.STATUS_PIPE_DISCONNECTED;

            if (!Channel.IsServer)
                return NTSTATUS.STATUS_ILLEGAL_FUNCTION;

            Instance?.WinHelper?.PendingIo.CompleteFile(Instance, File, NTSTATUS.STATUS_PIPE_DISCONNECTED);
            return Channel.Disconnect() ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_PIPE_DISCONNECTED;
        }

        private static bool HasPeekHeader(ref DeviceData Data)
        {
            if (Data.OutputBuffer != null && Data.OutputLength >= PeekHeaderBytes)
                return true;

            Data.Information = 0;
            return false;
        }

        // NT: NpPeek. A header-only buffer overflows while data is queued.
        private static NTSTATUS EndPeek(ref DeviceData Data, uint State, int Available, uint Messages, uint MessageLength, int Copied, bool MessageCut)
        {
            Span<byte> Header = Data.OutputBuffer.AsSpan(0, PeekHeaderBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x00), State);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x04), (uint)Available);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x08), Messages);
            BinaryPrimitives.WriteUInt32LittleEndian(Header.Slice(0x0C), MessageLength);
            Data.Information = (ulong)(PeekHeaderBytes + Copied);

            if (Data.OutputLength == PeekHeaderBytes)
                return Available != 0 ? NTSTATUS.STATUS_BUFFER_OVERFLOW : NTSTATUS.STATUS_SUCCESS;

            return MessageCut ? NTSTATUS.STATUS_BUFFER_OVERFLOW : NTSTATUS.STATUS_SUCCESS;
        }

        // NT: a peek waits behind a read of the same synchronous file.
        internal static NTSTATUS PeekHostStream(ref DeviceData Data, BinaryEmulator Instance)
        {
            if (!HasPeekHeader(ref Data))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            Task NextChange = GeneralHelper.HostStreamInput.NextChange;
            Span<byte> Output = Data.OutputBuffer.AsSpan(PeekHeaderBytes, (int)Data.OutputLength - PeekHeaderBytes);
            int Copied = GeneralHelper.HostStreamInput.Peek(Output, out int Available, out bool Ended);
            if (Ended)
            {
                Data.Information = 0;
                return NTSTATUS.STATUS_PIPE_BROKEN;
            }

            // A guest that polls with peeks must see data arrive.
            if (Available == 0)
            {
                GeneralHelper.HostStreamInput.Request(Instance.WakeSignal);
                return EndPeek(ref Data, PipeStateConnected, 0, 0, 0, 0, false);
            }

            if (!GeneralHelper.HostStreamInput.TryTakeWriterState(out bool Closed))
            {
                GeneralHelper.HostStreamInput.RequestWriterState(Instance.WakeSignal);
                WinPendingIo Io = Instance.WinHelper.SynchronousIo(Data.File, Data.Event, Data.ApcRoutine, Data.ApcContext, Data.IoStatusBlock);
                return Instance.WinHelper.TryRetrySyscallWhenDone(NextChange, Io) ? NTSTATUS.STATUS_PENDING : NTSTATUS.STATUS_UNSUCCESSFUL;
            }

            return EndPeek(ref Data, Closed ? PipeStateClosing : PipeStateConnected, Available, 0, 0, Copied, false);
        }

        private NTSTATUS Peek(ref DeviceData Data)
        {
            if (!HasPeekHeader(ref Data))
                return NTSTATUS.STATUS_INVALID_PARAMETER;

            NTSTATUS Usable = UsableStatus(false);
            int Available = Channel == null ? 0 : Channel.InboundPayload;
            if (Usable != NTSTATUS.STATUS_SUCCESS)
            {
                Data.Information = 0;
                return IsServer && !Channel.Connected ? NTSTATUS.STATUS_INVALID_PIPE_STATE : Usable;
            }

            if (Available == 0 && Channel.PeerClosed)
            {
                Data.Information = 0;
                return NTSTATUS.STATUS_PIPE_BROKEN;
            }

            Span<byte> Output = Data.OutputBuffer.AsSpan(0, (int)Data.OutputLength);
            Output.Clear();

            bool MessagePipe = PipeType == FILE_PIPE_MESSAGE_MODE;
            int Copied = Channel.Peek(Output.Slice(PeekHeaderBytes), MessagePipe, out uint MessageLength);
            if (!MessagePipe)
                return EndPeek(ref Data, State, Available, 0, 0, Copied, false);

            return EndPeek(ref Data, State, Available, Available == 0 ? 0u : 1u, MessageLength, Copied, Copied < MessageLength);
        }

        internal void WriteLocalInformation(Span<byte> Destination)
        {
            int Available = Channel == null ? 0 : Channel.InboundPayload;
            uint WriteSpace = Channel == null ? 0 : Channel.WriteSpace;

            Destination.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x00), PipeType);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x04), PipeConfigurationFullDuplex);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x08), MaximumInstances);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x0C), Channel == null ? 1 : Channel.CurrentInstances);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x10), InboundQuota);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x14), (uint)Available);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x18), OutboundQuota);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x1C), WriteSpace);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x20), State);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x24), IsServer ? PipeEndServer : PipeEndClient);
        }

        // An inbound byte pipe, as CreatePipe makes it.
        internal static void WriteHostStreamLocalInformation(Span<byte> Destination, HostStreamKind Kind)
        {
            int Available = 0;
            bool Ended = false;
            if (Kind == HostStreamKind.Input)
                GeneralHelper.HostStreamInput.Peek(Span<byte>.Empty, out Available, out Ended);

            Destination.Clear();
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x00), FILE_PIPE_BYTE_STREAM_MODE);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x04), PipeConfigurationInbound);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x08), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x0C), 1);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x10), HostStreamQuotaBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x14), (uint)Available);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x18), HostStreamQuotaBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x1C), HostStreamQuotaBytes);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x20), Ended ? PipeStateClosing : PipeStateConnected);
            BinaryPrimitives.WriteUInt32LittleEndian(Destination.Slice(0x24), Kind == HostStreamKind.Input ? PipeEndServer : PipeEndClient);
        }

        public void Closed(BinaryEmulator Instance, WinFile File)
        {
            Instance.WinHelper.PendingIo.CompleteFile(Instance, File, NTSTATUS.STATUS_PIPE_BROKEN);
            Dispose();
            File.Pipe = null;
        }

        public void Dispose()
        {
            Channel?.Dispose();
        }
    }

    internal enum PipeRequestKind : byte
    {
        Read,
        Write,
        Listen,
        Transceive,
        Flush
    }

    internal sealed class PipeRequest : PendingIoRequest
    {
        internal PipeRequestKind Kind;
        internal GuestNamedPipe Pipe;
        internal uint Token;
        internal ulong Buffer;
        internal int Length;
        internal byte[] Data;
        internal bool DataPooled;
        internal int DataLength;
        internal int Offset;
        internal bool WriteDone;
        internal bool PieceStarted;
        internal bool HoldsReadLock;
        internal bool HoldsWriteLock;

        // How far the other end has to read for a flush, once Marked.
        internal bool Marked;
        internal uint FlushedTo;
        internal uint FlushedConnection;

        // The channel, when every member of the session can ring this process.
        internal IPendingIoSource RingingChannel;

        internal override IPendingIoSource WaitsOn => RingingChannel;

        // A transceive turns from writing to reading inside one try.
        internal override bool MarkWaiting() => Pipe.Channel.MarkWaiting(Kind is not (PipeRequestKind.Write or PipeRequestKind.Flush),
            Kind is PipeRequestKind.Write or PipeRequestKind.Transceive or PipeRequestKind.Flush);

        // NT: NtFlushBuffersFile waits for any file.
        internal override bool WaitsInCall => Kind == PipeRequestKind.Flush || base.WaitsInCall;

        internal override string WaitLabel => $"pipe-io {Kind}";

        internal bool UsesInbound => Kind == PipeRequestKind.Read || (Kind == PipeRequestKind.Transceive && WriteDone);

        internal bool UsesOutbound => Kind == PipeRequestKind.Write || (Kind == PipeRequestKind.Transceive && !WriteDone);

        internal override bool TryProgress(BinaryEmulator Instance) => PipeIo.TryProgress(Instance, this);

        internal bool WritesTo(PendingIoRequest Other) =>
            Kind == PipeRequestKind.Write && Other is PipeRequest { Kind: PipeRequestKind.Read, HoldsReadLock: true } Reader &&
            Pipe.Channel != null && Pipe.IsServer != Reader.Pipe.IsServer && Pipe.PipeType != GuestNamedPipe.FILE_PIPE_MESSAGE_MODE &&
            Pipe.Channel.BackingPath == Reader.Pipe.Channel.BackingPath && Reader.Pipe.Channel.Connected;

        internal override bool TryEndWithoutWaiting()
        {
            if (Pipe.BlockingMode || Kind == PipeRequestKind.Flush)
                return false;

            End(Kind == PipeRequestKind.Write ? NTSTATUS.STATUS_SUCCESS :
                Kind == PipeRequestKind.Listen ? NTSTATUS.STATUS_PIPE_LISTENING :
                Offset != 0 ? NTSTATUS.STATUS_BUFFER_OVERFLOW : NTSTATUS.STATUS_PIPE_EMPTY, (ulong)Offset);
            return true;
        }

        // NT queues the requests on one end and direction in order. A flush waits behind the writes before it and holds up none.
        internal override void Claim(ulong Stamp)
        {
            if (UsesInbound)
                Pipe.InboundClaim = Stamp;

            if (UsesOutbound)
                Pipe.OutboundClaim = Stamp;
        }

        internal override bool IsClaimed(ulong Stamp) =>
            (UsesInbound && Pipe.InboundClaim == Stamp) || ((UsesOutbound || Kind == PipeRequestKind.Flush) && Pipe.OutboundClaim == Stamp);

        // NT: a transceive that fails still writes the IO_STATUS_BLOCK and the event.
        internal override bool ReportsFailureWithoutPending => Kind == PipeRequestKind.Transceive;

        protected override void Ended() => PipeIo.ReleaseLocks(this, Ends: true);

        protected override void Finishing() => PipeIo.ReleaseData(this);
    }

    internal static class PipeIo
    {
        private static int NextToken;

        private static uint TakeToken()
        {
            uint Token;
            do
            {
                Token = (uint)Interlocked.Increment(ref NextToken);
            }
            while (Token == 0);

            return Token;
        }

        internal static PipeRequest Create(BinaryEmulator Instance, PipeRequestKind Kind, WinFile File, WinEvent? Event, ulong ApcRoutine, ulong ApcContext, ulong IoStatusBlock)
        {
            return new PipeRequest
            {
                Kind = Kind,
                Io = PendingIoRequest.CreateIo(Instance, File, Event, ApcRoutine, ApcContext, IoStatusBlock),
                Pipe = File.Pipe,
                RingingChannel = GuestSession.OwnSlot >= 0 && SessionPump.CanWait(SessionPump.AnySlot) ? File.Pipe.Channel : null,
                Token = TakeToken(),
            };
        }

        private static void End(PipeRequest Request, NTSTATUS Status, ulong Information) => Request.End(Status, Information);

        internal static void ReleaseLocks(PipeRequest Request, bool Ends = false)
        {
            GuestPipeChannel Channel = Request.Pipe?.Channel;
            if (Channel == null)
                return;

            if (Request.HoldsReadLock)
            {
                Channel.UnlockRead(Request.Token, Ends);
                Request.HoldsReadLock = false;
            }

            if (Request.HoldsWriteLock)
            {
                Channel.UnlockWrite(Request.Token, Ends);
                Request.HoldsWriteLock = false;
            }
        }

        internal static void ReleaseData(PipeRequest Request)
        {
            if (Request.Data != null && Request.DataPooled)
                ArrayPool<byte>.Shared.Return(Request.Data);

            Request.Data = null;
            Request.DataPooled = false;
        }

        // A message is copied whole when it is issued, even when it enters the ring in pieces.
        internal static bool TryTakeData(BinaryEmulator Instance, PipeRequest Request, ulong Source, int Length)
        {
            Request.DataLength = Length;
            if (Length == 0)
                return true;

            Request.DataPooled = (uint)Length <= Brovan.Core.Settings.MemoryBudget.PooledIoBytes;
            Request.Data = Request.DataPooled ? ArrayPool<byte>.Shared.Rent(Length) : new byte[Length];

            if (Instance.ReadMemory(Source, Request.Data.AsSpan(0, Length)))
                return true;

            ReleaseData(Request);
            return false;
        }

        internal static bool TryProgress(BinaryEmulator Instance, PipeRequest Request)
        {
            switch (Request.Kind)
            {
                case PipeRequestKind.Read:
                    return ProgressRead(Instance, Request);

                case PipeRequestKind.Write:
                    return ProgressWrite(Instance, Request);

                case PipeRequestKind.Listen:
                    return ProgressListen(Request);

                case PipeRequestKind.Transceive:
                    if (!Request.WriteDone)
                    {
                        if (!ProgressWrite(Instance, Request))
                            return false;

                        if (Request.Status != NTSTATUS.STATUS_SUCCESS)
                            return true;

                        Request.WriteDone = true;
                        Request.Offset = 0;
                        Request.Completed = false;
                    }

                    return ProgressRead(Instance, Request);

                case PipeRequestKind.Flush:
                    return ProgressFlush(Request);

                default:
                    End(Request, NTSTATUS.STATUS_INVALID_DEVICE_REQUEST, 0);
                    return true;
            }
        }

        internal static bool ProgressPair(BinaryEmulator Instance, PipeRequest Writer, PendingIoRequest Reader)
        {
            while (true)
            {
                Reader.TryProgress(Instance);
                if (Writer.Completed)
                    return true;

                int Before = Writer.Offset;
                bool Done = ProgressWrite(Instance, Writer);
                if (Reader.Completed || Writer.Offset == Before)
                    return Done;
            }
        }

        private static bool ProgressFlush(PipeRequest Request)
        {
            GuestPipeChannel Channel = Request.Pipe.Channel;

            // Asked before the cursor, because the other end can read the rest and then close.
            bool Left = Channel.PeerClosed || Channel.OutboundBroken;
            if (!Request.Marked)
            {
                Request.Marked = true;
                Request.FlushedTo = Channel.WrittenTo;
                Request.FlushedConnection = Channel.CurrentConnection;

                // NT drops what nobody read when the other end closes, so only a flush that waits then fails.
                if (Left || !Channel.Connected)
                {
                    End(Request, NTSTATUS.STATUS_SUCCESS, 0);
                    return true;
                }
            }

            if (Channel.CurrentConnection != Request.FlushedConnection)
                End(Request, NTSTATUS.STATUS_PIPE_DISCONNECTED, 0);
            else if (Channel.HasRead(Request.FlushedTo))
                End(Request, NTSTATUS.STATUS_SUCCESS, 0);
            else if (Left)
                End(Request, NTSTATUS.STATUS_PIPE_BROKEN, 0);
            else
                return false;

            return true;
        }

        private static bool ProgressListen(PipeRequest Request)
        {
            GuestPipeChannel Channel = Request.Pipe.Channel;
            if (Channel == null || !Channel.IsServer)
            {
                End(Request, NTSTATUS.STATUS_ILLEGAL_FUNCTION, 0);
                return true;
            }

            if (!Channel.Connected)
                return false;

            End(Request, NTSTATUS.STATUS_SUCCESS, 0);
            return true;
        }

        private static bool ProgressRead(BinaryEmulator Instance, PipeRequest Request)
        {
            GuestNamedPipe Pipe = Request.Pipe;
            GuestPipeChannel Channel = Pipe.Channel;

            NTSTATUS Usable = Pipe.UsableStatus(false);
            if (Usable != NTSTATUS.STATUS_SUCCESS)
            {
                End(Request, Usable, (ulong)Request.Offset);
                return true;
            }

            bool ByteStream = Pipe.PipeType != GuestNamedPipe.FILE_PIPE_MESSAGE_MODE;
            if (!Request.HoldsReadLock)
            {
                if (!Channel.TryLockRead(Request.Token, ByteStream ? Request.Length : 0))
                    return false;

                Request.HoldsReadLock = true;
            }

            bool Done = Request.Length == 0 && Pipe.ReadMode != GuestNamedPipe.FILE_PIPE_MESSAGE_MODE ? ReadNothing(Request) : ReadData(Instance, Request, ByteStream);

            if (!Done && Request.Offset == 0 && (!ByteStream || Request.Length == 0))
                ReleaseLocks(Request);

            if (!Done && Channel.PeerClosed && (Channel.InboundBroken || !Channel.InboundHasBytes))
            {
                // NT ends a byte read with what it has when the write behind it breaks off.
                End(Request, ByteStream && Request.Offset != 0 ? NTSTATUS.STATUS_SUCCESS : NTSTATUS.STATUS_PIPE_BROKEN, (ulong)Request.Offset);
                return true;
            }

            return Done;
        }

        // A zero-byte read of bytes takes an empty message, or waits for data to arrive and leaves it queued. One of messages is a read whose buffer is too short.
        private static bool ReadNothing(PipeRequest Request)
        {
            if (!Request.Pipe.Channel.TrySkipEmptyMessage() && !Request.Pipe.Channel.InboundHasBytes)
                return false;

            End(Request, NTSTATUS.STATUS_SUCCESS, 0);
            return true;
        }

        private static bool ReadData(BinaryEmulator Instance, PipeRequest Request, bool ByteStream)
        {
            GuestPipeChannel Channel = Request.Pipe.Channel;
            int Remaining = Request.Length - Request.Offset;
            int Wanted = Math.Min(Remaining, Channel.InboundCapacity);
            Span<byte> Scratch = Instance.WinHelper.Shared.GetSpan((uint)Wanted).Slice(0, Wanted);

            bool Message = Request.Pipe.ReadMode == GuestNamedPipe.FILE_PIPE_MESSAGE_MODE;
            int Copied;
            bool More;
            if (Message)
            {
                if (!Channel.ReadMessage(Scratch, out Copied, out More))
                    return false;
            }
            else
            {
                // NT: a read of bytes that finds only an empty message ends with it.
                bool Skipped = Channel.TrySkipEmptyMessage();
                Copied = Channel.ReadBytes(Scratch, Remaining, out More);
                if (Copied == 0 && Request.Offset == 0 && !Skipped)
                    return false;
                More &= ByteStream && Request.Pipe.BlockingMode;
            }

            if (Copied != 0 && !Instance._emulator.WriteMemory(Request.Buffer + (ulong)Request.Offset, Scratch.Slice(0, Copied)))
            {
                End(Request, NTSTATUS.STATUS_ACCESS_VIOLATION, (ulong)Request.Offset);
                return true;
            }

            Request.Offset += Copied;

            if (Request.Offset < Request.Length && More)
                return false;

            End(Request, Message && More ? NTSTATUS.STATUS_BUFFER_OVERFLOW : NTSTATUS.STATUS_SUCCESS, (ulong)Request.Offset);
            return true;
        }

        // Read as the ring frees up, so a large write needs no host copy.
        private static bool TryWriteBytes(BinaryEmulator Instance, PipeRequest Request, ReadOnlySpan<byte> Rest)
        {
            GuestPipeChannel Channel = Request.Pipe.Channel;
            int Remaining = Request.DataLength - Request.Offset;
            int Chunk = Channel.ByteWriteSize(Remaining, Request.Pipe.BlockingMode);
            if (Chunk <= 0)
                return true;

            if (Request.Data == null)
            {
                Span<byte> Scratch = Instance.WinHelper.Shared.GetSpan((uint)Chunk).Slice(0, Chunk);
                if (!Instance.ReadMemory(Request.Buffer + (ulong)Request.Offset, Scratch))
                    return false;
                Rest = Scratch;
            }

            Channel.WriteBytes(Rest.Slice(0, Chunk), Remaining - Chunk);
            Request.Offset += Chunk;
            return true;
        }

        private static bool ProgressWrite(BinaryEmulator Instance, PipeRequest Request)
        {
            GuestNamedPipe Pipe = Request.Pipe;
            GuestPipeChannel Channel = Pipe.Channel;

            NTSTATUS Usable = Pipe.UsableStatus(true);
            if (Usable != NTSTATUS.STATUS_SUCCESS)
            {
                End(Request, Usable, (ulong)Request.Offset);
                return true;
            }

            bool MessagePipe = Pipe.PipeType == GuestNamedPipe.FILE_PIPE_MESSAGE_MODE;
            if (Request.DataLength == 0 && !MessagePipe)
            {
                End(Request, NTSTATUS.STATUS_SUCCESS, 0);
                return true;
            }

            if (!Request.HoldsWriteLock)
            {
                if (!Channel.TryLockWrite(Request.Token))
                    return false;

                Request.HoldsWriteLock = true;
            }

            ReadOnlySpan<byte> Rest = Request.Data == null
                ? ReadOnlySpan<byte>.Empty
                : Request.Data.AsSpan(Request.Offset, Request.DataLength - Request.Offset);

            if (!MessagePipe)
            {
                if (!TryWriteBytes(Instance, Request, Rest))
                {
                    End(Request, NTSTATUS.STATUS_ACCESS_VIOLATION, (ulong)Request.Offset);
                    return true;
                }
            }
            else if (Channel.FitsOutbound(Request.DataLength))
            {
                if (!Channel.TryWriteFrame(Rest))
                {
                    ReleaseLocks(Request);
                    return false;
                }

                Request.Offset = Request.DataLength;
            }
            else if (Pipe.BlockingMode)
            {
                // A non-blocking writer never starts a message it cannot finish.
                int Taken = Channel.WriteMessagePiece(Rest, Request.DataLength, !Request.PieceStarted);
                if (Taken >= 0)
                {
                    Request.PieceStarted = true;
                    Request.Offset += Taken;
                }
            }

            if (Request.Offset == Request.DataLength)
            {
                if (!MessagePipe && Pipe.BlockingMode && Channel.OverQuota)
                    return false;

                End(Request, NTSTATUS.STATUS_SUCCESS, (ulong)Request.DataLength);
                return true;
            }

            if (!Request.PieceStarted && Request.Offset == 0)
                ReleaseLocks(Request);

            return false;
        }
    }

    internal sealed class NamedPipeDevice : IWinDevice
    {
        public string DeviceName => GuestNamedPipe.DeviceName;

        public NTSTATUS Create(BinaryEmulator Instance, string DevicePath, byte[] EaBuffer, out string InternalPath, out WinDeviceDelegate Handler)
        {
            return CreatePipe(Instance, DevicePath, out InternalPath, out Handler, out _);
        }

        internal NTSTATUS CreatePipe(BinaryEmulator Instance, string DevicePath, out string InternalPath, out WinDeviceDelegate Handler, out GuestNamedPipe Pipe)
        {
            InternalPath = null;
            Handler = null;
            Pipe = null;

            bool Root = DevicePath.Length <= GuestNamedPipe.DeviceName.Length;

            if (Root)
            {
                Pipe = GuestNamedPipe.CreateRoot(DevicePath);
            }
            else
            {
                NTSTATUS Status = GuestNamedPipe.TryCreateClient(DevicePath, PipeProcess.Of(Instance), out Pipe);
                if (Status != NTSTATUS.STATUS_SUCCESS)
                    return Status;
            }

            InternalPath = DevicePath;
            Handler = Pipe.HandleControl;
            return NTSTATUS.STATUS_SUCCESS;
        }
    }
}
