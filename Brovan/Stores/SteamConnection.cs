using System;
using System.Buffers;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Net.WebSockets;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Helpers;

namespace Brovan.Stores
{
    // EResult values, from Valve's steam_api reference.
    internal static class SteamResult
    {
        public const int OK = 1;
        public const int Fail = 2;
        public const int NoConnection = 3;
        public const int InvalidPassword = 5;
        public const int FileNotFound = 9;
        public const int Busy = 10;
        public const int AccessDenied = 15;
        public const int Timeout = 16;
        public const int ServiceUnavailable = 20;
        public const int Revoked = 26;
        public const int Expired = 27;
        public const int TryAnotherCM = 48;
        public const int AccountLogonDenied = 63;
        public const int InvalidLoginAuthCode = 65;
        public const int AccountLogonDeniedNoMail = 66;
        public const int ExpiredLoginAuthCode = 71;
        public const int RateLimitExceeded = 84;
        public const int AccountLoginDeniedThrottle = 87;
        public const int TwoFactorCodeMismatch = 88;
    }

    internal sealed class SteamResultException : StoreException
    {
        public SteamResultException(string what, int result)
            : base(KindOf(result), $"{what} failed (Steam result {result}).")
        {
            Result = result;
        }

        public int Result { get; }

        private static StoreFailure KindOf(int result) => result switch
        {
            SteamResult.RateLimitExceeded or SteamResult.AccountLoginDeniedThrottle => StoreFailure.RateLimited,
            SteamResult.NoConnection or SteamResult.Busy or SteamResult.Timeout or SteamResult.ServiceUnavailable
                or SteamResult.TryAnotherCM => StoreFailure.Network,
            _ => StoreFailure.Failed,
        };
    }

    internal sealed record SteamMessage(ProtoMessage Header, ProtoMessage Body);

    // Message numbers and fields: the descriptors in steamclient64.dll.
    internal sealed class SteamConnection : IDisposable
    {
        public const uint ProtocolVersion = 65580;

        public static class EMsg
        {
            public const uint Multi = 1;
            public const uint ServiceMethodCallFromClient = 151;
            public const uint ClientHeartBeat = 703;
            public const uint ClientLogOff = 706;
            public const uint ClientLogOnResponse = 751;
            public const uint ClientLoggedOff = 757;
            public const uint ClientLicenseList = 780;
            public const uint ClientGetDepotDecryptionKey = 5438;
            public const uint ClientLogon = 5514;
            public const uint ClientPICSProductInfoRequest = 8903;
            public const uint ClientPICSAccessTokenRequest = 8905;
            public const uint ServiceMethodCallFromClientNonAuthed = 9804;
            public const uint ClientHello = 9805;
        }

        private const uint ProtoFlag = 0x80000000;
        private const int MaxMessageBytes = 16 << 20;
        private const int RetainedReceiveBytes = 1 << 20;
        private const int MaxPendingJobs = 64;
        private const int MaxMultiDepth = 2;
        private const int MaxServers = 3;
        private const long RequestGapMs = 250;
        private static readonly TimeSpan ConnectTimeout = TimeSpan.FromSeconds(15);
        private static readonly TimeSpan LogOnTimeout = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan SendTimeout = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan JoinTimeout = TimeSpan.FromSeconds(3);

        private static readonly HttpClient Directory = new() { Timeout = TimeSpan.FromSeconds(20), MaxResponseContentBufferSize = 1 << 20 };

        private sealed class Pending
        {
            public TaskCompletionSource<SteamMessage> Done;
            public TaskCompletionSource<List<ProtoMessage>> Parts;
            public List<ProtoMessage> Collected;
            public long Bytes;
            public long MaxBytes;

            public void Fail(Exception failure)
            {
                Done?.TrySetException(failure);
                Parts?.TrySetException(failure);
            }
        }

        private readonly ClientWebSocket _socket = new();
        private readonly CancellationTokenSource _stop = new();
        private readonly SemaphoreSlim _send = new(1, 1);
        private readonly object _gate = new();
        private readonly Dictionary<ulong, Pending> _jobs = new();
        private readonly Dictionary<uint, TaskCompletionSource<SteamMessage>> _waits = new();
        private Task _receive = Task.CompletedTask;
        private Task _heartbeat = Task.CompletedTask;
        private long _nextJob;
        private int _closed;
        private ulong _steamId;
        private int _sessionId;
        private uint _cellId;
        private long _lastSendMs;
        private ProtoMessage _licenses;

        public bool Closed => Volatile.Read(ref _closed) != 0;

        public ProtoMessage Licenses => Volatile.Read(ref _licenses);

        public uint CellId => Volatile.Read(ref _cellId);

        public static async Task<SteamConnection> OpenAsync(CancellationToken cancel)
        {
            List<string> servers = await ServersAsync(cancel).ConfigureAwait(false);
            foreach (string server in servers)
            {
                SteamConnection connection = new();
                try
                {
                    using CancellationTokenSource timeout = CancellationTokenSource.CreateLinkedTokenSource(cancel);
                    timeout.CancelAfter(ConnectTimeout);
                    await connection._socket.ConnectAsync(new Uri($"wss://{server}/cmsocket/"), timeout.Token).ConfigureAwait(false);
                    connection._receive = Task.Run(connection.ReceiveLoop);
                    await connection.SendAsync(EMsg.ClientHello, new ProtoWriter().UInt(1, ProtocolVersion), null, null, timeout.Token)
                        .ConfigureAwait(false);
                    return connection;
                }
                catch (Exception failure) when (!cancel.IsCancellationRequested
                                                && failure is WebSocketException or OperationCanceledException or IOException
                                                    or StoreException)
                {
                    connection.Dispose();
                }
                catch
                {
                    connection.Dispose();
                    throw;
                }
            }
            throw new StoreException(StoreFailure.Network, "Steam's servers could not be reached.");
        }

        private static async Task<List<string>> ServersAsync(CancellationToken cancel)
        {
            string json;
            try
            {
                json = await Directory.GetStringAsync("https://api.steampowered.com/ISteamDirectory/GetCMListForConnect/v1/?cellid=0", cancel)
                    .ConfigureAwait(false);
            }
            catch (Exception failure) when (!cancel.IsCancellationRequested
                                            && failure is HttpRequestException or TaskCanceledException)
            {
                throw new StoreException(StoreFailure.Network, "Steam's server list could not be loaded.");
            }
            List<string> servers = new();
            try
            {
                using JsonDocument document = JsonDocument.Parse(json);
                if (document.RootElement.ValueKind == JsonValueKind.Object
                    && document.RootElement.TryGetProperty("response", out JsonElement response)
                    && response.ValueKind == JsonValueKind.Object
                    && response.TryGetProperty("serverlist", out JsonElement list)
                    && list.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement server in list.EnumerateArray())
                    {
                        if (server.ValueKind == JsonValueKind.Object
                            && StoreJson.Text(server, "type") == "websockets"
                            && StoreJson.Text(server, "realm") == "steamglobal"
                            && StoreJson.Text(server, "endpoint") is { } endpoint && IsEndpoint(endpoint))
                            servers.Add(endpoint);
                        if (servers.Count == MaxServers)
                            break;
                    }
                }
            }
            catch (JsonException)
            {
                throw new StoreException(StoreFailure.Network, "Steam's server list could not be read.");
            }
            if (servers.Count == 0)
                throw new StoreException(StoreFailure.Network, "Steam listed no servers.");
            return servers;
        }

        private static bool IsEndpoint(string endpoint)
        {
            int colon = endpoint.LastIndexOf(':');
            return colon > 0 && ushort.TryParse(endpoint.AsSpan(colon + 1), out ushort port) && port != 0
                   && IsHostName(endpoint.AsSpan(0, colon));
        }

        internal static bool IsHostName(ReadOnlySpan<char> host)
        {
            if (host.IsEmpty || host.Length > 253)
                return false;
            foreach (char character in host)
            {
                if (!char.IsAsciiLetterOrDigit(character) && character is not ('.' or '-'))
                    return false;
            }
            return true;
        }

        public async Task LogOnAsync(string refreshToken, ulong steamId, CancellationToken cancel)
        {
            using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            deadline.CancelAfter(LogOnTimeout);
            Volatile.Write(ref _steamId, steamId);
            Task<SteamMessage> response = Wait(EMsg.ClientLogOnResponse);
            Task<SteamMessage> licenses = Wait(EMsg.ClientLicenseList);
            try
            {
                // Steam ends the older of two sessions of one account that send the same login id.
                uint loginId = (uint)RandomNumberGenerator.GetInt32(1, int.MaxValue);
                await SendAsync(EMsg.ClientLogon, new ProtoWriter()
                    .UInt(1, ProtocolVersion)
                    .Message(11, new ProtoWriter().Fixed32(1, loginId))
                    .String(6, "english")
                    .Bool(8, true)
                    .String(96, "Brovan")
                    .String(108, refreshToken), null, null, deadline.Token).ConfigureAwait(false);
                SteamMessage reply = await response.WaitAsync(deadline.Token).ConfigureAwait(false);
                int result = reply.Body.Int32(1, SteamResult.Fail);
                if (result != SteamResult.OK)
                    throw new SteamResultException("Steam sign-in", result);
                Volatile.Write(ref _sessionId, reply.Header.Int32(2));
                Volatile.Write(ref _steamId, reply.Header.UInt(1, steamId));
                Volatile.Write(ref _cellId, (uint)reply.Body.UInt(7));
                int heartbeat = Math.Clamp(reply.Body.Int32(3, 9), 5, 120);
                _heartbeat = Task.Run(() => HeartbeatLoop(heartbeat));
                SteamMessage owned = await licenses.WaitAsync(deadline.Token).ConfigureAwait(false);
                int listed = owned.Body.Int32(1, SteamResult.Fail);
                if (listed != SteamResult.OK)
                    throw new StoreException(StoreFailure.Failed, $"Steam sent no license list (result {listed}).");
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
            {
                throw new StoreException(StoreFailure.Network, "Steam did not answer in time.");
            }
        }

        public void LogOff()
        {
            if (Closed)
                return;
            using CancellationTokenSource deadline = new(JoinTimeout);
            try
            {
                SendAsync(EMsg.ClientLogOff, new ProtoWriter(), null, null, deadline.Token).GetAwaiter().GetResult();
            }
            catch (StoreException)
            {
            }
        }

        public async Task<SteamMessage> CallAsync(string method, ProtoWriter body, bool authed, TimeSpan timeout,
            CancellationToken cancel)
        {
            SteamMessage reply = await RequestAsync(authed ? EMsg.ServiceMethodCallFromClient : EMsg.ServiceMethodCallFromClientNonAuthed,
                body, method, timeout, cancel).ConfigureAwait(false);
            int result = reply.Header.Int32(13, SteamResult.Fail);
            if (result != SteamResult.OK)
                throw new SteamResultException(method, result);
            return reply;
        }

        public Task<SteamMessage> RequestAsync(uint emsg, ProtoWriter body, string method, TimeSpan timeout,
            CancellationToken cancel)
        {
            Pending pending = new() { Done = new TaskCompletionSource<SteamMessage>(TaskCreationOptions.RunContinuationsAsynchronously) };
            return RunAsync(pending, pending.Done.Task, emsg, body, method, timeout, cancel);
        }

        // A product info answer can come in parts, each saying whether more follow.
        public Task<List<ProtoMessage>> RequestPartsAsync(uint emsg, ProtoWriter body, long maxBytes, TimeSpan timeout,
            CancellationToken cancel)
        {
            Pending pending = new()
            {
                Parts = new TaskCompletionSource<List<ProtoMessage>>(TaskCreationOptions.RunContinuationsAsynchronously),
                Collected = new List<ProtoMessage>(),
                MaxBytes = maxBytes,
            };
            return RunAsync(pending, pending.Parts.Task, emsg, body, null, timeout, cancel);
        }

        private async Task<T> RunAsync<T>(Pending pending, Task<T> answer, uint emsg, ProtoWriter body, string method,
            TimeSpan timeout, CancellationToken cancel)
        {
            ulong job = (ulong)Interlocked.Increment(ref _nextJob);
            Register(job, pending);
            using CancellationTokenSource deadline = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            deadline.CancelAfter(timeout);
            try
            {
                await SendAsync(emsg, body, job, method, deadline.Token).ConfigureAwait(false);
                return await answer.WaitAsync(deadline.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
            {
                throw new StoreException(StoreFailure.Network, "Steam did not answer in time.");
            }
            finally
            {
                lock (_gate)
                    _jobs.Remove(job);
            }
        }

        private void Register(ulong job, Pending pending)
        {
            lock (_gate)
            {
                if (Closed)
                    throw new StoreException(StoreFailure.Network, "The connection to Steam closed.");
                if (_jobs.Count >= MaxPendingJobs)
                    throw new StoreException(StoreFailure.Failed, "Too many Steam requests at once.");
                _jobs[job] = pending;
            }
        }

        private Task<SteamMessage> Wait(uint emsg)
        {
            TaskCompletionSource<SteamMessage> wait = new(TaskCreationOptions.RunContinuationsAsynchronously);
            lock (_gate)
            {
                if (Closed)
                    throw new StoreException(StoreFailure.Network, "The connection to Steam closed.");
                _waits[emsg] = wait;
            }
            return wait.Task;
        }

        // A send that is cancelled or fails leaves the socket unusable, so it closes the connection.
        private async Task SendAsync(uint emsg, ProtoWriter body, ulong? job, string method, CancellationToken cancel)
        {
            ProtoWriter header = new ProtoWriter()
                .Fixed64(1, Volatile.Read(ref _steamId))
                .Int(2, Volatile.Read(ref _sessionId));
            if (job is { } source)
                header.Fixed64(10, source);
            if (method != null)
                header.String(12, method);
            byte[] frame = Frame(emsg, header.Written, body.Written);
            using CancellationTokenSource linked = CancellationTokenSource.CreateLinkedTokenSource(cancel, _stop.Token);
            try
            {
                await _send.WaitAsync(linked.Token).ConfigureAwait(false);
                try
                {
                    long wait = _lastSendMs + RequestGapMs - Environment.TickCount64;
                    if (wait > 0)
                        await Task.Delay(TimeSpan.FromMilliseconds(wait), linked.Token).ConfigureAwait(false);
                    await _socket.SendAsync(frame, WebSocketMessageType.Binary, true, linked.Token).ConfigureAwait(false);
                    _lastSendMs = Environment.TickCount64;
                }
                finally
                {
                    _send.Release();
                }
            }
            catch (Exception failure) when (failure is WebSocketException or OperationCanceledException or IOException
                                                or ObjectDisposedException)
            {
                Close("Sending to Steam failed: " + failure.GetType().Name);
                throw new StoreException(StoreFailure.Network, "The connection to Steam closed.");
            }
        }

        internal static byte[] Frame(uint emsg, ReadOnlySpan<byte> header, ReadOnlySpan<byte> body)
        {
            byte[] frame = new byte[8 + header.Length + body.Length];
            BinaryPrimitives.WriteUInt32LittleEndian(frame, emsg | ProtoFlag);
            BinaryPrimitives.WriteUInt32LittleEndian(frame.AsSpan(4), (uint)header.Length);
            header.CopyTo(frame.AsSpan(8));
            body.CopyTo(frame.AsSpan(8 + header.Length));
            return frame;
        }

        private async Task ReceiveLoop()
        {
            byte[] chunk = new byte[64 * 1024];
            ArrayBufferWriter<byte> message = new();
            try
            {
                while (!_stop.IsCancellationRequested)
                {
                    ValueWebSocketReceiveResult result = await _socket.ReceiveAsync(chunk.AsMemory(), _stop.Token).ConfigureAwait(false);
                    if (result.MessageType == WebSocketMessageType.Close)
                    {
                        Close("Steam closed the connection.");
                        return;
                    }
                    if (result.Count > MaxMessageBytes - message.WrittenCount)
                        throw new InvalidDataException("A Steam message is too large.");
                    message.Write(chunk.AsSpan(0, result.Count));
                    if (!result.EndOfMessage)
                        continue;
                    byte[] frame = message.WrittenSpan.ToArray();
                    if (message.Capacity > RetainedReceiveBytes)
                        message = new ArrayBufferWriter<byte>();
                    else
                        message.ResetWrittenCount();
                    Dispatch(frame, 0);
                }
            }
            catch (OperationCanceledException) when (_stop.IsCancellationRequested)
            {
            }
            catch (Exception failure) when (failure is WebSocketException or InvalidDataException or IOException
                                                or OperationCanceledException)
            {
                Close("The connection to Steam failed: " + failure.GetType().Name);
            }
        }

        private void Dispatch(ReadOnlyMemory<byte> frame, int depth)
        {
            ReadOnlySpan<byte> span = frame.Span;
            if (span.Length < 8)
                throw new InvalidDataException("A Steam message is too short.");
            uint raw = BinaryPrimitives.ReadUInt32LittleEndian(span);
            if ((raw & ProtoFlag) == 0)
                return;
            uint emsg = raw & ~ProtoFlag;
            uint headerLength = BinaryPrimitives.ReadUInt32LittleEndian(span[4..]);
            if (headerLength > span.Length - 8)
                throw new InvalidDataException("A Steam message header runs past its end.");
            ProtoMessage header = ProtoMessage.Parse(frame.Slice(8, (int)headerLength));
            ProtoMessage body = ProtoMessage.Parse(frame[(8 + (int)headerLength)..]);
            if (emsg == EMsg.Multi)
            {
                if (depth >= MaxMultiDepth)
                    throw new InvalidDataException("Steam nested its message bundles too deep.");
                foreach (ReadOnlyMemory<byte> inner in Unbundle(body))
                    Dispatch(inner, depth + 1);
                return;
            }

            if (emsg == EMsg.ClientLicenseList && body.Int32(1, SteamResult.Fail) == SteamResult.OK)
                Volatile.Write(ref _licenses, body);
            SteamMessage message = new(header, body);
            ulong target = header.UInt(11, ulong.MaxValue);
            Pending job = null;
            TaskCompletionSource<SteamMessage> wait = null;
            lock (_gate)
            {
                if (target != ulong.MaxValue)
                    _jobs.TryGetValue(target, out job);
                if (job == null)
                    _waits.Remove(emsg, out wait);
            }
            if (job != null)
                Deliver(job, message, span.Length);
            else
                wait?.TrySetResult(message);
            if (emsg == EMsg.ClientLoggedOff)
                Close($"Steam ended the session (result {body.Int32(1, SteamResult.Fail)}).");
        }

        private static void Deliver(Pending job, SteamMessage message, int bytes)
        {
            if (job.Parts == null)
            {
                job.Done.TrySetResult(message);
                return;
            }
            job.Bytes += bytes;
            if (job.Bytes > job.MaxBytes)
            {
                job.Parts.TrySetException(new StoreException(StoreFailure.Failed, "Steam's answer is too large."));
                return;
            }
            job.Collected.Add(message.Body);
            if (!message.Body.Bool(6))
                job.Parts.TrySetResult(job.Collected);
        }

        internal static List<ReadOnlyMemory<byte>> Unbundle(ProtoMessage body)
        {
            ReadOnlyMemory<byte> payload = body.Bytes(2) ?? ReadOnlyMemory<byte>.Empty;
            ulong unzipped = body.UInt(1);
            if (unzipped > 0)
            {
                if (unzipped > MaxMessageBytes)
                    throw new InvalidDataException("A Steam message bundle is too large.");
                byte[] output = new byte[unzipped];
                if (!MemoryMarshal.TryGetArray(payload, out ArraySegment<byte> compressed))
                    compressed = payload.ToArray();
                using (GZipStream gzip = new(new MemoryStream(compressed.Array, compressed.Offset, compressed.Count, false),
                           CompressionMode.Decompress))
                {
                    gzip.ReadExactly(output);
                    if (gzip.ReadByte() >= 0)
                        throw new InvalidDataException("A Steam message bundle is longer than it says.");
                }
                payload = output;
            }
            List<ReadOnlyMemory<byte>> frames = new();
            ReadOnlySpan<byte> span = payload.Span;
            int position = 0;
            while (position < span.Length)
            {
                if (span.Length - position < 4)
                    throw new InvalidDataException("A Steam message bundle ends inside a length.");
                uint length = BinaryPrimitives.ReadUInt32LittleEndian(span[position..]);
                position += 4;
                if (length > span.Length - position)
                    throw new InvalidDataException("A Steam message bundle entry runs past its end.");
                frames.Add(payload.Slice(position, (int)length));
                position += (int)length;
            }
            return frames;
        }

        private async Task HeartbeatLoop(int seconds)
        {
            try
            {
                while (true)
                {
                    await Task.Delay(TimeSpan.FromSeconds(seconds), _stop.Token).ConfigureAwait(false);
                    using CancellationTokenSource deadline = new(SendTimeout);
                    await SendAsync(EMsg.ClientHeartBeat, new ProtoWriter(), null, null, deadline.Token).ConfigureAwait(false);
                }
            }
            catch (OperationCanceledException)
            {
            }
            catch (StoreException)
            {
            }
        }

        // Safe on any thread, the loops' own included. Dispose joins the loops and must not run on them.
        public void Close(string reason)
        {
            if (Interlocked.Exchange(ref _closed, 1) != 0)
                return;
            _stop.Cancel();
            StoreException failure = new(StoreFailure.Network, reason);
            List<Pending> jobs;
            List<TaskCompletionSource<SteamMessage>> waits;
            lock (_gate)
            {
                jobs = new List<Pending>(_jobs.Values);
                _jobs.Clear();
                waits = new List<TaskCompletionSource<SteamMessage>>(_waits.Values);
                _waits.Clear();
            }
            foreach (Pending job in jobs)
                job.Fail(failure);
            foreach (TaskCompletionSource<SteamMessage> wait in waits)
                wait.TrySetException(failure);
            _socket.Abort();
        }

        public void Dispose()
        {
            Close("The connection to Steam was closed.");
            try
            {
                if (!Task.WaitAll(new[] { _receive, _heartbeat }, JoinTimeout))
                    Utils.LogError("[stores] The Steam connection's loops did not stop in time.");
            }
            catch (AggregateException failure)
            {
                Utils.LogError("[stores] A Steam connection loop failed: " + failure.InnerException?.GetType().Name);
            }
            _socket.Dispose();
        }
    }
}
