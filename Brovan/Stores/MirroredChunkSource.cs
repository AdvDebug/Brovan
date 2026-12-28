using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Threading;
using System.Threading.Tasks;

namespace Brovan.Stores
{
    internal interface IChunkFormat
    {
        int StoredLimit(PlannedChunk chunk);

        // The format may decode stored in place.
        int Decode(Memory<byte> stored, PlannedChunk chunk, Span<byte> destination);
    }

    // Separate HTTP/1.1 connections avoid stalls on lossy links.
    internal sealed class MirroredChunkSource : IChunkSource, IDisposable
    {
        private const int UnknownLengthStart = 1 << 20;
        private static readonly TimeSpan TransferTimeout = TimeSpan.FromSeconds(60);

        private static readonly HttpClient Cdn = new(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.None,
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            MaxConnectionsPerServer = 32,
            MaxResponseDrainSize = 0,
            PooledConnectionLifetime = TimeSpan.FromMinutes(10),
        })
        {
            DefaultRequestVersion = HttpVersion.Version11,
            DefaultVersionPolicy = HttpVersionPolicy.RequestVersionExact,
            Timeout = Timeout.InfiniteTimeSpan,
        };

        private sealed class MirrorSpeed
        {
            public double BytesPerSecond;
            public int Samples;
            public int Probing;
            public int Failures;
        }

        private readonly string _store;
        private readonly string[] _bases;
        private readonly IChunkFormat _format;
        private readonly MirrorSpeed[] _speed;
        private readonly StoreBuffers _buffers = new();

        public MirroredChunkSource(string store, IReadOnlyList<string> bases, IChunkFormat format)
        {
            if (bases.Count == 0)
                throw new StoreException(StoreFailure.Network, store + " listed no download servers.");
            _store = store;
            _bases = new string[bases.Count];
            for (int i = 0; i < _bases.Length; i++)
                _bases[i] = bases[i];
            _format = format;
            _speed = new MirrorSpeed[_bases.Length];
            for (int i = 0; i < _speed.Length; i++)
                _speed[i] = new MirrorSpeed();
        }

        public long Cost(PlannedChunk chunk) => _buffers.Capacity(_format.StoredLimit(chunk));

        public async Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel)
        {
            Exception last = null;
            int first = PickMirror();
            for (int i = 0; i < _bases.Length; i++)
            {
                int index = (first + i) % _bases.Length;
                long started = Stopwatch.GetTimestamp();
                byte[] stored = null;
                try
                {
                    (stored, int length) = await DownloadAsync(_bases[index] + chunk.Location, _format.StoredLimit(chunk), _buffers,
                        cancel, start: chunk.Start).ConfigureAwait(false);
                    int size = _format.Decode(stored.AsMemory(0, length), chunk, destination.Span);
                    if (!InstallPlan.Matches(chunk, destination.Span[..size]))
                        throw new StoreException(StoreFailure.Failed, "A piece of the game failed its check.");
                    Record(index, length, Stopwatch.GetElapsedTime(started).TotalSeconds, false);
                    return length;
                }
                catch (Exception failure) when (!cancel.IsCancellationRequested
                                                && failure is HttpRequestException or IOException or TimeoutException
                                                    or StoreException)
                {
                    last = failure;
                    Record(index, 0, 0, true);
                }
                finally
                {
                    if (stored != null)
                        _buffers.Return(stored);
                }
            }
            throw new StoreException(last is StoreException { Kind: StoreFailure.Failed } ? StoreFailure.Failed : StoreFailure.Network,
                $"No {_store} server sent a good piece of the game ({last?.Message}).");
        }

        public void Dispose() => (_format as IDisposable)?.Dispose();

        private int PickMirror()
        {
            lock (_speed)
            {
                int best = -1;
                double bestScore = -1;
                int fewestProbes = 0;
                for (int i = 0; i < _speed.Length; i++)
                {
                    MirrorSpeed speed = _speed[i];
                    if (speed.Samples == 0 && speed.Failures == 0 && speed.Probing == 0)
                    {
                        speed.Probing++;
                        return i;
                    }
                    double score = speed.Samples == 0 ? 0 : speed.BytesPerSecond / (1 + speed.Failures);
                    if (score > bestScore)
                    {
                        best = i;
                        bestScore = score;
                    }
                    if (_speed[i].Probing < _speed[fewestProbes].Probing)
                        fewestProbes = i;
                }
                if (bestScore > 0)
                    return best;
                _speed[fewestProbes].Probing++;
                return fewestProbes;
            }
        }

        private void Record(int mirror, int bytes, double seconds, bool failed)
        {
            lock (_speed)
            {
                MirrorSpeed speed = _speed[mirror];
                if (speed.Probing > 0)
                    speed.Probing--;
                if (failed)
                {
                    speed.Failures++;
                    return;
                }
                double rate = bytes / Math.Max(seconds, 0.001);
                speed.BytesPerSecond = speed.Samples == 0 ? rate : speed.BytesPerSecond * 0.8 + rate * 0.2;
                speed.Samples++;
                if (speed.Failures > 0 && speed.Samples % 8 == 0)
                    speed.Failures--;
            }
        }

        // Null on a network failure, a stall or a busy server. A refusal or a body over the limit throws.
        internal static byte[] DownloadOwned(string url, long limit, CancellationToken cancel)
        {
            try
            {
                int maxBytes = (int)Math.Min(limit, InstallPlan.MaxManifestBytes);
                return DownloadAsync(url, maxBytes, new StoreBuffers(), cancel, ownBuffer: true).GetAwaiter().GetResult().Buffer;
            }
            catch (Exception failure) when (failure is HttpRequestException or IOException or TimeoutException
                                                || failure is StoreException { Kind: StoreFailure.Network })
            {
                return null;
            }
        }

        // ResponseHeadersRead needs a separate body timeout.
        private static async Task<(byte[] Buffer, int Length)> DownloadAsync(string url, int limit, StoreBuffers buffers,
            CancellationToken cancel, bool ownBuffer = false, long start = -1)
        {
            using CancellationTokenSource idle = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            idle.CancelAfter(TransferTimeout);
            try
            {
                using HttpRequestMessage request = new(HttpMethod.Get, url) { Version = HttpVersion.Version11, VersionPolicy = HttpVersionPolicy.RequestVersionExact };
                if (start >= 0)
                    request.Headers.Range = new RangeHeaderValue(start, start + limit - 1);
                using HttpResponseMessage response = await Cdn.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, idle.Token)
                    .ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    int code = (int)response.StatusCode;
                    bool transient = code >= 500 || code == 408 || code == 429;
                    throw new StoreException(transient ? StoreFailure.Network : StoreFailure.Failed, $"HTTP {code}");
                }
                if (start >= 0 && (response.StatusCode != HttpStatusCode.PartialContent || response.Content.Headers.ContentRange?.From != start))
                    throw new StoreException(StoreFailure.Failed, "The server sent another part of the file.");
                long? declared = response.Content.Headers.ContentLength;
                if (declared > limit)
                    throw new DownloadTooLargeException(declared.Value);

                await using Stream body = await response.Content.ReadAsStreamAsync(idle.Token).ConfigureAwait(false);
                if (declared is > 0)
                    return await ReadExactAsync(body, (int)declared.Value, buffers, idle, ownBuffer).ConfigureAwait(false);

                int initial = ownBuffer ? Math.Min(UnknownLengthStart, limit) : limit;
                (byte[] buffer, int length) = await ReadUnknownLengthAsync(body, limit, initial, buffers, idle).ConfigureAwait(false);
                if (!ownBuffer)
                    return (buffer, length);
                try
                {
                    return (buffer.AsSpan(0, length).ToArray(), length);
                }
                finally
                {
                    buffers.Return(buffer);
                }
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
            {
                throw new TimeoutException("A download stalled.");
            }
        }

        private static async Task<(byte[] Buffer, int Length)> ReadExactAsync(Stream body, int length, StoreBuffers buffers,
            CancellationTokenSource idle, bool ownBuffer)
        {
            byte[] buffer = ownBuffer ? new byte[length] : buffers.Rent(length);
            try
            {
                for (int done = 0; done < length;)
                {
                    idle.CancelAfter(TransferTimeout);
                    int read = await body.ReadAsync(buffer.AsMemory(done, length - done), idle.Token).ConfigureAwait(false);
                    if (read == 0)
                        throw new EndOfStreamException();
                    done += read;
                }
                return (buffer, length);
            }
            catch
            {
                if (!ownBuffer)
                    buffers.Return(buffer);
                throw;
            }
        }

        private static async Task<(byte[] Buffer, int Length)> ReadUnknownLengthAsync(Stream body, int limit, int initial,
            StoreBuffers buffers, CancellationTokenSource idle)
        {
            CancellationToken cancel = idle.Token;
            int capacity = initial;
            byte[] buffer = buffers.Rent(capacity);
            int length = 0;
            try
            {
                while (true)
                {
                    if (length == capacity)
                    {
                        if (capacity == limit)
                        {
                            byte[] probe = new byte[1];
                            if (await body.ReadAsync(probe, cancel).ConfigureAwait(false) != 0)
                                throw new DownloadTooLargeException(-1);
                            return (buffer, length);
                        }
                        capacity = (int)Math.Min((long)capacity * 2, limit);
                        byte[] larger = buffers.Rent(capacity);
                        buffer.AsSpan(0, length).CopyTo(larger);
                        buffers.Return(buffer);
                        buffer = larger;
                    }
                    idle.CancelAfter(TransferTimeout);
                    int read = await body.ReadAsync(buffer.AsMemory(length, capacity - length), cancel).ConfigureAwait(false);
                    if (read == 0)
                        return (buffer, length);
                    length += read;
                }
            }
            catch
            {
                buffers.Return(buffer);
                throw;
            }
        }
    }
}
