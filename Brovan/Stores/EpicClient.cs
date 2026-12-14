using System;
using System.Buffers;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace Brovan.Stores
{
    /// <summary>
    /// Epic Games Store, through the services the Epic Games Launcher uses. Sign-in happens on Epic's own website,
    /// which hands the user an authorization code.
    /// </summary>
    internal sealed class EpicClient : IStoreClient
    {
        // The Epic Games Launcher's public client registration.
        private const string ClientId = "34a02cf8f4414e29b15921876da36f9a";
        private const string ClientSecret = "daafbccc737745039dffe53d94fc76cf";
        private const string AccountHost = "https://account-public-service-prod03.ol.epicgames.com";
        private const string LibraryHost = "https://library-service.live.use1a.on.epicgames.com";
        private const string CatalogHost = "https://catalog-public-service-prod06.ol.epicgames.com";
        private const string LauncherHost = "https://launcher-public-service-prod06.ol.epicgames.com";

        private const int MaxLibraryPages = 50;
        private const int MaxCatalogLookups = 100;
        private const int MaxResponseBytes = 8 << 20;
        private static readonly TimeSpan RequestGap = TimeSpan.FromMilliseconds(300);
        private static readonly TimeSpan LibraryFreshness = TimeSpan.FromMinutes(10);
        private const string CacheFile = "epic-library.json";

        private static readonly HttpClient Http = CreateHttp();
        private DateTime _lastRequest;

        public string Id => "epic";

        public string SignInUrl => "https://www.epicgames.com/id/login?redirectUrl=" +
            Uri.EscapeDataString($"https://www.epicgames.com/id/api/redirect?clientId={ClientId}&responseType=code");

        private static HttpClient CreateHttp()
        {
            HttpClient client = new(new HttpClientHandler
            {
                AutomaticDecompression = DecompressionMethods.All,
                AllowAutoRedirect = false,
            })
            {
                Timeout = TimeSpan.FromSeconds(60),
            };
            client.DefaultRequestHeaders.UserAgent.ParseAdd("Brovan");
            return client;
        }

        public StoreSession SignIn(string code)
        {
            return Token(new Dictionary<string, string>
            {
                ["grant_type"] = "authorization_code",
                ["code"] = code,
                ["token_type"] = "eg1",
            }, StoreFailure.BadCode);
        }

        public StoreSession Refresh(StoreSession session)
        {
            return Token(new Dictionary<string, string>
            {
                ["grant_type"] = "refresh_token",
                ["refresh_token"] = session.RefreshToken,
                ["token_type"] = "eg1",
            }, StoreFailure.SignedOut);
        }

        public void SignOut(StoreSession session)
        {
            try
            {
                using HttpRequestMessage request = Authed(HttpMethod.Delete,
                    $"{AccountHost}/account/api/oauth/sessions/kill/{Uri.EscapeDataString(session.AccessToken)}", session);
                using HttpResponseMessage response = Send(request);
            }
            catch (StoreException)
            {
            }
        }

        public List<StoreGame> Library(StoreSession session, string cacheDirectory, bool force)
        {
            string cachePath = Path.Combine(cacheDirectory, CacheFile);
            LibraryCache cache = LibraryCache.Load(cachePath, session.AccountId);
            if (!force && cache.Fetched + LibraryFreshness > DateTimeOffset.UtcNow)
                return cache.Games();

            List<OwnedItem> owned = new();
            string cursor = null;
            for (int page = 0; page < MaxLibraryPages; page++)
            {
                string url = LibraryHost + "/library/api/public/items?includeMetadata=true" +
                    (cursor == null ? "" : "&cursor=" + Uri.EscapeDataString(cursor));
                using HttpRequestMessage request = Authed(HttpMethod.Get, url, session);
                string body = Read(request, StoreFailure.Unauthorized);
                cursor = ParseLibraryPage(body, owned);
                if (cursor == null)
                    break;
            }

            int lookups = 0;
            foreach (OwnedItem item in owned)
            {
                if (cache.Catalog.ContainsKey(item.CatalogItemId) || lookups >= MaxCatalogLookups)
                    continue;

                lookups++;
                string url = $"{CatalogHost}/catalog/api/shared/namespace/{Uri.EscapeDataString(item.Namespace)}/bulk/items" +
                    $"?id={Uri.EscapeDataString(item.CatalogItemId)}&includeDLCDetails=true&includeMainGameDetails=true&country=US&locale=en";
                using HttpRequestMessage request = Authed(HttpMethod.Get, url, session);
                CatalogEntry entry;
                try
                {
                    entry = ParseCatalog(Read(request, StoreFailure.Failed), item.CatalogItemId);
                }
                catch (StoreException failure) when (failure.Kind == StoreFailure.Failed)
                {
                    entry = null;
                }
                cache.Catalog[item.CatalogItemId] = entry ?? new CatalogEntry("", "", false);
            }

            cache.Owned = owned;
            cache.Fetched = DateTimeOffset.UtcNow;
            cache.Save(cachePath);
            return cache.Games();
        }

        public PreparedInstall PrepareInstall(StoreSession session, StoreGame game, CancellationToken cancel)
        {
            string url = $"{LauncherHost}/launcher/api/public/assets/v2/platform/Windows/namespace/{Uri.EscapeDataString(game.Namespace)}" +
                $"/catalogItem/{Uri.EscapeDataString(game.CatalogItemId)}/app/{Uri.EscapeDataString(game.AppName)}/label/Live";
            using HttpRequestMessage request = Authed(HttpMethod.Get, url, session);
            (string build, List<EpicMirror> mirrors) = ParseBuild(Read(request, StoreFailure.Unauthorized, gameRequest: true));

            StoreException last = null;
            bool transient = false;
            foreach (EpicMirror mirror in mirrors)
            {
                byte[] manifest;
                try
                {
                    manifest = EpicChunkSource.DownloadManifest(mirror, cancel);
                }
                catch (StoreException refused) when (refused.Kind == StoreFailure.Failed)
                {
                    last = refused;
                    continue;
                }
                if (manifest == null)
                {
                    transient = true;
                    continue;
                }
                try
                {
                    return new PreparedInstall(build, EpicManifest.Parse(manifest, build), SHA1.HashData(manifest),
                        new EpicChunkSource(mirrors));
                }
                catch (StoreException damaged)
                {
                    last = damaged;
                }
            }
            throw transient || last == null
                ? new StoreException(StoreFailure.Network, "No Epic mirror served the game's file list.")
                : last;
        }

        internal static (string Build, List<EpicMirror> Mirrors) ParseBuild(string body)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                JsonElement element = document.RootElement.GetProperty("elements")[0];
                string build = Text(element, "buildVersion") ?? "";
                List<EpicMirror> plain = new();
                List<EpicMirror> signed = new();
                foreach (JsonElement manifest in element.GetProperty("manifests").EnumerateArray())
                {
                    string uri = Text(manifest, "uri");
                    if (uri == null || !uri.StartsWith("https://", StringComparison.Ordinal))
                        continue;
                    StringBuilder query = new();
                    if (manifest.TryGetProperty("queryParams", out JsonElement parameters) && parameters.ValueKind == JsonValueKind.Array)
                    {
                        foreach (JsonElement parameter in parameters.EnumerateArray())
                        {
                            query.Append(query.Length == 0 ? '?' : '&')
                                .Append(Uri.EscapeDataString(Text(parameter, "name") ?? "")).Append('=')
                                .Append(Uri.EscapeDataString(Text(parameter, "value") ?? ""));
                        }
                    }
                    EpicMirror mirror = new(uri, uri[..(uri.LastIndexOf('/') + 1)], query.ToString());
                    (query.Length == 0 ? plain : signed).Add(mirror);
                }
                plain.AddRange(signed);
                if (plain.Count == 0)
                    throw new StoreException(StoreFailure.Failed, "Epic offered no download for this game.");
                return (build, plain);
            }
            catch (Exception failure) when (failure is JsonException or KeyNotFoundException or InvalidOperationException
                                               or IndexOutOfRangeException)
            {
                throw new StoreException(StoreFailure.Failed, "Epic sent a build description Brovan cannot read.");
            }
        }

        public void Forget(string cacheDirectory)
        {
            string path = Path.Combine(cacheDirectory, CacheFile);
            if (File.Exists(path))
                File.Delete(path);
        }

        private StoreSession Token(Dictionary<string, string> form, StoreFailure rejected)
        {
            using HttpRequestMessage request = new(HttpMethod.Post, AccountHost + "/account/api/oauth/token")
            {
                Content = new FormUrlEncodedContent(form),
            };
            request.Headers.Authorization = new AuthenticationHeaderValue("Basic",
                Convert.ToBase64String(Encoding.ASCII.GetBytes(ClientId + ":" + ClientSecret)));
            return ParseToken(Read(request, rejected), DateTimeOffset.UtcNow);
        }

        private static HttpRequestMessage Authed(HttpMethod method, string url, StoreSession session)
        {
            HttpRequestMessage request = new(method, url);
            request.Headers.Authorization = new AuthenticationHeaderValue("bearer", session.AccessToken);
            return request;
        }

        private HttpResponseMessage Send(HttpRequestMessage request)
        {
            TimeSpan wait = _lastRequest + RequestGap - DateTime.UtcNow;
            if (wait > TimeSpan.Zero)
                Thread.Sleep(wait);

            try
            {
                return Http.Send(request);
            }
            catch (Exception failure) when (failure is HttpRequestException or TaskCanceledException or OperationCanceledException)
            {
                throw new StoreException(StoreFailure.Network, "Epic could not be reached.");
            }
            finally
            {
                _lastRequest = DateTime.UtcNow;
            }
        }

        // A game's own endpoints answer 400 or 403 for that game alone; only a 401 there says the account is gone.
        private string Read(HttpRequestMessage request, StoreFailure rejected, bool gameRequest = false)
        {
            using HttpResponseMessage response = Send(request);
            if (response.Content.Headers.ContentLength > MaxResponseBytes)
                throw new StoreException(StoreFailure.Failed, "Epic sent an unexpectedly large reply.");

            string body;
            try
            {
                body = response.Content.ReadAsStringAsync().GetAwaiter().GetResult();
            }
            catch (Exception failure) when (failure is HttpRequestException or TaskCanceledException or IOException)
            {
                throw new StoreException(StoreFailure.Network, "The connection to Epic dropped.");
            }

            if (response.IsSuccessStatusCode)
                return body;

            int status = (int)response.StatusCode;
            if (status == 401 || !gameRequest && (status == 400 || status == 403))
                throw new StoreException(rejected, $"Epic refused the request ({status} {ErrorCode(body)}).");
            throw new StoreException(status >= 500 ? StoreFailure.Network : StoreFailure.Failed,
                $"Epic answered {status} {ErrorCode(body)}.");
        }

        private static string ErrorCode(string body)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                return document.RootElement.TryGetProperty("errorCode", out JsonElement code) ? code.GetString() : "";
            }
            catch (JsonException)
            {
                return "";
            }
        }

        internal static StoreSession ParseToken(string body, DateTimeOffset now)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                JsonElement root = document.RootElement;
                return new StoreSession
                {
                    AccountId = root.GetProperty("account_id").GetString(),
                    DisplayName = root.TryGetProperty("displayName", out JsonElement name) ? name.GetString() : "",
                    AccessToken = root.GetProperty("access_token").GetString(),
                    AccessExpires = now.AddSeconds(root.GetProperty("expires_in").GetInt32()),
                    RefreshToken = root.GetProperty("refresh_token").GetString(),
                    RefreshExpires = now.AddSeconds(root.GetProperty("refresh_expires").GetInt32()),
                };
            }
            catch (Exception failure) when (failure is JsonException or KeyNotFoundException or InvalidOperationException)
            {
                throw new StoreException(StoreFailure.Failed, "Epic sent a sign-in reply Brovan cannot read.");
            }
        }

        internal static string ParseLibraryPage(string body, List<OwnedItem> owned)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                JsonElement root = document.RootElement;
                foreach (JsonElement record in root.GetProperty("records").EnumerateArray())
                {
                    string app = Text(record, "appName");
                    string space = Text(record, "namespace");
                    string item = Text(record, "catalogItemId");
                    if (string.IsNullOrEmpty(app) || string.IsNullOrEmpty(space) || string.IsNullOrEmpty(item) || space == "ue")
                        continue;
                    owned.Add(new OwnedItem(space, item, app));
                }

                return root.TryGetProperty("responseMetadata", out JsonElement meta)
                       && meta.TryGetProperty("nextCursor", out JsonElement next) && next.ValueKind == JsonValueKind.String
                    ? next.GetString()
                    : null;
            }
            catch (Exception failure) when (failure is JsonException or KeyNotFoundException or InvalidOperationException)
            {
                throw new StoreException(StoreFailure.Failed, "Epic sent a library page Brovan cannot read.");
            }
        }

        internal static CatalogEntry ParseCatalog(string body, string catalogItemId)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                if (!document.RootElement.TryGetProperty(catalogItemId, out JsonElement entry))
                    return null;

                bool addOn = entry.TryGetProperty("mainGameItem", out JsonElement main) && main.ValueKind == JsonValueKind.Object;
                bool windows = true;
                if (entry.TryGetProperty("releaseInfo", out JsonElement releases) && releases.ValueKind == JsonValueKind.Array
                    && releases.GetArrayLength() > 0)
                {
                    windows = false;
                    foreach (JsonElement release in releases.EnumerateArray())
                    {
                        if (!release.TryGetProperty("platform", out JsonElement platforms) || platforms.ValueKind != JsonValueKind.Array)
                            continue;
                        foreach (JsonElement platform in platforms.EnumerateArray())
                            windows |= platform.GetString() == "Windows";
                    }
                }

                return new CatalogEntry(Text(entry, "title") ?? "", PickCover(entry), !addOn && windows);
            }
            catch (Exception failure) when (failure is JsonException or InvalidOperationException)
            {
                return null;
            }
        }

        private static string PickCover(JsonElement entry)
        {
            if (!entry.TryGetProperty("keyImages", out JsonElement images) || images.ValueKind != JsonValueKind.Array)
                return "";

            string[] preference = { "DieselGameBox", "OfferImageWide", "DieselStoreFrontWide", "Thumbnail", "DieselGameBoxTall" };
            string best = "";
            int bestRank = int.MaxValue;
            foreach (JsonElement image in images.EnumerateArray())
            {
                int rank = Array.IndexOf(preference, Text(image, "type"));
                string url = Text(image, "url");
                if (rank >= 0 && rank < bestRank && url != null && url.StartsWith("https://", StringComparison.Ordinal))
                {
                    best = url;
                    bestRank = rank;
                }
            }
            return best;
        }

        private static string Text(JsonElement element, string name) =>
            element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

        internal sealed record OwnedItem(string Namespace, string CatalogItemId, string AppName);

        internal sealed record CatalogEntry(string Title, string Cover, bool Game);

        private sealed class LibraryCache
        {
            public string Account;
            public DateTimeOffset Fetched = DateTimeOffset.MinValue;
            public List<OwnedItem> Owned = new();
            public Dictionary<string, CatalogEntry> Catalog = new();

            public List<StoreGame> Games()
            {
                List<StoreGame> games = new();
                foreach (OwnedItem item in Owned)
                {
                    if (Catalog.TryGetValue(item.CatalogItemId, out CatalogEntry entry) && entry.Game)
                        games.Add(new StoreGame(item.Namespace, item.CatalogItemId, item.AppName,
                            entry.Title.Length > 0 ? entry.Title : item.AppName, entry.Cover));
                }
                games.Sort((a, b) => string.Compare(a.Title, b.Title, StringComparison.CurrentCultureIgnoreCase));
                return games;
            }

            public static LibraryCache Load(string path, string account)
            {
                LibraryCache cache = new() { Account = account };
                try
                {
                    using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(path));
                    JsonElement root = document.RootElement;
                    if (Text(root, "account") != account)
                        return cache;

                    cache.Fetched = DateTimeOffset.FromUnixTimeMilliseconds(root.GetProperty("fetched").GetInt64());
                    foreach (JsonElement item in root.GetProperty("owned").EnumerateArray())
                        cache.Owned.Add(new OwnedItem(Text(item, "ns"), Text(item, "item"), Text(item, "app")));
                    foreach (JsonProperty entry in root.GetProperty("catalog").EnumerateObject())
                        cache.Catalog[entry.Name] = new CatalogEntry(Text(entry.Value, "title") ?? "", Text(entry.Value, "cover") ?? "",
                            entry.Value.GetProperty("game").GetBoolean());
                }
                catch (Exception failure) when (failure is IOException or JsonException or KeyNotFoundException
                                                   or InvalidOperationException or ArgumentOutOfRangeException)
                {
                    return new LibraryCache { Account = account };
                }
                return cache;
            }

            public void Save(string path)
            {
                Directory.CreateDirectory(Path.GetDirectoryName(path));
                string temporary = path + ".tmp";
                using (FileStream file = new(temporary, FileMode.Create, FileAccess.Write))
                {
                    using (Utf8JsonWriter writer = new(file))
                    {
                        writer.WriteStartObject();
                        writer.WriteString("account", Account);
                        writer.WriteNumber("fetched", Fetched.ToUnixTimeMilliseconds());
                        writer.WriteStartArray("owned");
                        foreach (OwnedItem item in Owned)
                        {
                            writer.WriteStartObject();
                            writer.WriteString("ns", item.Namespace);
                            writer.WriteString("item", item.CatalogItemId);
                            writer.WriteString("app", item.AppName);
                            writer.WriteEndObject();
                        }
                        writer.WriteEndArray();
                        writer.WriteStartObject("catalog");
                        foreach (KeyValuePair<string, CatalogEntry> entry in Catalog)
                        {
                            writer.WriteStartObject(entry.Key);
                            writer.WriteString("title", entry.Value.Title);
                            writer.WriteString("cover", entry.Value.Cover);
                            writer.WriteBoolean("game", entry.Value.Game);
                            writer.WriteEndObject();
                        }
                        writer.WriteEndObject();
                        writer.WriteEndObject();
                    }
                    file.Flush(true);
                }
                File.Move(temporary, path, true);
            }
        }
    }

    // The query signs the manifest request only; chunk requests go to the same base without it.
    internal sealed record EpicMirror(string Manifest, string ChunkBase, string Query);

    // One HTTP/1.1 connection per download: on lossy links a single multiplexed connection is far slower than several.
    internal sealed class EpicChunkSource : IChunkSource
    {
        private const int MaxStoredChunk = InstallPlan.MaxChunkSize + 4096;
        private const int MaxManifestBytes = 256 << 20;
        private const int UnknownLengthStart = 1 << 20;
        private static readonly TimeSpan TransferTimeout = TimeSpan.FromSeconds(60);

        private static readonly HttpClient Cdn = new(new SocketsHttpHandler
        {
            AutomaticDecompression = DecompressionMethods.None,
            AllowAutoRedirect = false,
            ConnectTimeout = TimeSpan.FromSeconds(15),
            MaxConnectionsPerServer = 32,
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

        private readonly EpicMirror[] _mirrors;
        private readonly MirrorSpeed[] _speed;

        public EpicChunkSource(List<EpicMirror> mirrors)
        {
            _mirrors = mirrors.ToArray();
            _speed = new MirrorSpeed[_mirrors.Length];
            for (int i = 0; i < _speed.Length; i++)
                _speed[i] = new MirrorSpeed();
        }

        internal static byte[] DownloadManifest(EpicMirror mirror, CancellationToken cancel)
        {
            try
            {
                (byte[] buffer, int length) = DownloadAsync(mirror.Manifest + mirror.Query, MaxManifestBytes, cancel)
                    .GetAwaiter().GetResult();
                if (length == buffer.Length)
                    return buffer;
                try
                {
                    return buffer.AsSpan(0, length).ToArray();
                }
                finally
                {
                    StoreBuffers.Return(buffer);
                }
            }
            catch (Exception failure) when (failure is HttpRequestException or IOException or TimeoutException
                                                || failure is StoreException { Kind: StoreFailure.Network })
            {
                return null;
            }
        }

        public async Task<int> FetchAsync(PlannedChunk chunk, Memory<byte> destination, CancellationToken cancel)
        {
            Exception last = null;
            int first = PickMirror();
            for (int i = 0; i < _mirrors.Length; i++)
            {
                int index = (first + i) % _mirrors.Length;
                long started = Stopwatch.GetTimestamp();
                byte[] stored = null;
                try
                {
                    (stored, int length) = await DownloadAsync(_mirrors[index].ChunkBase + chunk.Location, MaxStoredChunk, cancel)
                        .ConfigureAwait(false);
                    int size = EpicManifest.DecodeChunk(stored.AsSpan(0, length), chunk, destination.Span);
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
                        StoreBuffers.Return(stored);
                }
            }
            throw new StoreException(last is StoreException { Kind: StoreFailure.Failed } ? StoreFailure.Failed : StoreFailure.Network,
                "No Epic mirror served a good piece of the game (" + last?.Message + ").");
        }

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

        // HttpClient's own timeout stops at the headers, so the body gets an idle deadline that every read renews.
        private static async Task<(byte[] Buffer, int Length)> DownloadAsync(string url, int limit, CancellationToken cancel)
        {
            using CancellationTokenSource idle = CancellationTokenSource.CreateLinkedTokenSource(cancel);
            idle.CancelAfter(TransferTimeout);
            try
            {
                using HttpResponseMessage response = await Cdn.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, idle.Token)
                    .ConfigureAwait(false);
                if (!response.IsSuccessStatusCode)
                {
                    int code = (int)response.StatusCode;
                    bool transient = code >= 500 || code == 408 || code == 429;
                    throw new StoreException(transient ? StoreFailure.Network : StoreFailure.Failed, $"HTTP {code}");
                }
                long? declared = response.Content.Headers.ContentLength;
                if (declared > limit)
                    throw new StoreException(StoreFailure.Failed, "A download is larger than allowed.");

                await using Stream body = await response.Content.ReadAsStreamAsync(idle.Token).ConfigureAwait(false);
                return declared is > 0
                    ? await ReadExactAsync(body, (int)declared.Value, idle).ConfigureAwait(false)
                    : await ReadUnknownLengthAsync(body, limit, idle).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
            {
                throw new TimeoutException("A download stalled.");
            }
        }

        private static async Task<(byte[] Buffer, int Length)> ReadExactAsync(Stream body, int length, CancellationTokenSource idle)
        {
            byte[] buffer = StoreBuffers.Rent(length);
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
                StoreBuffers.Return(buffer);
                throw;
            }
        }

        private static async Task<(byte[] Buffer, int Length)> ReadUnknownLengthAsync(Stream body, int limit, CancellationTokenSource idle)
        {
            CancellationToken cancel = idle.Token;
            int capacity = Math.Min(UnknownLengthStart, limit);
            byte[] buffer = StoreBuffers.Rent(capacity);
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
                                throw new StoreException(StoreFailure.Failed, "A download is larger than allowed.");
                            return (buffer, length);
                        }
                        capacity = (int)Math.Min((long)capacity * 2, limit);
                        byte[] larger = StoreBuffers.Rent(capacity);
                        buffer.AsSpan(0, length).CopyTo(larger);
                        StoreBuffers.Return(buffer);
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
                StoreBuffers.Return(buffer);
                throw;
            }
        }
    }
}
