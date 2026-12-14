using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Stores.StoreJson;

namespace Brovan.Stores
{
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
        private const int CatalogBatch = 8;
        private const int CatalogLookupsInFlight = 3;
        private const int MaxResponseBytes = 8 << 20;
        private static readonly TimeSpan RequestGap = TimeSpan.FromMilliseconds(100);
        private static readonly TimeSpan LibraryFreshness = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan ForcedRefreshGap = TimeSpan.FromSeconds(30);
        private const string CacheFile = "epic-library.json";
        private const int CacheVersion = 2;
        private static readonly CatalogEntry NotAGame = new("", "", false);
        private static readonly TimeSpan LookupRetry = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan MaxLookupRetry = TimeSpan.FromHours(1);

        private static readonly HttpClient Http = CreateHttp();
        private readonly object _pace = new();
        private DateTime _nextRequest;
        // Used only under StoreCommands.Gate.
        private readonly Dictionary<string, (int Failures, DateTimeOffset RetryAt)> _heldBack = new(StringComparer.Ordinal);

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
                MaxResponseContentBufferSize = MaxResponseBytes,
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

        public LaunchArguments LaunchArguments(StoreSession session, string app, string space, string locale)
        {
            using HttpRequestMessage request = Authed(HttpMethod.Get, AccountHost + "/account/api/oauth/exchange", session);
            return BuildLaunchArguments(Read(request, StoreFailure.Unauthorized), session, app, space, locale);
        }

        // Epic documents these in its Auth Web APIs reference and -EpicPortal in the Unreal Engine command-line
        // reference. The sandbox id is the game's namespace (Epic, Protocol Activation).
        internal static LaunchArguments BuildLaunchArguments(string exchangeReply, StoreSession session, string app, string space,
            string locale)
        {
            string code;
            int expires = 0;
            using (JsonDocument reply = JsonDocument.Parse(exchangeReply))
            {
                JsonElement root = reply.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    throw new StoreException(StoreFailure.Failed, "Epic sent no sign-in for the game.");
                code = root.TryGetProperty("code", out JsonElement value) && value.ValueKind == JsonValueKind.String
                    ? value.GetString()
                    : null;
                if (root.TryGetProperty("expiresInSeconds", out JsonElement lifetime) && lifetime.ValueKind == JsonValueKind.Number)
                    lifetime.TryGetInt32(out expires);
            }
            if (string.IsNullOrEmpty(code) || code.Length > 256 || !code.All(char.IsAsciiLetterOrDigit))
                throw new StoreException(StoreFailure.Failed, "Epic sent no sign-in for the game.");

            if (expires <= 0)
                throw new StoreException(StoreFailure.Failed, "Epic's sign-in for the game has already expired.");

            string arguments = string.Join(' ',
                "-AUTH_LOGIN=unused",
                "-AUTH_PASSWORD=" + code,
                "-AUTH_TYPE=exchangecode",
                "-epicapp=" + GeneralHelper.QuoteCommandLineArg(app),
                "-epicenv=Prod",
                "-EpicPortal",
                "-epicusername=" + GeneralHelper.QuoteCommandLineArg(session.DisplayName ?? ""),
                "-epicuserid=" + GeneralHelper.QuoteCommandLineArg(session.AccountId ?? ""),
                "-epiclocale=" + locale);
            if (!string.IsNullOrEmpty(space) && space.Length <= 64 && space.All(char.IsAsciiLetterOrDigit))
                arguments += " -epicsandboxid=" + space;
            return new LaunchArguments(arguments, expires);
        }

        public void SignOut(StoreSession session)
        {
            try
            {
                using HttpRequestMessage request = Authed(HttpMethod.Delete,
                    $"{AccountHost}/account/api/oauth/sessions/kill/{Uri.EscapeDataString(session.AccessToken)}", session);
                using HttpResponseMessage response = Send(request);
            }
            catch (StoreException failure)
            {
                Utils.LogError("[stores] Epic sign-out failed: " + failure.Kind);
            }
        }

        public StoreLibrary CachedLibrary(string accountId, string cacheDirectory) =>
            LibraryCache.Load(Path.Combine(cacheDirectory, CacheFile), accountId).State(null);

        public StoreLibrary Library(StoreSession session, string cacheDirectory, bool force)
        {
            string cachePath = Path.Combine(cacheDirectory, CacheFile);
            LibraryCache cache = LibraryCache.Load(cachePath, session.AccountId);
            if (cache.Fetched + (force ? ForcedRefreshGap : LibraryFreshness) > DateTimeOffset.UtcNow)
                return cache.State(HeldBack());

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

            cache.Owned = owned;
            cache.Fetched = DateTimeOffset.UtcNow;
            cache.Save(cachePath);
            return cache.State(HeldBack());
        }

        public StoreLibrary ResolveLibrary(StoreSession session, string cacheDirectory)
        {
            string cachePath = Path.Combine(cacheDirectory, CacheFile);
            LibraryCache cache = LibraryCache.Load(cachePath, session.AccountId);
            HashSet<string> heldBack = HeldBack();
            List<OwnedItem> batch = PickLookups(cache.Owned, cache.Catalog, heldBack, CatalogBatch);
            if (batch.Count == 0)
                return cache.State(heldBack);

            Lookup[] results = new Lookup[batch.Count];
            Parallel.For(0, batch.Count, new ParallelOptions { MaxDegreeOfParallelism = CatalogLookupsInFlight },
                i => results[i] = LookUp(session, batch[i]));

            bool settled = false;
            bool unauthorized = false;
            StoreException network = null;
            DateTimeOffset now = DateTimeOffset.UtcNow;
            for (int i = 0; i < batch.Count; i++)
            {
                string item = batch[i].CatalogItemId;
                if (results[i].Entry != null)
                {
                    cache.Catalog[item] = results[i].Entry;
                    _heldBack.Remove(item);
                    settled = true;
                    continue;
                }
                if (results[i].Failure.Kind == StoreFailure.Unauthorized)
                {
                    unauthorized = true;
                    continue;
                }
                if (results[i].Failure.Kind == StoreFailure.Network)
                    network ??= results[i].Failure;
                int failures = _heldBack.TryGetValue(item, out var held) ? held.Failures + 1 : 1;
                TimeSpan delay = TimeSpan.FromTicks(Math.Min(MaxLookupRetry.Ticks, LookupRetry.Ticks << Math.Min(failures - 1, 16)));
                _heldBack[item] = (failures, now + delay);
            }

            if (settled)
                cache.Save(cachePath);
            if (unauthorized)
                throw new StoreException(StoreFailure.Unauthorized, "Epic refused the session.");
            if (!settled && network != null)
                throw network;
            return cache.State(HeldBack());
        }

        private HashSet<string> HeldBack()
        {
            HashSet<string> held = new(StringComparer.Ordinal);
            DateTimeOffset now = DateTimeOffset.UtcNow;
            foreach (KeyValuePair<string, (int Failures, DateTimeOffset RetryAt)> entry in _heldBack)
            {
                if (entry.Value.RetryAt > now)
                    held.Add(entry.Key);
            }
            return held;
        }

        internal static List<OwnedItem> PickLookups(List<OwnedItem> owned, Dictionary<string, CatalogEntry> catalog,
            HashSet<string> heldBack, int max)
        {
            List<OwnedItem> waiting = new();
            HashSet<string> seen = new(StringComparer.Ordinal);
            foreach (OwnedItem item in owned)
            {
                if (!catalog.ContainsKey(item.CatalogItemId) && !heldBack.Contains(item.CatalogItemId) && seen.Add(item.CatalogItemId))
                    waiting.Add(item);
            }
            waiting.Sort((a, b) => b.Acquired.CompareTo(a.Acquired));
            if (waiting.Count > max)
                waiting.RemoveRange(max, waiting.Count - max);
            return waiting;
        }

        private readonly record struct Lookup(CatalogEntry Entry, StoreException Failure);

        private Lookup LookUp(StoreSession session, OwnedItem item)
        {
            string url = $"{CatalogHost}/catalog/api/shared/namespace/{Uri.EscapeDataString(item.Namespace)}/bulk/items" +
                $"?id={Uri.EscapeDataString(item.CatalogItemId)}&includeMainGameDetails=true&country=US&locale=en";
            using HttpRequestMessage request = Authed(HttpMethod.Get, url, session);
            try
            {
                CatalogEntry entry = ParseCatalog(Read(request, StoreFailure.Unauthorized, gameRequest: true), item.CatalogItemId);
                return new Lookup(entry ?? NotAGame, null);
            }
            catch (StoreException failure) when (failure.Status is 400 or 403 or 404)
            {
                return new Lookup(NotAGame, null);
            }
            catch (StoreException failure)
            {
                return new Lookup(null, failure);
            }
        }

        public IManifestReader Manifests => ManifestReader.Instance;

        private sealed class ManifestReader : IManifestReader
        {
            public static readonly ManifestReader Instance = new();

            public InstallPlan Plan(byte[] manifest) => EpicManifest.Parse(manifest, "");

            public PlanInventory Inventory(byte[] manifest) => EpicManifest.ReadInventory(manifest);
        }

        public IChunkSource ChunkSource(StoreSession session, StoreGame game) => new EpicChunkSource(AssetReply(session, game).Mirrors);

        public (string Version, string Hash) LatestBuild(StoreSession session, StoreGame game)
        {
            (string build, string hash, _) = AssetReply(session, game);
            return (build, hash);
        }

        private (string Build, string Hash, List<EpicMirror> Mirrors) AssetReply(StoreSession session, StoreGame game)
        {
            string url = $"{LauncherHost}/launcher/api/public/assets/v2/platform/Windows/namespace/{Uri.EscapeDataString(game.Namespace)}" +
                $"/catalogItem/{Uri.EscapeDataString(game.CatalogItemId)}/app/{Uri.EscapeDataString(game.AppName)}/label/Live";
            using HttpRequestMessage request = Authed(HttpMethod.Get, url, session);
            return ParseBuild(Read(request, StoreFailure.Unauthorized, gameRequest: true));
        }

        public PrepareOutcome PrepareInstall(StoreSession session, StoreGame game, string cacheDirectory, long manifestLimit,
            CancellationToken cancel)
        {
            (string build, string hash, List<EpicMirror> mirrors) = AssetReply(session, game);

            ManifestCache saved = new(cacheDirectory, MemoryBudget.StoreManifestDirectoryBytes);
            bool knownHash = ManifestCache.IsKey(hash);
            byte[] kept = saved.Read(hash);
            if (kept != null)
                return Prepared(build, kept, Convert.FromHexString(hash), mirrors);

            StoreException last = null;
            bool transient = false;
            foreach (EpicMirror mirror in mirrors)
            {
                byte[] manifest;
                try
                {
                    manifest = EpicChunkSource.DownloadManifest(mirror, manifestLimit, cancel);
                }
                catch (DownloadTooLargeException large) when (manifestLimit < long.MaxValue)
                {
                    return new PrepareOutcome(null, build, large.Length);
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
                byte[] digest = SHA1.HashData(manifest);
                if (knownHash && !ManifestCache.Matches(hash, digest))
                {
                    last = new StoreException(StoreFailure.Failed, "Epic sent a file list for another version of the game.");
                    continue;
                }
                PrepareOutcome outcome;
                try
                {
                    outcome = Prepared(build, manifest, digest, mirrors);
                }
                catch (StoreException damaged)
                {
                    last = damaged;
                    continue;
                }
                if (knownHash)
                    saved.Write(hash, manifest);
                return outcome;
            }
            throw transient || last == null
                ? new StoreException(StoreFailure.Network, "No Epic mirror served the game's file list.")
                : last;
        }

        private static PrepareOutcome Prepared(string build, byte[] manifest, byte[] digest, List<EpicMirror> mirrors) =>
            new(new PreparedInstall(build, EpicManifest.Parse(manifest, build), digest, new EpicChunkSource(mirrors), manifest),
                build, manifest.Length);

        internal static (string Build, string Hash, List<EpicMirror> Mirrors) ParseBuild(string body)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                JsonElement element = document.RootElement.GetProperty("elements")[0];
                string build = Text(element, "buildVersion") ?? "";
                string hash = Text(element, "hash");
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
                return (build, hash, plain);
            }
            catch (Exception failure) when (failure is JsonException or KeyNotFoundException or InvalidOperationException
                                               or IndexOutOfRangeException)
            {
                throw new StoreException(StoreFailure.Failed, "Epic sent a build description Brovan cannot read.");
            }
        }

        public void Forget(string cacheDirectory)
        {
            _heldBack.Clear();
            ManifestCache.Forget(cacheDirectory);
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
            TimeSpan wait;
            lock (_pace)
            {
                DateTime now = DateTime.UtcNow;
                DateTime start = _nextRequest > now ? _nextRequest : now;
                _nextRequest = start + RequestGap;
                wait = start - now;
            }
            if (wait > TimeSpan.Zero)
                Thread.Sleep(wait);

            try
            {
                return Http.Send(request);
            }
            catch (HttpRequestException failure) when (failure.HttpRequestError == HttpRequestError.ConfigurationLimitExceeded)
            {
                throw new StoreException(StoreFailure.Failed, "Epic sent an unexpectedly large reply.");
            }
            catch (Exception failure) when (failure is HttpRequestException or OperationCanceledException)
            {
                throw new StoreException(StoreFailure.Network, "Epic could not be reached.");
            }
        }

        // For game requests, only HTTP 401 triggers session refresh.
        private string Read(HttpRequestMessage request, StoreFailure rejected, bool gameRequest = false)
        {
            using HttpResponseMessage response = Send(request);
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
                throw new StoreException(rejected, $"Epic refused the request ({status} {ErrorCode(body)}).") { Status = status };
            throw new StoreException(status >= 500 || status == 408 || status == 429 ? StoreFailure.Network : StoreFailure.Failed,
                $"Epic answered {status} {ErrorCode(body)}.") { Status = status };
        }

        private static string ErrorCode(string body)
        {
            try
            {
                using JsonDocument document = JsonDocument.Parse(body);
                return document.RootElement.ValueKind == JsonValueKind.Object ? Text(document.RootElement, "errorCode") ?? "" : "";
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
                StoreSession session = new()
                {
                    AccountId = root.GetProperty("account_id").GetString(),
                    DisplayName = root.TryGetProperty("displayName", out JsonElement name) ? name.GetString() : "",
                    AccessToken = root.GetProperty("access_token").GetString(),
                    AccessExpires = now.AddSeconds(root.GetProperty("expires_in").GetInt32()),
                    RefreshToken = root.GetProperty("refresh_token").GetString(),
                    RefreshExpires = now.AddSeconds(root.GetProperty("refresh_expires").GetInt32()),
                };
                if (string.IsNullOrEmpty(session.AccountId) || string.IsNullOrEmpty(session.AccessToken)
                    || string.IsNullOrEmpty(session.RefreshToken))
                    throw new StoreException(StoreFailure.Failed, "Epic sent a sign-in reply Brovan cannot read.");
                return session;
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
                    long acquired = DateTimeOffset.TryParse(Text(record, "acquisitionDate"), CultureInfo.InvariantCulture,
                        DateTimeStyles.AssumeUniversal, out DateTimeOffset stamp)
                        ? stamp.ToUnixTimeMilliseconds()
                        : 0;
                    owned.Add(new OwnedItem(space, item, app, acquired));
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
                bool declared = false;
                bool windows = false;
                if (entry.TryGetProperty("releaseInfo", out JsonElement releases) && releases.ValueKind == JsonValueKind.Array)
                {
                    foreach (JsonElement release in releases.EnumerateArray())
                    {
                        if (!release.TryGetProperty("platform", out JsonElement platforms))
                            continue;
                        if (platforms.ValueKind != JsonValueKind.Array)
                            throw new StoreException(StoreFailure.Failed, "Epic sent a catalog entry Brovan cannot read.");
                        foreach (JsonElement platform in platforms.EnumerateArray())
                        {
                            if (platform.ValueKind != JsonValueKind.String)
                                continue;
                            declared = true;
                            windows |= platform.GetString() == "Windows";
                        }
                    }
                }
                windows |= !declared;

                return new CatalogEntry(Text(entry, "title") ?? "", PickCover(entry), !addOn && windows);
            }
            catch (Exception failure) when (failure is JsonException or InvalidOperationException)
            {
                throw new StoreException(StoreFailure.Failed, "Epic sent a catalog entry Brovan cannot read.");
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

        internal sealed record OwnedItem(string Namespace, string CatalogItemId, string AppName, long Acquired);

        // Epic's image service can resize cover art.
        internal static string CardCover(string url) =>
            url.StartsWith("https://cdn1.epicgames.com/", StringComparison.Ordinal) && url.IndexOf('?') < 0
                ? url + "?w=640&resize=1&quality=medium"
                : url;

        internal sealed record CatalogEntry(string Title, string Cover, bool Game);

        private sealed class LibraryCache
        {
            public string Account;
            public DateTimeOffset Fetched = DateTimeOffset.MinValue;
            public List<OwnedItem> Owned = new();
            public Dictionary<string, CatalogEntry> Catalog = new();

            public StoreLibrary State(HashSet<string> heldBack)
            {
                List<StoreGame> games = new();
                HashSet<string> waiting = new(StringComparer.Ordinal);
                HashSet<string> held = new(StringComparer.Ordinal);
                foreach (OwnedItem item in Owned)
                {
                    if (!Catalog.TryGetValue(item.CatalogItemId, out CatalogEntry entry))
                    {
                        if (heldBack != null && heldBack.Contains(item.CatalogItemId))
                            held.Add(item.CatalogItemId);
                        else
                            waiting.Add(item.CatalogItemId);
                    }
                    else if (entry.Game)
                        games.Add(new StoreGame(item.Namespace, item.CatalogItemId, item.AppName,
                            entry.Title.Length > 0 ? entry.Title : item.AppName, CardCover(entry.Cover)));
                }
                games.Sort((a, b) => string.Compare(a.Title, b.Title, StringComparison.CurrentCultureIgnoreCase));
                return new StoreLibrary(games, waiting.Count, held.Count);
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
                        cache.Owned.Add(new OwnedItem(Text(item, "ns"), Text(item, "item"), Text(item, "app"),
                            item.TryGetProperty("acquired", out JsonElement acquired) && acquired.TryGetInt64(out long stamp) ? stamp : 0));
                    // Below CacheVersion an empty non-game entry can stand for a failed lookup.
                    bool legacy = !root.TryGetProperty("version", out JsonElement version) || version.GetInt32() < CacheVersion;
                    foreach (JsonProperty entry in root.GetProperty("catalog").EnumerateObject())
                    {
                        CatalogEntry known = new(Text(entry.Value, "title") ?? "", Text(entry.Value, "cover") ?? "",
                            entry.Value.GetProperty("game").GetBoolean());
                        if (!legacy || known.Game || known.Title.Length > 0)
                            cache.Catalog[entry.Name] = known;
                    }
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
                        writer.WriteNumber("version", CacheVersion);
                        writer.WriteString("account", Account);
                        writer.WriteNumber("fetched", Fetched.ToUnixTimeMilliseconds());
                        writer.WriteStartArray("owned");
                        foreach (OwnedItem item in Owned)
                        {
                            writer.WriteStartObject();
                            writer.WriteString("ns", item.Namespace);
                            writer.WriteString("item", item.CatalogItemId);
                            writer.WriteString("app", item.AppName);
                            writer.WriteNumber("acquired", item.Acquired);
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

    // Separate HTTP/1.1 connections avoid stalls on lossy links.
    internal sealed class EpicChunkSource : IChunkSource
    {
        private const int MaxStoredChunk = InstallPlan.MaxChunkSize + 4096;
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

        private readonly EpicMirror[] _mirrors;
        private readonly MirrorSpeed[] _speed;

        public EpicChunkSource(List<EpicMirror> mirrors)
        {
            _mirrors = mirrors.ToArray();
            _speed = new MirrorSpeed[_mirrors.Length];
            for (int i = 0; i < _speed.Length; i++)
                _speed[i] = new MirrorSpeed();
        }

        internal static byte[] DownloadManifest(EpicMirror mirror, long limit, CancellationToken cancel)
        {
            try
            {
                int maxBytes = (int)Math.Min(limit, InstallPlan.MaxManifestBytes);
                return DownloadAsync(mirror.Manifest + mirror.Query, maxBytes, cancel, ownBuffer: true)
                    .GetAwaiter().GetResult().Buffer;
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

        // ResponseHeadersRead needs a separate body timeout.
        private static async Task<(byte[] Buffer, int Length)> DownloadAsync(string url, int limit, CancellationToken cancel,
            bool ownBuffer = false)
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
                    throw new DownloadTooLargeException(declared.Value);

                await using Stream body = await response.Content.ReadAsStreamAsync(idle.Token).ConfigureAwait(false);
                if (declared is > 0)
                    return await ReadExactAsync(body, (int)declared.Value, idle, ownBuffer).ConfigureAwait(false);

                (byte[] buffer, int length) = await ReadUnknownLengthAsync(body, limit, idle).ConfigureAwait(false);
                if (!ownBuffer)
                    return (buffer, length);
                try
                {
                    return (buffer.AsSpan(0, length).ToArray(), length);
                }
                finally
                {
                    StoreBuffers.Return(buffer);
                }
            }
            catch (OperationCanceledException) when (!cancel.IsCancellationRequested)
            {
                throw new TimeoutException("A download stalled.");
            }
        }

        private static async Task<(byte[] Buffer, int Length)> ReadExactAsync(Stream body, int length,
            CancellationTokenSource idle, bool ownBuffer)
        {
            byte[] buffer = ownBuffer ? new byte[length] : StoreBuffers.Rent(length);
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
                                throw new DownloadTooLargeException(-1);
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
