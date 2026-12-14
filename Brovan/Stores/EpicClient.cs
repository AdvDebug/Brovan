using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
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

        private string Read(HttpRequestMessage request, StoreFailure rejected)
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
            if (status == 400 || status == 401 || status == 403)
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
}
