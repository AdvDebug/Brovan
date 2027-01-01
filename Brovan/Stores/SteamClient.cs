using System;
using System.Buffers.Text;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Stores.StoreJson;

namespace Brovan.Stores
{
    internal enum SteamGuard
    {
        None,
        EmailCode,
        AppCode,
        AppApproval,
        EmailLink,
    }

    internal sealed record SteamPasswordKey(string Attempt, string Modulus, string Exponent, ulong Timestamp);

    internal sealed record SteamSignInStep(string Attempt, IReadOnlyList<SteamGuard> Guards, QrMatrix Qr, int IntervalSeconds);

    internal sealed class SteamClient : IStoreClient
    {
        private const string CacheFile = "steam-library.json";
        private const int CacheVersion = 2;
        private const int MaxCacheBytes = 8 << 20;
        private const int PackageBatch = 100;
        private const int AppTokenBatch = 200;
        private const int AppInfoBatch = 50;
        private const int MaxPackages = 20_000;
        private const int MaxApps = 50_000;
        private const int MaxDepots = 200_000;
        private const string DeviceName = "Brovan";
        private const string CoverHost = "https://shared.akamai.steamstatic.com/store_item_assets/steam/apps/";
        private const string ChallengePrefix = "https://s.team/q/";
        private const int MaxAppInfoBytes = 8 << 20;
        private const int MaxContentServers = 20;
        // Steamworks Common Redistributables, which a game installs for itself when it needs them.
        private const string RedistributableApp = "228980";

        // steammessages_auth.steamclient.proto and enums.proto in steamclient64.dll.
        private const int PlatformSteamClient = 1;
        private const int PersistenceRemembered = 1;
        private const int RenewalAllowed = 1;
        private const int RevokePermanent = 1;

        private static readonly TimeSpan CallTimeout = TimeSpan.FromSeconds(30);
        private static readonly TimeSpan PicsTimeout = TimeSpan.FromSeconds(60);
        private static readonly TimeSpan IdleClose = TimeSpan.FromSeconds(60);
        private static readonly TimeSpan SignInLifetime = TimeSpan.FromMinutes(5);
        private static readonly TimeSpan RenewalWindow = TimeSpan.FromDays(30);
        private static readonly TimeSpan RenewalRetry = TimeSpan.FromDays(1);
        private static readonly TimeSpan LibraryFreshness = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan ForcedRefreshGap = TimeSpan.FromSeconds(30);

        private static readonly HttpClient AppInfoHttp = new() { Timeout = TimeSpan.FromSeconds(20), MaxResponseContentBufferSize = 4 << 20 };

        private sealed class SignInAttempt : IDisposable
        {
            public readonly string Id = Convert.ToHexString(RandomNumberGenerator.GetBytes(16));
            private readonly Timer _expiry;
            private int _expired;
            public SteamConnection Connection;
            public string Account;
            public bool Begun;
            public ulong ClientId;
            public byte[] RequestId;
            public ulong SteamId;
            public TimeSpan Interval = TimeSpan.FromSeconds(5);
            public List<SteamGuard> Guards = new();
            public string Challenge;
            public QrMatrix Qr;
            public QrMatrix SentQr;

            public SignInAttempt()
            {
                _expiry = new Timer(_ => Expire(), null, SignInLifetime, Timeout.InfiniteTimeSpan);
            }

            public bool Expired => Volatile.Read(ref _expired) != 0;

            // Runs on a timer thread; Close is safe there, and the next call under the lock disposes.
            private void Expire()
            {
                Volatile.Write(ref _expired, 1);
                Volatile.Read(ref Connection)?.Close("The sign-in took too long.");
            }

            public void Dispose()
            {
                _expiry.Dispose();
                Connection?.Dispose();
            }
        }

        private readonly object _connectionGate = new();
        private SteamConnection _connection;
        private string _connectionAccount;
        private int _users;
        private long _generation;
        private Timer _idleTimer;

        // Used only under Steam's StoreCommands lock.
        private SignInAttempt _attempt;
        private sealed record Ownership(ProtoMessage From, HashSet<uint> Apps, HashSet<uint> Depots);

        // Store operations publish it under the store lock. Closing the connection drops it from any thread.
        private Ownership _owned;

        public string Id => "steam";

        public IManifestReader Manifests => SteamManifests.Reader;

        internal sealed record DepotChoice(uint Depot, ulong Manifest, uint Dlc = 0);

        internal sealed record SteamBuild(string Version, List<DepotChoice> Depots, string LaunchExe, string LaunchArguments,
            string LaunchDirectory, string InstallFolder)
        {
            public SteamContainer Container(List<SteamDepot> depots) =>
                new(Version, LaunchExe, LaunchArguments, LaunchDirectory, depots, InstallFolder);

            public string Key => SteamManifests.BuildKey(Container(Depots.ConvertAll(depot =>
                new SteamDepot(depot.Depot, depot.Manifest, ReadOnlyMemory<byte>.Empty))));
        }

        private static uint AppId(StoreGame game) =>
            uint.TryParse(game.AppName, NumberStyles.None, CultureInfo.InvariantCulture, out uint app) && app != 0
                ? app
                : throw new StoreException(StoreFailure.Failed, "The game in the request is incomplete.");

        public PrepareOutcome PrepareInstall(StoreSession session, StoreGame game, string cacheDirectory, long manifestLimit,
            CancellationToken cancel)
        {
            if (game.AppName == SteamClientFiles.App)
            {
                PreparedInstall client = SteamClientFiles.Prepare(cacheDirectory, Id, cancel);
                return new PrepareOutcome(client, client.Version, client.Manifest.Length);
            }
            uint app = AppId(game);
            SteamConnection connection = Acquire(session);
            try
            {
                SteamBuild build = CurrentBuild(connection, app);
                List<string> servers = ContentServers(connection);
                List<SteamDepot> depots = new(build.Depots.Count);
                long downloaded = 0;
                long held = 0;
                for (int d = 0; d < build.Depots.Count; d++)
                {
                    DepotChoice choice = build.Depots[d];
                    byte[] key = DepotKey(connection, app, choice.Depot);
                    try
                    {
                        ulong code = ManifestCode(connection, app, choice);
                        byte[] zipped;
                        try
                        {
                            zipped = DownloadManifest(servers, choice, code, manifestLimit - downloaded, cancel);
                        }
                        catch (DownloadTooLargeException large) when (manifestLimit < long.MaxValue)
                        {
                            bool measured = large.Length >= 0 && d == build.Depots.Count - 1;
                            return new PrepareOutcome(null, build.Version, measured ? downloaded + large.Length : -1);
                        }
                        downloaded += zipped.Length;
                        byte[] payload = SteamManifests.ReadDepot(zipped, key, choice.Depot, choice.Manifest,
                            MemoryBudget.SteamManifestBytes / 2 - held);
                        held += payload.Length;
                        depots.Add(new SteamDepot(choice.Depot, choice.Manifest, payload, choice.Dlc));
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(key);
                    }
                }
                byte[] container = SteamManifests.Write(build.Container(depots));
                InstallPlan plan = SteamManifests.Reader.Plan(container);
                byte[] digest = SHA1.HashData(container);
                new ManifestCache(cacheDirectory, Id, MemoryBudget.StoreManifestDirectoryBytes).Write(Convert.ToHexString(digest), container);
                PreparedInstall install = new(build.Version, plan, digest, null, container) { BuildKey = build.Key };
                return new PrepareOutcome(install, build.Version, downloaded);
            }
            finally
            {
                EndUse(connection);
            }
        }

        public (string Version, string Hash) LatestBuild(StoreSession session, StoreGame game)
        {
            uint app = AppId(game);
            SteamConnection connection = Acquire(session);
            try
            {
                SteamBuild build = CurrentBuild(connection, app);
                return (build.Version, build.Key);
            }
            finally
            {
                EndUse(connection);
            }
        }

        public IChunkSource ChunkSource(StoreSession session, StoreGame game, PreparedInstall prepared)
        {
            if (game.AppName == SteamClientFiles.App)
                return SteamClientFiles.Source();
            uint app = AppId(game);
            SteamContainer container = SteamManifests.Read(prepared.Manifest);
            SteamConnection connection = Acquire(session);
            Dictionary<uint, Aes> keys = new();
            try
            {
                List<string> servers = ContentServers(connection);
                foreach (SteamDepot depot in container.Depots)
                {
                    if (keys.ContainsKey(depot.Depot))
                        continue;
                    byte[] key = DepotKey(connection, app, depot.Depot);
                    try
                    {
                        keys[depot.Depot] = SteamCrypto.Create(key);
                    }
                    finally
                    {
                        CryptographicOperations.ZeroMemory(key);
                    }
                }
                return new MirroredChunkSource("Steam", servers.ConvertAll(host => $"https://{host}/depot/"), new SteamChunks(keys));
            }
            catch
            {
                foreach (Aes aes in keys.Values)
                    aes.Dispose();
                throw;
            }
            finally
            {
                EndUse(connection);
            }
        }

        private SteamBuild CurrentBuild(SteamConnection connection, uint app)
        {
            Ownership owned = Owned(connection, true, out int missingPackages);
            if (missingPackages > 0)
                throw new StoreException(StoreFailure.Network, "Steam did not send all of your licenses. Try again.");
            KeyValues info = null;
            List<uint> apps = new() { app };
            int missing = AppInfos(connection, apps, AppTokens(connection, apps), (_, found) => info = found);
            if (info == null)
            {
                throw missing > 0
                    ? new StoreException(StoreFailure.Network, "Steam did not send this game's details. Try again.")
                    : new StoreException(StoreFailure.Failed, "Steam does not list this game for your account.");
            }
            return SelectBuild(info, owned.Apps, owned.Depots);
        }

        private Ownership Owned(SteamConnection connection, bool reuse, out int missing)
        {
            ProtoMessage licenses = connection.Licenses ?? throw new StoreException(StoreFailure.Failed, "Steam sent no licenses.");
            missing = 0;
            Ownership saved = Volatile.Read(ref _owned);
            if (reuse && saved != null && ReferenceEquals(saved.From, licenses))
                return saved;
            HashSet<uint> apps = new();
            HashSet<uint> depots = new();
            missing = OwnedPackages(connection, licenses, apps, depots);
            Ownership owned = new(licenses, apps, depots);
            Volatile.Write(ref _owned, missing == 0 ? owned : null);
            return owned;
        }

        internal static SteamBuild SelectBuild(KeyValues info, HashSet<uint> ownedApps, HashSet<uint> ownedDepots)
        {
            KeyValues depots = info.Node("depots");
            List<(uint Id, KeyValues Depot, string Arch, ulong? Manifest, uint Dlc)> windows = new();
            foreach ((string key, object value) in depots?.Entries ?? Array.Empty<(string, object)>())
            {
                if (value is not KeyValues depot || !uint.TryParse(key, NumberStyles.None, CultureInfo.InvariantCulture, out uint id))
                    continue;
                KeyValues config = depot.Node("config");
                string language = config?.Text("language");
                if (!ForWindows(config?.Text("oslist")) || (!string.IsNullOrEmpty(language) && language != "english")
                    || config?.Text("lowviolence") == "1" || depot.Text("depotfromapp") == RedistributableApp)
                    continue;
                string dlc = depot.Text("dlcappid");
                uint dlcApp = 0;
                if (!string.IsNullOrEmpty(dlc)
                    && !(uint.TryParse(dlc, NumberStyles.None, CultureInfo.InvariantCulture, out dlcApp) && ownedApps.Contains(dlcApp)))
                    continue;
                string gid = depot.Node("manifests")?.Node("public")?.Text("gid") ?? depot.Node("manifests")?.Text("public");
                ulong? manifest = ownedDepots.Contains(id) && ulong.TryParse(gid, NumberStyles.None, CultureInfo.InvariantCulture,
                    out ulong published) ? published : null;
                windows.Add((id, depot, config?.Text("osarch") ?? "", manifest, dlcApp));
            }

            List<KeyValues> launches = new();
            foreach ((string _, object value) in info.Node("config")?.Node("launch")?.Entries ?? Array.Empty<(string, object)>())
            {
                if (value is KeyValues launch && !string.IsNullOrEmpty(launch.Text("executable"))
                    && ForWindows(launch.Node("config")?.Text("oslist")) && string.IsNullOrEmpty(launch.Node("config")?.Text("betakey")))
                    launches.Add(launch);
            }

            KeyValues LaunchFor(string arch) => launches.Find(launch =>
                launch.Node("config")?.Text("osarch") is not { Length: > 0 } launchArch || launchArch == arch);
            bool HasContent(string arch) => windows.Exists(depot => depot.Arch == arch && depot.Manifest != null);
            bool neutral = HasContent("");
            string arch = HasContent("64") && LaunchFor("64") != null ? "64"
                : HasContent("32") && LaunchFor("32") != null ? "32"
                : neutral && LaunchFor("64") != null ? "64"
                : neutral && LaunchFor("32") != null ? "32"
                : HasContent("64") ? "64"
                : HasContent("32") ? "32"
                : launches.Exists(launch => launch.Node("config")?.Text("osarch") == "64") ? "64" : "32";
            List<DepotChoice> chosen = new();
            foreach ((uint id, KeyValues depot, string depotArch, ulong? manifest, uint dlc) in windows)
            {
                if (depotArch.Length != 0 && depotArch != arch)
                    continue;
                if (!string.IsNullOrEmpty(depot.Text("depotfromapp")))
                    throw new StoreException(StoreFailure.Failed, "This game uses shared content Brovan cannot install yet.");
                if (manifest is { } gid)
                    chosen.Add(new DepotChoice(id, gid, dlc));
            }
            if (chosen.Count == 0)
                throw new StoreException(StoreFailure.Failed, "Steam lists nothing Brovan can install for this game.");

            KeyValues entry = LaunchFor(arch) ?? throw new StoreException(StoreFailure.Failed, "Steam lists no program to start for this game.");
            string version = depots.Node("branches")?.Node("public")?.Text("buildid") ?? "";
            return new SteamBuild(version, chosen, entry.Text("executable"), entry.Text("arguments") ?? "", entry.Text("workingdir") ?? "",
                info.Node("config")?.Text("installdir") ?? "");
        }

        private static byte[] DepotKey(SteamConnection connection, uint app, uint depot)
        {
            SteamMessage reply = Run(cancel => connection.RequestAsync(SteamConnection.EMsg.ClientGetDepotDecryptionKey,
                new ProtoWriter().UInt(1, depot).UInt(2, app), null, CallTimeout, cancel));
            int result = reply.Body.Int32(1, SteamResult.Fail);
            if (result != SteamResult.OK)
                throw new SteamResultException("The depot key request", result);
            if (reply.Body.UInt(2) != depot || reply.Body.Bytes(3) is not { Length: 32 } key)
                throw new StoreException(StoreFailure.Failed, "Steam sent a bad depot key.");
            return key.ToArray();
        }

        private static ulong ManifestCode(SteamConnection connection, uint app, DepotChoice choice)
        {
            SteamMessage reply = Run(cancel => connection.CallAsync("ContentServerDirectory.GetManifestRequestCode#1", new ProtoWriter()
                .UInt(1, app)
                .UInt(2, choice.Depot)
                .UInt(3, choice.Manifest)
                .String(4, "public"), true, CallTimeout, cancel));
            ulong code = reply.Body.UInt(1);
            return code != 0 ? code : throw new StoreException(StoreFailure.Failed, "Steam did not allow its file list to be fetched.");
        }

        // Servers open to every app over HTTPS; CDN auth tokens and proxies are not used.
        private static List<string> ContentServers(SteamConnection connection)
        {
            SteamMessage reply = Run(cancel => connection.CallAsync("ContentServerDirectory.GetServersForSteamPipe#1", new ProtoWriter()
                .UInt(1, connection.CellId)
                .UInt(2, MaxContentServers), true, CallTimeout, cancel));
            List<string> hosts = new();
            foreach (ProtoMessage server in reply.Body.Messages(1))
            {
                string host = server.String(8);
                if (server.String(1) is not ("SteamCache" or "CDN") || server.String(12) is not ("mandatory" or "optional")
                    || server.Has(13) || server.Bool(7) || server.Bool(10) || !SteamConnection.IsHostName(host) || hosts.Contains(host))
                    continue;
                hosts.Add(host);
            }
            return hosts.Count > 0 ? hosts : throw new StoreException(StoreFailure.Network, "Steam listed no download servers.");
        }

        private static byte[] DownloadManifest(List<string> servers, DepotChoice choice, ulong code, long limit,
            CancellationToken cancel)
        {
            StoreException refused = null;
            bool transient = false;
            foreach (string host in servers)
            {
                try
                {
                    string url = $"https://{host}/depot/{choice.Depot}/manifest/{choice.Manifest}/5/{code}";
                    if (MirroredChunkSource.DownloadOwned(url, limit, cancel) is { } manifest)
                        return manifest;
                    transient = true;
                }
                catch (StoreException failure) when (failure is not DownloadTooLargeException && failure.Kind == StoreFailure.Failed)
                {
                    refused = failure;
                }
            }
            throw transient || refused == null
                ? new StoreException(StoreFailure.Network, "No Steam server sent the game's file list.")
                : new StoreException(StoreFailure.Failed, "Steam refused the game's file list (" + refused.Message + ").");
        }

        private static T Run<T>(Func<CancellationToken, Task<T>> work) => work(CancellationToken.None).GetAwaiter().GetResult();

        private static void Run(Func<CancellationToken, Task> work) => work(CancellationToken.None).GetAwaiter().GetResult();

        public SteamPasswordKey PasswordKey(string account)
        {
            if (!IsAccountName(account))
                throw new StoreException(StoreFailure.BadPassword, "That is not a Steam account name.");
            SignInAttempt attempt = NewAttempt();
            try
            {
                SteamMessage reply = Call(attempt, "Authentication.GetPasswordRSAPublicKey#1", new ProtoWriter().String(1, account), true);
                string modulus = reply.Body.String(1);
                string exponent = reply.Body.String(2);
                if (!IsHex(modulus, 1024) || !IsHex(exponent, 16))
                    throw new StoreException(StoreFailure.Failed, "Steam sent no usable key.");
                attempt.Account = account;
                return new SteamPasswordKey(attempt.Id, modulus, exponent, reply.Body.UInt(3));
            }
            catch
            {
                EndAttempt();
                throw;
            }
        }

        public SteamSignInStep SignInWithPassword(string attemptId, string account, string encrypted, ulong timestamp)
        {
            SignInAttempt attempt = Attempt(attemptId);
            try
            {
                if (attempt.Begun || attempt.Account != account)
                    throw new StoreException(StoreFailure.Failed, "Start the sign-in again.");
                if (string.IsNullOrEmpty(encrypted) || encrypted.Length > 2048)
                    throw new StoreException(StoreFailure.Failed, "The password was not sent.");
                SteamMessage reply = Call(attempt, "Authentication.BeginAuthSessionViaCredentials#1", new ProtoWriter()
                    .String(1, DeviceName)
                    .String(2, account)
                    .String(3, encrypted)
                    .UInt(4, timestamp)
                    .Bool(5, true)
                    .UInt(6, PlatformSteamClient)
                    .UInt(7, PersistenceRemembered)
                    .String(8, "Client")
                    .Message(9, Device()));
                Begin(attempt, reply.Body.UInt(1), reply.Body.Bytes(2), reply.Body.Float(3), reply.Body.Messages(4));
                attempt.SteamId = reply.Body.UInt(5);
                return Step(attempt);
            }
            catch (SteamResultException failure) when (failure.Result == SteamResult.InvalidPassword)
            {
                EndAttempt();
                throw new StoreException(StoreFailure.BadPassword, "The account name or password is wrong.");
            }
            catch
            {
                EndAttempt();
                throw;
            }
        }

        public SteamSignInStep SignInWithQr()
        {
            SignInAttempt attempt = NewAttempt();
            try
            {
                SteamMessage reply = Call(attempt, "Authentication.BeginAuthSessionViaQR#1", new ProtoWriter()
                    .String(1, DeviceName)
                    .UInt(2, PlatformSteamClient)
                    .Message(3, Device())
                    .String(4, "Client"));
                if (!SetChallenge(attempt, reply.Body.String(2)))
                    throw new StoreException(StoreFailure.Failed, "Steam sent no QR code.");
                Begin(attempt, reply.Body.UInt(1), reply.Body.Bytes(3), reply.Body.Float(4), reply.Body.Messages(5));
                return Step(attempt);
            }
            catch
            {
                EndAttempt();
                throw;
            }
        }

        public void SubmitCode(string attemptId, string code, SteamGuard kind)
        {
            SignInAttempt attempt = Attempt(attemptId);
            if (!attempt.Begun || kind is not (SteamGuard.EmailCode or SteamGuard.AppCode))
                throw new StoreException(StoreFailure.Failed, "Start the sign-in again.");
            if (!IsGuardCode(code))
                throw new StoreException(StoreFailure.BadCode, "That is not a Steam Guard code.");
            try
            {
                Call(attempt, "Authentication.UpdateAuthSessionWithSteamGuardCode#1", new ProtoWriter()
                    .UInt(1, attempt.ClientId)
                    .Fixed64(2, attempt.SteamId)
                    .String(3, code)
                    .UInt(4, kind == SteamGuard.EmailCode ? 2u : 3u));
            }
            catch (SteamResultException failure) when (failure.Result is SteamResult.InvalidLoginAuthCode
                                                           or SteamResult.TwoFactorCodeMismatch or SteamResult.ExpiredLoginAuthCode)
            {
                throw new StoreException(StoreFailure.BadCode, "That code did not work.");
            }
        }

        public (SteamSignInStep Step, StoreSession Session) Poll(string attemptId)
        {
            SignInAttempt attempt = Attempt(attemptId);
            if (!attempt.Begun)
                throw new StoreException(StoreFailure.Failed, "Start the sign-in again.");
            SteamMessage reply;
            try
            {
                reply = Call(attempt, "Authentication.PollAuthSessionStatus#1", new ProtoWriter()
                    .UInt(1, attempt.ClientId)
                    .Bytes(2, attempt.RequestId), true);
            }
            catch (SteamResultException failure) when (failure.Result is SteamResult.FileNotFound or SteamResult.Expired)
            {
                EndAttempt();
                throw new StoreException(StoreFailure.Failed, "The sign-in expired. Start again.");
            }
            if (reply.Body.Has(1))
                attempt.ClientId = reply.Body.UInt(1);
            if (reply.Body.String(2) is { Length: > 0 } rotated && !SetChallenge(attempt, rotated))
            {
                EndAttempt();
                throw new StoreException(StoreFailure.Failed, "Steam sent a QR code Brovan cannot show. Start again.");
            }
            if (reply.Body.String(3) is { Length: > 0 } refresh)
            {
                StoreSession session = SessionFrom(refresh, reply.Body.String(6) ?? attempt.Account);
                EndAttempt();
                return (null, session);
            }
            return (Step(attempt), null);
        }

        public void CancelSignIn(string attemptId)
        {
            if (_attempt != null && _attempt.Id == attemptId)
                EndAttempt();
        }

        private SignInAttempt NewAttempt()
        {
            EndAttempt();
            SignInAttempt attempt = new();
            _attempt = attempt;
            return attempt;
        }

        private void EndAttempt()
        {
            _attempt?.Dispose();
            _attempt = null;
        }

        private SignInAttempt Attempt(string id)
        {
            if (_attempt == null || _attempt.Id != id)
                throw new StoreException(StoreFailure.Failed, "That sign-in is no longer running. Start again.");
            if (_attempt.Expired)
            {
                EndAttempt();
                throw new StoreException(StoreFailure.Failed, "The sign-in took too long. Start again.");
            }
            return _attempt;
        }

        // Steam closes a connection that has not logged on after a minute or more.
        private static SteamMessage Call(SignInAttempt attempt, string method, ProtoWriter body, bool retry = false)
        {
            for (int tries = 0; ; tries++)
            {
                if (attempt.Connection is not { Closed: false })
                {
                    attempt.Connection?.Dispose();
                    attempt.Connection = null;
                    if (attempt.Expired)
                        throw new StoreException(StoreFailure.Failed, "The sign-in took too long. Start again.");
                    attempt.Connection = Run(SteamConnection.OpenAsync);
                    if (attempt.Expired)
                    {
                        attempt.Connection.Dispose();
                        attempt.Connection = null;
                        throw new StoreException(StoreFailure.Failed, "The sign-in took too long. Start again.");
                    }
                }
                try
                {
                    return Run(cancel => attempt.Connection.CallAsync(method, body, false, CallTimeout, cancel));
                }
                catch (StoreException failure) when (retry && tries == 0 && failure.Kind == StoreFailure.Network
                                                     && attempt.Connection.Closed)
                {
                }
            }
        }

        private static bool SetChallenge(SignInAttempt attempt, string url)
        {
            if (url == null || !url.StartsWith(ChallengePrefix, StringComparison.Ordinal) || !QrCode.Fits(url))
                return false;
            if (url != attempt.Challenge)
            {
                attempt.Challenge = url;
                attempt.Qr = QrCode.Encode(url);
            }
            return true;
        }

        private static void Begin(SignInAttempt attempt, ulong clientId, ReadOnlyMemory<byte>? requestId, float interval,
            IEnumerable<ProtoMessage> confirmations)
        {
            if (requestId is not { Length: > 0 and <= 256 } request)
                throw new StoreException(StoreFailure.Failed, "Steam did not start the sign-in.");
            attempt.ClientId = clientId;
            attempt.RequestId = request.ToArray();
            attempt.Interval = TimeSpan.FromSeconds(float.IsFinite(interval) ? Math.Clamp(interval, 1, 30) : 5);
            attempt.Guards.Clear();
            foreach (ProtoMessage confirmation in confirmations)
            {
                SteamGuard guard = confirmation.Int32(1) switch
                {
                    1 => SteamGuard.None,
                    2 => SteamGuard.EmailCode,
                    3 => SteamGuard.AppCode,
                    4 => SteamGuard.AppApproval,
                    5 => SteamGuard.EmailLink,
                    _ => (SteamGuard)(-1),
                };
                if (Enum.IsDefined(guard) && !attempt.Guards.Contains(guard))
                    attempt.Guards.Add(guard);
            }
            attempt.Begun = true;
        }

        private static SteamSignInStep Step(SignInAttempt attempt)
        {
            QrMatrix changed = attempt.Qr != attempt.SentQr ? attempt.Qr : null;
            attempt.SentQr = attempt.Qr;
            return new SteamSignInStep(attempt.Id, attempt.Guards, changed, (int)Math.Ceiling(attempt.Interval.TotalSeconds));
        }

        private static ProtoWriter Device() => new ProtoWriter().String(1, DeviceName).UInt(2, PlatformSteamClient);

        private static bool IsAccountName(string account)
        {
            if (string.IsNullOrEmpty(account) || account.Length > 64)
                return false;
            foreach (char character in account)
            {
                if (character <= ' ' || character > '~')
                    return false;
            }
            return true;
        }

        private static bool IsGuardCode(string code)
        {
            if (string.IsNullOrEmpty(code) || code.Length > 16)
                return false;
            foreach (char character in code)
            {
                if (!char.IsAsciiLetterOrDigit(character))
                    return false;
            }
            return true;
        }

        private static bool IsHex(string text, int maxLength)
        {
            if (string.IsNullOrEmpty(text) || text.Length > maxLength)
                return false;
            foreach (char character in text)
            {
                if (!char.IsAsciiHexDigit(character))
                    return false;
            }
            return true;
        }

        internal static StoreSession SessionFrom(string refresh, string account)
        {
            string[] parts = refresh.Split('.');
            if (refresh.Length > 4096 || parts.Length != 3)
                throw new StoreException(StoreFailure.Failed, "Steam sent an unreadable sign-in.");
            string subject;
            long expires;
            try
            {
                using JsonDocument claims = JsonDocument.Parse(Base64Url.DecodeFromChars(parts[1]));
                JsonElement root = claims.RootElement;
                if (root.ValueKind != JsonValueKind.Object)
                    throw new StoreException(StoreFailure.Failed, "Steam sent an unreadable sign-in.");
                subject = Text(root, "sub");
                if (!root.TryGetProperty("exp", out JsonElement exp) || exp.ValueKind != JsonValueKind.Number || !exp.TryGetInt64(out expires))
                    throw new StoreException(StoreFailure.Failed, "Steam sent an unreadable sign-in.");
            }
            catch (Exception failure) when (failure is JsonException or FormatException)
            {
                throw new StoreException(StoreFailure.Failed, "Steam sent an unreadable sign-in.");
            }
            if (!ulong.TryParse(subject, NumberStyles.None, CultureInfo.InvariantCulture, out _)
                || expires <= 0 || expires > DateTimeOffset.MaxValue.ToUnixTimeSeconds())
                throw new StoreException(StoreFailure.Failed, "Steam sent an unreadable sign-in.");
            DateTimeOffset expiry = DateTimeOffset.FromUnixTimeSeconds(expires);
            if (expiry <= DateTimeOffset.UtcNow)
                throw new StoreException(StoreFailure.SignedOut, "The Steam sign-in has expired.");
            return new StoreSession
            {
                AccountId = subject,
                DisplayName = account ?? "",
                RefreshToken = refresh,
                RefreshExpires = expiry,
                AccessExpires = expiry - RenewalWindow,
            };
        }

        public StoreSession Refresh(StoreSession session)
        {
            DateTimeOffset now = DateTimeOffset.UtcNow;
            DateTimeOffset renewAt = session.RefreshExpires - RenewalWindow;
            if (now < renewAt)
                return Restored(session, renewAt);

            SteamConnection connection = Acquire(session);
            try
            {
                SteamMessage reply = Run(cancel => connection.CallAsync("Authentication.GenerateAccessTokenForApp#1", new ProtoWriter()
                    .String(1, session.RefreshToken)
                    .Fixed64(2, SteamId(session))
                    .UInt(3, RenewalAllowed), true, CallTimeout, cancel));
                if (reply.Body.String(2) is { Length: > 0 } renewed)
                    return SessionFrom(renewed, session.DisplayName);
            }
            catch (SteamResultException failure) when (failure.Kind == StoreFailure.Failed)
            {
                Utils.LogError("[stores] Steam did not renew the sign-in: " + failure.Result);
            }
            finally
            {
                EndUse(connection);
            }
            DateTimeOffset retry = now + RenewalRetry;
            return Restored(session, retry < session.RefreshExpires ? retry : session.RefreshExpires);
        }

        private static StoreSession Restored(StoreSession session, DateTimeOffset renewAt) => new()
        {
            AccountId = session.AccountId,
            DisplayName = session.DisplayName,
            RefreshToken = session.RefreshToken,
            RefreshExpires = session.RefreshExpires,
            AccessExpires = renewAt,
        };

        private static ulong SteamId(StoreSession session) =>
            ulong.TryParse(session.AccountId, NumberStyles.None, CultureInfo.InvariantCulture, out ulong steamId)
                ? steamId
                : throw new StoreException(StoreFailure.SignedOut, "The saved Steam sign-in is damaged.");

        private SteamConnection Acquire(StoreSession session)
        {
            lock (_connectionGate)
            {
                if (_connection is { Closed: false } && _connectionAccount == session.AccountId)
                {
                    _users++;
                    return _connection;
                }
            }

            SteamConnection opened = Run(SteamConnection.OpenAsync);
            try
            {
                Run(cancel => opened.LogOnAsync(session.RefreshToken, SteamId(session), cancel));
            }
            catch (SteamResultException failure) when (failure.Result is SteamResult.InvalidPassword or SteamResult.AccessDenied
                                                           or SteamResult.Revoked or SteamResult.Expired
                                                           or SteamResult.AccountLogonDenied or SteamResult.AccountLogonDeniedNoMail)
            {
                opened.Dispose();
                throw new StoreException(StoreFailure.SignedOut, "Steam no longer accepts this sign-in.");
            }
            catch
            {
                opened.Dispose();
                throw;
            }

            SteamConnection replaced;
            lock (_connectionGate)
            {
                replaced = _connection;
                _connection = opened;
                _connectionAccount = session.AccountId;
                _users = 1;
                _generation++;
                Volatile.Write(ref _owned, null);
            }
            Retire(replaced);
            return opened;
        }

        private void EndUse(SteamConnection connection)
        {
            lock (_connectionGate)
            {
                if (connection != _connection)
                    return;
                _users--;
                if (_users > 0)
                    return;
                long generation = ++_generation;
                _idleTimer?.Dispose();
                _idleTimer = new Timer(_ => CloseIfIdle(generation), null, IdleClose, Timeout.InfiniteTimeSpan);
            }
        }

        private void CloseIfIdle(long generation)
        {
            SteamConnection idle = null;
            lock (_connectionGate)
            {
                if (generation == _generation && _users == 0)
                {
                    idle = _connection;
                    _connection = null;
                    _connectionAccount = null;
                    _generation++;
                    Volatile.Write(ref _owned, null);
                }
            }
            Retire(idle);
        }

        public void Release(string accountId)
        {
            SteamConnection dropped = null;
            lock (_connectionGate)
            {
                if (_connection != null && _connectionAccount == accountId)
                {
                    dropped = _connection;
                    _connection = null;
                    _connectionAccount = null;
                    _generation++;
                    Volatile.Write(ref _owned, null);
                }
            }
            Retire(dropped);
        }

        private static void Retire(SteamConnection connection)
        {
            if (connection == null)
                return;
            connection.LogOff();
            connection.Dispose();
        }

        public void SignOut(StoreSession session)
        {
            try
            {
                SteamConnection connection = Acquire(session);
                try
                {
                    Run(cancel => connection.CallAsync("Authentication.RevokeToken#1", new ProtoWriter()
                        .String(1, session.RefreshToken)
                        .UInt(2, RevokePermanent), true, CallTimeout, cancel));
                }
                finally
                {
                    EndUse(connection);
                }
            }
            catch (StoreException failure)
            {
                Utils.LogError("[stores] Steam sign-out failed: " + failure.Kind);
            }
        }

        public StoreLibrary CachedLibrary(string accountId, string cacheDirectory) =>
            LibraryCache.Load(Path.Combine(cacheDirectory, CacheFile), accountId).Library;

        public StoreLibrary Library(StoreSession session, string cacheDirectory, bool force)
        {
            string path = Path.Combine(cacheDirectory, CacheFile);
            LibraryCache cache = LibraryCache.Load(path, session.AccountId);
            if (cache.Fetched + (force ? ForcedRefreshGap : LibraryFreshness) > DateTimeOffset.UtcNow)
                return cache.Library;

            SteamConnection connection = Acquire(session);
            List<StoreGame> games;
            int missing;
            try
            {
                games = FetchGames(connection, out missing);
            }
            finally
            {
                EndUse(connection);
            }
            cache = new LibraryCache(session.AccountId, DateTimeOffset.UtcNow, games, missing);
            if (missing == 0 && !cache.Save(path))
                Utils.LogError("[stores] The Steam library is too large to keep.");
            return cache.Library;
        }

        public void Forget(string cacheDirectory)
        {
            try
            {
                File.Delete(Path.Combine(cacheDirectory, CacheFile));
                ManifestCache.Forget(cacheDirectory, Id);
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Utils.LogError("[stores] The Steam library cache was not removed: " + failure.GetType().Name);
            }
        }

        private List<StoreGame> FetchGames(SteamConnection connection, out int missing)
        {
            Ownership owned = Owned(connection, false, out missing);
            List<uint> apps = new(owned.Apps);
            HashSet<uint> ownedDepots = owned.Depots;
            List<StoreGame> games = new();
            missing += AppInfos(connection, apps, AppTokens(connection, apps), (appId, info) =>
            {
                if (GameOf(appId, info, ownedDepots) is { } game)
                    games.Add(game);
            });
            games.Sort((a, b) => string.Compare(a.Title, b.Title, StringComparison.OrdinalIgnoreCase));
            return games;
        }

        private static int OwnedPackages(SteamConnection connection, ProtoMessage licenses, HashSet<uint> apps, HashSet<uint> ownedDepots)
        {
            Dictionary<uint, ulong> packages = new();
            foreach (ProtoMessage license in licenses.Messages(2))
            {
                packages.TryAdd((uint)license.UInt(1), license.UInt(17));
                if (packages.Count > MaxPackages)
                    throw new StoreException(StoreFailure.Failed, "The Steam library is too large.");
            }

            List<KeyValuePair<uint, ulong>> packageList = new(packages);
            HashSet<uint> unanswered = new();
            for (int start = 0; start < packageList.Count; start += PackageBatch)
            {
                ProtoWriter request = new();
                for (int i = start; i < Math.Min(start + PackageBatch, packageList.Count); i++)
                {
                    request.Message(1, new ProtoWriter().UInt(1, packageList[i].Key).UInt(2, packageList[i].Value));
                    unanswered.Add(packageList[i].Key);
                }
                foreach (ProtoMessage part in Pics(connection, request))
                {
                    foreach (ulong unknown in part.UInts(4))
                        unanswered.Remove((uint)unknown);
                    foreach (ProtoMessage package in part.Messages(3))
                    {
                        if (package.Bytes(5) is not { } buffer || PackageInfo(buffer.Span) is not { } info)
                            continue;
                        unanswered.Remove((uint)package.UInt(1));
                        foreach ((string _, object value) in info.Node("appids")?.Entries ?? Array.Empty<(string, object)>())
                        {
                            if (value is string text && uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out uint app))
                                apps.Add(app);
                        }
                        foreach ((string _, object value) in info.Node("depotids")?.Entries ?? Array.Empty<(string, object)>())
                        {
                            if (value is string text && uint.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out uint depot)
                                && ownedDepots.Add(depot) && ownedDepots.Count > MaxDepots)
                                throw new StoreException(StoreFailure.Failed, "The Steam library is too large.");
                        }
                    }
                }
                if (apps.Count > MaxApps)
                    throw new StoreException(StoreFailure.Failed, "The Steam library is too large.");
            }
            return unanswered.Count;
        }

        private static Dictionary<uint, ulong> AppTokens(SteamConnection connection, List<uint> apps)
        {
            Dictionary<uint, ulong> tokens = new();
            for (int start = 0; start < apps.Count; start += AppTokenBatch)
            {
                ProtoWriter request = new();
                for (int i = start; i < Math.Min(start + AppTokenBatch, apps.Count); i++)
                    request.UInt(2, apps[i]);
                SteamMessage reply = Run(cancel => connection.RequestAsync(SteamConnection.EMsg.ClientPICSAccessTokenRequest, request,
                    null, CallTimeout, cancel));
                foreach (ProtoMessage token in reply.Body.Messages(3))
                    tokens[(uint)token.UInt(1)] = token.UInt(2);
            }
            return tokens;
        }

        private static int AppInfos(SteamConnection connection, List<uint> apps, Dictionary<uint, ulong> tokens,
            Action<uint, KeyValues> found)
        {
            int missing = 0;
            HashSet<uint> unanswered = new();
            for (int start = 0; start < apps.Count; start += AppInfoBatch)
            {
                ProtoWriter request = new();
                unanswered.Clear();
                for (int i = start; i < Math.Min(start + AppInfoBatch, apps.Count); i++)
                {
                    request.Message(2, new ProtoWriter().UInt(1, apps[i]).UInt(2, tokens.GetValueOrDefault(apps[i])));
                    unanswered.Add(apps[i]);
                }
                foreach (ProtoMessage part in Pics(connection, request))
                {
                    foreach (ulong unknown in part.UInts(2))
                        unanswered.Remove((uint)unknown);
                    string host = part.String(8);
                    foreach (ProtoMessage app in part.Messages(1))
                    {
                        uint appId = (uint)app.UInt(1);
                        ReadOnlyMemory<byte>? buffer = app.Bytes(5) ?? AppInfoOverHttp(host, appId, app.Bytes(4));
                        KeyValues info = buffer is { } text ? KeyValues.ParseText(text.Span).Node("appinfo") : null;
                        if (info == null || !unanswered.Remove(appId))
                            continue;
                        found(appId, info);
                    }
                }
                missing += unanswered.Count;
            }
            return missing;
        }

        // Steam sends a large app info as a link to a gzip file on its own host instead of inline.
        private static ReadOnlyMemory<byte>? AppInfoOverHttp(string host, uint appId, ReadOnlyMemory<byte>? sha)
        {
            if (host == null || !SteamConnection.IsHostName(host) || sha is not { Length: 20 } hash)
                return null;
            string url = $"https://{host}/appinfo/{appId}/sha/{Convert.ToHexStringLower(hash.Span)}.txt.gz";
            try
            {
                byte[] compressed = Run(cancel => AppInfoHttp.GetByteArrayAsync(url, cancel));
                using GZipStream gzip = new(new MemoryStream(compressed, false), CompressionMode.Decompress);
                MemoryStream text = new((int)Math.Min(compressed.Length * 4L, MaxAppInfoBytes));
                Span<byte> chunk = stackalloc byte[16384];
                int read;
                while ((read = gzip.Read(chunk)) > 0)
                {
                    if (text.Length + read > MaxAppInfoBytes)
                        return null;
                    text.Write(chunk[..read]);
                }
                return new ReadOnlyMemory<byte>(text.GetBuffer(), 0, (int)text.Length);
            }
            catch (Exception failure) when (failure is HttpRequestException or TaskCanceledException or InvalidDataException
                                               or IOException)
            {
                Utils.LogError("[stores] A Steam app info did not load: " + failure.GetType().Name);
                return null;
            }
        }

        private static List<ProtoMessage> Pics(SteamConnection connection, ProtoWriter request) =>
            Run(cancel => connection.RequestPartsAsync(SteamConnection.EMsg.ClientPICSProductInfoRequest, request,
                MemoryBudget.SteamPicsReplyBytes, PicsTimeout, cancel));

        // Package info is a 4-byte version, then binary key values with one section named by the package id.
        private static KeyValues PackageInfo(ReadOnlySpan<byte> buffer)
        {
            KeyValues root = KeyValues.ParseBinary(buffer.Length > 4 && buffer[4] == 0 ? buffer[4..] : buffer);
            return root.Entries.Count > 0 ? root.Entries[0].Value as KeyValues : null;
        }

        private static StoreGame GameOf(uint appId, KeyValues info, HashSet<uint> ownedDepots)
        {
            KeyValues common = info.Node("common");
            if (common == null || !string.Equals(common.Text("type"), "game", StringComparison.OrdinalIgnoreCase)
                || !ForWindows(common.Text("oslist")))
                return null;
            bool installable = false;
            foreach ((string key, object value) in info.Node("depots")?.Entries ?? Array.Empty<(string, object)>())
            {
                if (value is KeyValues depot && uint.TryParse(key, NumberStyles.None, CultureInfo.InvariantCulture, out uint depotId)
                    && ownedDepots.Contains(depotId) && ForWindows(depot.Node("config")?.Text("oslist")))
                {
                    installable = true;
                    break;
                }
            }
            if (!installable)
                return null;
            string title = common.Text("name");
            if (string.IsNullOrWhiteSpace(title))
                return null;
            string header = common.Node("header_image")?.Text("english");
            if (!IsAssetName(header))
                header = "header.jpg";
            string app = appId.ToString(CultureInfo.InvariantCulture);
            return new StoreGame("", "", app, title, CoverHost + app + "/" + header, LibraryAsset(common, app, "library_hero", "library_hero.jpg"),
                LibraryAsset(common, app, "library_logo", "logo.png"), LibraryAsset(common, app, "library_capsule", "library_600x900.jpg"));
        }

        // Older games name only that the asset exists. Newer ones name its file in a folder of its own.
        private static string LibraryAsset(KeyValues common, string app, string asset, string plainName)
        {
            string[] path = common.Node("library_assets_full")?.Node(asset)?.Node("image")?.Text("english")?.Split('/');
            if (path is { Length: 1 or 2 } && Array.TrueForAll(path, name => IsAssetName(name) && name.Trim('.').Length != 0))
                return CoverHost + app + "/" + string.Join('/', path);
            return string.IsNullOrEmpty(common.Node("library_assets")?.Text(asset)) ? "" : CoverHost + app + "/" + plainName;
        }

        private static bool ForWindows(string oslist) =>
            string.IsNullOrEmpty(oslist) || oslist.Contains("windows", StringComparison.OrdinalIgnoreCase);

        private static bool IsAssetName(string name)
        {
            if (string.IsNullOrEmpty(name) || name.Length > 128)
                return false;
            foreach (char character in name)
            {
                if (!char.IsAsciiLetterOrDigit(character) && character is not ('.' or '_' or '-'))
                    return false;
            }
            return true;
        }

        private sealed class LibraryCache
        {
            private readonly string _account;

            public LibraryCache(string account, DateTimeOffset fetched, List<StoreGame> games, int missing = 0)
            {
                _account = account;
                Fetched = fetched;
                Library = new StoreLibrary(games, 0, missing);
            }

            public DateTimeOffset Fetched { get; }

            public StoreLibrary Library { get; }

            public static LibraryCache Load(string path, string account)
            {
                List<StoreGame> games = new();
                try
                {
                    FileInfo file = new(path);
                    if (!file.Exists || file.Length > MaxCacheBytes)
                        return new LibraryCache(account, DateTimeOffset.MinValue, games);
                    using JsonDocument document = JsonDocument.Parse(File.ReadAllBytes(path));
                    JsonElement root = document.RootElement;
                    if (root.ValueKind != JsonValueKind.Object || Text(root, "account") != account
                        || !root.TryGetProperty("version", out JsonElement version) || version.GetInt32() != CacheVersion)
                        return new LibraryCache(account, DateTimeOffset.MinValue, games);
                    DateTimeOffset fetched = DateTimeOffset.FromUnixTimeMilliseconds(root.GetProperty("fetched").GetInt64());
                    foreach (JsonElement game in root.GetProperty("games").EnumerateArray())
                    {
                        string app = Text(game, "app");
                        string title = Text(game, "title");
                        if (!string.IsNullOrEmpty(app) && !string.IsNullOrEmpty(title))
                            games.Add(new StoreGame("", "", app, title, Text(game, "cover") ?? "", Text(game, "hero") ?? "", Text(game, "logo") ?? "", Text(game, "tall") ?? ""));
                    }
                    return new LibraryCache(account, fetched, games);
                }
                catch (Exception failure) when (failure is IOException or UnauthorizedAccessException or JsonException
                                                   or KeyNotFoundException or InvalidOperationException
                                                   or ArgumentOutOfRangeException or FormatException)
                {
                    return new LibraryCache(account, DateTimeOffset.MinValue, new List<StoreGame>());
                }
            }

            public bool Save(string path) => StoreJson.WriteAtomic(path, MaxCacheBytes, writer =>
            {
                writer.WriteStartObject();
                writer.WriteNumber("version", CacheVersion);
                writer.WriteString("account", _account);
                writer.WriteNumber("fetched", Fetched.ToUnixTimeMilliseconds());
                writer.WriteStartArray("games");
                foreach (StoreGame game in Library.Games)
                {
                    writer.WriteStartObject();
                    writer.WriteString("app", game.AppName);
                    writer.WriteString("title", game.Title);
                    writer.WriteString("cover", game.Cover);
                    writer.WriteString("hero", game.Hero);
                    writer.WriteString("logo", game.Logo);
                    writer.WriteString("tall", game.Tall);
                    writer.WriteEndObject();
                }
                writer.WriteEndArray();
                writer.WriteEndObject();
            });
        }
    }
}
