using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;
using static Brovan.Stores.StoreJson;

namespace Brovan.Stores
{
    internal static class StoreCommands
    {
        private static readonly Dictionary<string, IStoreClient> Clients = new()
        {
            ["epic"] = new EpicClient(),
            ["steam"] = new SteamClient(),
        };

        // One per store: guards that store's session refresh and library cache writes.
        private static readonly Dictionary<string, object> Gates = Clients.Keys.ToDictionary(store => store, _ => new object());

        private static readonly object ProfileGate = new();

        // The player waits for it after pressing Play.
        private const int ClientUpdateWaitMs = 5_000;

        public static string Execute(string requestJson) => Execute(requestJson, true);

        // Without the record in the reply, the caller sends it by TakeAllUnsent.
        internal static string Execute(string requestJson, bool withRecord)
        {
            JsonDocument document;
            try
            {
                document = JsonDocument.Parse(requestJson);
            }
            catch (JsonException)
            {
                return Failure(StoreFailure.Failed, nameof(JsonException));
            }
            using (document)
            {
                JsonElement request = document.RootElement;
                if (request.ValueKind != JsonValueKind.Object)
                    return Failure(StoreFailure.Failed, "Expected a request object.");
                string op = Text(request, "op");
                if (op != null && op.StartsWith("queue", StringComparison.Ordinal))
                    return Queue(op, request);
                if (op == "installStatus")
                    return InstallStatus();
                if (op == "installStop")
                    return InstallStop(request);
                if (op == "launchCached")
                    return LaunchCached(request);
                if (op == "libraryCached")
                    return CachedLibrary(request);
                if (op == "folderState")
                    return Local(request, (client, root) => FolderStateReply(client, root, SavedManifests(client, request)));
                if (op == "installSwitch")
                    return Local(request, (client, root) => Switch(client, root, Text(request, "operation")));
                if (op == "installCancel")
                    return Local(request, (client, root) => CancelInstall(client, root, Text(request, "operation")));
                if (op == "installRemove")
                {
                    return Local(request, (_, root) =>
                    {
                        StoreInstaller.Remove(root);
                        return Reply(_ => { });
                    });
                }
                if (op == "updates")
                    return Local(request, (client, root) => CheckUpdate(client, root, request));
                if (op == "clientPrepare")
                    return Local(request, (client, root) => PrepareClient(client, root, request));
                if (op == "clientOwns")
                    return Local(request, (_, steam) => Reply(writer => writer.WriteBoolean("owns", SteamHandover.IsSteamsOwn(steam, AppOf(request)))));
                if (op == "clientProgress")
                    return Local(request, (_, steam) => ClientProgress(steam, request));
                if (op == "clientInstalled")
                    return Local(request, (_, steam) => Reply(writer => writer.WriteBoolean("installed", SteamHandover.Image(steam) != null)));
                if (op == "clientUpdate")
                    return Local(request, (_, steam) => ClientUpdate(steam));
                if (op == "clientPlace")
                {
                    return Local(request, (client, root) => Reply(writer => writer.WriteBoolean("installed",
                        SteamClientFiles.Place(root, ClientFolder(request), SavedManifests(client, request), client.Manifests))));
                }
                if (op == "clientDiscard")
                {
                    return Local(request, (client, root) =>
                    {
                        SteamClientFiles.Discard(root, ClientFolder(request), SavedManifests(client, request), client.Manifests);
                        return Reply(_ => { });
                    });
                }
                if (op == "clientFinish")
                    return Local(request, (client, root) => FinishClient(client, root, request));
                IStoreClient store;
                try
                {
                    store = Client(request);
                }
                catch (StoreException failure)
                {
                    return Failure(failure.Kind, failure.Message);
                }
                lock (Gates[store.Id])
                    return ExecuteLocked(store, op, request, withRecord);
            }
        }

        private static string ExecuteLocked(IStoreClient client, string op, JsonElement request, bool withRecord)
        {
            TakeMemoryProfile(request);
            string reply = Dispatch(client, op, request);
            return withRecord && StoreAccounts.TakeUnsent(client.Id) is { } record ? WithRecord(reply, record) : reply;
        }

        // Return rotated credentials even when the operation fails.
        private static string WithRecord(string reply, string record)
        {
            JsonObject node = JsonNode.Parse(reply).AsObject();
            node["record"] = record;
            return node.ToJsonString();
        }

        private static void TakeMemoryProfile(JsonElement request)
        {
            if (!Enum.TryParse(Text(request, "lowMemory"), true, out MemoryProfile profile) || !Enum.IsDefined(profile))
                return;
            lock (ProfileGate)
            {
                if (profile != MemoryBudget.Profile)
                    MemoryBudget.Profile = profile;
            }
        }

        private static string Queue(string op, JsonElement request)
        {
            TakeMemoryProfile(request);
            try
            {
                if (op == "queueOpen")
                {
                    if (request.TryGetProperty("records", out JsonElement records) && records.ValueKind == JsonValueKind.Object)
                    {
                        foreach (JsonProperty record in records.EnumerateObject())
                        {
                            if (Clients.ContainsKey(record.Name) && record.Value.ValueKind == JsonValueKind.String)
                                StoreAccounts.Learn(record.Name, record.Value.GetString());
                        }
                    }
                    string directory = CacheDirectory(request);
                    StoreQueue.Open(directory, (store, operation, work) =>
                    {
                        work["store"] = store;
                        work["op"] = operation;
                        work["dir"] = directory;
                        work["record"] = store == null ? null : StoreAccounts.NewestRecord(store);
                        return JsonNode.Parse(Execute(work.ToJsonString(), false)).AsObject();
                    });
                    return Reply();
                }
                return StoreQueue.Current.Execute(op, request);
            }
            catch (StoreException failure)
            {
                return Failure(failure.Kind, failure.Message);
            }
            catch (Exception failure) when (IsOperationFailure(failure))
            {
                return Failure(StoreFailure.Failed, failure.GetType().Name);
            }
        }

        private static IStoreClient Client(JsonElement request) =>
            Clients.TryGetValue(Text(request, "store") ?? "", out IStoreClient client)
                ? client : throw new StoreException(StoreFailure.Failed, "Unknown store.");

        private static string CacheDirectory(JsonElement request)
        {
            string directory = Text(request, "dir");
            if (string.IsNullOrEmpty(directory))
                throw new StoreException(StoreFailure.Failed, "No cache directory.");
            return directory;
        }

        private static string Dispatch(IStoreClient client, string op, JsonElement request)
        {
            try
            {
                return op switch
                {
                    "library" => Library(client, request),
                    "signOut" => SignOut(client, request),
                    "prepare" => Prepare(client, request),
                    "install" => Install(client, request),
                    "launch" when client is ILaunchCredentials credentials => Launch(client, credentials, request),
                    "signInUrl" when client is EpicClient epic => Reply(writer => writer.WriteString("url", epic.SignInUrl)),
                    "signIn" when client is EpicClient epic => SignIn(epic, request),
                    "libraryResolve" when client is EpicClient epic => ResolveLibrary(epic, request),
                    _ when client is SteamClient steam && op.StartsWith("steam", StringComparison.Ordinal) => SteamSignIn(steam, op, request),
                    _ => Failure(StoreFailure.Failed, "Unknown store request."),
                };
            }
            catch (StoreException failure)
            {
                return Failure(failure.Kind, failure.Message);
            }
            catch (Exception failure) when (IsOperationFailure(failure))
            {
                return Failure(StoreFailure.Failed, failure.GetType().Name);
            }
        }

        private static string SteamSignIn(SteamClient steam, string op, JsonElement request)
        {
            string attempt = Text(request, "attempt");
            switch (op)
            {
                case "steamPasswordKey":
                    SteamPasswordKey key = steam.PasswordKey(Text(request, "account"));
                    return Reply(writer =>
                    {
                        writer.WriteString("attempt", key.Attempt);
                        writer.WriteString("modulus", key.Modulus);
                        writer.WriteString("exponent", key.Exponent);
                        writer.WriteString("timestamp", key.Timestamp.ToString(CultureInfo.InvariantCulture));
                    });
                case "steamSignIn":
                    if (!ulong.TryParse(Text(request, "timestamp"), NumberStyles.None, CultureInfo.InvariantCulture, out ulong timestamp))
                        return Failure(StoreFailure.Failed, "Start the sign-in again.");
                    return StepReply(steam.SignInWithPassword(attempt, Text(request, "account"), Text(request, "encrypted"), timestamp));
                case "steamSignInQr":
                    return StepReply(steam.SignInWithQr());
                case "steamSignInCode":
                    steam.SubmitCode(attempt, Text(request, "code"), Text(request, "kind") switch
                    {
                        "email" => SteamGuard.EmailCode,
                        "app" => SteamGuard.AppCode,
                        _ => SteamGuard.None,
                    });
                    return Reply();
                case "steamSignInPoll":
                    (SteamSignInStep step, StoreSession session) = steam.Poll(attempt);
                    if (session == null)
                        return StepReply(step);
                    StoreAccounts.Adopt(steam, session);
                    return Reply(writer => writer.WriteString("state", "done"));
                case "steamSignInCancel":
                    steam.CancelSignIn(attempt);
                    return Reply();
                default:
                    return Failure(StoreFailure.Failed, "Unknown store request.");
            }
        }

        private static string StepReply(SteamSignInStep step) => Reply(writer =>
        {
            writer.WriteString("attempt", step.Attempt);
            writer.WriteString("state", "waiting");
            writer.WriteNumber("interval", step.IntervalSeconds);
            writer.WriteStartArray("guards");
            foreach (SteamGuard guard in step.Guards)
            {
                writer.WriteStringValue(guard switch
                {
                    SteamGuard.EmailCode => "emailCode",
                    SteamGuard.AppCode => "appCode",
                    SteamGuard.AppApproval => "appApproval",
                    SteamGuard.EmailLink => "emailLink",
                    _ => "none",
                });
            }
            writer.WriteEndArray();
            if (step.Qr is { } qr)
            {
                writer.WriteNumber("qrSize", qr.Size);
                writer.WriteString("qr", string.Create(qr.Dark.Length, qr.Dark, (span, dark) =>
                {
                    for (int i = 0; i < dark.Length; i++)
                        span[i] = dark[i] ? '1' : '0';
                }));
            }
        });

        private static string SignIn(EpicClient client, JsonElement request)
        {
            string code = Text(request, "code") ?? "";
            if (code.Length != 32 || !IsHex(code))
                return Failure(StoreFailure.BadCode, "That is not a sign-in code.");

            StoreAccounts.Adopt(client, client.SignIn(code));
            return Reply();
        }

        private static string Library(IStoreClient client, JsonElement request)
        {
            string directory = CacheDirectory(request);
            bool force = request.TryGetProperty("force", out JsonElement forced) && forced.ValueKind == JsonValueKind.True;

            return LibraryReply(WithSession(client, Text(request, "record"), session => client.Library(session, directory, force)));
        }

        private static string ResolveLibrary(EpicClient client, JsonElement request)
        {
            string directory = CacheDirectory(request);

            return LibraryReply(WithSession(client, Text(request, "record"), session => client.ResolveLibrary(session, directory)));
        }

        private static string CachedLibrary(JsonElement request)
        {
            try
            {
                IStoreClient client = Client(request);
                string directory = CacheDirectory(request);
                string account = StoreAccounts.AccountOf(Text(request, "record"));
                if (account == null)
                    return Failure(StoreFailure.SignedOut, "No account is signed in.");

                return LibraryReply(client.CachedLibrary(account, directory));
            }
            catch (StoreException failure)
            {
                return Failure(failure.Kind, failure.Message);
            }
        }

        private static string LibraryReply(StoreLibrary library) => Reply(writer =>
        {
            writer.WriteNumber("unresolved", library.Unresolved);
            writer.WriteNumber("heldBack", library.HeldBack);
            writer.WriteStartArray("games");
            foreach (StoreGame game in library.Games)
            {
                writer.WriteStartObject();
                writer.WriteString("namespace", game.Namespace);
                writer.WriteString("item", game.CatalogItemId);
                writer.WriteString("app", game.AppName);
                writer.WriteString("title", game.Title);
                writer.WriteString("cover", game.Cover);
                writer.WriteString("hero", game.Hero);
                writer.WriteString("logo", game.Logo);
                writer.WriteString("tall", game.Tall);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
        });

        private static string Launch(IStoreClient client, ILaunchCredentials credentials, JsonElement request)
        {
            if (!ReadLaunch(request, out string app, out string space, out string locale))
                return Failure(StoreFailure.Failed, "No game.");

            bool refresh = request.TryGetProperty("refresh", out JsonElement asked) && asked.ValueKind == JsonValueKind.True;
            return LaunchReply(WithSession(client, Text(request, "record"),
                session => credentials.LaunchArguments(session, app, space, locale), refresh));
        }

        private static string LaunchCached(JsonElement request)
        {
            try
            {
                IStoreClient client = Client(request);
                if (client is not ILaunchCredentials credentials)
                    return Failure(StoreFailure.Failed, "This store gives no sign-in to its games.");
                if (!ReadLaunch(request, out string app, out string space, out string locale))
                    return Failure(StoreFailure.Failed, "No game.");

                StoreSession session = StoreAccounts.Live(client, Text(request, "record"));
                return session == null ? NeedsRefresh(false) : LaunchReply(credentials.LaunchArguments(session, app, space, locale));
            }
            catch (StoreException failure) when (failure.Kind == StoreFailure.Unauthorized)
            {
                return NeedsRefresh(true);
            }
            catch (StoreException failure)
            {
                return Failure(failure.Kind, failure.Message);
            }
            catch (Exception failure) when (failure is JsonException or IOException)
            {
                return Failure(StoreFailure.Failed, failure.GetType().Name);
            }
        }

        private static bool ReadLaunch(JsonElement request, out string app, out string space, out string locale)
        {
            app = Text(request, "app");
            space = Text(request, "namespace");
            locale = Text(request, "locale");
            if (!IsLocale(locale))
                locale = "en-US";
            return !string.IsNullOrEmpty(app);
        }

        private static string LaunchReply(LaunchArguments arguments) => Reply(writer =>
        {
            writer.WriteString("arguments", arguments.Arguments);
            writer.WriteNumber("expires", arguments.ExpiresInSeconds);
        });

        private static string NeedsRefresh(bool rejected) => Reply(writer =>
        {
            writer.WriteString("error", "refresh");
            writer.WriteBoolean("rejected", rejected);
        }, ok: false);

        // Rejecting a fresh access token does not revoke the account.
        private static T WithSession<T>(IStoreClient client, string record, Func<StoreSession, T> call, bool refresh = false)
        {
            StoreSession session = StoreAccounts.Resume(client, record, refresh, out bool refreshed);
            try
            {
                if (!refreshed)
                {
                    try
                    {
                        return call(session);
                    }
                    catch (StoreException failure) when (failure.Kind == StoreFailure.Unauthorized)
                    {
                        session = StoreAccounts.Resume(client, record, true, out _);
                    }
                }
                try
                {
                    return call(session);
                }
                catch (StoreException failure) when (failure.Kind == StoreFailure.Unauthorized)
                {
                    throw new StoreException(StoreFailure.Failed, failure.Message);
                }
            }
            catch (StoreException failure) when (failure.Kind == StoreFailure.SignedOut)
            {
                StoreAccounts.Drop(client, session.AccountId);
                throw;
            }
        }

        private static string SignOut(IStoreClient client, JsonElement request)
        {
            StoreDownloads.ForgetPrepared(client.Id);
            StoreAccounts.SignOut(client, Text(request, "record"));
            string directory = Text(request, "dir");
            if (!string.IsNullOrEmpty(directory))
                client.Forget(directory);
            return Reply();
        }

        private static StoreGame ReadGame(JsonElement request)
        {
            if (!request.TryGetProperty("game", out JsonElement game) || game.ValueKind != JsonValueKind.Object)
                throw new StoreException(StoreFailure.Failed, "No game in the request.");
            string app = Text(game, "app");
            if (string.IsNullOrEmpty(app))
                throw new StoreException(StoreFailure.Failed, "The game in the request is incomplete.");
            return new StoreGame(Text(game, "namespace") ?? "", Text(game, "item") ?? "", app, Text(game, "title") ?? app, "");
        }

        private static string DownloadKey(IStoreClient client, StoreGame game) => client.Id + ":" + game.AppName;

        private static PrepareOutcome PrepareFresh(IStoreClient client, JsonElement request, StoreGame game, long manifestLimit) =>
            WithSession(client, Text(request, "record"),
                session => client.PrepareInstall(session, game, Text(request, "dir"), manifestLimit, CancellationToken.None));

        private static string Prepare(IStoreClient client, JsonElement request)
        {
            StoreGame game = ReadGame(request);
            long limit = request.TryGetProperty("limit", out JsonElement cap) && cap.TryGetInt64(out long bytes) && bytes >= 0
                ? bytes
                : long.MaxValue;
            PrepareOutcome outcome = PrepareFresh(client, request, game, limit);
            if (outcome.Install == null)
            {
                return Reply(writer =>
                {
                    writer.WriteBoolean("needsCheck", true);
                    writer.WriteString("version", outcome.Version);
                    writer.WriteNumber("manifestBytes", outcome.ManifestBytes);
                });
            }
            PreparedInstall install = outcome.Install;
            if (string.IsNullOrEmpty(install.Plan.LaunchExe))
                return Failure(StoreFailure.Failed, "The store lists no program to start for this game.");
            StoreDownloads.Remember(DownloadKey(client, game), install);
            bool needsClient = install.Plan.MayNeedSteam && client is SteamClient && Text(request, "client") is { } steam && IsFolder(steam)
                && SteamHandover.Image(steam) == null;
            string root = Text(request, "root");
            InstallEstimate estimate = IsFolder(root)
                ? StoreInstaller.Estimate(root, install.Plan, Convert.ToHexString(install.PlanDigest), client.Manifests,
                    SavedManifests(client, request))
                : null;
            return Reply(writer =>
            {
                writer.WriteString("version", install.Version);
                writer.WriteString("hash", install.BuildKey);
                writer.WriteNumber("installBytes", install.DiskBytes ?? install.Plan.InstallSize);
                writer.WriteBoolean("needsClient", needsClient);
                writer.WriteBoolean("mayNeedSteam", client is SteamClient && install.Plan.MayNeedSteam);
                writer.WriteNumber("downloadBytes", estimate?.DownloadBytes ?? install.Plan.DownloadSize);
                writer.WriteNumber("extraBytes", estimate?.ExtraBytes ?? install.Plan.InstallSize);
                writer.WriteBoolean("update", estimate?.Update ?? false);
                writer.WriteBoolean("older", estimate?.Older ?? false);
            });
        }

        private static bool IsFolder(string root) => !string.IsNullOrEmpty(root) && Path.IsPathFullyQualified(root);

        private static string Install(IStoreClient client, JsonElement request)
        {
            StoreGame game = ReadGame(request);
            string root = Text(request, "root");
            if (!IsFolder(root))
                return Failure(StoreFailure.Failed, "No install folder.");
            string requestId = Text(request, "request");
            if (string.IsNullOrEmpty(requestId) || requestId.Length > 64 || requestId.Contains(':'))
                return Failure(StoreFailure.Failed, "No download request.");
            string kind = Text(request, "kind") ?? "install";
            InstallKind requestKind = kind switch
            {
                "install" => InstallKind.Install,
                "update" => InstallKind.Update,
                "repair" => InstallKind.Repair,
                _ => throw new StoreException(StoreFailure.Failed, "Unknown download kind."),
            };
            string operation = requestId + ":" + kind;
            string target = Text(request, "target");
            string targetBuild = ManifestCache.IsKey(target) ? target : null;
            ManifestCache saved = SavedManifests(client, request);
            string download = DownloadKey(client, game);
            string key = download + "#" + requestId;
            if (StoreDownloads.Running(key))
                return Reply(writer => writer.WriteString("key", key));
            PreparedInstall install = ResolveInstall(requestKind, operation, root, saved, targetBuild, client.Manifests,
                () => (requestKind == InstallKind.Repair ? null : StoreDownloads.Take(download, targetBuild))
                    ?? PrepareFresh(client, request, game, long.MaxValue).Install);
            if (install == null)
                return Reply(writer => writer.WriteBoolean("changed", true));
            InstallPlan plan = install.Plan;
            if (string.IsNullOrEmpty(plan.LaunchExe))
                return Failure(StoreFailure.Failed, "The store lists no program to start for this game.");

            InstallJob job = new()
            {
                Plan = plan,
                Manifest = install.Manifest,
                Generation = new InstallGeneration(Convert.ToHexString(install.PlanDigest), operation, false, install.Version,
                    plan.LaunchExe, plan.LaunchCommand, game.Namespace, game.CatalogItemId)
                {
                    BuildKey = install.BuildKey,
                    LaunchDirectory = plan.LaunchDirectory,
                    MayNeedSteam = plan.MayNeedSteam,
                },
                Reader = client.Manifests,
                SavedManifests = saved,
                Kind = requestKind,
                AllowInPlace = request.TryGetProperty("allowInPlace", out JsonElement allow) && allow.ValueKind == JsonValueKind.True,
            };
            int? downloads = request.TryGetProperty("downloads", out JsonElement count) && count.TryGetInt32(out int value)
                ? value : null;
            IChunkSource source = WithSession(client, Text(request, "record"), session => client.ChunkSource(session, game, install));
            try
            {
                if (!StoreDownloads.Start(key, job, source, root, downloads, out bool taken))
                    return Failure(StoreFailure.Failed, "Another game is downloading.");
                if (taken)
                    source = null;
            }
            finally
            {
                (source as IDisposable)?.Dispose();
            }
            return Reply(writer => writer.WriteString("key", key));
        }

        internal static PreparedInstall ResolveInstall(InstallKind kind, string operation, string root, ManifestCache saved,
            string target, IManifestReader reader, Func<PreparedInstall> live)
        {
            if (kind != InstallKind.Install)
            {
                FolderState folder = StoreInstaller.Inspect(root, out bool busy);
                if (busy)
                    throw new StoreException(StoreFailure.Busy, "Another install is using this game's folder.");
                bool resume = folder is { Published: false } && folder.Generation.Operation == operation;
                if (kind == InstallKind.Repair || resume)
                {
                    if (folder == null)
                        throw new StoreException(StoreFailure.Failed, "This game has nothing installed to repair.");
                    if (kind == InstallKind.Repair && folder.Generation.Staged && !folder.Published)
                        throw new StoreException(StoreFailure.Failed, "Finish or cancel the game's update first.");
                    string source = folder.Generation.Source;
                    byte[] manifest = StoreInstaller.SavedManifest(root, source, saved);
                    InstallPlan pinned = null;
                    if (manifest != null)
                    {
                        try
                        {
                            pinned = reader.Plan(manifest);
                        }
                        catch (StoreException unreadable) when (!resume)
                        {
                            Utils.LogError("[stores] The saved file list is unreadable: " + unreadable.Message);
                        }
                    }
                    if (pinned == null)
                    {
                        if (resume)
                            throw new StoreException(StoreFailure.Failed, "The download's file list is missing.");
                        PreparedInstall current = live();
                        if (ManifestCache.Matches(source, current.PlanDigest))
                            return current with { Version = folder.Generation.Version };
                        if (!current.BuildKey.Equals(folder.Generation.BuildKey, StringComparison.OrdinalIgnoreCase))
                            throw new StoreException(StoreFailure.Failed, "The installed version's file list is gone. Update the game instead.");
                        return current;
                    }
                    return new PreparedInstall(folder.Generation.Version, pinned, Convert.FromHexString(source),
                        null, manifest) { BuildKey = folder.Generation.BuildKey };
                }
            }
            PreparedInstall install = live();
            if (kind == InstallKind.Install && SameBuildInProgress(root, saved, reader, install) is { } paused)
                return paused;
            return kind == InstallKind.Update && target != null && !install.BuildKey.Equals(target, StringComparison.OrdinalIgnoreCase)
                ? null : install;
        }

        private static PreparedInstall SameBuildInProgress(string root, ManifestCache saved, IManifestReader reader, PreparedInstall live)
        {
            FolderState folder = StoreInstaller.Inspect(root, out bool busy);
            if (busy)
                throw new StoreException(StoreFailure.Busy, "Another install is using this game's folder.");
            if (folder is not { Published: false } || folder.Generation.Staged || folder.Generation.Legacy
                || ManifestCache.Matches(folder.Generation.Source, live.PlanDigest)
                || !folder.Generation.BuildKey.Equals(live.BuildKey, StringComparison.OrdinalIgnoreCase))
                return null;
            byte[] manifest = StoreInstaller.SavedManifest(root, folder.Generation.Source, saved);
            if (manifest == null)
                return null;
            try
            {
                return new PreparedInstall(folder.Generation.Version, reader.Plan(manifest), Convert.FromHexString(folder.Generation.Source),
                    null, manifest) { BuildKey = live.BuildKey };
            }
            catch (StoreException unreadable)
            {
                Utils.LogError("[stores] The paused download's file list is unreadable: " + unreadable.Message);
                return null;
            }
        }

        private static string InstallStatus()
        {
            DownloadStatus status = StoreDownloads.Status();
            return Reply(writer =>
            {
                writer.WriteString("key", status.Key ?? "");
                writer.WriteString("state", status.State switch
                {
                    DownloadState.Running => "running",
                    DownloadState.Done => "done",
                    DownloadState.Staged => "staged",
                    DownloadState.Stopped => "stopped",
                    DownloadState.Failed => "failed",
                    _ => "idle",
                });
                writer.WriteNumber("applied", status.Applied);
                writer.WriteNumber("total", status.Total);
                writer.WriteNumber("downloaded", status.Downloaded);
                if (status.Generation != null)
                    WriteGeneration(writer, status.Generation);
                if (status.State == DownloadState.Failed)
                {
                    writer.WriteString("error", status.Failure switch
                    {
                        StoreFailure.Network => "network",
                        StoreFailure.Busy => "busy",
                        _ => "failed",
                    });
                    writer.WriteString("message", status.Message ?? "");
                }
            });
        }

        private static void WriteGeneration(Utf8JsonWriter writer, InstallGeneration generation, PlanInventory saved = null, bool? mayNeedSteam = null)
        {
            PlanInventory launch = generation.Legacy ? saved : null;
            writer.WriteString("hash", generation.BuildKey);
            writer.WriteString("version", generation.Version);
            writer.WriteString("operation", generation.Operation);
            writer.WriteString("launchExe", launch?.LaunchExe ?? generation.LaunchExe);
            writer.WriteString("launchCommand", launch?.LaunchCommand ?? generation.LaunchCommand);
            writer.WriteBoolean("launchKnown", launch != null || !generation.Legacy);
            writer.WriteString("launchDirectory", generation.MayNeedSteam == null && saved != null ? saved.LaunchDirectory : generation.LaunchDirectory);
            if ((generation.MayNeedSteam ?? mayNeedSteam) is { } needed)
                writer.WriteBoolean("mayNeedSteam", needed);
            writer.WriteString("namespace", generation.Namespace);
            writer.WriteString("item", generation.Item);
            writer.WriteBoolean("legacy", generation.Legacy);
        }

        private static string Local(JsonElement request, Func<IStoreClient, string, string> operation)
        {
            try
            {
                IStoreClient client = Client(request);
                string root = Text(request, "root");
                return IsFolder(root) ? operation(client, root) : Failure(StoreFailure.Failed, "No install folder.");
            }
            catch (StoreException failure)
            {
                return Failure(failure.Kind, failure.Message);
            }
            catch (Exception failure) when (IsOperationFailure(failure))
            {
                return Failure(StoreFailure.Failed, failure.GetType().Name);
            }
        }

        private static (SteamContainer Container, string Source) PublishedSteamBuild(IStoreClient client, string root, JsonElement request)
        {
            FolderState state = StoreInstaller.Inspect(root, out bool busy);
            if (client is not SteamClient || busy || state is not { Published: true })
                throw new StoreException(StoreFailure.Failed, "This game is not installed completely.");
            byte[] saved = StoreInstaller.SavedManifest(root, state.Generation.Source, SavedManifests(client, request))
                ?? throw new StoreException(StoreFailure.Failed, "The game's file list is missing. Repair the game.");
            return (SteamManifests.Read(saved), state.Generation.Source);
        }

        private static uint AppOf(JsonElement request) =>
            uint.TryParse(Text(request, "app"), NumberStyles.None, CultureInfo.InvariantCulture, out uint app)
                ? app : throw new StoreException(StoreFailure.Failed, "This is not a Steam game.");

        private static string ClientFolder(JsonElement request) =>
            Text(request, "client") is { } folder && IsFolder(folder) ? folder : throw new StoreException(StoreFailure.Failed, "No Steam folder.");

        private static string PrepareClient(IStoreClient client, string root, JsonElement request)
        {
            string steam = ClientFolder(request);
            _ = ulong.TryParse(Text(request, "account"), NumberStyles.None, CultureInfo.InvariantCulture, out ulong owner);
            SteamPurpose purpose = PurposeOf(request);
            if (purpose == SteamPurpose.Again)
            {
                return Reply(writer =>
                {
                    writer.WriteString("arguments", SteamHandover.StartArguments(AppOf(request), Text(request, "arguments"), purpose));
                    WriteMarks(writer, steam);
                });
            }
            SteamHandoff handoff = SteamHandover.Prepare(steam, AppOf(request), Text(request, "title") ?? "", owner, Text(request, "arguments"), purpose,
                () => PublishedSteamBuild(client, root, request).Container);
            return Reply(writer =>
            {
                writer.WriteString("image", handoff.Image);
                writer.WriteString("arguments", handoff.Arguments);
                writer.WriteString("close", SteamHandover.CloseArguments);
                writer.WriteString("open", SteamHandover.OpenArguments);
                writer.WriteString("directory", SteamHandover.GuestDirectory);
                writer.WriteString("guestRoot", handoff.GuestRoot);
                writer.WriteString("games", Path.Combine(steam, SteamHandover.AppsFolder));
                WriteMarks(writer, steam);
            });
        }

        private static SteamPurpose PurposeOf(JsonElement request) =>
            Enum.TryParse(Text(request, "purpose"), true, out SteamPurpose purpose) && Enum.IsDefined(purpose) ? purpose : SteamPurpose.Play;

        private static void WriteMarks(Utf8JsonWriter writer, string steam)
        {
            SteamMarks marks = SteamProgress.Mark(steam);
            writer.WriteStartArray("marks");
            foreach (long mark in new[] { marks.Bootstrap, marks.Connection, marks.Console, marks.Process, marks.Cloud })
                writer.WriteNumberValue(mark);
            writer.WriteEndArray();
        }

        private static string ClientProgress(string steam, JsonElement request)
        {
            long[] marks = new long[5];
            int count = 0;
            foreach (JsonElement mark in request.GetProperty("marks").EnumerateArray())
            {
                if (count < marks.Length)
                    marks[count++] = mark.GetInt64();
            }
            SteamAnswer answer = SteamProgress.Read(steam, AppOf(request), new SteamMarks(marks[0], marks[1], marks[2], marks[3], marks[4]),
                request.TryGetProperty("same", out JsonElement same) ? same.GetInt64() : 0, PurposeOf(request),
                request.TryGetProperty("last", out JsonElement last) ? last.GetInt32() : null);
            return Reply(writer =>
            {
                writer.WriteString("step", Name(answer.Step));
                writer.WriteString("notice", Name(answer.Notice));
                writer.WriteString("cloud", Name(answer.Cloud));
                writer.WriteBoolean("close", answer.Close);
                if (answer.ExitCode is { } code)
                    writer.WriteNumber("exitCode", code);
                writer.WriteNumber("doneKb", answer.DoneKb);
                writer.WriteNumber("totalKb", answer.TotalKb);
                writer.WriteBoolean("first", answer.First);
                writer.WriteNumber("stamp", answer.Stamp);
                writer.WriteNumber("again", answer.AgainMs);
            });
        }

        private static string ClientUpdate(string steam)
        {
            using CancellationTokenSource limit = new(ClientUpdateWaitMs);
            try
            {
                long bytes = SteamClientFiles.UpdateBytes(steam, limit.Token);
                return Reply(writer => writer.WriteNumber("bytes", bytes));
            }
            catch (OperationCanceledException)
            {
                return Failure(StoreFailure.Network, "Steam's servers did not answer in time.");
            }
        }

        private static string FinishClient(IStoreClient client, string root, JsonElement request)
        {
            string steam = ClientFolder(request);
            if (SteamHandover.IsSteamsOwn(steam, AppOf(request)))
                return Reply(writer => writer.WriteBoolean("changed", false));
            (SteamContainer container, string source) = PublishedSteamBuild(client, root, request);
            bool changed = SteamHandover.Finish(steam, AppOf(request), container.Version);
            if (changed)
                StoreInstaller.PurgeAll(root, StoreInstaller.SavedInventory(root, source, SavedManifests(client, request), client.Manifests));
            return Reply(writer => writer.WriteBoolean("changed", changed));
        }

        private static bool IsOperationFailure(Exception failure) =>
            failure is JsonException or IOException or UnauthorizedAccessException or InvalidOperationException
                or KeyNotFoundException or FormatException or AggregateException or InvalidDataException;

        private static ManifestCache SavedManifests(IStoreClient client, JsonElement request) =>
            new(Text(request, "dir"), client.Id, MemoryBudget.StoreManifestDirectoryBytes);

        private static string FolderStateReply(IStoreClient client, string root, ManifestCache saved)
        {
            FolderState state = StoreInstaller.Inspect(root, out bool busy);
            PlanInventory savedFiles = state is { Published: true } && (state.Generation.Legacy || state.Generation.MayNeedSteam == null)
                ? StoreInstaller.SavedInventory(root, state.Generation.Source, saved, client.Manifests)
                : null;
            // A list that cannot be read leaves the folder itself to ask.
            bool? mayNeedSteam = savedFiles?.MayNeedSteam ?? (state is { Published: true, Generation.MayNeedSteam: null } ? SteamHandover.HoldsSteamFile(root) : null);
            return Reply(writer =>
            {
                writer.WriteBoolean("busy", busy);
                writer.WriteString("state", state == null ? "none"
                    : state.Published ? "published"
                    : state.Switching ? "switching"
                    : state.Staged ? "staged"
                    : state.Generation.Staged ? "downloading"
                    : "unpublished");
                if (state != null)
                    WriteGeneration(writer, state.Generation, savedFiles, mayNeedSteam);
            });
        }

        private static string Switch(IStoreClient client, string root, string operation)
        {
            SwitchOutcome outcome = StoreInstaller.Switch(root, client.Manifests, operation);
            FolderState state = StoreInstaller.Inspect(root, out _);
            return Reply(writer =>
            {
                writer.WriteString("result", outcome == SwitchOutcome.Published ? "published" : "download");
                if (state != null)
                    WriteGeneration(writer, state.Generation);
            });
        }

        private static string CancelInstall(IStoreClient client, string root, string operation)
        {
            CancelOutcome outcome = StoreInstaller.Cancel(root, client.Manifests, operation);
            return Reply(writer => writer.WriteString("result", outcome switch
            {
                CancelOutcome.Restored => "restored",
                CancelOutcome.NeedsRepair => "repair",
                CancelOutcome.Switching => "switching",
                _ => "nothing",
            }));
        }

        private static string CheckUpdate(IStoreClient client, string root, JsonElement request)
        {
            if (client is not SteamClient)
                return CheckUpdateNow(client, root, request);
            // Steam answers over the connection its locked operations share.
            lock (Gates[client.Id])
                return CheckUpdateNow(client, root, request);
        }

        private static string CheckUpdateNow(IStoreClient client, string root, JsonElement request)
        {
            StoreGame game = ReadGame(request);
            FolderState state = StoreInstaller.Inspect(root, out bool busy);
            StoreSession session = StoreAccounts.Live(client, Text(request, "record"));
            string installed = state is { Published: true } ? state.Generation.BuildKey : "";
            if (busy || session == null || installed.Length == 0)
                return Reply(writer => UpdateReply(writer, "unknown", installed, "", "", session?.AccountId));

            (string version, string hash) = client.LatestBuild(session, game);
            string verdict = !ManifestCache.IsKey(hash) ? "unknown"
                : hash.Equals(installed, StringComparison.OrdinalIgnoreCase) ? "current" : "update";
            return Reply(writer => UpdateReply(writer, verdict, installed, ManifestCache.IsKey(hash) ? hash.ToUpperInvariant() : "",
                version ?? "", session.AccountId));
        }

        private static void UpdateReply(Utf8JsonWriter writer, string state, string installed, string latest, string version,
            string account)
        {
            writer.WriteString("state", state);
            writer.WriteString("installed", installed);
            writer.WriteString("latest", latest);
            writer.WriteString("latestVersion", version);
            writer.WriteString("account", account ?? "");
        }

        private static string InstallStop(JsonElement request)
        {
            StoreDownloads.Stop(Text(request, "key"));
            return Reply();
        }

        private static string Reply(Action<Utf8JsonWriter> body = null, bool ok = true)
        {
            using MemoryStream buffer = new();
            using (Utf8JsonWriter writer = new(buffer))
            {
                writer.WriteStartObject();
                writer.WriteBoolean("ok", ok);
                body?.Invoke(writer);
                writer.WriteEndObject();
            }
            return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        }

        private static string Failure(StoreFailure kind, string message) => Reply(writer =>
        {
            writer.WriteString("error", kind switch
            {
                StoreFailure.Network => "network",
                StoreFailure.SignedOut or StoreFailure.Unauthorized => "signedOut",
                StoreFailure.BadCode => "badCode",
                StoreFailure.BadPassword => "badPassword",
                StoreFailure.RateLimited => "rateLimited",
                StoreFailure.Busy => "busy",
                _ => "failed",
            });
            writer.WriteString("message", message);
        }, ok: false);

        private static bool IsLocale(string text)
        {
            if (string.IsNullOrEmpty(text) || text.Length > 35)
                return false;
            foreach (char character in text)
            {
                if (!char.IsAsciiLetterOrDigit(character) && character != '-')
                    return false;
            }
            return true;
        }

        private static bool IsHex(string text)
        {
            foreach (char character in text)
            {
                if (!Uri.IsHexDigit(character))
                    return false;
            }
            return true;
        }
    }
}
