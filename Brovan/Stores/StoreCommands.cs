using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using Brovan.Core.Settings;
using static Brovan.Stores.StoreJson;

namespace Brovan.Stores
{
    internal static class StoreCommands
    {
        private static readonly Dictionary<string, IStoreClient> Clients = new()
        {
            ["epic"] = new EpicClient(),
        };

        // Guards session refresh and library cache writes.
        private static readonly object Gate = new();

        public static string Execute(string requestJson)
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
                if (op == "installStatus")
                    return InstallStatus();
                if (op == "installStop")
                    return InstallStop(request);
                if (op == "launchCached")
                    return LaunchCached(request);
                if (op == "libraryCached")
                    return CachedLibrary(request);
                if (op == "folderState")
                    return Local(request, (client, root) => FolderStateReply(client, root, Text(request, "dir")));
                if (op == "installSwitch")
                    return Local(request, (client, root) => Switch(client, root, Text(request, "operation")));
                if (op == "installCancel")
                    return Local(request, (client, root) => CancelInstall(client, root, Text(request, "operation")));
                if (op == "updates")
                    return Local(request, (client, root) => CheckUpdate(client, root, request));
                lock (Gate)
                    return ExecuteLocked(op, request);
            }
        }

        private static string ExecuteLocked(string op, JsonElement request)
        {
            if (Enum.TryParse(Text(request, "lowMemory"), true, out MemoryProfile profile) && Enum.IsDefined(profile)
                && profile != MemoryBudget.Profile)
                MemoryBudget.Profile = profile;
            StoreAccounts.TakeRotated();
            string reply = Dispatch(op, request);
            StoreSession rotated = StoreAccounts.TakeRotated();
            return rotated == null ? reply : WithRecord(reply, rotated);
        }

        // Return rotated credentials even when the operation fails.
        private static string WithRecord(string reply, StoreSession session)
        {
            JsonObject node = JsonNode.Parse(reply).AsObject();
            node["record"] = StoreAccounts.WriteRecord(session);
            return node.ToJsonString();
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

        private static string Dispatch(string op, JsonElement request)
        {
            try
            {
                IStoreClient client = Client(request);

                return op switch
                {
                    "signInUrl" => Reply(writer => writer.WriteString("url", client.SignInUrl)),
                    "signIn" => SignIn(client, request),
                    "library" => Library(client, request),
                    "libraryResolve" => ResolveLibrary(client, request),
                    "signOut" => SignOut(client, request),
                    "prepare" => Prepare(client, request),
                    "install" => Install(client, request),
                    "launch" => Launch(client, request),
                    _ => Failure(StoreFailure.Failed, "Unknown store request."),
                };
            }
            catch (StoreException failure)
            {
                return Failure(failure.Kind, failure.Message);
            }
            catch (Exception failure) when (failure is JsonException or IOException or UnauthorizedAccessException
                                               or InvalidOperationException or KeyNotFoundException or FormatException
                                               or AggregateException)
            {
                return Failure(StoreFailure.Failed, failure.GetType().Name);
            }
        }

        private static string SignIn(IStoreClient client, JsonElement request)
        {
            string code = Text(request, "code") ?? "";
            if (code.Length != 32 || !IsHex(code))
                return Failure(StoreFailure.BadCode, "That is not a sign-in code.");

            StoreAccounts.SignIn(client, code);
            StoreDownloads.ForgetPrepared();
            return Reply();
        }

        private static string Library(IStoreClient client, JsonElement request)
        {
            string directory = CacheDirectory(request);
            bool force = request.TryGetProperty("force", out JsonElement forced) && forced.ValueKind == JsonValueKind.True;

            return LibraryReply(WithSession(client, Text(request, "record"), session => client.Library(session, directory, force)));
        }

        private static string ResolveLibrary(IStoreClient client, JsonElement request)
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
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
        });

        private static string Launch(IStoreClient client, JsonElement request)
        {
            if (!ReadLaunch(request, out string app, out string space, out string locale))
                return Failure(StoreFailure.Failed, "No game.");

            bool refresh = request.TryGetProperty("refresh", out JsonElement asked) && asked.ValueKind == JsonValueKind.True;
            return LaunchReply(WithSession(client, Text(request, "record"),
                session => client.LaunchArguments(session, app, space, locale), refresh));
        }

        private static string LaunchCached(JsonElement request)
        {
            try
            {
                IStoreClient client = Client(request);
                if (!ReadLaunch(request, out string app, out string space, out string locale))
                    return Failure(StoreFailure.Failed, "No game.");

                StoreSession session = StoreAccounts.Live(client, Text(request, "record"));
                return session == null ? NeedsRefresh(false) : LaunchReply(client.LaunchArguments(session, app, space, locale));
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

        private static string SignOut(IStoreClient client, JsonElement request)
        {
            StoreDownloads.ForgetPrepared();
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
            string space = Text(game, "namespace");
            string item = Text(game, "item");
            string app = Text(game, "app");
            if (string.IsNullOrEmpty(space) || string.IsNullOrEmpty(item) || string.IsNullOrEmpty(app))
                throw new StoreException(StoreFailure.Failed, "The game in the request is incomplete.");
            return new StoreGame(space, item, app, Text(game, "title") ?? app, "");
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
                return Failure(StoreFailure.Failed, "Epic lists no program to start for this game.");
            StoreDownloads.Remember(DownloadKey(client, game), install);
            string root = Text(request, "root");
            InstallEstimate estimate = IsFolder(root)
                ? StoreInstaller.Estimate(root, install.Plan, Convert.ToHexString(install.PlanDigest), client.Manifests,
                    Text(request, "dir"))
                : null;
            return Reply(writer =>
            {
                writer.WriteString("version", install.Version);
                writer.WriteString("hash", Convert.ToHexString(install.PlanDigest));
                writer.WriteNumber("installBytes", install.Plan.InstallSize);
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
            byte[] targetDigest = ManifestCache.IsKey(target) ? Convert.FromHexString(target) : null;
            string cache = Text(request, "dir");
            string download = DownloadKey(client, game);
            PreparedInstall install = ResolveInstall(requestKind, operation, root, cache, targetDigest, client.Manifests,
                () => WithSession(client, Text(request, "record"), session => client.ChunkSource(session, game)),
                () => (requestKind == InstallKind.Repair ? null : StoreDownloads.Take(download, targetDigest))
                    ?? PrepareFresh(client, request, game, long.MaxValue).Install);
            if (install == null)
                return Reply(writer => writer.WriteBoolean("changed", true));
            InstallPlan plan = install.Plan;
            if (string.IsNullOrEmpty(plan.LaunchExe))
                return Failure(StoreFailure.Failed, "Epic lists no program to start for this game.");

            InstallJob job = new()
            {
                Plan = plan,
                Manifest = install.Manifest,
                Generation = new InstallGeneration(Convert.ToHexString(install.PlanDigest), operation, false, install.Version,
                    plan.LaunchExe, plan.LaunchCommand, game.Namespace, game.CatalogItemId),
                Reader = client.Manifests,
                CacheDirectory = cache,
                Kind = requestKind,
                AllowInPlace = request.TryGetProperty("allowInPlace", out JsonElement allow) && allow.ValueKind == JsonValueKind.True,
            };
            string key = download + "#" + requestId;
            int? downloads = request.TryGetProperty("downloads", out JsonElement count) && count.TryGetInt32(out int value)
                ? value : null;
            if (!StoreDownloads.Start(key, job, install.Source, root, downloads))
                return Failure(StoreFailure.Failed, "Another game is downloading.");
            return Reply(writer => writer.WriteString("key", key));
        }

        internal static PreparedInstall ResolveInstall(InstallKind kind, string operation, string root, string cache,
            byte[] target, IManifestReader reader, Func<IChunkSource> chunks, Func<PreparedInstall> live)
        {
            if (kind != InstallKind.Install)
            {
                FolderState folder = StoreInstaller.Inspect(root, out bool busy);
                if (busy)
                    throw new StoreException(StoreFailure.Failed, "Another install is using this game's folder.");
                bool resume = folder is { Published: false } && folder.Generation.Operation == operation;
                if (kind == InstallKind.Repair || resume)
                {
                    if (folder == null)
                        throw new StoreException(StoreFailure.Failed, "This game has nothing installed to repair.");
                    if (kind == InstallKind.Repair && folder.Generation.Staged && !folder.Published)
                        throw new StoreException(StoreFailure.Failed, "Finish or cancel the game's update first.");
                    string source = folder.Generation.Source;
                    byte[] manifest = StoreInstaller.SavedManifest(root, source, cache);
                    if (manifest == null)
                    {
                        if (resume)
                            throw new StoreException(StoreFailure.Failed, "The download's file list is missing.");
                        PreparedInstall current = live();
                        if (!ManifestCache.Matches(source, current.PlanDigest))
                            throw new StoreException(StoreFailure.Failed, "The installed version's file list is gone. Update the game instead.");
                        return current with { Version = folder.Generation.Version };
                    }
                    return new PreparedInstall(folder.Generation.Version, reader.Plan(manifest), Convert.FromHexString(source),
                        chunks(), manifest);
                }
            }
            PreparedInstall install = live();
            return kind == InstallKind.Update && target != null && !install.PlanDigest.AsSpan().SequenceEqual(target)
                ? null : install;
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
                    writer.WriteString("error", status.Failure == StoreFailure.Network ? "network" : "failed");
                    writer.WriteString("message", status.Message ?? "");
                }
            });
        }

        private static void WriteGeneration(Utf8JsonWriter writer, InstallGeneration generation, PlanInventory launch = null)
        {
            writer.WriteString("hash", generation.Source);
            writer.WriteString("version", generation.Version);
            writer.WriteString("operation", generation.Operation);
            writer.WriteString("launchExe", launch?.LaunchExe ?? generation.LaunchExe);
            writer.WriteString("launchCommand", launch?.LaunchCommand ?? generation.LaunchCommand);
            writer.WriteBoolean("launchKnown", launch != null || !generation.Legacy);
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
            catch (Exception failure) when (failure is JsonException or IOException or UnauthorizedAccessException)
            {
                return Failure(StoreFailure.Failed, failure.GetType().Name);
            }
        }

        private static string FolderStateReply(IStoreClient client, string root, string cache)
        {
            FolderState state = StoreInstaller.Inspect(root, out bool busy);
            PlanInventory launch = state is { Published: true, Generation.Legacy: true }
                ? StoreInstaller.SavedInventory(root, state.Generation.Source, cache, client.Manifests)
                : null;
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
                    WriteGeneration(writer, state.Generation, launch);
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
            StoreGame game = ReadGame(request);
            FolderState state = StoreInstaller.Inspect(root, out bool busy);
            StoreSession session = StoreAccounts.Live(client, Text(request, "record"));
            string installed = state is { Published: true } ? state.Generation.Source : "";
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
