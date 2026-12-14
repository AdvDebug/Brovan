using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading;
using Brovan.Core.Settings;

namespace Brovan.Stores
{
    /// <summary>
    /// The launcher's entry into the stores: one JSON request in, one JSON reply out. Account records travel inside
    /// requests and replies, so the host stores them; nothing here writes a credential to disk or to a log.
    /// </summary>
    internal static class StoreCommands
    {
        private static readonly Dictionary<string, IStoreClient> Clients = new()
        {
            ["epic"] = new EpicClient(),
        };

        // Serializes every store call that can refresh a sign-in or write the library cache. Download status and stop,
        // and the cached library and launch reads, run outside it.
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
                string op = Text(request, "op");
                // Status and stop never wait behind a sign-in, library or prepare call, which can take a minute on a bad
                // link.
                if (op == "installStatus")
                    return InstallStatus();
                if (op == "installStop")
                    return InstallStop(request);
                if (op == "launchCached")
                    return LaunchCached(request);
                if (op == "libraryCached")
                    return CachedLibrary(request);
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

        // A sign-in that the call created or refreshed replaces the saved one, also when the call then failed, because
        // the store may have retired the old refresh token.
        private static string WithRecord(string reply, StoreSession session)
        {
            JsonObject node = JsonNode.Parse(reply).AsObject();
            node["record"] = StoreAccounts.WriteRecord(session);
            return node.ToJsonString();
        }

        private static string Dispatch(string op, JsonElement request)
        {
            try
            {
                if (!Clients.TryGetValue(Text(request, "store") ?? "", out IStoreClient client))
                    return Failure(StoreFailure.Failed, "Unknown store.");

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

            StoreSession session = StoreAccounts.SignIn(client, code);
            StoreDownloads.ForgetPrepared();
            return Reply(writer => WriteAccount(writer, session));
        }

        private static string Library(IStoreClient client, JsonElement request)
        {
            string directory = Text(request, "dir");
            if (string.IsNullOrEmpty(directory))
                return Failure(StoreFailure.Failed, "No cache directory.");
            bool force = request.TryGetProperty("force", out JsonElement forced) && forced.ValueKind == JsonValueKind.True;

            return LibraryReply(WithSession(client, Text(request, "record"), session => client.Library(session, directory, force)));
        }

        private static string ResolveLibrary(IStoreClient client, JsonElement request)
        {
            string directory = Text(request, "dir");
            if (string.IsNullOrEmpty(directory))
                return Failure(StoreFailure.Failed, "No cache directory.");

            return LibraryReply(WithSession(client, Text(request, "record"), session => client.ResolveLibrary(session, directory)));
        }

        private static string CachedLibrary(JsonElement request)
        {
            if (!Clients.TryGetValue(Text(request, "store") ?? "", out IStoreClient client))
                return Failure(StoreFailure.Failed, "Unknown store.");
            string directory = Text(request, "dir");
            if (string.IsNullOrEmpty(directory))
                return Failure(StoreFailure.Failed, "No cache directory.");
            string account = StoreAccounts.AccountOf(Text(request, "record"));
            if (account == null)
                return Failure(StoreFailure.SignedOut, "No account is signed in.");

            return LibraryReply(client.CachedLibrary(account, directory));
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
                if (!Clients.TryGetValue(Text(request, "store") ?? "", out IStoreClient client))
                    return Failure(StoreFailure.Failed, "Unknown store.");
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

        private static string NeedsRefresh(bool rejected)
        {
            using MemoryStream buffer = new();
            using (Utf8JsonWriter writer = new(buffer))
            {
                writer.WriteStartObject();
                writer.WriteBoolean("ok", false);
                writer.WriteString("error", "refresh");
                writer.WriteBoolean("rejected", rejected);
                writer.WriteEndObject();
            }
            return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        }

        // A refresh that succeeded proves the account. A service that refuses a fresh session fails the call; only a
        // refused refresh signs the account out.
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
            return Reply(_ => { });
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
            return Reply(writer =>
            {
                writer.WriteString("version", install.Version);
                writer.WriteNumber("installBytes", install.Plan.InstallSize);
                writer.WriteNumber("downloadBytes", install.Plan.DownloadSize);
                writer.WriteNumber("files", install.Plan.Files.Count);
                writer.WriteString("launchExe", install.Plan.LaunchExe);
            });
        }

        private static string Install(IStoreClient client, JsonElement request)
        {
            StoreGame game = ReadGame(request);
            string root = Text(request, "root");
            if (string.IsNullOrEmpty(root) || !Path.IsPathFullyQualified(root))
                return Failure(StoreFailure.Failed, "No install folder.");

            string requestId = Text(request, "request");
            if (string.IsNullOrEmpty(requestId))
                return Failure(StoreFailure.Failed, "No download request.");
            string key = DownloadKey(client, game) + "#" + requestId;
            PreparedInstall install = StoreDownloads.Take(DownloadKey(client, game))
                ?? PrepareFresh(client, request, game, long.MaxValue).Install;
            if (string.IsNullOrEmpty(install.Plan.LaunchExe))
                return Failure(StoreFailure.Failed, "Epic lists no program to start for this game.");
            int downloads = request.TryGetProperty("downloads", out JsonElement count) && count.TryGetInt32(out int value) ? value : 8;
            if (!StoreDownloads.Start(key, install, root, downloads))
                return Failure(StoreFailure.Failed, "Another game is downloading.");
            return Reply(writer => writer.WriteString("key", key));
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
                    DownloadState.Stopped => "stopped",
                    DownloadState.Failed => "failed",
                    _ => "idle",
                });
                writer.WriteNumber("applied", status.Applied);
                writer.WriteNumber("total", status.Total);
                writer.WriteNumber("downloaded", status.Downloaded);
                writer.WriteString("launchExe", status.LaunchExe ?? "");
                writer.WriteString("launchCommand", status.LaunchCommand ?? "");
                if (status.State == DownloadState.Failed)
                {
                    writer.WriteString("error", status.Failure == StoreFailure.Network ? "network" : "failed");
                    writer.WriteString("message", status.Message ?? "");
                }
            });
        }

        private static string InstallStop(JsonElement request)
        {
            StoreDownloads.Stop(Text(request, "key"));
            return Reply(_ => { });
        }

        private static void WriteAccount(Utf8JsonWriter writer, StoreSession session)
        {
            writer.WriteStartObject("account");
            writer.WriteString("id", session.AccountId);
            writer.WriteString("name", session.DisplayName ?? "");
            writer.WriteEndObject();
        }

        private static string Reply(Action<Utf8JsonWriter> body)
        {
            using MemoryStream buffer = new();
            using (Utf8JsonWriter writer = new(buffer))
            {
                writer.WriteStartObject();
                writer.WriteBoolean("ok", true);
                body(writer);
                writer.WriteEndObject();
            }
            return Encoding.UTF8.GetString(buffer.ToArray());
        }

        private static string Failure(StoreFailure kind, string message)
        {
            using MemoryStream buffer = new();
            using (Utf8JsonWriter writer = new(buffer))
            {
                writer.WriteStartObject();
                writer.WriteBoolean("ok", false);
                writer.WriteString("error", kind switch
                {
                    StoreFailure.Network => "network",
                    StoreFailure.SignedOut or StoreFailure.Unauthorized => "signedOut",
                    StoreFailure.BadCode => "badCode",
                    _ => "failed",
                });
                writer.WriteString("message", message);
                writer.WriteEndObject();
            }
            return Encoding.UTF8.GetString(buffer.ToArray());
        }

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

        private static string Text(JsonElement element, string name) =>
            element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;
    }
}
