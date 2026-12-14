using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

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

        // Serializes every store call; StoreAccounts and each client keep unlocked per-process state.
        private static readonly object Gate = new();

        public static string Execute(string requestJson)
        {
            lock (Gate)
            {
                try
                {
                    using JsonDocument document = JsonDocument.Parse(requestJson);
                    JsonElement request = document.RootElement;
                    string op = Text(request, "op");
                    if (!Clients.TryGetValue(Text(request, "store") ?? "", out IStoreClient client))
                        return Failure(StoreFailure.Failed, "Unknown store.");

                    return op switch
                    {
                        "signInUrl" => Reply(writer => writer.WriteString("url", client.SignInUrl)),
                        "signIn" => SignIn(client, request),
                        "library" => Library(client, request),
                        "signOut" => SignOut(client, request),
                        _ => Failure(StoreFailure.Failed, "Unknown store request."),
                    };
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
        }

        private static string SignIn(IStoreClient client, JsonElement request)
        {
            string code = Text(request, "code") ?? "";
            if (code.Length != 32 || !IsHex(code))
                return Failure(StoreFailure.BadCode, "That is not a sign-in code.");

            StoreSession session = StoreAccounts.SignIn(client, code);
            return Reply(writer =>
            {
                WriteAccount(writer, session);
                writer.WriteString("record", StoreAccounts.WriteRecord(session));
            });
        }

        private static string Library(IStoreClient client, JsonElement request)
        {
            string record = Text(request, "record");
            string directory = Text(request, "dir");
            bool force = request.TryGetProperty("force", out JsonElement forced) && forced.ValueKind == JsonValueKind.True;
            if (string.IsNullOrEmpty(directory))
                return Failure(StoreFailure.Failed, "No cache directory.");

            StoreSession session = StoreAccounts.Resume(client, record, false, out bool changed);
            List<StoreGame> games;
            try
            {
                games = client.Library(session, directory, force);
            }
            catch (StoreException failure) when (failure.Kind == StoreFailure.Unauthorized)
            {
                session = StoreAccounts.Resume(client, record, true, out _);
                changed = true;
                games = client.Library(session, directory, force);
            }

            return Reply(writer =>
            {
                WriteAccount(writer, session);
                if (changed)
                    writer.WriteString("record", StoreAccounts.WriteRecord(session));
                writer.WriteStartArray("games");
                foreach (StoreGame game in games)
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
        }

        private static string SignOut(IStoreClient client, JsonElement request)
        {
            StoreAccounts.SignOut(client, Text(request, "record"));
            string directory = Text(request, "dir");
            if (!string.IsNullOrEmpty(directory))
                client.Forget(directory);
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
