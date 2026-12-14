using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.IO;
using System.Text;
using System.Text.Json;

namespace Brovan.Stores
{
    // The host stores the refresh token. Access tokens stay in memory.
    internal static class StoreAccounts
    {
        private static readonly TimeSpan RefreshMargin = TimeSpan.FromMinutes(5);
        // Written only under StoreCommands.Gate; read without it by Live.
        private static readonly ConcurrentDictionary<string, StoreSession> Sessions = new();

        // Set and taken only under StoreCommands.Gate.
        private static StoreSession _rotated;

        public static StoreSession TakeRotated()
        {
            StoreSession rotated = _rotated;
            _rotated = null;
            return rotated;
        }

        public static string AccountOf(string record) => ReadRecord(record)?.AccountId;

        public static void SignIn(IStoreClient client, string code)
        {
            StoreSession session = client.SignIn(code);
            Sessions[client.Id] = session;
            _rotated = session;
        }

        public static StoreSession Resume(IStoreClient client, string record, bool forceRefresh, out bool changed)
        {
            changed = false;
            StoreSession saved = ReadRecord(record);
            if (saved == null)
                throw new StoreException(StoreFailure.SignedOut, "No account is signed in.");

            if (!forceRefresh && LiveFor(client, saved) is { } live)
                return live;

            // The live session holds the newest refresh token; the record may still hold one the store has retired.
            StoreSession source = Sessions.TryGetValue(client.Id, out StoreSession current) && current.AccountId == saved.AccountId
                ? current
                : saved;
            if (source.RefreshExpires <= DateTimeOffset.UtcNow)
            {
                Sessions.TryRemove(client.Id, out _);
                throw new StoreException(StoreFailure.SignedOut, "The sign-in has expired.");
            }

            StoreSession refreshed;
            try
            {
                refreshed = client.Refresh(source);
            }
            catch (StoreException failure) when (failure.Kind == StoreFailure.SignedOut)
            {
                Sessions.TryRemove(client.Id, out _);
                throw;
            }

            Sessions[client.Id] = refreshed;
            _rotated = refreshed;
            changed = true;
            return refreshed;
        }

        public static StoreSession Live(IStoreClient client, string record)
        {
            StoreSession saved = ReadRecord(record);
            return saved == null ? null : LiveFor(client, saved);
        }

        private static StoreSession LiveFor(IStoreClient client, StoreSession saved) =>
            Sessions.TryGetValue(client.Id, out StoreSession live) && live.AccountId == saved.AccountId
                && live.AccessExpires - RefreshMargin > DateTimeOffset.UtcNow
                ? live
                : null;

        public static void SignOut(IStoreClient client, string record)
        {
            StoreSession saved = ReadRecord(record);
            Sessions.TryRemove(client.Id, out StoreSession live);
            if (live != null && saved != null && live.AccountId == saved.AccountId)
                client.SignOut(live);
        }

        public static string WriteRecord(StoreSession session)
        {
            using MemoryStream buffer = new();
            using (Utf8JsonWriter writer = new(buffer))
            {
                writer.WriteStartObject();
                writer.WriteString("account", session.AccountId);
                writer.WriteString("name", session.DisplayName ?? "");
                writer.WriteString("refresh", session.RefreshToken);
                writer.WriteNumber("refreshExpires", session.RefreshExpires.ToUnixTimeSeconds());
                writer.WriteEndObject();
            }
            return Encoding.UTF8.GetString(buffer.ToArray());
        }

        internal static StoreSession ReadRecord(string record)
        {
            if (string.IsNullOrEmpty(record))
                return null;

            try
            {
                using JsonDocument document = JsonDocument.Parse(record);
                JsonElement root = document.RootElement;
                string account = root.GetProperty("account").GetString();
                string refresh = root.GetProperty("refresh").GetString();
                if (string.IsNullOrEmpty(account) || string.IsNullOrEmpty(refresh))
                    return null;

                return new StoreSession
                {
                    AccountId = account,
                    DisplayName = root.TryGetProperty("name", out JsonElement name) ? name.GetString() : "",
                    RefreshToken = refresh,
                    RefreshExpires = DateTimeOffset.FromUnixTimeSeconds(root.GetProperty("refreshExpires").GetInt64()),
                };
            }
            catch (Exception failure) when (failure is JsonException or KeyNotFoundException or InvalidOperationException
                                               or ArgumentOutOfRangeException)
            {
                return null;
            }
        }
    }
}
