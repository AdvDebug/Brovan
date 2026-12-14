using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Text.Json;

namespace Brovan.Stores
{
    /// <summary>
    /// Store sessions for this process. Access tokens stay in memory. The host keeps the account record, which holds
    /// the refresh token, in its own protected storage and hands it back on every call.
    /// </summary>
    internal static class StoreAccounts
    {
        private static readonly TimeSpan RefreshMargin = TimeSpan.FromMinutes(5);
        private static readonly Dictionary<string, StoreSession> Sessions = new();

        public static StoreSession SignIn(IStoreClient client, string code)
        {
            StoreSession session = client.SignIn(code);
            Sessions[client.Id] = session;
            return session;
        }

        public static StoreSession Resume(IStoreClient client, string record, bool forceRefresh, out bool changed)
        {
            changed = false;
            StoreSession saved = ReadRecord(record);
            if (saved == null)
                throw new StoreException(StoreFailure.SignedOut, "No account is signed in.");

            if (!forceRefresh && Sessions.TryGetValue(client.Id, out StoreSession live) && live.AccountId == saved.AccountId
                && live.AccessExpires - RefreshMargin > DateTimeOffset.UtcNow)
            {
                return live;
            }

            if (saved.RefreshExpires <= DateTimeOffset.UtcNow)
            {
                Sessions.Remove(client.Id);
                throw new StoreException(StoreFailure.SignedOut, "The sign-in has expired.");
            }

            StoreSession refreshed;
            try
            {
                refreshed = client.Refresh(saved);
            }
            catch (StoreException failure) when (failure.Kind == StoreFailure.SignedOut)
            {
                Sessions.Remove(client.Id);
                throw;
            }

            Sessions[client.Id] = refreshed;
            changed = true;
            return refreshed;
        }

        public static void SignOut(IStoreClient client, string record)
        {
            StoreSession saved = ReadRecord(record);
            Sessions.TryGetValue(client.Id, out StoreSession live);
            Sessions.Remove(client.Id);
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
