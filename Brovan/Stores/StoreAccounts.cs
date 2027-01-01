using System;
using System.Collections.Generic;
using System.Collections.Concurrent;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.Json;

namespace Brovan.Stores
{
    // The host stores the refresh token. Access tokens stay in memory.
    internal static class StoreAccounts
    {
        private static readonly TimeSpan RefreshMargin = TimeSpan.FromMinutes(5);
        // A store's entry is written only under that store's StoreCommands lock; Live reads without it.
        private static readonly ConcurrentDictionary<string, StoreSession> Sessions = new();

        private static readonly object RecordGate = new();
        private static readonly Dictionary<string, string> Unsent = new();
        private static readonly Dictionary<string, string> Newest = new();

        public static string TakeUnsent(string store)
        {
            lock (RecordGate)
                return Unsent.Remove(store, out string record) ? record : null;
        }

        public static bool HasUnsent
        {
            get
            {
                lock (RecordGate)
                    return Unsent.Count != 0;
            }
        }

        public static KeyValuePair<string, string>[] TakeAllUnsent()
        {
            lock (RecordGate)
            {
                KeyValuePair<string, string>[] records = Unsent.ToArray();
                Unsent.Clear();
                return records;
            }
        }

        public static string NewestRecord(string store)
        {
            lock (RecordGate)
                return Newest.GetValueOrDefault(store);
        }

        // The host can hold an older record than the one a refresh here gave.
        public static void Learn(string store, string record)
        {
            lock (RecordGate)
                Newest.TryAdd(store, record);
        }

        private static void Renew(string store, StoreSession session)
        {
            string record = WriteRecord(session);
            lock (RecordGate)
            {
                Newest[store] = record;
                Unsent[store] = record;
            }
        }

        public static string AccountOf(string record) => ReadRecord(record)?.AccountId;

        public static void Adopt(IStoreClient client, StoreSession session)
        {
            Replace(client, session);
            StoreDownloads.ForgetPrepared(client.Id);
            Renew(client.Id, session);
        }

        private static void Replace(IStoreClient client, StoreSession session)
        {
            if (Sessions.TryGetValue(client.Id, out StoreSession previous) && previous.AccountId != session.AccountId)
                client.Release(previous.AccountId);
            Sessions[client.Id] = session;
        }

        public static void Drop(IStoreClient client, string accountId)
        {
            if (Sessions.TryGetValue(client.Id, out StoreSession live) && live.AccountId == accountId
                && Sessions.TryRemove(new KeyValuePair<string, StoreSession>(client.Id, live)))
                client.Release(accountId);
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
                Drop(client, saved.AccountId);
                throw new StoreException(StoreFailure.SignedOut, "The sign-in has expired.");
            }

            StoreSession refreshed;
            try
            {
                refreshed = client.Refresh(source);
            }
            catch (StoreException failure) when (failure.Kind == StoreFailure.SignedOut)
            {
                Drop(client, saved.AccountId);
                throw;
            }

            Replace(client, refreshed);
            if (WriteRecord(refreshed) != record)
                Renew(client.Id, refreshed);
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
            lock (RecordGate)
            {
                Newest.Remove(client.Id);
                Unsent.Remove(client.Id);
            }
            Sessions.TryRemove(client.Id, out StoreSession live);
            StoreSession current = live != null && (saved == null || live.AccountId == saved.AccountId) ? live : saved;
            if (current != null)
                client.SignOut(current);
            if (live != null)
                client.Release(live.AccountId);
            if (saved != null && saved.AccountId != live?.AccountId)
                client.Release(saved.AccountId);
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
