using System;
using System.Buffers;
using System.Collections.Generic;
using System.IO;
using System.Numerics;
using System.Security.Cryptography;
using System.Text.Json;
using System.Threading;
using Brovan.Core.Helpers;
using Brovan.Core.Settings;

namespace Brovan.Stores
{
    internal enum StoreFailure
    {
        Network,
        SignedOut,
        Unauthorized,
        BadCode,
        BadPassword,
        RateLimited,
        Busy,
        Failed,
    }

    internal class StoreException : Exception
    {
        public StoreException(StoreFailure kind, string message) : base(message)
        {
            Kind = kind;
        }

        public StoreFailure Kind { get; }

        public int Status { get; init; }
    }

    internal sealed class DownloadTooLargeException : StoreException
    {
        public DownloadTooLargeException(long length) : base(StoreFailure.Failed, "A download is larger than allowed.")
        {
            Length = length;
        }

        /// <summary>The length the server declared, or -1.</summary>
        public long Length { get; }
    }

    internal sealed record LaunchArguments(string Arguments, int ExpiresInSeconds);

    internal sealed class StoreSession
    {
        public string AccountId;
        public string DisplayName;
        public string AccessToken;
        public DateTimeOffset AccessExpires;
        public string RefreshToken;
        public DateTimeOffset RefreshExpires;
    }

    internal static class StoreJson
    {
        public static string Name<T>(T value) where T : struct, Enum => JsonNamingPolicy.CamelCase.ConvertName(value.ToString());

        public static string Text(JsonElement element, string name) =>
            element.TryGetProperty(name, out JsonElement value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

        public static bool WriteAtomic(string path, long maxBytes, Action<Utf8JsonWriter> body)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(path));
            string temporary = path + ".tmp";
            using (FileStream file = new(temporary, FileMode.Create, FileAccess.Write))
            {
                using (Utf8JsonWriter writer = new(file))
                    body(writer);
                file.Flush(true);
                if (file.Length > maxBytes)
                {
                    file.Close();
                    File.Delete(temporary);
                    return false;
                }
            }
            File.Move(temporary, path, true);
            return true;
        }
    }

    // Keeps the pooling limit it was created with, so a buffer goes back the way it was rented and its charge holds.
    internal sealed class StoreBuffers
    {
        private const int MinPooled = 16;
        private readonly long _pooledLimit = MemoryBudget.PooledIoBytes;

        public byte[] Rent(int length) => PooledSize(length) <= _pooledLimit ? ArrayPool<byte>.Shared.Rent(length) : new byte[length];

        public long Capacity(int length) => PooledSize(length) <= _pooledLimit ? PooledSize(length) : length;

        public void Return(byte[] buffer)
        {
            if (buffer.Length >= MinPooled && BitOperations.IsPow2(buffer.Length) && buffer.Length <= _pooledLimit)
                ArrayPool<byte>.Shared.Return(buffer);
        }

        private static long PooledSize(int length) => Math.Max(MinPooled, (long)BitOperations.RoundUpToPowerOf2((uint)length));
    }

    internal sealed record PreparedInstall(string Version, InstallPlan Plan, byte[] PlanDigest, IReadOnlyList<string> Mirrors,
        byte[] Manifest)
    {
        private readonly string _buildKey;

        // What the installed files take, when that is not the size of the plan's files.
        public long? DiskBytes { get; init; }

        public string BuildKey
        {
            get => _buildKey ?? Convert.ToHexString(PlanDigest);
            init => _buildKey = value;
        }
    }

    internal sealed record PrepareOutcome(PreparedInstall Install, string Version, long ManifestBytes);

    // Keyed by the manifest's SHA-1, which Epic's asset reply gives as "hash".
    internal sealed class ManifestCache
    {
        private static readonly TimeSpan AbandonedWrite = TimeSpan.FromHours(1);
        private readonly string _directory;
        private readonly long _budget;

        public ManifestCache(string storeDirectory, string store, long budget)
        {
            _directory = Folder(storeDirectory, store);
            _budget = budget;
        }

        private static string Folder(string storeDirectory, string store) =>
            string.IsNullOrEmpty(storeDirectory) ? null : Path.Combine(storeDirectory, "manifests", store);

        public static bool IsKey(string hash)
        {
            if (hash is not { Length: 40 })
                return false;
            foreach (char c in hash)
            {
                if (!char.IsAsciiHexDigit(c))
                    return false;
            }
            return true;
        }

        public static bool Matches(string key, byte[] digest) =>
            Convert.ToHexString(digest).Equals(key, StringComparison.OrdinalIgnoreCase);

        public byte[] Read(string key)
        {
            if (_directory == null || !IsKey(key))
                return null;
            string path = PathOf(key);
            try
            {
                FileInfo file = new(path);
                if (!file.Exists || file.Length > _budget / 2)
                    return null;
                byte[] manifest = File.ReadAllBytes(path);
                if (!Matches(key, SHA1.HashData(manifest)))
                {
                    File.Delete(path);
                    return null;
                }
                File.SetLastWriteTimeUtc(path, DateTime.UtcNow);
                return manifest;
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Utils.LogError("[stores] saved manifest unreadable: " + failure.GetType().Name);
                return null;
            }
        }

        public void Write(string key, byte[] manifest)
        {
            if (_directory == null || !IsKey(key) || manifest.Length > _budget / 2)
                return;
            string temporary = Path.Combine(_directory, key + "." + Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                Directory.CreateDirectory(_directory);
                File.WriteAllBytes(temporary, manifest);
                File.Move(temporary, PathOf(key), true);
                Trim();
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Utils.LogError("[stores] manifest not saved: " + failure.GetType().Name);
                TryDelete(temporary);
            }
        }

        public static void Forget(string storeDirectory, string store)
        {
            string directory = Folder(storeDirectory, store);
            if (directory != null && Directory.Exists(directory))
                Directory.Delete(directory, true);
        }

        private void Trim()
        {
            foreach (string loose in Directory.GetFiles(Path.GetDirectoryName(_directory)))
                TryDelete(loose);
            DateTime abandoned = DateTime.UtcNow - AbandonedWrite;
            foreach (FileInfo temporary in new DirectoryInfo(_directory).GetFiles("*.tmp"))
            {
                if (temporary.LastWriteTimeUtc <= abandoned)
                    TryDelete(temporary.FullName);
            }
            GeneralHelper.IO.TrimToBudget(GeneralHelper.IO.FilesToTrim(_directory, "*.manifest"), _budget, TimeSpan.Zero,
                static entry => TryDelete(entry.Path));
        }

        private static bool TryDelete(string path)
        {
            try
            {
                File.Delete(path);
                return true;
            }
            catch (Exception failure) when (failure is IOException or UnauthorizedAccessException)
            {
                Utils.LogError("[stores] saved manifest not removed: " + failure.GetType().Name);
                return false;
            }
        }

        private string PathOf(string key) => Path.Combine(_directory, key.ToUpperInvariant() + ".manifest");
    }

    internal sealed record StoreGame(string Namespace, string CatalogItemId, string AppName, string Title, string Cover, string Hero = "", string Logo = "", string Tall = "");

    internal sealed record StoreLibrary(List<StoreGame> Games, int Unresolved, int HeldBack);

    internal interface IStoreClient
    {
        string Id { get; }

        StoreSession Refresh(StoreSession session);

        StoreLibrary CachedLibrary(string accountId, string cacheDirectory);

        StoreLibrary Library(StoreSession session, string cacheDirectory, bool force);

        void SignOut(StoreSession session);

        void Release(string accountId);

        PrepareOutcome PrepareInstall(StoreSession session, StoreGame game, string cacheDirectory, long manifestLimit,
            CancellationToken cancel);

        IManifestReader Manifests { get; }

        (string Version, string Hash) LatestBuild(StoreSession session, StoreGame game);

        // For the exact plan of prepared; the caller disposes the source unless a download job takes it.
        IChunkSource ChunkSource(StoreSession session, StoreGame game, PreparedInstall prepared);

        void Forget(string cacheDirectory);
    }

    internal interface ILaunchCredentials
    {
        LaunchArguments LaunchArguments(StoreSession session, string app, string space, string locale);
    }
}
