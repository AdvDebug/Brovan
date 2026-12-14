using System;
using System.Buffers;
using System.Collections.Generic;
using System.Threading;
using Brovan.Core.Settings;

namespace Brovan.Stores
{
    internal enum StoreFailure
    {
        Network,
        SignedOut,
        Unauthorized,
        BadCode,
        Failed,
    }

    internal sealed class StoreException : Exception
    {
        public StoreException(StoreFailure kind, string message) : base(message)
        {
            Kind = kind;
        }

        public StoreFailure Kind { get; }

        public int Status { get; init; }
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

    // Arrays above MemoryBudget.PooledIoBytes stay out of the shared pool, which could keep them for the whole process.
    internal static class StoreBuffers
    {
        public static byte[] Rent(int length) =>
            (uint)length <= MemoryBudget.PooledIoBytes ? ArrayPool<byte>.Shared.Rent(length) : new byte[length];

        public static void Return(byte[] buffer)
        {
            if ((uint)buffer.Length <= MemoryBudget.PooledIoBytes)
                ArrayPool<byte>.Shared.Return(buffer);
        }
    }

    internal sealed record PreparedInstall(string Version, InstallPlan Plan, byte[] PlanDigest, IChunkSource Source);

    internal sealed record StoreGame(string Namespace, string CatalogItemId, string AppName, string Title, string Cover);

    internal sealed record StoreLibrary(List<StoreGame> Games, int Unresolved, int HeldBack);

    /// <summary>One account-backed game store. Sessions and their persistence belong to <see cref="StoreAccounts"/>.</summary>
    internal interface IStoreClient
    {
        string Id { get; }

        string SignInUrl { get; }

        StoreSession SignIn(string code);

        StoreSession Refresh(StoreSession session);

        StoreLibrary CachedLibrary(string accountId, string cacheDirectory);

        StoreLibrary Library(StoreSession session, string cacheDirectory, bool force);

        StoreLibrary ResolveLibrary(StoreSession session, string cacheDirectory);

        void SignOut(StoreSession session);

        PreparedInstall PrepareInstall(StoreSession session, StoreGame game, CancellationToken cancel);

        LaunchArguments LaunchArguments(StoreSession session, string app, string space, string locale);

        void Forget(string cacheDirectory);
    }
}
