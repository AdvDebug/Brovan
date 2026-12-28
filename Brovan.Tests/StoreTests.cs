using System;
using System.Collections.Generic;
using System.IO;
using Brovan.Stores;
using Xunit;

namespace Brovan.Tests
{
    public sealed class StoreTests
    {
        [Fact]
        public void TokenReplyBecomesSessionWithExpiries()
        {
            DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1_000_000);
            StoreSession session = EpicClient.ParseToken(
                "{\"access_token\":\"a\",\"expires_in\":129600,\"refresh_token\":\"r\",\"refresh_expires\":31540000," +
                "\"account_id\":\"acc\",\"displayName\":\"Player\"}", now);

            Assert.Equal("acc", session.AccountId);
            Assert.Equal("Player", session.DisplayName);
            Assert.Equal(now.AddSeconds(129600), session.AccessExpires);
            Assert.Equal(now.AddSeconds(31540000), session.RefreshExpires);
            Assert.Throws<StoreException>(() => EpicClient.ParseToken(
                "{\"access_token\":\"a\",\"expires_in\":1,\"refresh_token\":\"\",\"refresh_expires\":1,\"account_id\":\"acc\"}", now));
        }

        [Fact]
        public void RecordRoundTripsWithoutTheAccessToken()
        {
            StoreSession session = new()
            {
                AccountId = "acc",
                DisplayName = "Player",
                AccessToken = "secret-access",
                RefreshToken = "r",
                RefreshExpires = DateTimeOffset.FromUnixTimeSeconds(2_000_000),
            };

            string record = StoreAccounts.WriteRecord(session);
            StoreSession read = StoreAccounts.ReadRecord(record);

            Assert.DoesNotContain("secret-access", record);
            Assert.Equal("acc", read.AccountId);
            Assert.Equal("r", read.RefreshToken);
            Assert.Equal(session.RefreshExpires, read.RefreshExpires);
            Assert.Null(StoreAccounts.ReadRecord("{\"account\":\"acc\"}"));
            Assert.Null(StoreAccounts.ReadRecord("not json"));
        }

        [Fact]
        public void LibraryPageSkipsEngineItemsAndReturnsCursor()
        {
            List<EpicClient.OwnedItem> owned = new();
            string next = EpicClient.ParseLibraryPage(
                "{\"records\":[{\"namespace\":\"ns1\",\"catalogItemId\":\"i1\",\"appName\":\"App1\"}," +
                "{\"namespace\":\"ue\",\"catalogItemId\":\"i2\",\"appName\":\"Asset\"}," +
                "{\"namespace\":\"ns3\",\"catalogItemId\":\"i3\"}]," +
                "\"responseMetadata\":{\"nextCursor\":\"c2\"}}", owned);

            Assert.Equal("c2", next);
            EpicClient.OwnedItem only = Assert.Single(owned);
            Assert.Equal("App1", only.AppName);
            Assert.Null(EpicClient.ParseLibraryPage("{\"records\":[],\"responseMetadata\":{}}", owned));
        }

        [Fact]
        public void CatalogMarksAddOnsAndPicksTheWideCover()
        {
            EpicClient.CatalogEntry game = EpicClient.ParseCatalog(
                "{\"i1\":{\"title\":\"Road\",\"releaseInfo\":[{\"platform\":[\"Windows\"]}],\"keyImages\":[" +
                "{\"type\":\"DieselGameBoxTall\",\"url\":\"https://cdn/tall.jpg\"}," +
                "{\"type\":\"DieselGameBox\",\"url\":\"https://cdn/wide.jpg\"}]}}", "i1");
            EpicClient.CatalogEntry addOn = EpicClient.ParseCatalog(
                "{\"i2\":{\"title\":\"Pack\",\"mainGameItem\":{\"id\":\"i1\"}}}", "i2");
            EpicClient.CatalogEntry macOnly = EpicClient.ParseCatalog(
                "{\"i3\":{\"title\":\"Mac\",\"releaseInfo\":[{\"platform\":[\"Mac\"]}]}}", "i3");

            Assert.True(game.Game);
            Assert.Equal("https://cdn/wide.jpg", game.Cover);
            Assert.False(addOn.Game);
            Assert.False(macOnly.Game);
            Assert.Null(EpicClient.ParseCatalog("{}", "missing"));
            Assert.Throws<StoreException>(() => EpicClient.ParseCatalog("{\"missing\":", "missing"));
            Assert.Throws<StoreException>(() => EpicClient.ParseCatalog(
                "{\"g\":{\"title\":\"G\",\"releaseInfo\":[{\"platform\":\"Windows\"}]}}", "g"));
            Assert.True(EpicClient.ParseCatalog("{\"g\":{\"title\":\"G\",\"releaseInfo\":[{},{\"platform\":[null]}]}}", "g").Game);
        }

        [Fact]
        public void BadRequestsFailWithoutThrowing()
        {
            Assert.Contains("\"ok\":false", StoreCommands.Execute("{\"op\":\"library\",\"store\":\"none\"}"));
            Assert.Contains("\"badCode\"", StoreCommands.Execute("{\"op\":\"signIn\",\"store\":\"epic\",\"code\":\"short\"}"));
            Assert.Contains("\"signedOut\"", StoreCommands.Execute("{\"op\":\"library\",\"store\":\"epic\",\"dir\":\"x\"}"));
            foreach (string invalid in new[] { "not json", "[]", "null", "42", "true", "\"text\"" })
                Assert.Contains("\"ok\":false", StoreCommands.Execute(invalid));
        }

        [Fact]
        public void LaunchArgumentsCarryTheExchangeCodeAndQuoteTheName()
        {
            StoreSession session = new() { AccountId = "acc", DisplayName = "Two Words" };
            LaunchArguments arguments = EpicClient.BuildLaunchArguments("{\"code\":\"0123abcd\",\"expiresInSeconds\":300}",
                session, "ExampleGame", "ExampleNamespace", "en-US");

            Assert.Equal(300, arguments.ExpiresInSeconds);
            Assert.Equal("-AUTH_LOGIN=unused -AUTH_PASSWORD=0123abcd -AUTH_TYPE=exchangecode -epicapp=ExampleGame -epicenv=Prod " +
                "-EpicPortal -epicusername=\"Two Words\" -epicuserid=acc -epiclocale=en-US -epicsandboxid=ExampleNamespace", arguments.Arguments);
            Assert.DoesNotContain("epicsandboxid",
                EpicClient.BuildLaunchArguments("{\"code\":\"ab\",\"expiresInSeconds\":9}", session, "x", "a b", "en").Arguments);
            Assert.Throws<StoreException>(() => EpicClient.BuildLaunchArguments("{\"code\":\"a b\"}", session, "x", "", "en"));
            Assert.Throws<StoreException>(() => EpicClient.BuildLaunchArguments("{}", session, "x", "", "en"));
            Assert.Throws<StoreException>(() => EpicClient.BuildLaunchArguments("[]", session, "x", "", "en"));
            Assert.Throws<StoreException>(() => EpicClient.BuildLaunchArguments("{\"code\":\"ab\"}", session, "x", "", "en"));
        }

        [Fact]
        public void SavedManifestsAreCheckedAgainstTheirHashAndTrimmedToTheBudget()
        {
            string directory = Path.Combine(Path.GetTempPath(), "brovan-manifests-" + Guid.NewGuid().ToString("N"));
            try
            {
                string manifests = Path.Combine(directory, "manifests", "epic");
                string loose = Path.Combine(directory, "manifests", "0123.manifest");
                Directory.CreateDirectory(Path.GetDirectoryName(loose));
                File.WriteAllBytes(loose, new byte[4]);
                ManifestCache cache = new(directory, "epic", 100);
                ManifestCache other = new(directory, "steam", 100);
                byte[] first = new byte[40];
                byte[] second = new byte[40];
                second[0] = 1;
                string firstKey = Hash(first);
                string secondKey = Hash(second);

                Assert.False(ManifestCache.IsKey(null));
                Assert.False(ManifestCache.IsKey("xyz"));
                Assert.False(ManifestCache.IsKey(new string('g', 40)));
                cache.Write("not-a-hash", first);
                cache.Write(secondKey, first);
                Assert.Null(cache.Read(secondKey));
                Assert.Null(cache.Read(firstKey));

                cache.Write(firstKey, first);
                Assert.Equal(first, cache.Read(firstKey.ToLowerInvariant()));
                Assert.False(File.Exists(loose));
                other.Write(firstKey, first);
                cache.Write(Hash(new byte[60]), new byte[60]);
                Assert.Null(cache.Read(Hash(new byte[60])));

                File.SetLastWriteTimeUtc(Path.Combine(manifests, firstKey + ".manifest"), DateTime.UtcNow.AddMinutes(-5));
                string abandoned = Path.Combine(manifests, firstKey + ".abandoned.tmp");
                File.WriteAllBytes(abandoned, new byte[10]);
                File.SetLastWriteTimeUtc(abandoned, DateTime.UtcNow.AddHours(-2));
                byte[] third = new byte[40];
                third[0] = 2;
                cache.Write(secondKey, second);
                cache.Write(Hash(third), third);
                Assert.Null(cache.Read(firstKey));
                Assert.Equal(second, cache.Read(secondKey));
                Assert.Equal(third, cache.Read(Hash(third)));
                Assert.False(File.Exists(abandoned));

                ManifestCache.Forget(directory, "epic");
                Assert.False(Directory.Exists(manifests));
                Assert.Equal(first, other.Read(firstKey));
                Assert.Null(new ManifestCache(null, "epic", 100).Read(secondKey));
            }
            finally
            {
                if (Directory.Exists(directory))
                    Directory.Delete(directory, true);
            }

            static string Hash(byte[] data) => Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(data));
        }

        [Fact]
        public void CardCoversAskEpicForASmallImage()
        {
            Assert.Equal("https://cdn1.epicgames.com/a/b.png?w=640&resize=1&quality=medium",
                EpicClient.CardCover("https://cdn1.epicgames.com/a/b.png"));
            Assert.Equal("https://cdn1.epicgames.com/a/b.png?x=1", EpicClient.CardCover("https://cdn1.epicgames.com/a/b.png?x=1"));
            Assert.Equal("https://other.example/b.png", EpicClient.CardCover("https://other.example/b.png"));
        }

        [Fact]
        public void LookupsTakeTheNewestUnknownItemsOnce()
        {
            List<EpicClient.OwnedItem> owned = new()
            {
                new("n", "old", "A", 100),
                new("n", "known", "B", 900),
                new("n", "new", "C", 500),
                new("n", "new", "C", 500),
                new("n", "mid", "D", 300),
            };
            Dictionary<string, EpicClient.CatalogEntry> catalog = new() { ["known"] = new("B", "", true) };

            List<EpicClient.OwnedItem> picked = EpicClient.PickLookups(owned, catalog, new HashSet<string>(), 2);

            Assert.Equal(new[] { "new", "mid" }, picked.ConvertAll(item => item.CatalogItemId));
            Assert.Equal(new[] { "mid", "old" },
                EpicClient.PickLookups(owned, catalog, new HashSet<string> { "new" }, 2).ConvertAll(item => item.CatalogItemId));
        }

        [Fact]
        public void LibraryPageReadsTheAcquisitionTime()
        {
            List<EpicClient.OwnedItem> owned = new();
            EpicClient.ParseLibraryPage("{\"records\":[{\"namespace\":\"n\",\"catalogItemId\":\"i\",\"appName\":\"A\"," +
                "\"acquisitionDate\":\"2026-12-01T10:00:00.000Z\"}],\"responseMetadata\":{}}", owned);

            Assert.Equal(DateTimeOffset.Parse("2026-12-01T10:00:00Z").ToUnixTimeMilliseconds(), Assert.Single(owned).Acquired);
        }

        [Fact]
        public void LaunchWithoutAccountIsSignedOut()
        {
            Assert.Contains("\"signedOut\"", StoreCommands.Execute("{\"op\":\"launch\",\"store\":\"epic\",\"app\":\"x\"}"));
        }

        [Fact]
        public void CachedLaunchWithoutLiveSessionAsksForRefresh()
        {
            string record = StoreAccounts.WriteRecord(new StoreSession
            {
                AccountId = "nobody-live",
                DisplayName = "Player",
                RefreshToken = "r",
                RefreshExpires = DateTimeOffset.UtcNow.AddDays(1),
            });
            string request = "{\"op\":\"launchCached\",\"store\":\"epic\",\"app\":\"x\",\"record\":" +
                System.Text.Json.JsonSerializer.Serialize(record) + "}";

            Assert.Contains("\"error\":\"refresh\"", StoreCommands.Execute(request));
        }
    }
}
