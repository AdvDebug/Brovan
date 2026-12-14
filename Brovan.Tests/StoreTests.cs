using System;
using System.Collections.Generic;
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
            Assert.Contains("\"ok\":false", StoreCommands.Execute("not json"));
        }

        [Fact]
        public void LaunchArgumentsCarryTheExchangeCodeAndQuoteTheName()
        {
            StoreSession session = new() { AccountId = "acc", DisplayName = "Two Words" };
            LaunchArguments arguments = EpicClient.BuildLaunchArguments("{\"code\":\"0123abcd\",\"expiresInSeconds\":300}",
                session, "Boopoly", "ac4b7020", "en-US");

            Assert.Equal(300, arguments.ExpiresInSeconds);
            Assert.Equal("-AUTH_LOGIN=unused -AUTH_PASSWORD=0123abcd -AUTH_TYPE=exchangecode -epicapp=Boopoly -epicenv=Prod " +
                "-EpicPortal -epicusername=\"Two Words\" -epicuserid=acc -epiclocale=en-US -epicsandboxid=ac4b7020", arguments.Arguments);
            Assert.DoesNotContain("epicsandboxid",
                EpicClient.BuildLaunchArguments("{\"code\":\"ab\",\"expiresInSeconds\":9}", session, "x", "a b", "en").Arguments);
            Assert.Throws<StoreException>(() => EpicClient.BuildLaunchArguments("{\"code\":\"a b\"}", session, "x", "", "en"));
            Assert.Throws<StoreException>(() => EpicClient.BuildLaunchArguments("{}", session, "x", "", "en"));
            Assert.Throws<StoreException>(() => EpicClient.BuildLaunchArguments("[]", session, "x", "", "en"));
            Assert.Throws<StoreException>(() => EpicClient.BuildLaunchArguments("{\"code\":\"ab\"}", session, "x", "", "en"));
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
