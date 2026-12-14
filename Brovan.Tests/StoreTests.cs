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
        }

        [Fact]
        public void BadRequestsFailWithoutThrowing()
        {
            Assert.Contains("\"ok\":false", StoreCommands.Execute("{\"op\":\"library\",\"store\":\"none\"}"));
            Assert.Contains("\"badCode\"", StoreCommands.Execute("{\"op\":\"signIn\",\"store\":\"epic\",\"code\":\"short\"}"));
            Assert.Contains("\"signedOut\"", StoreCommands.Execute("{\"op\":\"library\",\"store\":\"epic\",\"dir\":\"x\"}"));
            Assert.Contains("\"ok\":false", StoreCommands.Execute("not json"));
        }
    }
}
