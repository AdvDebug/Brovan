using System.IO;
using System.Linq;
using System.Text.Json;
using Brovan.Stores;
using Xunit;

namespace Brovan.Tests
{
    public class StoreServerTests
    {
        [Fact]
        public void EveryLineIsAnsweredBeforeTheServerEnds()
        {
            string output = Ask(string.Join('\n',
                "{\"call\":1,\"request\":{\"store\":\"epic\",\"op\":\"signInUrl\"}}",
                "not json",
                "",
                "{\"call\":3,\"request\":{\"store\":\"none\",\"op\":\"library\"}}",
                "{\"call\":4,\"request\":\"text\"}"));
            JsonElement[] answers = output.Split('\n', System.StringSplitOptions.RemoveEmptyEntries)
                .Select(line => JsonDocument.Parse(line).RootElement).ToArray();
            JsonElement Reply(int call) => answers.Single(answer => answer.GetProperty("call").GetInt32() == call).GetProperty("reply");
            Assert.StartsWith("https://www.epicgames.com/", Reply(1).GetProperty("url").GetString());
            Assert.False(Reply(-1).GetProperty("ok").GetBoolean());
            Assert.Equal("Unknown store.", Reply(3).GetProperty("message").GetString());
            Assert.False(Reply(4).GetProperty("ok").GetBoolean());
        }

        [Fact]
        public void ARenewedSignInGoesOutOnceAndOnlyTheNewest()
        {
            EpicClient client = new();
            foreach (string token in new[] { "older", "newer" })
            {
                StoreAccounts.Adopt(client, new StoreSession { AccountId = "queue-test", RefreshToken = token,
                    AccessExpires = System.DateTimeOffset.MaxValue, RefreshExpires = System.DateTimeOffset.UnixEpoch.AddYears(100) });
            }
            StoreAccounts.Learn("epic", "what the launcher still held");

            string[] lines = Ask("{\"call\":1,\"request\":{\"op\":\"installStatus\"}}\n{\"call\":2,\"request\":{\"op\":\"installStatus\"}}")
                .Split('\n', System.StringSplitOptions.RemoveEmptyEntries);
            StoreAccounts.Drop(client, "queue-test");

            JsonElement records = JsonDocument.Parse(Assert.Single(lines, line => line.Contains("\"records\""))).RootElement.GetProperty("records");
            Assert.Equal("newer", StoreAccounts.ReadRecord(records.GetProperty("epic").GetString()).RefreshToken);
            Assert.Equal(records.GetProperty("epic").GetString(), StoreAccounts.NewestRecord("epic"));
        }

        private static string Ask(string lines)
        {
            using StringWriter output = new();
            using StringReader input = new(lines);
            StoreServer.Run(input, output);
            return output.ToString();
        }
    }
}
