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
            using StringWriter output = new();
            using StringReader input = new(string.Join('\n',
                "{\"call\":1,\"request\":{\"store\":\"epic\",\"op\":\"signInUrl\"}}",
                "not json",
                "",
                "{\"call\":3,\"request\":{\"store\":\"none\",\"op\":\"library\"}}",
                "{\"call\":4,\"request\":\"text\"}"));
            StoreServer.Run(input, output);

            JsonElement[] answers = output.ToString().Split('\n', System.StringSplitOptions.RemoveEmptyEntries)
                .Select(line => JsonDocument.Parse(line).RootElement).ToArray();
            JsonElement Reply(int call) => answers.Single(answer => answer.GetProperty("call").GetInt32() == call).GetProperty("reply");
            Assert.StartsWith("https://www.epicgames.com/", Reply(1).GetProperty("url").GetString());
            Assert.False(Reply(-1).GetProperty("ok").GetBoolean());
            Assert.Equal("Unknown store.", Reply(3).GetProperty("message").GetString());
            Assert.False(Reply(4).GetProperty("ok").GetBoolean());
        }
    }
}
