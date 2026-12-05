using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace BrovanGUI.Models
{
    public sealed class SettingEntry
    {
        public string Key { get; set; } = string.Empty;
        public string Type { get; set; } = "string";
        public string Category { get; set; } = string.Empty;
        public string Scope { get; set; } = "program";
        public string Applies { get; set; } = "boot";
        public string Help { get; set; } = string.Empty;
        public string Cli { get; set; } = string.Empty;
        public bool Repeatable { get; set; }
        public string[] Platforms { get; set; } = Array.Empty<string>();
        public string[] Values { get; set; } = Array.Empty<string>();
        public double? Min { get; set; }
        public double? Max { get; set; }
        public JsonElement Default { get; set; }

        public bool IsGlobal => string.Equals(Scope, "global", StringComparison.OrdinalIgnoreCase);

        public bool AppliesToHost
        {
            get
            {
                if (Platforms == null || Platforms.Length == 0)
                    return true;

                string Host = OperatingSystem.IsWindows() ? "windows" : "linux";
                foreach (string Platform in Platforms)
                {
                    if (string.Equals(Platform, Host, StringComparison.OrdinalIgnoreCase))
                        return true;
                }

                return false;
            }
        }

        // Text in the shape --set takes. A list keeps one item per line.
        public string DefaultText
        {
            get
            {
                switch (Default.ValueKind)
                {
                    case JsonValueKind.String:
                        return Default.GetString() ?? string.Empty;
                    case JsonValueKind.True:
                        return "true";
                    case JsonValueKind.False:
                        return "false";
                    case JsonValueKind.Number:
                        return Default.GetRawText();
                    case JsonValueKind.Array:
                        StringBuilder Builder = new StringBuilder();
                        foreach (JsonElement Item in Default.EnumerateArray())
                        {
                            if (Builder.Length != 0)
                                Builder.Append('\n');
                            Builder.Append(Item.ToString());
                        }
                        return Builder.ToString();
                    default:
                        return string.Empty;
                }
            }
        }
    }

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, PropertyNameCaseInsensitive = true)]
    [JsonSerializable(typeof(SettingEntry[]))]
    internal sealed partial class SchemaJsonContext : JsonSerializerContext
    {
    }

    public static class SettingSchema
    {
        public static async Task<SettingEntry[]> LoadAsync(string BrovanExecutable)
        {
            string Text = await BrovanHost.QueryAsync(BrovanExecutable, "--settings-schema");
            if (!Text.StartsWith('['))
                throw new InvalidOperationException("This Brovan build does not answer --settings-schema. Update Brovan.");

            return JsonSerializer.Deserialize(Text, SchemaJsonContext.Default.SettingEntryArray) ?? Array.Empty<SettingEntry>();
        }
    }
}
