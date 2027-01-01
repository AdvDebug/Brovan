using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using Brovan.Core.Helpers;

namespace BrovanGUI.Models
{
    public enum ProfileSource { Manual, Installed }

    public sealed record InstalledCatalog(bool Complete, InstalledEntry[] Entries);
    public sealed record InstalledEntry(string Id, string View, string Key, string? DisplayName, string? IconPath,
        string? UninstallExecutable, string? UninstallArguments, bool MsiUninstall, InstalledTarget[] Targets);
    public sealed record InstalledTarget(string Name, string Executable, string Arguments, string? WorkingDirectory, string? IconPath);

    public sealed class Profile
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Name { get; set; } = string.Empty;
        public string Executable { get; set; } = string.Empty;
        public string Arguments { get; set; } = string.Empty;
        public string WorkingDirectory { get; set; } = string.Empty;
        public Dictionary<string, string> Settings { get; set; } = new();
        public DateTime? LastLaunched { get; set; }
        public string? Cover { get; set; }
        public List<RunRecord> Runs { get; set; } = new();
        public ProfileSource Source { get; set; }
        public string? InstalledBase { get; set; }
        public string? InstalledId { get; set; }
        public string? InstalledView { get; set; }
        public string? InstalledKey { get; set; }
        public string? InstalledIcon { get; set; }
        public string? UninstallExecutable { get; set; }
        public string? UninstallArguments { get; set; }
        public bool MsiUninstall { get; set; }
        public string CatalogName { get; set; } = string.Empty;
        public string CatalogArguments { get; set; } = string.Empty;
        public string CatalogWorkingDirectory { get; set; } = string.Empty;
        public StoreInstall? Store { get; set; }
    }

    public sealed class StoreInstall
    {
        public string Id { get; set; } = string.Empty;
        public string App { get; set; } = string.Empty;
        public string Namespace { get; set; } = string.Empty;
        public string Item { get; set; } = string.Empty;
        public string Root { get; set; } = string.Empty;
        public string Program { get; set; } = string.Empty;
        public string Build { get; set; } = string.Empty;
        public string Version { get; set; } = string.Empty;
        public string Latest { get; set; } = string.Empty;
        public bool MayNeedSteam { get; set; }
        public DateTime? Checked { get; set; }
        public string? Cover { get; set; }
        public string? Hero { get; set; }
    }

    public sealed class RunRecord
    {
        public DateTime Started { get; set; }
        public double Seconds { get; set; }
        public int ExitCode { get; set; }
        public bool Stopped { get; set; }
        public string? Session { get; set; }
        public string? Outcome { get; set; }
    }

    public sealed class LibraryDocument
    {
        public string BrovanPath { get; set; } = string.Empty;
        public string Theme { get; set; } = "dark";
        public string SelectedProfile { get; set; } = string.Empty;
        public string GamesFolder { get; set; } = string.Empty;
        public bool OutputOpen { get; set; }
        public double OutputHeight { get; set; } = 260;
        public bool LicenseAccepted { get; set; }
        public bool WelcomeDone { get; set; }
        public bool SortByRecent { get; set; }
        public bool Companion { get; set; } = true;
        public bool StarGiven { get; set; }
        public int StarRefusals { get; set; }
        public DateTime? StarAsked { get; set; }
        public int GreetedYear { get; set; }
        public Dictionary<string, string> Defaults { get; set; } = new();
        public List<Profile> Profiles { get; set; } = new();
        public List<Profile> RemovedInstalled { get; set; } = new();

        // Set when the file could not be read and could not be copied aside. Overwriting it loses the only copy.
        [JsonIgnore]
        public bool SavingDisabled { get; set; }
    }

    public sealed class RunListing
    {
        public string? Session { get; set; }
        public string? Direct3D12 { get; set; }
        public string? RenderScale { get; set; }
        public RunListingOutcome? Outcome { get; set; }

        [JsonIgnore]
        public bool LackedDirect3D12 => Outcome?.Clean != true && Direct3D12 is "needed" or "missing";
    }

    public sealed class RunListingOutcome
    {
        public string? Kind { get; set; }
        public string? Status { get; set; }
        public string? Name { get; set; }
        public string? Summary { get; set; }
        public string? Message { get; set; }
        public bool Clean { get; set; }

        // A program chooses its own exit code. An NTSTATUS error, an exception code such as 0xE0434352 or a signal is not its choice.
        [JsonIgnore]
        public bool Crashed => !Clean && Name != "STATUS_CONTROL_C_EXIT" && (Kind != "guest-exit" || Name?.StartsWith("signal ", StringComparison.Ordinal) == true
            || Status?.StartsWith("0xC", StringComparison.OrdinalIgnoreCase) == true || Status?.StartsWith("0xE", StringComparison.OrdinalIgnoreCase) == true
            || Name == "STATUS_BREAKPOINT");
    }

    [JsonSourceGenerationOptions(WriteIndented = true, PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase, DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
    [JsonSerializable(typeof(LibraryDocument))]
    [JsonSerializable(typeof(InstalledCatalog))]
    [JsonSerializable(typeof(List<RunListing>))]
    [JsonSerializable(typeof(Direct3DState))]
    internal sealed partial class LibraryJsonContext : JsonSerializerContext
    {
    }

    public static class LibraryStore
    {
        public static string Directory { get; } = Path.Combine(
            // The default option returns an empty path while ~/.config does not exist.
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData, Environment.SpecialFolderOption.DoNotVerify), "Brovan", "GUI");

        public const int MaxRemovedInstalled = 128;

        public static string FilePath { get; } = Path.Combine(Directory, "library.json");

        public static LibraryDocument Load(out string? Problem)
        {
            Problem = null;
            if (!File.Exists(FilePath))
                return new LibraryDocument();

            try
            {
                ReadOnlySpan<byte> Text = File.ReadAllBytes(FilePath);
                if (Text.StartsWith(Encoding.UTF8.Preamble))
                    Text = Text.Slice(Encoding.UTF8.Preamble.Length);

                LibraryDocument? Document = JsonSerializer.Deserialize(Text, LibraryJsonContext.Default.LibraryDocument);
                if (Document != null)
                    return Normalize(Document);

                Problem = "The library file is empty.";
            }
            catch (Exception Error)
            {
                Problem = "The library file could not be read: " + Error.Message;
            }

            string Backup = FilePath + ".broken";
            try
            {
                File.Copy(FilePath, Backup, true);
                Problem += " A copy was kept as " + Backup + ".";
                return new LibraryDocument();
            }
            catch (Exception Error)
            {
                Problem += " A copy could not be kept either: " + Error.Message
                    + " Saving stays off until the launcher restarts, so the file is left as it is.";
            }

            return new LibraryDocument { SavingDisabled = true };
        }

        // A JSON null replaces the initialiser, and the file can be edited by hand.
        private static LibraryDocument Normalize(LibraryDocument Document)
        {
            Document.BrovanPath ??= string.Empty;
            Document.Theme ??= "dark";
            Document.SelectedProfile ??= string.Empty;
            Document.GamesFolder ??= string.Empty;
            Document.Defaults = WithoutNulls(Document.Defaults);
            Document.Profiles ??= new();
            Document.Profiles.RemoveAll(Profile => Profile == null);

            Document.RemovedInstalled ??= new();
            Document.RemovedInstalled.RemoveAll(Profile => Profile == null || Profile.Source != ProfileSource.Installed);
            if (Document.RemovedInstalled.Count > MaxRemovedInstalled)
                Document.RemovedInstalled.RemoveRange(0, Document.RemovedInstalled.Count - MaxRemovedInstalled);

            foreach (Profile Profile in Document.Profiles.Concat(Document.RemovedInstalled))
            {
                if (string.IsNullOrEmpty(Profile.Id))
                    Profile.Id = Guid.NewGuid().ToString("N");

                Profile.Name ??= string.Empty;
                Profile.Executable ??= string.Empty;
                Profile.Arguments ??= string.Empty;
                Profile.WorkingDirectory ??= string.Empty;
                Profile.Settings = WithoutNulls(Profile.Settings);
                Profile.Runs ??= new();
                Profile.Runs.RemoveAll(Run => Run == null);
                Profile.Store = WithoutGaps(Profile.Store);
            }

            return Document;
        }

        private static StoreInstall? WithoutGaps(StoreInstall? Store)
        {
            if (Store == null || string.IsNullOrEmpty(Store.Id) || string.IsNullOrEmpty(Store.App) || !Path.IsPathFullyQualified(Store.Root ?? string.Empty))
                return null;

            Store.Namespace ??= string.Empty;
            Store.Item ??= string.Empty;
            Store.Program ??= string.Empty;
            Store.Build ??= string.Empty;
            Store.Version ??= string.Empty;
            Store.Latest ??= string.Empty;
            return Store;
        }

        private static Dictionary<string, string> WithoutNulls(Dictionary<string, string>? Settings)
        {
            if (Settings == null)
                return new Dictionary<string, string>();

            foreach (KeyValuePair<string, string> Pair in Settings)
            {
                if (Pair.Value == null)
                    Settings.Remove(Pair.Key);
            }

            return Settings;
        }

        public static string? Save(LibraryDocument Document)
        {
            if (Document.SavingDisabled)
                return null;

            string Pending = FilePath + ".new";
            try
            {
                System.IO.Directory.CreateDirectory(Directory);
                File.WriteAllBytes(Pending, JsonSerializer.SerializeToUtf8Bytes(Document, LibraryJsonContext.Default.LibraryDocument));
                File.Move(Pending, FilePath, true);
                return null;
            }
            catch (Exception Error)
            {
                try
                {
                    File.Delete(Pending);
                }
                catch (Exception)
                {
                }

                return "The library could not be saved: " + Error.Message;
            }
        }
    }
}
