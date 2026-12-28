using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using Brovan.Core.Emulation.OS.Windows;

namespace Brovan.Stores
{
    // GuestRoot is null when Steam installed the game itself.
    internal sealed record SteamHandoff(string Image, string Arguments, string GuestRoot);

    // Steam reads its app manifests at its start and writes them while it runs, so nothing here runs next to Steam.
    internal static class SteamHandover
    {
        public const string GuestDirectory = SteamAppContext.GuestDirectory;
        public const string CloseArguments = "-shutdown";
        public const string OpenArguments = "steam://open/main";
        public const string AppsFolder = "steamapps";
        public const string Program = "steam.exe";

        private const string QuietArguments = "-silent -nofriendsui -cef-disable-gpu";
        private const string HandedFile = ".brovan-handed";
        private const int FullyInstalled = 4;
        private const int MaxManifestBytes = 1 << 20;

        public static string StartArguments(uint app, string arguments, SteamPurpose purpose)
        {
            string start = purpose == SteamPurpose.Again ? "" : QuietArguments;
            if (purpose != SteamPurpose.Sync)
                start = (start + " -applaunch " + app.ToString(CultureInfo.InvariantCulture) + " " + arguments?.Trim()).Trim();
            return start;
        }

        public static bool IsSteamsOwn(string steam, uint app)
        {
            string apps = Path.Combine(steam, AppsFolder);
            return File.Exists(ManifestPath(apps, app)) && !ReadHanded(apps).Contains(app);
        }

        public static SteamHandoff Prepare(string steam, uint app, string title, ulong owner, string arguments, SteamPurpose purpose, Func<SteamContainer> list)
        {
            string image = Image(steam) ?? throw new StoreException(StoreFailure.Failed, "Steam is not installed.");
            string apps = Path.Combine(steam, AppsFolder);
            Directory.CreateDirectory(apps);
            HashSet<uint> handed = ReadHanded(apps);
            foreach (uint left in handed)
                File.Delete(ManifestPath(apps, left));
            string start = StartArguments(app, arguments, purpose);
            string manifest = ManifestPath(apps, app);
            if (File.Exists(manifest))
            {
                WriteHanded(apps, Array.Empty<uint>());
                return new SteamHandoff(image, start, null);
            }
            SteamContainer container = list();
            string folder = FolderName(container.InstallFolder) ?? FolderName(title) ?? app.ToString(CultureInfo.InvariantCulture);
            WriteHanded(apps, new[] { app });
            WriteFile(manifest, AppManifest(app, title, folder, owner, container));
            return new SteamHandoff(image, start, GuestDirectory + "\\" + AppsFolder + "\\common\\" + folder);
        }

        public static bool HoldsSteamFile(string root) => Directory.EnumerateFiles(root, "steam*", new EnumerationOptions
        {
            RecurseSubdirectories = true,
            MatchCasing = MatchCasing.CaseInsensitive,
        }).Any(file => InstallPlan.IsSteamFile(InstallPlan.NormalizePath(file)));

        // True when Steam installed another build of its own over the one it was given.
        public static bool Finish(string steam, uint app, string version)
        {
            string apps = Path.Combine(steam, AppsFolder);
            if (!ReadHanded(apps).Contains(app))
                return false;
            string manifest = ManifestPath(apps, app);
            bool changed = false;
            if (File.Exists(manifest) && new FileInfo(manifest).Length <= MaxManifestBytes)
            {
                KeyValues state = KeyValues.ParseText(File.ReadAllBytes(manifest)).Node("AppState");
                changed = state?.Text("buildid") is { Length: > 0 } build && build != version;
            }
            File.Delete(manifest);
            WriteHanded(apps, Array.Empty<uint>());
            return changed;
        }

        // The host can tell names apart by case and Steam's own updater spells this one both ways.
        internal static string Image(string steam) => Directory.Exists(steam)
            ? Directory.EnumerateFiles(steam).FirstOrDefault(file => Path.GetFileName(file).Equals(Program, StringComparison.OrdinalIgnoreCase))
            : null;

        private static string ManifestPath(string apps, uint app) =>
            Path.Combine(apps, "appmanifest_" + app.ToString(CultureInfo.InvariantCulture) + ".acf");

        private static HashSet<uint> ReadHanded(string apps)
        {
            HashSet<uint> handed = new();
            string list = Path.Combine(apps, HandedFile);
            if (!File.Exists(list))
                return handed;
            foreach (string line in File.ReadLines(list))
            {
                if (uint.TryParse(line, NumberStyles.None, CultureInfo.InvariantCulture, out uint app))
                    handed.Add(app);
            }
            return handed;
        }

        private static void WriteHanded(string apps, IEnumerable<uint> handed) =>
            WriteFile(Path.Combine(apps, HandedFile), string.Join('\n', handed.Select(app => app.ToString(CultureInfo.InvariantCulture))));

        private static void WriteFile(string path, string text)
        {
            string temporary = path + ".tmp";
            using (FileStream file = new(temporary, FileMode.Create, FileAccess.Write))
            {
                file.Write(Encoding.UTF8.GetBytes(text));
                file.Flush(true);
            }
            File.Move(temporary, path, true);
        }

        internal static string FolderName(string name)
        {
            StringBuilder clean = new();
            foreach (char character in name ?? "")
            {
                if (character >= ' ' && !"<>:\"/\\|?*".Contains(character))
                    clean.Append(character);
            }
            string folder = clean.ToString().Trim().TrimEnd('.', ' ');
            return folder.Length is > 0 and <= 128 && InstallPlan.IsSafeRelativePath(folder) ? folder : null;
        }

        private static string AppManifest(uint app, string title, string folder, ulong owner, SteamContainer container)
        {
            StringBuilder text = new();
            void Value(int depth, string key, string value) =>
                text.Append('\t', depth).Append('"').Append(key).Append("\"\t\t\"").Append(value.Replace("\\", "\\\\").Replace("\"", "\\\"")).Append("\"\n");
            void Open(int depth, string key) => text.Append('\t', depth).Append('"').Append(key).Append("\"\n").Append('\t', depth).Append("{\n");
            void Close(int depth) => text.Append('\t', depth).Append("}\n");
            void Language(string key)
            {
                Open(1, key);
                Value(2, "language", "english");
                Close(1);
            }

            List<(SteamDepot Depot, ulong Bytes)> depots = container.Depots.ConvertAll(depot => (depot, SteamManifests.Bytes(depot)));
            Open(0, "AppState");
            Value(1, "appid", app.ToString(CultureInfo.InvariantCulture));
            Value(1, "Universe", "1");
            Value(1, "name", title);
            Value(1, "StateFlags", FullyInstalled.ToString(CultureInfo.InvariantCulture));
            Value(1, "installdir", folder);
            Value(1, "SizeOnDisk", depots.Aggregate(0ul, (sum, depot) => sum + depot.Bytes).ToString(CultureInfo.InvariantCulture));
            Value(1, "buildid", container.Version);
            Value(1, "LastOwner", owner.ToString(CultureInfo.InvariantCulture));
            Open(1, "InstalledDepots");
            foreach ((SteamDepot depot, ulong bytes) in depots)
            {
                Open(2, depot.Depot.ToString(CultureInfo.InvariantCulture));
                Value(3, "manifest", depot.Manifest.ToString(CultureInfo.InvariantCulture));
                Value(3, "size", bytes.ToString(CultureInfo.InvariantCulture));
                if (depot.Dlc != 0)
                    Value(3, "dlcappid", depot.Dlc.ToString(CultureInfo.InvariantCulture));
                Close(2);
            }
            Close(1);
            Language("UserConfig");
            Language("MountedConfig");
            Close(0);
            return text.ToString();
        }
    }
}
