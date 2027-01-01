using System.Runtime.Versioning;
using Avalonia.Media.Imaging;
using Avalonia.Threading;
using Microsoft.Win32;
using SkiaSharp;

namespace BrovanGUI.Models
{
    public readonly record struct GameArt(string? Cover, string? Hero);

    // Pictures come from the cache that a Steam client keeps on this computer. Nothing is downloaded.
    public static class CoverArt
    {
        private const long MaxManifestBytes = 1024 * 1024;
        private const string InstalledPrefix = "Steam App ";

        private static readonly StringComparer FolderNames = OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal;
        private static readonly EnumerationOptions CacheDepth = new EnumerationOptions { RecurseSubdirectories = true, MaxRecursionDepth = 2 };

        // A library folder changes its own time when a manifest comes or goes.
        private static readonly Dictionary<string, (DateTime Written, Dictionary<string, string?> Games)> Libraries = new(FolderNames);

        private static readonly string[] CoverNames = { "library_600x900.jpg", "library_capsule.jpg" };
        private static readonly string[] HeroNames = { "library_hero.jpg" };

        public static GameArt Find(string Executable, string? InstalledBase, string? InstalledKey, string? OwnCover)
        {
            string? Cover = File.Exists(OwnCover) ? OwnCover : null;
            List<string> Clients = new List<string>();
            string? Game = null;
            try
            {
                Game = SteamGame(Executable, InstalledBase, InstalledKey, Clients);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
            }

            if (Game == null)
                return new GameArt(Cover, null);

            return new GameArt(Cover ?? Picture(Clients, Game, CoverNames), Picture(Clients, Game, HeroNames));
        }

        private static string? SteamGame(string Executable, string? InstalledBase, string? InstalledKey, List<string> Clients)
        {
            string? Library = SteamLibrary(Executable, out string Folder);
            bool FromInstaller = InstalledKey != null && InstalledKey.StartsWith(InstalledPrefix, StringComparison.Ordinal);
            if (Library == null && !FromInstaller)
                return null;

            if (Library != null)
                Clients.Add(Path.GetDirectoryName(Library)!);

            if (InstalledBase != null)
                Clients.Add(Path.Combine(InstalledBase, "VirtualFS", "C", "Program Files (x86)", "Steam"));
            else if (HostClient() is string Host)
                Clients.Add(Host);

            if (!FromInstaller)
                return GameOf(Library!, Folder);

            string Number = InstalledKey!.Substring(InstalledPrefix.Length);
            return IsNumber(Number) ? Number : null;
        }

        // <library>\steamapps\common\<folder>\...
        private static string? SteamLibrary(string Executable, out string Folder)
        {
            Folder = string.Empty;
            for (string? At = Path.GetDirectoryName(Executable); At != null; At = Path.GetDirectoryName(At))
            {
                string? Common = Path.GetDirectoryName(At);
                string? Library = Path.GetDirectoryName(Common);
                if (Library != null && Named(Common!, "common") && Named(Library, "steamapps"))
                {
                    Folder = Path.GetFileName(At);
                    return Library;
                }
            }

            return null;
        }

        private static bool Named(string Directory, string Name) =>
            string.Equals(Path.GetFileName(Directory), Name, StringComparison.OrdinalIgnoreCase);

        private static string? GameOf(string Library, string Folder)
        {
            lock (Libraries)
            {
                DateTime Written = Directory.GetLastWriteTimeUtc(Library);
                if (!Libraries.TryGetValue(Library, out (DateTime Written, Dictionary<string, string?> Games) Known) || Known.Written != Written)
                    Libraries[Library] = Known = (Written, GamesByFolder(Library));

                return Known.Games.GetValueOrDefault(Folder);
            }
        }

        private static Dictionary<string, string?> GamesByFolder(string Library)
        {
            Dictionary<string, string?> Games = new(FolderNames);
            foreach (string Manifest in Directory.EnumerateFiles(Library, "appmanifest_*.acf"))
            {
                string Number = Path.GetFileNameWithoutExtension(Manifest).Substring("appmanifest_".Length);
                // Some games share one folder. Then nothing says which one a program in it is.
                if (IsNumber(Number) && InstallFolder(Manifest) is string Folder && !Games.TryAdd(Folder, Number))
                    Games[Folder] = null;
            }

            return Games;
        }

        private static string? InstallFolder(string Manifest)
        {
            try
            {
                if (new FileInfo(Manifest).Length > MaxManifestBytes)
                    return null;

                foreach (string Line in File.ReadLines(Manifest))
                {
                    string[] Parts = Line.Split('"');
                    if (Parts.Length > 3 && Parts[1] == "installdir")
                        return Parts[3];
                }
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
            }

            return null;
        }

        private static bool IsNumber(string Text) => uint.TryParse(Text, out _);

        private static string? HostClient()
        {
            if (OperatingSystem.IsWindows())
                return WindowsClient();

            string Home = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string Client = Path.Combine(Home, ".steam", "steam");
            return Directory.Exists(Client) ? Client : Path.Combine(Home, ".local", "share", "Steam");
        }

        [SupportedOSPlatform("windows")]
        private static string? WindowsClient()
        {
            try
            {
                using RegistryKey? Key = Registry.CurrentUser.OpenSubKey(@"Software\Valve\Steam");
                return Key?.GetValue("SteamPath") is string Client && Path.IsPathFullyQualified(Client) ? Path.GetFullPath(Client) : null;
            }
            catch (Exception Error) when (Error is System.Security.SecurityException or IOException or UnauthorizedAccessException)
            {
                return null;
            }
        }

        // Newer clients put each picture into a folder of its own below the number of the game.
        private static string? Picture(List<string> Clients, string Game, string[] Names)
        {
            foreach (string Client in Clients)
            {
                string Cache = Path.Combine(Client, "appcache", "librarycache");
                string Folder = Path.Combine(Cache, Game);
                foreach (string Name in Names)
                {
                    try
                    {
                        string Flat = Path.Combine(Cache, Game + "_" + Name);
                        if (File.Exists(Flat))
                            return Flat;

                        if (Directory.Exists(Folder) && Directory.EnumerateFiles(Folder, Name, CacheDepth).FirstOrDefault() is string Found)
                            return Found;
                    }
                    catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
                    {
                    }
                }
            }

            return null;
        }
    }

    public sealed class ArtShelf
    {
        private readonly Queue<(LazyArt Art, int Generation)> Held = new Queue<(LazyArt, int)>();
        private readonly int Capacity;

        public ArtShelf(int Capacity, int Pixels, bool ByHeight)
        {
            this.Capacity = Capacity;
            this.Pixels = Pixels;
            this.ByHeight = ByHeight;
        }

        public int Pixels { get; }
        public bool ByHeight { get; }

        internal void Hold(LazyArt Art, int Generation)
        {
            Held.Enqueue((Art, Generation));
            for (int i = Held.Count; i > 0 && Held.Count > Capacity; i--)
            {
                (LazyArt Oldest, int Loaded) = Held.Dequeue();
                if (Oldest.InView && Oldest.IsLoad(Loaded))
                    Held.Enqueue((Oldest, Loaded));
                else
                    Oldest.DropIf(Loaded);
            }
        }
    }

    // For the UI thread only.
    public sealed class LazyArt
    {
        private const long MaxFileBytes = 32 * 1024 * 1024;
        private const long MaxPixels = 64 * 1024 * 1024;
        private const int MaxRatio = 6;

        private readonly ArtShelf Shelf;
        private string? Source;
        private Bitmap? Image;
        private bool Asked;
        private int Generation;
        private int Views;

        public LazyArt(ArtShelf Shelf)
        {
            this.Shelf = Shelf;
        }

        public event Action? Changed;

        public bool InView => Views > 0;

        public bool Exists => Source != null;

        public Bitmap? Value
        {
            get
            {
                if (!Asked && Source != null)
                    Load(Source);

                return Image;
            }
        }

        public void Point(string? Path)
        {
            if (Source == Path)
                return;

            Source = Path;
            Drop();
        }

        public void Enter() => Views++;

        public void Leave() => Views--;

        internal bool IsLoad(int Loaded) => Generation == Loaded;

        internal void DropIf(int Loaded)
        {
            if (Generation == Loaded)
                Drop();
        }

        private void Drop()
        {
            Generation++;
            Asked = false;
            Bitmap? Old = Image;
            Image = null;
            Changed?.Invoke();
            Old?.Dispose();
        }

        private void Load(string Path)
        {
            Asked = true;
            int Mine = Generation;
            Task.Run(async () =>
            {
                string? Local = StoreCovers.IsAddress(Path) ? await StoreCovers.Fetch(Path) : Path;
                Bitmap? Loaded = Local == null ? null : Read(Local);
                Dispatcher.UIThread.Post(() =>
                {
                    if (Mine != Generation)
                    {
                        Loaded?.Dispose();
                        return;
                    }

                    Image = Loaded;
                    if (Loaded == null)
                        Source = null;
                    else
                        Shelf.Hold(this, Mine);

                    Changed?.Invoke();
                });
            });
        }

        public bool CanRead(string Path)
        {
            using Bitmap? Picture = Read(Path);
            return Picture != null;
        }

        private Bitmap? Read(string Path)
        {
            try
            {
                using FileStream File = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                if (File.Length > MaxFileBytes || !HasSaneSize(File))
                    return null;

                return Shelf.ByHeight ? Bitmap.DecodeToHeight(File, Shelf.Pixels, BitmapInterpolationMode.MediumQuality)
                    : Bitmap.DecodeToWidth(File, Shelf.Pixels, BitmapInterpolationMode.MediumQuality);
            }
            catch (Exception)
            {
                return null;
            }
        }

        // A long thin picture grows to gigabytes when its short side is scaled up.
        private static bool HasSaneSize(FileStream File)
        {
            using SKCodec? Codec = SKCodec.Create(new SKManagedStream(File));
            if (Codec == null)
                return false;

            long Wide = Codec.Info.Width, High = Codec.Info.Height;
            File.Position = 0;
            return Wide > 0 && High > 0 && Wide * High <= MaxPixels && Wide <= High * MaxRatio && High <= Wide * MaxRatio;
        }
    }
}
