using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;
using System.Threading;
using Brovan.Core.Settings;

namespace Brovan.Stores
{
    // Steam's updater takes the packages from its package folder, checks Valve's signature on the list that names them, and
    // installs them.
    internal static class SteamClientFiles
    {
        // Stands for Steam itself where a store game has its app id.
        public const string App = "client";

        private const string Platform = "win64";
        private const string Realm = "steamrow";
        private const string PackageFolder = "package";
        private const string List = "steam_client_" + Platform;
        private const int MaxListBytes = 1 << 20;
        private const int MaxPackages = 256;
        private const int MaxProgramBytes = 256 << 20;
        private const int PieceBytes = 4 << 20;
        // Measured on 2026-12-28 with version 1797911173, the files of a finished Steam against its zips.
        private const double FilesPerZip = 2.2;

        private static readonly string[] Servers =
        {
            "https://client-update.steamstatic.com/",
            "https://client-update.fastly.steamstatic.com/",
            "https://client-update.akamai.steamstatic.com/",
            "https://cdn.steamstatic.com/client/",
        };

        private sealed record Package(string File, long Bytes, long ZipBytes, byte[] Sha1, bool Program);

        private const string Unfinished = ".tmp";

        public static bool IsList(ReadOnlySpan<byte> manifest) => manifest.StartsWith("\"win64\""u8);

        public static PreparedInstall Prepare(string cacheDirectory, string store, CancellationToken cancel)
        {
            byte[] list = Download(cancel);
            InstallPlan plan = Plan(list);
            byte[] digest = SHA1.HashData(list);
            new ManifestCache(cacheDirectory, store, MemoryBudget.StoreManifestDirectoryBytes).Write(Convert.ToHexString(digest), list);
            return new PreparedInstall(plan.Build, plan, digest, null, list) { DiskBytes = DiskBytes(list) };
        }

        private static byte[] Download(CancellationToken cancel)
        {
            StoreException refused = null;
            foreach (string server in Servers)
            {
                try
                {
                    if (MirroredChunkSource.DownloadOwned(server + List, MaxListBytes, cancel) is { } list)
                        return list;
                }
                catch (StoreException failure)
                {
                    refused = failure;
                }
            }
            throw refused ?? new StoreException(StoreFailure.Network, "Steam's servers did not answer.");
        }

        public static InstallPlan Plan(byte[] list)
        {
            (string version, List<Package> packages) = Read(list);
            List<PlannedChunk> chunks = new();
            List<PlannedFile> files = new(packages.Count);
            foreach (Package package in packages)
            {
                List<PlannedPart> parts = new();
                for (long at = 0; at < package.Bytes; at += PieceBytes)
                {
                    int size = (int)Math.Min(PieceBytes, package.Bytes - at);
                    parts.Add(new PlannedPart(chunks.Count, 0, size, at));
                    chunks.Add(new PlannedChunk(Convert.ToHexString(package.Sha1) + "+" + at.ToString(CultureInfo.InvariantCulture), null, size,
                        package.File) { Start = at });
                }
                files.Add(new PlannedFile(package.File, package.Bytes, package.Sha1, parts.ToArray()));
            }
            InstallPlan plan = new(version, packages.Find(package => package.Program).File, chunks, files);
            plan.Validate();
            return plan;
        }

        public static long UpdateBytes(string steam, CancellationToken cancel) => UpdateBytes(steam, Download(cancel));

        internal static long UpdateBytes(string steam, byte[] list)
        {
            (string version, List<Package> packages) = Read(list);
            string folder = Path.Combine(steam, PackageFolder);
            FileInfo installed = new(Path.Combine(folder, List + ".manifest"));
            if (installed.Exists && installed.Length <= MaxListBytes && Read(File.ReadAllBytes(installed.FullName)).Version == version)
                return 0;
            // Steam keeps the packages it installed and loads only the others.
            return packages.Sum(package => new FileInfo(Path.Combine(folder, package.File)) is { Exists: true } held && held.Length == package.Bytes ? 0 : package.Bytes);
        }

        internal static long DiskBytes(byte[] list)
        {
            List<Package> packages = Read(list).Packages;
            return packages.Sum(package => package.Bytes) + (long)(packages.Sum(package => package.ZipBytes) * FilesPerZip);
        }

        public static IChunkSource Source() => new MirroredChunkSource("Steam", Servers, new PlainPieces());

        // Safe to call again after it was cut off anywhere. False means that the download is not complete.
        public static bool Place(string root, string steam, ManifestCache saved, IManifestReader reader)
        {
            string download = Path.TrimEndingDirectorySeparator(Path.GetFullPath(root)) + Path.DirectorySeparatorChar;
            if ((Path.GetFullPath(steam) + Path.DirectorySeparatorChar).StartsWith(download, StringComparison.OrdinalIgnoreCase))
                throw new StoreException(StoreFailure.Failed, "Steam cannot be installed into its own download.");
            using (IDisposable held = StoreInstaller.Hold(root, out FolderState state, out bool busy))
            {
                if (busy)
                    return false;
                if (SteamHandover.Image(steam) == null)
                {
                    if (held == null || state is not { Published: true })
                        return false;
                    PlanInventory files = StoreInstaller.SavedInventory(root, state.Generation.Source, saved, reader)
                        ?? throw new StoreException(StoreFailure.Failed, "Steam's file list is missing.");
                    string packages = Path.Combine(steam, PackageFolder);
                    Directory.CreateDirectory(packages);
                    foreach (InventoryFile file in files.Files)
                    {
                        string source = InstallPlan.HostPath(root, file.Path);
                        string target = InstallPlan.HostPath(packages, file.Path);
                        if (File.Exists(source))
                            File.Move(source, target, true);
                        else if (!StoreInstaller.HashMatches(target, file.Size, file.Sha1, CancellationToken.None))
                            throw new StoreException(StoreFailure.Failed, "A part of Steam is missing. Cancel this download and start it again.");
                    }
                    // The name says that everything before it is done.
                    WriteProgram(InstallPlan.HostPath(packages, files.LaunchExe), Path.Combine(steam, SteamHandover.Program));
                }
            }
            // Windows does not delete the lock while it is held.
            DeleteDownload(root);
            return true;
        }

        public static void Discard(string root, string steam, ManifestCache saved, IManifestReader reader)
        {
            using IDisposable held = StoreInstaller.Hold(root, out FolderState state, out bool busy);
            if (busy)
                throw new StoreException(StoreFailure.Failed, "The download is busy.");
            if (SteamHandover.Image(steam) != null || state is not { Published: true }
                || StoreInstaller.SavedInventory(root, state.Generation.Source, saved, reader) is not { } files)
                return;
            string packages = Path.Combine(steam, PackageFolder);
            if (!Directory.Exists(packages))
                return;
            File.Delete(Path.Combine(steam, SteamHandover.Program + Unfinished));
            foreach (InventoryFile file in files.Files)
                File.Delete(InstallPlan.HostPath(packages, file.Path));
        }

        private static void DeleteDownload(string root)
        {
            string state = Path.Combine(root, StoreInstaller.StateDirectory);
            if (!Directory.Exists(state))
                return;
            try
            {
                foreach (string file in Directory.EnumerateFiles(root))
                    File.Delete(file);
                // It says that the folder is a download, so it goes last.
                Directory.Delete(state, true);
                Directory.Delete(root);
            }
            catch (DirectoryNotFoundException)
            {
                // Another call was here first.
            }
        }

        private static void WriteProgram(string package, string program)
        {
            byte[] zipped = File.ReadAllBytes(package);
            using ZipArchive zip = new(new MemoryStream(zipped.AsSpan().StartsWith("VZa"u8) ? SteamChunks.UnpackLzma(zipped, MaxProgramBytes) : zipped, false));
            ZipArchiveEntry entry = zip.Entries.FirstOrDefault(entry => entry.FullName.Equals(SteamHandover.Program, StringComparison.OrdinalIgnoreCase));
            if (entry == null || entry.Length > MaxProgramBytes)
                throw new StoreException(StoreFailure.Failed, "Valve's package has no steam.exe.");
            string temporary = program + Unfinished;
            using (Stream content = entry.Open())
            using (FileStream file = new(temporary, FileMode.Create, FileAccess.Write))
            {
                content.CopyTo(file);
                file.Flush(true);
            }
            File.Move(temporary, program);
        }

        private static (string Version, List<Package> Packages) Read(byte[] list)
        {
            KeyValues root;
            try
            {
                root = IsList(list) ? KeyValues.ParseText(list).Node(Platform) : null;
            }
            catch (InvalidDataException)
            {
                root = null;
            }
            string version = root?.Text("version");
            if (string.IsNullOrEmpty(version) || version.Length > 32 || !version.All(char.IsAsciiDigit))
                throw Unknown();
            List<Package> packages = new();
            foreach ((_, object value) in root.Entries)
            {
                if (value is not KeyValues entry)
                    continue;
                KeyValues part = entry.Node(Realm) ?? entry;
                string file = part.Text("zipvz") ?? part.Text("file");
                if (file == null || packages.Count == MaxPackages || !long.TryParse(part.Text("size"), NumberStyles.None, CultureInfo.InvariantCulture, out long zip))
                    throw Unknown();
                (byte[] sha1, long bytes) = NameParts(file, zip);
                packages.Add(new Package(file, bytes, zip, sha1, part.Text("IsBootstrapperPackage") == "1"));
            }
            return packages.Count(package => package.Program) == 1 ? (version, packages) : throw Unknown();
        }

        // name.zip.<sha1> has the size of its entry, name.zip.vz.<sha1>_<size> its own.
        private static (byte[] Sha1, long Bytes) NameParts(string file, long zipBytes)
        {
            string tail = file[(file.LastIndexOf('.') + 1)..];
            int size = tail.IndexOf('_');
            string hash = size < 0 ? tail : tail[..size];
            long bytes = zipBytes;
            if (!ManifestCache.IsKey(hash) || (size >= 0 && !long.TryParse(tail.AsSpan(size + 1), NumberStyles.None, CultureInfo.InvariantCulture, out bytes))
                || bytes <= 0 || !InstallPlan.IsSafeRelativePath(file) || file.Contains('/'))
                throw Unknown();
            return (Convert.FromHexString(hash), bytes);
        }

        private static StoreException Unknown() => new(StoreFailure.Failed, "Brovan cannot read Valve's list of Steam's files.");

        internal sealed class PlainPieces : IChunkFormat
        {
            public int StoredLimit(PlannedChunk chunk) => chunk.Size;

            public int Decode(Memory<byte> stored, PlannedChunk chunk, Span<byte> destination)
            {
                if (stored.Length != chunk.Size)
                    throw new StoreException(StoreFailure.Failed, "A piece of Steam has the wrong size.");
                stored.Span.CopyTo(destination);
                return stored.Length;
            }
        }
    }
}
