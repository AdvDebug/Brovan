using System;
using System.Collections.Generic;
using System.Formats.Tar;
using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Json;
using Brovan.Core.Settings;
using Brovan.Stores;

namespace Brovan.Core.Helpers.WindowsImage
{
    internal sealed record RuntimeSet(string Key, string Title, string Repository, string AssetPrefix, string AssetSuffix, string X86Folder, RuntimeSet? Needs = null)
    {
        public static readonly RuntimeSet Dxvk = new RuntimeSet("dxvk", "DXVK", "doitsujin/dxvk", "dxvk-", ".tar.gz", "x32");

        // VKD3D-Proton has no DXGI of its own and presents through DXVK's.
        public static readonly RuntimeSet Vkd3d = new RuntimeSet("vkd3d", "VKD3D", "HansKristian-Work/vkd3d-proton", "vkd3d-proton-", ".tar.zst", "x86", Dxvk);

        private static readonly RuntimeSet[] All = { Dxvk, Vkd3d };

        public string VersionFile => Key + ".version";
        public string NamesFile => Key + ".files";

        public static RuntimeSet? Named(string Key) => Array.Find(All, Set => Set.Key.Equals(Key, StringComparison.OrdinalIgnoreCase));
    }

    internal static class RuntimeSetImporter
    {
        private const int MostUnpackedPerByte = 8;
        private const int ProgressLines = 10;
        private const double Megabyte = 1 << 20;
        private const string Unfinished = ".new";
        private const string Sha256Prefix = "sha256:";

        private readonly record struct Asset(string Address, long Size, string? Sha256);

        private readonly record struct StagedFile(string Staged, string Final);

        public static bool IsInstalled(string BaseDirectory, RuntimeSet Set) => HasVersion(BaseDirectory, Set) && File.Exists(Path.Combine(BaseDirectory, Set.NamesFile));

        public static bool HasVersion(string BaseDirectory, RuntimeSet Set) => File.Exists(Path.Combine(BaseDirectory, Set.VersionFile));

        public static HashSet<string>? ReadInstalledNames(string BaseDirectory, RuntimeSet Set)
        {
            string NamesPath = Path.Combine(BaseDirectory, Set.NamesFile);
            if (!File.Exists(NamesPath))
                return null;

            try
            {
                HashSet<string> Names = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (string Line in File.ReadLines(NamesPath))
                {
                    string Name = Line.Trim();
                    if (Name.Length != 0)
                        Names.Add(Name);
                }

                return Names;
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                Utils.LogError($"[-] Could not read {Set.NamesFile}: {Error.Message}");
                return null;
            }
        }

        public static bool Import(string BaseDirectory, RuntimeSet Set, string? Version, Action<string> Report, Action<long, long, long, long>? Progress = null)
        {
            if (WindowsSetup.GuestsAreRunning(BaseDirectory, Report))
                return false;

            if (Set.Needs != null && !IsInstalled(BaseDirectory, Set.Needs) && !Import(BaseDirectory, Set.Needs, null, Report, Progress))
                return false;

            List<StagedFile> Staged = new List<StagedFile>();
            try
            {
                using HttpClient Client = WindowsSetup.CreateClient();

                string Wanted = Version == null ? string.Empty : Version.Trim();
                string Releases = "https://api.github.com/repos/" + Set.Repository + "/releases/";

                Report(Wanted.Length == 0
                    ? $"[*] Asking GitHub for the newest {Set.Title} release..."
                    : $"[*] Asking GitHub for {Set.Title} {Wanted}...");

                using JsonDocument Release = JsonDocument.Parse(ReadJson(Client, Releases + (Wanted.Length == 0 ? "latest" : "tags/" + Uri.EscapeDataString(Wanted))));

                string Tag = Release.RootElement.TryGetProperty("tag_name", out JsonElement Name) ? Name.GetString() ?? Wanted : Wanted;

                if (FindArchive(Release.RootElement, Set) is not Asset Archive)
                {
                    Report($"[-] The {Set.Title} {Tag} release has no build archive.");
                    return false;
                }

                long Shown = -1;
                byte[] Packed = Download(Client, Archive, Done =>
                {
                    Progress?.Invoke(0, 1, Done, Archive.Size);
                    if (Done * ProgressLines / Archive.Size == Shown)
                        return;

                    Shown = Done * ProgressLines / Archive.Size;
                    Report(string.Create(CultureInfo.InvariantCulture, $"[*] Downloading {Set.Title} {Tag}: {Done / Megabyte:0.0} of {Archive.Size / Megabyte:0.0} MB"));
                });

                if (Archive.Sha256 == null)
                    Report($"[!] GitHub names no fingerprint for {Set.Title} {Tag}, so the download is not checked.");
                else if (!Archive.Sha256.Equals(Convert.ToHexString(SHA256.HashData(Packed)), StringComparison.OrdinalIgnoreCase))
                {
                    Report($"[-] The {Set.Title} {Tag} download does not match the fingerprint that GitHub names. Nothing was installed.");
                    return false;
                }

                string Windows = Path.Combine(BaseDirectory, "VirtualFS", "C", "Windows");
                Unpack(Packed, Set, Path.Combine(Windows, "System32"), Path.Combine(Windows, "SysWOW64"), Staged);
                if (Staged.Count == 0)
                {
                    Report($"[-] The {Set.Title} {Tag} archive held no libraries.");
                    return false;
                }

                if (WindowsSetup.GuestsAreRunning(BaseDirectory, Report))
                    return false;

                Publish(BaseDirectory, Set, Tag, Staged, Windows);
                Progress?.Invoke(1, 1, Archive.Size, Archive.Size);

                Report($"[+] Installed {Staged.Count} {Set.Title} {Tag} libraries into the emulated Windows directories.");
                return true;
            }
            catch (Exception Error)
            {
                Report($"[-] {Set.Title} import failed: {Error.Message}");
                return false;
            }
            finally
            {
                foreach (StagedFile Entry in Staged)
                    File.Delete(Entry.Staged);
            }
        }

        // A DLL in VirtualFS that no list names loads in every program, and a list without a version is a set that is not whole.
        private static void Publish(string BaseDirectory, RuntimeSet Set, string Tag, List<StagedFile> Staged, string Windows)
        {
            SortedSet<string> Names = new SortedSet<string>(Staged.Select(Entry => Path.GetFileName(Entry.Final)), StringComparer.OrdinalIgnoreCase);
            HashSet<string> Before = ReadInstalledNames(BaseDirectory, Set) ?? new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            string NamesPath = Path.Combine(BaseDirectory, Set.NamesFile);
            string VersionPath = Path.Combine(BaseDirectory, Set.VersionFile);

            File.Delete(VersionPath);
            WriteNames(NamesPath, Names.Union(Before, StringComparer.OrdinalIgnoreCase));
            foreach (StagedFile Entry in Staged)
                File.Move(Entry.Staged, Entry.Final, overwrite: true);

            foreach (string Dropped in Before.Except(Names, StringComparer.OrdinalIgnoreCase))
            {
                File.Delete(Path.Combine(Windows, "System32", Path.GetFileName(Dropped)));
                File.Delete(Path.Combine(Windows, "SysWOW64", Path.GetFileName(Dropped)));
            }

            WriteNames(NamesPath, Names);
            File.WriteAllText(VersionPath, Tag);
        }

        private static void WriteNames(string NamesPath, IEnumerable<string> Names)
        {
            File.WriteAllLines(NamesPath + Unfinished, Names);
            File.Move(NamesPath + Unfinished, NamesPath, overwrite: true);
        }

        private static Asset? FindArchive(JsonElement Release, RuntimeSet Set)
        {
            if (!Release.TryGetProperty("assets", out JsonElement Assets) || Assets.ValueKind != JsonValueKind.Array)
                return null;

            foreach (JsonElement Entry in Assets.EnumerateArray())
            {
                if (!Entry.TryGetProperty("name", out JsonElement Name))
                    continue;

                string? FileName = Name.GetString();
                if (FileName == null || !FileName.StartsWith(Set.AssetPrefix, StringComparison.OrdinalIgnoreCase) ||
                    !FileName.EndsWith(Set.AssetSuffix, StringComparison.OrdinalIgnoreCase))
                    continue;

                // The same release also ships source and native (Linux ELF) archives, which hold no Windows DLLs.
                if (FileName.Contains("native", StringComparison.OrdinalIgnoreCase) ||
                    FileName.Contains("source", StringComparison.OrdinalIgnoreCase))
                    continue;

                if (!Entry.TryGetProperty("browser_download_url", out JsonElement Url) || string.IsNullOrEmpty(Url.GetString()))
                    continue;

                long Size = Entry.TryGetProperty("size", out JsonElement Length) && Length.TryGetInt64(out long Bytes) ? Bytes : 0;
                string? Digest = Entry.TryGetProperty("digest", out JsonElement Hash) && Hash.ValueKind == JsonValueKind.String ? Hash.GetString() : null;
                return new Asset(Url.GetString()!, Size, Digest?.StartsWith(Sha256Prefix, StringComparison.Ordinal) == true ? Digest.Substring(Sha256Prefix.Length) : null);
            }

            return null;
        }

        private static byte[] Download(HttpClient Client, Asset Archive, Action<long> Advanced)
        {
            if (Archive.Size <= 0 || Archive.Size > MemoryBudget.RuntimeSetBytes)
                throw new InvalidDataException($"GitHub names a size of {Archive.Size} bytes.");

            using HttpRequestMessage Request = new HttpRequestMessage(HttpMethod.Get, Archive.Address);
            using HttpResponseMessage Response = Client.Send(Request, HttpCompletionOption.ResponseHeadersRead);
            Response.EnsureSuccessStatusCode();

            long Done = 0;
            Advanced(Done);
            byte[] Packed = new byte[Archive.Size];
            using Stream Body = Response.Content.ReadAsStream();
            using CountingStream Counted = new CountingStream(Body, Count => Advanced(Done += Count));
            Counted.ReadExactly(Packed);
            return Packed;
        }

        private static void Unpack(byte[] Packed, RuntimeSet Set, string System32, string SysWow64, List<StagedFile> Staged)
        {
            using Stream Plain = Set.AssetSuffix.EndsWith(".zst", StringComparison.Ordinal) ? OpenZstd(Packed) : new GZipStream(new MemoryStream(Packed), CompressionMode.Decompress);
            using TarReader Archive = new TarReader(Plain);

            long Unpacked = 0;
            TarEntry? Entry;
            while ((Entry = Archive.GetNextEntry(copyData: false)) != null)
            {
                if (Entry.EntryType != TarEntryType.RegularFile && Entry.EntryType != TarEntryType.V7RegularFile)
                    continue;

                string EntryPath = Entry.Name.Replace('\\', '/');
                if (!EntryPath.EndsWith(".dll", StringComparison.OrdinalIgnoreCase) || TargetDirectory(EntryPath, Set.X86Folder, System32, SysWow64) is not string Target)
                    continue;

                Unpacked += Entry.Length;
                if (Unpacked > MemoryBudget.RuntimeSetBytes)
                    throw new InvalidDataException("The archive unpacks to more than a release holds.");

                string Final = Path.Combine(Target, Path.GetFileName(EntryPath));
                Directory.CreateDirectory(Target);
                Staged.Add(new StagedFile(Final + Unfinished, Final));
                Entry.ExtractToFile(Final + Unfinished, overwrite: true);
            }
        }

        private static MemoryStream OpenZstd(byte[] Packed)
        {
            byte[] Plain = GC.AllocateUninitializedArray<byte>((int)Math.Min((long)Packed.Length * MostUnpackedPerByte, MemoryBudget.RuntimeSetBytes));
            return new MemoryStream(Plain, 0, ZstdDecoder.DecodeUpTo(Packed, Plain), writable: false);
        }

        private static string? TargetDirectory(string EntryPath, string X86Folder, string System32, string SysWow64)
        {
            string[] Parts = EntryPath.Split('/', StringSplitOptions.RemoveEmptyEntries);

            for (int i = 0; i < Parts.Length - 1; i++)
            {
                if (Parts[i].Equals("x64", StringComparison.OrdinalIgnoreCase))
                    return System32;

                if (Parts[i].Equals(X86Folder, StringComparison.OrdinalIgnoreCase))
                    return SysWow64;
            }

            return null;
        }

        private static byte[] ReadJson(HttpClient Client, string Address)
        {
            using HttpRequestMessage Request = new HttpRequestMessage(HttpMethod.Get, Address);
            Request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/vnd.github+json"));

            using HttpResponseMessage Response = Client.Send(Request);
            Response.EnsureSuccessStatusCode();

            using Stream Body = Response.Content.ReadAsStream();
            using MemoryStream Content = new MemoryStream();

            Body.CopyTo(Content);
            return Content.ToArray();
        }

        private sealed class CountingStream : Stream
        {
            private readonly Stream Inner;
            private readonly Action<long> Advanced;

            public CountingStream(Stream Inner, Action<long> Advanced)
            {
                this.Inner = Inner;
                this.Advanced = Advanced;
            }

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => false;
            public override long Length => throw new NotSupportedException();

            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override int Read(byte[] Buffer, int Offset, int Count)
            {
                int Read = Inner.Read(Buffer, Offset, Count);
                if (Read > 0)
                    Advanced(Read);

                return Read;
            }

            public override int Read(Span<byte> Buffer)
            {
                int Read = Inner.Read(Buffer);
                if (Read > 0)
                    Advanced(Read);

                return Read;
            }

            public override void Flush()
            {
            }

            public override long Seek(long Offset, SeekOrigin Origin) => throw new NotSupportedException();

            public override void SetLength(long Value) => throw new NotSupportedException();

            public override void Write(byte[] Buffer, int Offset, int Count) => throw new NotSupportedException();
        }
    }
}
