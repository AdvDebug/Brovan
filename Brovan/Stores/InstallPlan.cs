using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

namespace Brovan.Stores
{
    // Without a Sha1 only the hash of its file vouches for the bytes, and the key has to name the file and the place in it.
    internal sealed record PlannedChunk(string Key, byte[] Sha1, int Size, string Location, long StoredSize = 0)
    {
        // The first byte of the piece at its location, or -1 when it is all of it.
        public long Start { get; init; } = -1;

        public long DownloadBytes => StoredSize > 0 ? StoredSize : Size;
    }

    internal readonly record struct PlannedPart(int Chunk, int ChunkOffset, int Size, long FileOffset);

    internal sealed record PlannedFile(string Path, long Size, byte[] Sha1, PlannedPart[] Parts);

    internal readonly record struct InventoryFile(string Path, long Size, byte[] Sha1);

    internal sealed record PlanInventory(List<InventoryFile> Files, int ChunkCount, long PartCount, string LaunchExe,
        string LaunchCommand)
    {
        // Measured on a plan of 157,705 pieces and 212,106 parts: about 440 bytes a piece once parsed.
        public long PlanBytes => ChunkCount * 440L + PartCount * 24L + Files.Count * 300L;

        public string LaunchDirectory { get; init; } = "";

        public bool MayNeedSteam => Files.Exists(file => InstallPlan.IsSteamFile(file.Path));
    }

    internal sealed class PartIndex
    {
        public PartIndex(int[] start, int[] file, int[] part)
        {
            Start = start;
            File = file;
            Part = part;
        }

        public int[] Start { get; }

        public int[] File { get; }

        public int[] Part { get; }

        public static long Bytes(int chunks, long parts) => 4L * (chunks + 1) * 2 + 8 * parts;

        public static PartIndex Build(InstallPlan plan)
        {
            int chunks = plan.Chunks.Count;
            int[] start = new int[chunks + 1];
            foreach (PlannedFile file in plan.Files)
            {
                foreach (PlannedPart part in file.Parts)
                    start[part.Chunk + 1]++;
            }
            for (int i = 0; i < chunks; i++)
                start[i + 1] += start[i];
            int[] files = new int[start[chunks]];
            int[] parts = new int[start[chunks]];
            int[] fill = (int[])start.Clone();
            for (int f = 0; f < plan.Files.Count; f++)
            {
                PlannedPart[] planned = plan.Files[f].Parts;
                for (int p = 0; p < planned.Length; p++)
                {
                    int slot = fill[planned[p].Chunk]++;
                    files[slot] = f;
                    parts[slot] = p;
                }
            }
            return new PartIndex(start, files, parts);
        }
    }

    internal sealed class InstallPlan
    {
        public const int MaxChunkSize = 64 << 20;
        public const int MaxFiles = 1 << 20;
        public const int MaxChunks = 1 << 22;
        public const int MaxParts = 1 << 24;

        public const int MaxLaunchCommand = 4096;

        public const int MaxManifestBytes = 256 << 20;

        public InstallPlan(string build, string launchExe, List<PlannedChunk> chunks, List<PlannedFile> files,
            string launchCommand = "")
        {
            Build = build;
            LaunchExe = launchExe;
            LaunchCommand = launchCommand ?? "";
            Chunks = chunks;
            Files = files;
        }

        public string Build { get; }

        public string LaunchExe { get; }

        public string LaunchCommand { get; }

        // Relative to the install folder, spelled as the folder is. Empty means the launch file's folder.
        public string LaunchDirectory { get; init; } = "";

        public bool MayNeedSteam => Files.Exists(file => IsSteamFile(file.Path));

        public List<PlannedChunk> Chunks { get; }

        public List<PlannedFile> Files { get; }

        public long DownloadSize
        {
            get
            {
                bool[] counted = new bool[Chunks.Count];
                long total = 0;
                foreach (PlannedFile file in Files)
                {
                    foreach (PlannedPart part in file.Parts)
                    {
                        if (counted[part.Chunk])
                            continue;
                        counted[part.Chunk] = true;
                        total += Chunks[part.Chunk].DownloadBytes;
                    }
                }
                return total;
            }
        }

        public long InstallSize
        {
            get
            {
                long total = 0;
                foreach (PlannedFile file in Files)
                    total += file.Size;
                return total;
            }
        }

        public void Validate()
        {
            if (Chunks.Count > MaxChunks || Files.Count > MaxFiles)
                throw new StoreException(StoreFailure.Failed, "The game's file list is too large.");
            if (LaunchCommand.Length > MaxLaunchCommand || LaunchCommand.Any(char.IsControl))
                throw new StoreException(StoreFailure.Failed, "The game's launch arguments are invalid.");

            foreach (PlannedChunk chunk in Chunks)
            {
                if (chunk.Size <= 0 || chunk.Size > MaxChunkSize || chunk.Sha1 is not (null or { Length: 20 }))
                    throw new StoreException(StoreFailure.Failed, "The game's file list has an invalid piece.");
            }

            HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
            long parts = 0;
            foreach (PlannedFile file in Files)
            {
                if (!IsSafeRelativePath(file.Path) || !seen.Add(file.Path))
                    throw new StoreException(StoreFailure.Failed, $"The game's file list has an unsafe path: {file.Path}");
                if (file.Sha1 is not { Length: 20 } || file.Size < 0)
                    throw new StoreException(StoreFailure.Failed, $"The game's file list has no hash for {file.Path}.");

                parts += file.Parts.Length;
                if (parts > MaxParts)
                    throw new StoreException(StoreFailure.Failed, "The game's file list is too large.");

                long expected = 0;
                foreach (PlannedPart part in file.Parts)
                {
                    if (part.Chunk < 0 || part.Chunk >= Chunks.Count || part.Size <= 0 || part.ChunkOffset < 0
                        || part.ChunkOffset > Chunks[part.Chunk].Size - part.Size || part.FileOffset != expected)
                    {
                        throw new StoreException(StoreFailure.Failed, $"The game's file list has a bad range in {file.Path}.");
                    }
                    expected += part.Size;
                }
                if (expected != file.Size)
                    throw new StoreException(StoreFailure.Failed, $"The game's file list has a wrong size for {file.Path}.");
            }

            if (!string.IsNullOrEmpty(LaunchExe) && !seen.Contains(LaunchExe))
                throw new StoreException(StoreFailure.Failed, "The game's launch file is not in its file list.");

            foreach (PlannedFile file in Files)
            {
                for (int slash = file.Path.IndexOf('/'); slash > 0; slash = file.Path.IndexOf('/', slash + 1))
                {
                    if (seen.Contains(file.Path[..slash]))
                        throw new StoreException(StoreFailure.Failed, $"The game's file list uses {file.Path[..slash]} as a file and a folder.");
                }
            }
        }

        public PlanInventory Inventory()
        {
            List<InventoryFile> files = new(Files.Count);
            long parts = 0;
            foreach (PlannedFile file in Files)
            {
                files.Add(new InventoryFile(file.Path, file.Size, file.Sha1));
                parts += file.Parts.Length;
            }
            return new PlanInventory(files, Chunks.Count, parts, LaunchExe, LaunchCommand) { LaunchDirectory = LaunchDirectory };
        }

        public bool[] Kept(IReadOnlyList<InventoryFile> baseFiles, Func<int, bool> trusted)
        {
            Dictionary<string, int> byPath = new(baseFiles.Count, StringComparer.Ordinal);
            for (int b = 0; b < baseFiles.Count; b++)
                byPath[baseFiles[b].Path] = b;
            bool[] kept = new bool[Files.Count];
            for (int f = 0; f < Files.Count; f++)
            {
                PlannedFile file = Files[f];
                kept[f] = byPath.TryGetValue(file.Path, out int b) && trusted(b) && baseFiles[b].Size == file.Size
                          && baseFiles[b].Sha1.AsSpan().SequenceEqual(file.Sha1);
            }
            return kept;
        }

        public static List<string> RemovedPaths(IReadOnlyList<InventoryFile> target, IReadOnlyList<InventoryFile> baseFiles,
            StringComparer names)
        {
            HashSet<string> taken = new(target.Count, names);
            foreach (InventoryFile file in target)
                taken.Add(file.Path);
            List<string> remove = new();
            foreach (InventoryFile file in baseFiles)
            {
                if (!taken.Contains(file.Path))
                    remove.Add(file.Path);
            }
            return remove;
        }

        public static string NormalizePath(string path) => path.Replace('\\', '/');

        public static bool IsSteamFile(string path)
        {
            ReadOnlySpan<char> name = path.AsSpan(path.LastIndexOf('/') + 1);
            return name.Equals("steam_api.dll", StringComparison.OrdinalIgnoreCase)
                   || name.Equals("steam_api64.dll", StringComparison.OrdinalIgnoreCase)
                   || name.Equals("steamclient.dll", StringComparison.OrdinalIgnoreCase)
                   || name.Equals("steamclient64.dll", StringComparison.OrdinalIgnoreCase);
        }

        public static bool Matches(PlannedChunk chunk, ReadOnlySpan<byte> data)
        {
            if (chunk.Sha1 == null)
                return data.Length == chunk.Size;
            Span<byte> hash = stackalloc byte[20];
            SHA1.HashData(data, hash);
            return data.Length == chunk.Size && hash.SequenceEqual(chunk.Sha1);
        }

        // Windows rules: the guest opens these files through Windows paths, whatever the host file system allows.
        internal static bool IsSafeRelativePath(string path)
        {
            if (string.IsNullOrEmpty(path) || path.Length > 1024 || path.StartsWith('/') || path.Contains('\\')
                || path.Contains(':'))
                return false;

            string[] segments = path.Split('/');
            if (segments[0].Equals(StoreInstaller.StateDirectory, StringComparison.OrdinalIgnoreCase))
                return false;

            foreach (string segment in segments)
            {
                if (segment.Length == 0 || segment == "." || segment == ".." || segment.EndsWith('.') || segment.EndsWith(' '))
                    return false;
                foreach (char character in segment)
                {
                    if (character < 0x20 || "<>\"|?*".IndexOf(character) >= 0)
                        return false;
                }
                string stem = segment.Split('.')[0].ToUpperInvariant();
                if (stem is "CON" or "PRN" or "AUX" or "NUL"
                    || (stem.Length == 4 && (stem.StartsWith("COM") || stem.StartsWith("LPT")) && stem[3] is >= '0' and <= '9'))
                    return false;
            }
            return true;
        }

        public static string HostPath(string root, string relative)
        {
            string full = Path.GetFullPath(Path.Combine(root, relative));
            string prefix = Path.GetFullPath(root).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (!full.StartsWith(prefix, StringComparison.Ordinal))
                throw new StoreException(StoreFailure.Failed, $"Unsafe path {relative}.");
            return full;
        }
    }
}
