using System;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;

namespace Brovan.Stores
{
    internal sealed record PlannedChunk(string Key, byte[] Sha1, int Size, string Location, long StoredSize = 0);

    internal readonly record struct PlannedPart(int Chunk, int ChunkOffset, int Size, long FileOffset);

    internal sealed record PlannedFile(string Path, long Size, byte[] Sha1, PlannedPart[] Parts);

    internal sealed class InstallPlan
    {
        public const int MaxChunkSize = 64 << 20;
        public const int MaxFiles = 1 << 20;
        public const int MaxChunks = 1 << 22;
        public const int MaxParts = 1 << 24;

        public const int MaxLaunchCommand = 4096;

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

        public List<PlannedChunk> Chunks { get; }

        public List<PlannedFile> Files { get; }

        public long DownloadSize
        {
            get
            {
                long total = 0;
                foreach (PlannedChunk chunk in Chunks)
                    total += chunk.StoredSize > 0 ? chunk.StoredSize : chunk.Size;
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
                if (chunk.Size <= 0 || chunk.Size > MaxChunkSize || chunk.Sha1 is not { Length: 20 })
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
        }

        public static string NormalizePath(string path) => path.Replace('\\', '/');

        public static bool Matches(PlannedChunk chunk, ReadOnlySpan<byte> data)
        {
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
