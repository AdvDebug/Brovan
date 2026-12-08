using System;
using System.IO;
using System.IO.MemoryMappedFiles;

namespace Brovan.Core.Helpers
{
    internal static class InstalledProgramIdentity
    {
        internal static string Create(string View, string Key) =>
            string.Create(View.Length + 1 + Key.Length, (View, Key), static (Id, Parts) =>
            {
                for (int Index = 0; Index < Parts.View.Length; Index++)
                    Id[Index] = char.ToUpperInvariant(Parts.View[Index]);
                Id[Parts.View.Length] = '\0';
                for (int Index = 0; Index < Parts.Key.Length; Index++)
                    Id[Parts.View.Length + 1 + Index] = char.ToUpperInvariant(Parts.Key[Index]);
            });
    }

    public static class InstalledProgramsFingerprint
    {
        private const int MaxDepth = 16;
        private const int MaxEntries = 16384;
        private const ulong HashStart = 14695981039346656037UL;
        private const ulong HashPrime = 1099511628211UL;
        private static readonly EnumerationOptions Enumeration = new() { AttributesToSkip = 0, IgnoreInaccessible = false };
        internal static readonly string[] HiveNames = { "SOFTWARE", "NTUSER.DAT" };
        private static readonly string[][] StartMenus =
        {
            new[] { "VirtualFS", "C", "ProgramData", "Microsoft", "Windows", "Start Menu", "Programs" },
            ["VirtualFS", WindowsGuestIdentity.ProfilePath[..1], .. WindowsGuestIdentity.ProfilePath[3..].Split('\\'),
                "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs"]
        };

        public static string Read(string BaseDirectory)
        {
            string Machine = HiveSequence(BaseDirectory, HiveNames[0]);
            string User = HiveSequence(BaseDirectory, HiveNames[1]);
            ulong Trees = 0;
            bool Complete = WalkStartMenus(BaseDirectory, Entry =>
            {
                ulong Hash = HashStart;
                foreach (char Character in Path.GetRelativePath(BaseDirectory, Entry.FullName))
                    Hash = Mix(Hash, Character);
                Hash = Mix(Hash, (ulong)Entry.LastWriteTimeUtc.Ticks);
                Hash = Mix(Hash, Entry is FileInfo File ? (ulong)File.Length : ulong.MaxValue);
                Trees = unchecked(Trees + Hash);
                return true;
            });
            return $"{Machine}:{User}:{Trees:x16}:{(Complete ? 1 : 0)}";
        }

        private static string HiveSequence(string BaseDirectory, string Name)
        {
            try
            {
                using FileStream File = new(Path.Combine(BaseDirectory, "WinReg", Name), FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete);
                if (File.Length < 12)
                    return "unreadable";

                using MemoryMappedFile Map = MemoryMappedFile.CreateFromFile(File, null, 0, MemoryMappedFileAccess.Read,
                    HandleInheritability.None, true);
                using MemoryMappedViewAccessor Header = Map.CreateViewAccessor(0, 12, MemoryMappedFileAccess.Read);
                return Header.ReadUInt32(0) == 0x66676572 ? Header.ReadUInt64(4).ToString("x16") : "unreadable";
            }
            catch (FileNotFoundException) { return "missing"; }
            catch (DirectoryNotFoundException) { return "missing"; }
            catch (Exception Error) when (IsFileError(Error)) { return "unreadable"; }
        }

        internal static bool WalkStartMenus(string BaseDirectory, Func<FileSystemInfo, bool> Visit)
        {
            int Remaining = MaxEntries;
            bool Complete = true;
            foreach (string[] Parts in StartMenus)
            {
                try
                {
                    DirectoryInfo? Directory = new(BaseDirectory);
                    foreach (string Part in Parts)
                    {
                        FileSystemInfo? Child = FindChild(Directory, Part, ref Remaining);
                        if (Child == null)
                        {
                            Directory = null;
                            break;
                        }
                        if (Child is not DirectoryInfo Next || (Child.Attributes & FileAttributes.ReparsePoint) != 0)
                            throw new IOException("Invalid Start Menu directory: " + Child.FullName);
                        Directory = Next;
                    }

                    if (Directory != null)
                        Complete &= Walk(Directory, 0, ref Remaining, Visit);
                }
                catch (Exception Error) when (IsFileError(Error))
                {
                    Complete = false;
                }
            }

            return Complete;
        }

        private static bool Walk(DirectoryInfo Directory, int Depth, ref int Remaining, Func<FileSystemInfo, bool> Visit)
        {
            bool Complete = true;
            try
            {
                if (!Visit(Directory))
                    return false;

                foreach (FileSystemInfo Entry in Directory.EnumerateFileSystemInfos("*", Enumeration))
                {
                    if (Remaining == 0)
                        return false;
                    Remaining--;

                    bool IsDirectory = Entry is DirectoryInfo;
                    if (!IsDirectory && !Entry.Extension.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
                        continue;
                    if ((Entry.Attributes & FileAttributes.ReparsePoint) != 0 || (IsDirectory && Depth == MaxDepth))
                    {
                        Complete = false;
                        continue;
                    }

                    if (Entry is DirectoryInfo Child)
                        Complete &= Walk(Child, Depth + 1, ref Remaining, Visit);
                    else if (!Visit(Entry))
                        return false;
                }
            }
            catch (Exception Error) when (IsFileError(Error))
            {
                return false;
            }

            return Complete;
        }

        internal static FileSystemInfo? FindChild(DirectoryInfo Parent, string Name, ref int Remaining)
        {
            string PathName = Path.Combine(Parent.FullName, Name);
            try
            {
                FileAttributes Attributes = File.GetAttributes(PathName);
                return (Attributes & FileAttributes.Directory) != 0 ? new DirectoryInfo(PathName) : new FileInfo(PathName);
            }
            catch (FileNotFoundException) { }
            catch (DirectoryNotFoundException) { }

            FileSystemInfo? Match = null;
            try
            {
                foreach (FileSystemInfo Entry in Parent.EnumerateFileSystemInfos("*", Enumeration))
                {
                    if (Remaining == 0)
                        throw new IOException("Directory lookup exceeded its entry limit: " + Parent.FullName);
                    Remaining--;
                    if (!Entry.Name.Equals(Name, StringComparison.OrdinalIgnoreCase))
                        continue;
                    if (Match != null)
                        throw new IOException("Ambiguous Windows path: " + PathName);
                    Match = Entry;
                }
            }
            catch (DirectoryNotFoundException) { }

            return Match;
        }

        public static bool ContainsVirtualFile(string BaseDirectory, string FilePath)
        {
            if (string.IsNullOrEmpty(FilePath) || !Path.IsPathFullyQualified(FilePath))
                return false;

            try
            {
                string Root = Path.Combine(BaseDirectory, "VirtualFS");
                string Relative = Path.GetRelativePath(Root, FilePath);
                string[] Parts = Relative.Split(Path.DirectorySeparatorChar);
                if (Parts.Length < 2 || Parts[0].Length != 1 || !char.IsAsciiLetter(Parts[0][0]) || Path.IsPathRooted(Relative))
                    return false;

                FileAttributes Attributes = File.GetAttributes(Root);
                if ((Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != FileAttributes.Directory)
                    return false;

                string Next = Root;
                foreach (string Part in Parts)
                {
                    if (Part.Contains(':'))
                        return false;
                    Next = Path.Combine(Next, Part);
                    Attributes = File.GetAttributes(Next);
                    if ((Attributes & FileAttributes.ReparsePoint) != 0)
                        return false;
                }
                return (Attributes & FileAttributes.Directory) == 0;
            }
            catch (Exception Error) when (IsFileError(Error))
            {
                return false;
            }
        }

        // On a Windows host the guest reads a path that VirtualFS lacks from the host, so an installed program can live there.
        public static bool ContainsGuestFile(string BaseDirectory, string FilePath)
        {
            if (ContainsVirtualFile(BaseDirectory, FilePath))
                return true;
            if (!OperatingSystem.IsWindows() || string.IsNullOrEmpty(FilePath) || FilePath.Length < 4 || !char.IsAsciiLetter(FilePath[0]) ||
                FilePath[1] != ':' || FilePath[2] != '\\')
                return false;

            try
            {
                string Root = Path.Combine(BaseDirectory, "VirtualFS");
                if (!string.Equals(Path.GetFullPath(FilePath), FilePath, StringComparison.OrdinalIgnoreCase) ||
                    !Path.GetRelativePath(Root, FilePath).StartsWith("..", StringComparison.Ordinal) ||
                    Path.Exists(Path.Combine(Root, char.ToUpperInvariant(FilePath[0]).ToString(), FilePath[3..])))
                    return false;

                FileAttributes Attributes = File.GetAttributes(FilePath);
                return (Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) == 0;
            }
            catch (Exception Error) when (IsFileError(Error))
            {
                return false;
            }
        }

        // A System32 program that VirtualFS lacks comes from the host System32 on Windows and from the imported WindowsLibs elsewhere.
        public static string? FindSystemProgram(string BaseDirectory, string Name)
        {
            try
            {
                DirectoryInfo Directory = new(OperatingSystem.IsWindows() ? Environment.SystemDirectory : Path.Combine(BaseDirectory, "WindowsLibs"));
                int Remaining = MaxEntries;
                FileSystemInfo? Program = FindChild(Directory, Name, ref Remaining);
                if (Program == null || (Program.Attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                    return null;
                return Program.FullName;
            }
            catch (Exception Error) when (IsFileError(Error))
            {
                return null;
            }
        }

        internal static bool IsFileError(Exception Error) => Error is IOException or UnauthorizedAccessException
            or ArgumentException or NotSupportedException or System.Security.SecurityException;

        private static ulong Mix(ulong Hash, ulong Value) => unchecked((Hash ^ Value) * HashPrime);
    }
}
