namespace BrovanGUI.Models
{
    public static class GamesFolder
    {
        private const int LongestName = 60;

        public static string Default { get; } = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Games");

        public static string NewFolder(string Games, string Title, Predicate<string> IsTaken)
        {
            string Name = SafeName(Title);
            for (int i = 1; ; i++)
            {
                string Folder = Path.Combine(Games, i == 1 ? Name : Name + " " + i);
                if (!IsTaken(Folder) && IsFree(Folder))
                    return Folder;
            }
        }

        public static long? FreeBytes(string Folder)
        {
            try
            {
                string? At = Folder;
                while (At != null && !Directory.Exists(At))
                    At = Path.GetDirectoryName(At);
                return At == null ? null : new DriveInfo(OperatingSystem.IsWindows() ? Path.GetPathRoot(At)! : At).AvailableFreeSpace;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException or ArgumentException)
            {
                return null;
            }
        }

        private static string SafeName(string Title)
        {
            // Windows drops a dot or a space at the end, and the folder can move from Linux to Windows.
            string Name = string.Concat(Title.Select(Letter => Letter < ' ' || "<>:\"/\\|?*".Contains(Letter) ? ' ' : Letter));
            Name = string.Join(' ', Name.Split(' ', StringSplitOptions.RemoveEmptyEntries));
            Name = (Name.Length > LongestName ? Name.Substring(0, LongestName) : Name).Trim(' ', '.');
            string Stem = Name.Split('.')[0].TrimEnd();
            bool Reserved = Stem.ToUpperInvariant() is "CON" or "PRN" or "AUX" or "NUL"
                || Stem.Length == 4 && char.IsAsciiDigit(Stem[3]) && Stem.Substring(0, 3).ToUpperInvariant() is "COM" or "LPT";
            return Name.Length == 0 ? "Game" : Reserved ? Name + " game" : Name;
        }

        private static bool IsFree(string Folder)
        {
            try
            {
                return !File.Exists(Folder) && (!Directory.Exists(Folder) || !Directory.EnumerateFileSystemEntries(Folder).Any());
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }
    }
}
