using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using Brovan.Core.Settings;
using HiveKey = Brovan.Core.Helpers.RegistryHiveReader.HiveKey;

namespace Brovan.Core.Helpers
{
    internal sealed class InstalledProgram
    {
        public string View { get; init; }
        public string Key { get; init; }
        public string Id => InstalledProgramIdentity.Create(View, Key);
        public string DisplayName { get; init; }
        public string DisplayIcon { get; init; }
        public string InstallLocation { get; init; }
        public string UninstallString { get; set; }
        public string UninstallExecutable { get; set; }
        public string UninstallArguments { get; set; }
        public bool MsiUninstall { get; set; }
        public string IconPath { get; set; }
        public List<InstalledTarget> Targets { get; } = new();
    }

    internal sealed record InstalledTarget(string Name, string Executable, string Arguments, string WorkingDirectory,
        string IconPath, string Shortcut);

    internal sealed record InstalledProgramCatalog(bool Complete, List<InstalledProgram> Entries);

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
    [JsonSerializable(typeof(InstalledProgramCatalog))]
    [JsonSerializable(typeof(string))]
    internal sealed partial class InstalledProgramsJsonContext : JsonSerializerContext
    {
    }

    internal static class InstalledPrograms
    {
        private static readonly string[] UninstallPath = { "Microsoft", "Windows", "CurrentVersion", "Uninstall" };
        private static readonly string[] Fields = { "DisplayName", "DisplayIcon", "InstallLocation", "UninstallString" };
        private static readonly (string Name, string Path)[] GuestVariables =
        {
            ("%SystemDrive%", @"C:"), ("%SystemRoot%", @"C:\Windows"), ("%windir%", @"C:\Windows"),
            ("%ProgramFiles%", @"C:\Program Files"), ("%ProgramFiles(x86)%", @"C:\Program Files (x86)"),
            ("%ProgramW6432%", @"C:\Program Files"), ("%ProgramData%", @"C:\ProgramData"),
            ("%USERPROFILE%", WindowsGuestIdentity.ProfilePath),
            ("%APPDATA%", WindowsGuestIdentity.ProfilePath + @"\AppData\Roaming"),
            ("%LOCALAPPDATA%", WindowsGuestIdentity.ProfilePath + @"\AppData\Local")
        };
        private const StringComparison GuestComparison = StringComparison.OrdinalIgnoreCase;

        internal static string ExpandGuestVariables(string Text)
        {
            foreach (var Variable in GuestVariables)
                Text = Text.Replace(Variable.Name, Variable.Path, GuestComparison);
            return Text;
        }

        public static string CatalogJson(string BaseDirectory, Action<string> ReportIssue = null) =>
            JsonSerializer.Serialize(Query(Path.GetFullPath(BaseDirectory), ReportIssue ?? Utils.LogError),
                InstalledProgramsJsonContext.Default.InstalledProgramCatalog);

        public static string FingerprintJson(string BaseDirectory) =>
            JsonSerializer.Serialize(InstalledProgramsFingerprint.Read(Path.GetFullPath(BaseDirectory)), InstalledProgramsJsonContext.Default.String);

        private static InstalledProgramCatalog Query(string BaseDirectory, Action<string> ReportIssue)
        {
            List<InstalledProgram> Entries = new();
            int RemainingProducts = MemoryBudget.InstalledProducts;
            int RemainingText = (RemainingProducts + MemoryBudget.StartMenuLinks) * 512;
            int RemainingHiveChecks = MemoryBudget.InstalledHiveChecks;
            int RemainingLookups = 65536;
            string Registry = Path.Combine(BaseDirectory, "WinReg");
            string MachineHive = Path.Combine(Registry, InstalledProgramsFingerprint.HiveNames[0]);
            string UserHive = Path.Combine(Registry, InstalledProgramsFingerprint.HiveNames[1]);
            bool Complete = RegistryManager.ReadBootHive(MachineHive,
                Reader => ReadHive(Reader, true, Entries, ref RemainingProducts, ref RemainingText, ref RemainingHiveChecks), ReportIssue);
            Complete &= RegistryManager.ReadBootHive(UserHive,
                Reader => ReadHive(Reader, false, Entries, ref RemainingProducts, ref RemainingText, ref RemainingHiveChecks), ReportIssue);

            string Root = Path.Combine(BaseDirectory, "VirtualFS");
            List<(InstalledProgram Product, string Directory)> Products = new(Entries.Count);
            foreach (InstalledProgram Entry in Entries)
            {
                string Directory = null;
                try
                {
                    ReadUninstall(BaseDirectory, Entry, ref RemainingLookups);
                    Directory = ResolvePath(BaseDirectory, Entry.InstallLocation?.Trim().Trim('"'), true, ref RemainingLookups,
                        HostFallback: true);
                    Entry.IconPath = ResolvePath(BaseDirectory, IconFile(Entry.DisplayIcon), false, ref RemainingLookups);
                }
                catch (Exception Error) when (InstalledProgramsFingerprint.IsFileError(Error))
                {
                    Complete = false;
                    ReportIssue($"[Issues] Could not resolve catalog paths for {Entry.View}/{Entry.Key}: {Error.Message}");
                }
                Products.Add((Entry, Directory));
            }

            int Links = MemoryBudget.StartMenuLinks;
            byte[] Buffer = new byte[ShellLink.MaxBytes];
            bool LinksComplete = true;
            HashSet<string> SeenLinks = new(StringComparer.OrdinalIgnoreCase);
            Complete &= InstalledProgramsFingerprint.WalkStartMenus(BaseDirectory, Item =>
            {
                if (Item is not FileInfo File)
                    return true;
                if (Links == 0)
                    return false;
                Links--;

                try
                {
                    if (!TryReadLink(File, Buffer, out ShellLink Link))
                    {
                        ReportIssue($"[Issues] Invalid Start Menu shortcut: {File.FullName}");
                        LinksComplete = false;
                        return true;
                    }
                    if (Link.DarwinUnresolved || Link.TargetPath.Length == 0)
                        return true;

                    string Relative = Path.GetRelativePath(Root, File.FullName).Replace(Path.DirectorySeparatorChar, '\\');
                    if (!SeenLinks.Add(Relative))
                    {
                        LinksComplete = false;
                        return true;
                    }
                    int Separator = Relative.LastIndexOf('\\');
                    string LinkDirectory = Relative[0] + @":\" + Relative[2..Separator];
                    string Target = ResolvePath(BaseDirectory, Link.TargetPath, false, ref RemainingLookups, LinkDirectory, HostFallback: true);
                    if (Target == null || !Path.GetExtension(Target).Equals(".exe", GuestComparison))
                        return true;

                    InstalledProgram Product = FindProduct(Products, Target);
                    if (Product != null && string.Equals(Product.UninstallExecutable, Target, GuestComparison))
                        return true;
                    if (Product == null && Products.Exists(Candidate => string.Equals(Candidate.Product.UninstallExecutable, Target, GuestComparison)))
                        return true;

                    string Name = Path.GetFileNameWithoutExtension(File.Name);
                    string Working = ResolvePath(BaseDirectory, Link.WorkingDirectory, true, ref RemainingLookups, LinkDirectory, HostFallback: true);
                    string Icon = ResolvePath(BaseDirectory, Link.IconLocation, false, ref RemainingLookups, LinkDirectory, HostFallback: true);
                    int Text = Name.Length + Target.Length + Link.Arguments.Length + (Working?.Length ?? 0) +
                        (Icon?.Length ?? 0) + Relative.Length;
                    if (Text > RemainingText)
                    {
                        LinksComplete = false;
                        return true;
                    }
                    RemainingText -= Text;

                    if (Product == null)
                    {
                        Product = new InstalledProgram { View = "StartMenu", Key = Relative, DisplayName = Name, IconPath = Icon };
                        Entries.Add(Product);
                    }
                    Product.Targets.Add(new InstalledTarget(Name, Target, Link.Arguments, Working, Icon, Relative));
                }
                catch (Exception Error) when (InstalledProgramsFingerprint.IsFileError(Error))
                {
                    LinksComplete = false;
                    ReportIssue($"[Issues] Could not read Start Menu shortcut {File.FullName}: {Error.Message}");
                }
                return true;
            });

            foreach (InstalledProgram Entry in Entries)
                Entry.Targets.Sort((Left, Right) => StringComparer.OrdinalIgnoreCase.Compare(Left.Shortcut, Right.Shortcut));

            Entries.RemoveAll(Entry => string.IsNullOrWhiteSpace(Entry.DisplayName) ||
                Entry.Targets.Count == 0 && !OwnsUninstaller(Products, Entry));
            return new InstalledProgramCatalog(Complete && LinksComplete, Entries);
        }

        private static bool ReadHive(RegistryHiveReader Reader, bool Machine, List<InstalledProgram> Entries,
            ref int Remaining, ref int RemainingText, ref int RemainingHiveChecks)
        {
            if (!Reader.TryGetStrictRoot(out HiveKey Root))
                return false;
            if (!Machine)
            {
                return Reader.TryGetStrictSubKey(Root, "Software", out HiveKey Software) &&
                    ReadView(Reader, Software, "HKCU", Entries, ref Remaining, ref RemainingText, ref RemainingHiveChecks);
            }

            bool Complete = ReadView(Reader, Root, "HKLM", Entries, ref Remaining, ref RemainingText, ref RemainingHiveChecks);
            bool HasValidRoot = Reader.TryGetStrictSubKey(Root, "Wow6432Node", out HiveKey Wow);
            Complete &= HasValidRoot;
            if (HasValidRoot && Wow != null)
                Complete &= ReadView(Reader, Wow, "HKLM32", Entries, ref Remaining, ref RemainingText, ref RemainingHiveChecks);
            return Complete;
        }

        private static bool ReadView(RegistryHiveReader Reader, HiveKey Key, string View, List<InstalledProgram> Entries,
            ref int Remaining, ref int RemainingText, ref int RemainingHiveChecks)
        {
            foreach (string Part in UninstallPath)
            {
                if (Key == null)
                    return true;
                if (!Reader.TryGetStrictSubKey(Key, Part, out Key))
                    return false;
            }
            if (Key == null)
                return true;

            bool Complete = Reader.TryGetStrictSubKeys(Key, Remaining, out Dictionary<string, HiveKey> Products);
            foreach (KeyValuePair<string, HiveKey> Product in Products)
            {
                Remaining--;
                Complete &= Reader.TryReadStrictStrings(Product.Value, Fields, ref RemainingHiveChecks, out string[] Values);
                if (string.IsNullOrWhiteSpace(Values[0]))
                    continue;

                int Text = Product.Key.Length;
                foreach (string Value in Values)
                    Text += Value?.Length ?? 0;
                if (Text > RemainingText)
                {
                    Complete = false;
                    continue;
                }
                RemainingText -= Text;

                Entries.Add(new InstalledProgram
                {
                    View = View, Key = Product.Key, DisplayName = Values[0], DisplayIcon = Values[1],
                    InstallLocation = Values[2], UninstallString = Values[3]
                });
            }
            return Complete;
        }

        private static bool TryReadLink(FileInfo File, byte[] Buffer, out ShellLink Link)
        {
            Link = default;
            long ListedLength = File.Length;
            if (ListedLength < 0x4C || ListedLength > Buffer.Length)
                return false;

            using FileStream Stream = new(File.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            long Length = Stream.Length;
            if (Length != ListedLength)
                return false;
            Span<byte> Data = Buffer.AsSpan(0, (int)Length);
            Stream.ReadExactly(Data);
            return Stream.ReadByte() == -1 && ShellLink.TryRead(Data, out Link);
        }

        private static bool OwnsUninstaller(List<(InstalledProgram Product, string Directory)> Products, InstalledProgram Entry)
        {
            // msiexec belongs to the system, so it does not show that the product was installed in the guest.
            string Uninstaller = Entry.UninstallExecutable;
            if (Uninstaller == null || Entry.MsiUninstall)
                return false;
            if (string.IsNullOrWhiteSpace(Entry.InstallLocation))
                return true;

            string Directory = Products.Find(Candidate => Candidate.Product == Entry).Directory;
            return Directory != null && Uninstaller.Length > Directory.Length &&
                Uninstaller[Directory.Length] == Path.DirectorySeparatorChar && Uninstaller.StartsWith(Directory, GuestComparison);
        }

        private static InstalledProgram FindProduct(List<(InstalledProgram Product, string Directory)> Products, string Target)
        {
            InstalledProgram Match = null;
            InstalledProgram Icon = null;
            int Depth = 0;
            foreach (var Item in Products)
            {
                string Directory = Item.Directory;
                if (Directory != null && Directory.Length > Depth && Target.Length > Directory.Length &&
                    Target[Directory.Length] == Path.DirectorySeparatorChar && Target.StartsWith(Directory, GuestComparison))
                {
                    Match = Item.Product;
                    Depth = Directory.Length;
                }
                if (Icon == null && string.Equals(Item.Product.IconPath, Target, GuestComparison))
                    Icon = Item.Product;
            }
            return Match ?? Icon;
        }

        private static string IconFile(string Value)
        {
            if (string.IsNullOrWhiteSpace(Value))
                return null;
            int Comma = Value.LastIndexOf(',');
            if (Comma > 0 && int.TryParse(Value.AsSpan(Comma + 1), out _))
                Value = Value[..Comma];
            return Value.Trim().Trim('"');
        }

        private static void ReadUninstall(string BaseDirectory, InstalledProgram Entry, ref int RemainingLookups)
        {
            string Command = Entry.UninstallString?.Trim();
            Entry.UninstallString = null;
            if (string.IsNullOrEmpty(Command))
                return;

            int End;
            int Start = 0;
            if (Command[0] == '"')
            {
                Start = 1;
                End = Command.IndexOf('"', Start);
            }
            else
            {
                End = Command.IndexOfAny(new[] { ' ', '\t' });
                if (End < 0)
                    End = Command.Length;
                int Extension = Command.IndexOf(".exe", GuestComparison);
                if (Extension >= 0 && (Extension + 4 == Command.Length || char.IsWhiteSpace(Command[Extension + 4])))
                    End = Extension + 4;
            }
            if (End <= Start)
                return;

            string Image = Command[Start..End];
            string Name = Image[(Image.AsSpan().LastIndexOfAny('\\', '/') + 1)..];
            Entry.MsiUninstall = Name.Equals("msiexec.exe", GuestComparison) || Name.Equals("msiexec", GuestComparison);
            if (Entry.MsiUninstall)
            {
                // Programs and Features removes a Windows Installer product by the product code its key is named after.
                if (Guid.TryParseExact(Entry.Key, "B", out _))
                {
                    Entry.UninstallExecutable = ResolvePath(BaseDirectory, @"%SystemRoot%\System32\msiexec.exe", false, ref RemainingLookups)
                        ?? InstalledProgramsFingerprint.FindSystemProgram(BaseDirectory, "msiexec.exe");
                    if (Entry.UninstallExecutable != null)
                        Entry.UninstallArguments = "/x " + Entry.Key;
                }
                return;
            }

            if (!Path.GetExtension(Image).Equals(".exe", GuestComparison))
                return;
            Entry.UninstallExecutable = ResolvePath(BaseDirectory, Image, false, ref RemainingLookups);
            if (Entry.UninstallExecutable == null)
                return;

            Entry.UninstallString = Command;
            Entry.UninstallArguments = Command[(End + Start)..].TrimStart();
        }

        private static string ResolvePath(string BaseDirectory, string GuestPath, bool Directory, ref int RemainingLookups,
            string RelativeTo = null, bool HostFallback = false)
        {
            if (string.IsNullOrWhiteSpace(GuestPath))
                return null;
            foreach (var Variable in GuestVariables)
            {
                if (GuestPath.StartsWith(Variable.Name, GuestComparison))
                {
                    GuestPath = Variable.Path + GuestPath[Variable.Name.Length..];
                    break;
                }
            }
            GuestPath = GuestPath.Replace('/', '\\');
            if (RelativeTo != null && !GuestPath.StartsWith('\\') && !GuestPath.Contains(':'))
                GuestPath = RelativeTo + "\\" + GuestPath;
            if (GuestPath.Length < 3 || GuestPath.Length > 1024 || !char.IsAsciiLetter(GuestPath[0]) ||
                GuestPath[1] != ':' || GuestPath[2] != '\\')
                return null;

            List<string> Parts = new() { "VirtualFS", char.ToUpperInvariant(GuestPath[0]).ToString() };
            foreach (string Part in GuestPath[3..].Split('\\', StringSplitOptions.RemoveEmptyEntries))
            {
                if (Part == ".")
                    continue;
                if (Part == "..")
                {
                    if (Parts.Count == 2)
                        return null;
                    Parts.RemoveAt(Parts.Count - 1);
                    continue;
                }
                if (Part.Length > 255 || Part.EndsWith('.') || Part.EndsWith(' ') || Part.AsSpan().IndexOfAny("*?\"<>|:") >= 0)
                    return null;
                foreach (char Character in Part)
                {
                    if (char.IsControl(Character))
                        return null;
                }
                Parts.Add(Part);
            }

            FileSystemInfo Current = new DirectoryInfo(BaseDirectory);
            foreach (string Part in Parts)
            {
                if (Current is not DirectoryInfo Parent)
                    return null;
                Current = InstalledProgramsFingerprint.FindChild(Parent, Part, ref RemainingLookups);
                if (Current == null)
                    return HostFallback ? ResolveHostPath(Parts, Directory, ref RemainingLookups) : null;
                if ((Current.Attributes & FileAttributes.ReparsePoint) != 0)
                    return null;
            }
            return Directory == (Current is DirectoryInfo) ? Current.FullName : null;
        }

        // On a Windows host the guest reads a path that VirtualFS lacks from the host, so an installer can leave a program
        // there that the guest still runs.
        private static string ResolveHostPath(List<string> Parts, bool Directory, ref int RemainingLookups)
        {
            if (!OperatingSystem.IsWindows() || RemainingLookups <= 0)
                return null;
            RemainingLookups--;

            string HostPath = Parts[1] + @":\" + string.Join('\\', Parts.GetRange(2, Parts.Count - 2));
            FileSystemInfo Entry = Directory ? new DirectoryInfo(HostPath) : new FileInfo(HostPath);
            if (!Entry.Exists || (Entry.Attributes & FileAttributes.ReparsePoint) != 0)
                return null;
            return Entry.FullName;
        }
    }
}
