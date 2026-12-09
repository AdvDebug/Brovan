using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using Brovan.Core.Emulation.OS.Windows;
using System.Runtime.InteropServices;
using System.Text;
using static Brovan.Core.Emulation.OS.Windows.WinSysHelper;

namespace Brovan.Core.Helpers.WindowsImage
{
    internal static class ImageSetupPass
    {
        private const string CurrentVersionPath = "\\Microsoft\\Windows NT\\CurrentVersion";

        public const string SecurityTemplateName = "defltbase.inf";
        private const string PrivilegeRightsSection = "[Privilege Rights]";
        private const int MaxTemplateBytes = 1 << 20;
        private const int MaxTemplateAccounts = 256;
        private const int MaxSidLength = 184;

        private readonly record struct Rewrite(string KeyPath, string OldName, string NewName, int Type, byte[] Data);

        public static bool Run(string HiveDirectory, IReadOnlyList<string> HiveNames, string SecurityTemplate, Action<string> Report)
        {
            if (!TryReadSystemDrive(Path.Combine(HiveDirectory, "SOFTWARE"), out char Drive))
            {
                Report("[-] The image's SOFTWARE hive has no SystemRoot to take its drive from.");
                return false;
            }

            if (char.ToUpperInvariant(Drive) != 'C')
            {
                foreach (string Name in HiveNames)
                {
                    if (!RewriteDrive(Path.Combine(HiveDirectory, Name), Drive, Report))
                        return false;
                }
            }

            return SetInstalledState(HiveDirectory, Report)
                && GrantDefaultPrivileges(Path.Combine(HiveDirectory, "SECURITY"), SecurityTemplate, Report);
        }

        // NT: setup grants the [Privilege Rights] of the default security template to the accounts under Policy\Accounts.
        private static bool GrantDefaultPrivileges(string SecurityPath, string TemplatePath, Action<string> Report)
        {
            if (!TryReadPrivilegeRights(TemplatePath, out SortedDictionary<string, SortedSet<uint>> Grants))
            {
                Report($"[-] The image's {SecurityTemplateName} has no privilege rights to grant.");
                return false;
            }

            return SetValues(SecurityPath, Report, "the default privileges", Update => GrantPrivileges(Update, Grants));
        }

        internal static bool GrantPrivileges(HiveUpdate Update, SortedDictionary<string, SortedSet<uint>> Grants)
        {
            foreach (KeyValuePair<string, SortedSet<uint>> Account in Grants)
            {
                string KeyPath = LogonPrivileges.PolicyAccountsPath + "\\" + Account.Key + "\\" + LogonPrivileges.PrivilegesKey;
                if (!Update.TryCreateKey(KeyPath) || !Update.TrySetValue(KeyPath, string.Empty, RegNone, BuildPrivilegeSet(Account.Value)))
                    return false;
            }

            return true;
        }

        internal static bool TryReadPrivilegeRights(string TemplatePath, out SortedDictionary<string, SortedSet<uint>> Grants)
        {
            Grants = null;
            string Text;
            try
            {
                FileInfo Template = new FileInfo(TemplatePath);
                if (!Template.Exists || Template.Length > MaxTemplateBytes)
                    return false;
                Text = File.ReadAllText(TemplatePath);
            }
            catch (Exception Error) when (Error is IOException || Error is UnauthorizedAccessException)
            {
                return false;
            }

            return TryParsePrivilegeRights(Text, out Grants);
        }

        internal static bool TryParsePrivilegeRights(string Text, out SortedDictionary<string, SortedSet<uint>> Grants)
        {
            Grants = new SortedDictionary<string, SortedSet<uint>>(StringComparer.OrdinalIgnoreCase);
            bool InSection = false;
            foreach (string RawLine in Text.Split('\n'))
            {
                string Line = WithoutInfComment(RawLine).Trim();
                if (Line.StartsWith('['))
                {
                    InSection = Line.Equals(PrivilegeRightsSection, StringComparison.OrdinalIgnoreCase);
                    continue;
                }

                int Assign = Line.IndexOf('=');
                if (!InSection || Assign <= 0)
                    continue;

                List<string> Key = InfFields(Line.AsSpan(0, Assign));
                uint Luid = Key.Count == 1 ? PrivilegeMasks.LuidOf(Key[0]) : 0;
                if (Luid == 0)
                    continue;

                foreach (string Entry in InfFields(Line.AsSpan(Assign + 1)))
                {
                    if (!Entry.StartsWith("*S-1-", StringComparison.Ordinal) || !IsSidText(Entry.AsSpan(1)))
                        continue;

                    string Sid = Entry.Substring(1);
                    if (!Grants.TryGetValue(Sid, out SortedSet<uint> Privileges))
                    {
                        if (Grants.Count == MaxTemplateAccounts)
                            return false;
                        Grants[Sid] = Privileges = new SortedSet<uint>();
                    }

                    Privileges.Add(Luid);
                }
            }

            return Grants.Count != 0;
        }

        // INF: a semicolon outside double quotes starts a comment.
        private static string WithoutInfComment(string Line)
        {
            bool Quoted = false;
            for (int Index = 0; Index < Line.Length; Index++)
            {
                if (Line[Index] == '"')
                    Quoted = !Quoted;
                else if (Line[Index] == ';' && !Quoted)
                    return Line.Substring(0, Index);
            }

            return Line;
        }

        // INF: commas outside double quotes split fields, and two double quotes inside a quoted string stand for one.
        private static List<string> InfFields(ReadOnlySpan<char> Text)
        {
            List<string> Fields = new List<string>();
            StringBuilder Field = new StringBuilder();
            bool Quoted = false;
            for (int Index = 0; Index < Text.Length; Index++)
            {
                char Character = Text[Index];
                if (Character == '"')
                {
                    if (Quoted && Index + 1 < Text.Length && Text[Index + 1] == '"')
                    {
                        Field.Append('"');
                        Index++;
                    }
                    else
                    {
                        Quoted = !Quoted;
                    }
                }
                else if (Character == ',' && !Quoted)
                {
                    Fields.Add(Field.ToString().Trim());
                    Field.Clear();
                }
                else
                {
                    Field.Append(Character);
                }
            }

            Fields.Add(Field.ToString().Trim());
            return Fields;
        }

        private static bool IsSidText(ReadOnlySpan<char> Sid)
        {
            if (Sid.Length > MaxSidLength)
                return false;

            foreach (char Character in Sid.Slice(1))
            {
                if (!char.IsAsciiDigit(Character) && Character != '-')
                    return false;
            }

            return true;
        }

        // PRIVILEGE_SET: a count, a control word of 0, then LUID_AND_ATTRIBUTES entries.
        private static byte[] BuildPrivilegeSet(SortedSet<uint> Privileges)
        {
            byte[] Data = new byte[8 + Privileges.Count * 12];
            BinaryPrimitives.WriteUInt32LittleEndian(Data, (uint)Privileges.Count);
            int Offset = 8;
            foreach (uint Luid in Privileges)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(Data.AsSpan(Offset), Luid);
                Offset += 12;
            }

            return Data;
        }

        private static bool TryReadSystemDrive(string SoftwarePath, out char Drive)
        {
            Drive = '\0';
            using Hive Software = RegistryManager.OpenOffline(SoftwarePath);
            if (Software == null || !Software.TryGetValue(CurrentVersionPath, "SystemRoot", out ValueNode Value) || Value.Data == null)
                return false;

            string Root = Encoding.Unicode.GetString(Value.Data, 0, Value.Data.Length & ~1);
            if (Root.Length < 3 || !char.IsAsciiLetter(Root[0]) || Root[1] != ':' || Root[2] != '\\')
                return false;

            Drive = Root[0];
            return true;
        }

        private static Hive OpenForSetup(string HivePath, Action<string> Report)
        {
            Hive Target = RegistryManager.OpenOffline(HivePath);
            if (Target == null)
                Report($"[-] Could not open {Path.GetFileName(HivePath)} to finish its setup.");
            return Target;
        }

        private static bool RewriteDrive(string HivePath, char Drive, Action<string> Report)
        {
            if (!File.Exists(HivePath))
                return true;

            using Hive Target = OpenForSetup(HivePath, Report);
            if (Target == null)
                return false;

            List<Rewrite> Rewrites = CollectRewrites(Target.Reader, Drive);
            if (Rewrites.Count == 0)
                return true;

            bool Applied = Target.TryUpdate(Update =>
            {
                foreach (Rewrite Item in Rewrites)
                {
                    if (!string.Equals(Item.OldName, Item.NewName, StringComparison.Ordinal)
                        && !Update.TryDeleteValue(Item.KeyPath, Item.OldName))
                        return false;

                    if (!Update.TrySetValue(Item.KeyPath, Item.NewName, Item.Type, Item.Data))
                        return false;
                }

                return true;
            }, new List<HiveChange>(Rewrites.Count));

            if (!Applied)
                Report($"[-] Could not rewrite the {Drive}: paths in {Path.GetFileName(HivePath)}.");

            return Applied;
        }

        private static List<Rewrite> CollectRewrites(RegistryHiveReader Reader, char Drive)
        {
            List<Rewrite> Rewrites = new List<Rewrite>();
            Stack<(RegistryHiveReader.HiveKey Key, string Path)> Pending = new Stack<(RegistryHiveReader.HiveKey, string)>();
            HashSet<int> Visited = new HashSet<int>();
            Pending.Push((Reader.GetRootKey(), string.Empty));

            while (Pending.Count != 0)
            {
                (RegistryHiveReader.HiveKey Key, string KeyPath) = Pending.Pop();

                // The hive comes from the media, so a subkey list that names an ancestor must not loop.
                if (!Visited.Add(Key.KeyBlockAbs))
                    continue;

                if (Reader.TryQueryKeyHeader(Key, out _, out int ValueCount, out _))
                {
                    string WritePath = KeyPath.Length == 0 ? "\\" : KeyPath;
                    for (int Index = 0; Index < ValueCount; Index++)
                    {
                        if (!Reader.TryEnumerateValueFull(Key, Index, out string Name, out int Type, out byte[] Data))
                            continue;

                        Name ??= string.Empty;
                        string NewName = ReplaceDrive(Name, Drive);
                        byte[] NewData = IsStringType(Type) && Data != null ? ReplaceDrive(Data, Drive) : Data;

                        if (!ReferenceEquals(NewName, Name) || !ReferenceEquals(NewData, Data))
                            Rewrites.Add(new Rewrite(WritePath, Name, NewName, Type, NewData ?? Array.Empty<byte>()));
                    }
                }

                if (!Reader.TryGetSubKeyNames(ref Key, out Dictionary<string, int> Names))
                    continue;

                foreach (string SubKeyName in Names.Keys)
                {
                    if (Reader.TryGetSubKey(Key, SubKeyName, out RegistryHiveReader.HiveKey Child))
                        Pending.Push((Child, KeyPath + "\\" + SubKeyName));
                }
            }

            return Rewrites;
        }

        private static bool IsStringType(int Type) => Type == RegSz || Type == RegExpandSz || Type == RegMultiSz;

        private static bool IsDriveAt(ReadOnlySpan<char> Text, int Index, char Drive)
        {
            return char.ToUpperInvariant(Text[Index]) == char.ToUpperInvariant(Drive)
                && Index + 2 < Text.Length
                && Text[Index + 1] == ':'
                && Text[Index + 2] == '\\'
                && (Index == 0 || !char.IsLetterOrDigit(Text[Index - 1]));
        }

        private static string ReplaceDrive(string Text, char Drive)
        {
            char[] Copy = null;
            for (int Index = 0; Index < Text.Length; Index++)
            {
                if (!IsDriveAt(Text, Index, Drive))
                    continue;

                Copy ??= Text.ToCharArray();
                Copy[Index] = 'C';
            }

            return Copy == null ? Text : new string(Copy);
        }

        // Patches the UTF-16 code units, so terminators and an odd trailing byte stay as they are.
        private static byte[] ReplaceDrive(byte[] Data, char Drive)
        {
            ReadOnlySpan<char> Text = MemoryMarshal.Cast<byte, char>(Data.AsSpan(0, Data.Length & ~1));
            byte[] Copy = null;
            for (int Index = 0; Index < Text.Length; Index++)
            {
                if (!IsDriveAt(Text, Index, Drive))
                    continue;

                Copy ??= (byte[])Data.Clone();
                Copy[Index * 2] = (byte)'C';
                Copy[(Index * 2) + 1] = 0;
            }

            return Copy ?? Data;
        }

        private static bool SetInstalledState(string HiveDirectory, Action<string> Report)
        {
            DateTimeOffset Now = DateTimeOffset.UtcNow;
            byte[] Zero = BitConverter.GetBytes(0u);

            return SetValues(Path.Combine(HiveDirectory, "SYSTEM"), Report, "the installed state", Update =>
                SetExisting(Update, Report, "\\Setup", "SystemSetupInProgress", RegDword, Zero)
                && SetExisting(Update, Report, "\\Setup", "OOBEInProgress", RegDword, Zero)
                && SetExisting(Update, Report, "\\Setup", "SetupPhase", RegDword, Zero)
                && SetExisting(Update, Report, "\\Setup", "SetupType", RegDword, Zero)
                && SetExisting(Update, Report, "\\Setup", "CmdLine", RegSz, Encoding.Unicode.GetBytes("\0"))
                && SetExisting(Update, Report, "\\Setup\\Status\\SysprepStatus", "GeneralizationState", RegDword, BitConverter.GetBytes(7u)))
            && SetValues(Path.Combine(HiveDirectory, "SOFTWARE"), Report, "the installed state", Update =>
            {
                byte[] Complete = Encoding.Unicode.GetBytes("IMAGE_STATE_COMPLETE\0");
                return SetExisting(Update, Report, "\\Microsoft\\Windows\\CurrentVersion\\Setup\\State", "ImageState", RegSz, Complete)
                    && SetExisting(Update, Report, "\\Microsoft\\Windows\\CurrentVersion\\Setup\\ImageServicingData", "ImageState", RegSz, Complete)
                    && SetExisting(Update, Report, CurrentVersionPath, "PendingInstall", RegDword, Zero)
                    && SetExisting(Update, Report, CurrentVersionPath, "InstallDate", RegDword, BitConverter.GetBytes((uint)Now.ToUnixTimeSeconds()))
                    && Update.TrySetValue(CurrentVersionPath, "InstallTime", RegQword, BitConverter.GetBytes(Now.ToFileTime()));
            });
        }

        private static bool SetValues(string HivePath, Action<string> Report, string What, Func<HiveUpdate, bool> Apply)
        {
            using Hive Target = OpenForSetup(HivePath, Report);
            if (Target == null)
                return false;

            if (Target.TryUpdate(Apply, new List<HiveChange>()))
                return true;

            Report($"[-] Could not set {What} in {Path.GetFileName(HivePath)}.");
            return false;
        }

        private static bool SetExisting(HiveUpdate Update, Action<string> Report, string KeyPath, string Name, int Type, byte[] Data)
        {
            if (!Update.TryGetValue(KeyPath, Name, out _))
            {
                Report($"[!] The image has no {KeyPath}\\{Name} to set.");
                return true;
            }

            return Update.TrySetValue(KeyPath, Name, Type, Data);
        }
    }
}
