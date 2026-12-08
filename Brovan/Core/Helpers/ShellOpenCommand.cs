using System;
using System.IO;
using System.Text;
using static Brovan.Core.Helpers.BinaryHelpers;
using HiveKey = Brovan.Core.Helpers.RegistryHiveReader.HiveKey;

namespace Brovan.Core.Helpers
{
    internal enum ShellOpenResult
    {
        NotAssociated,
        Resolved,
        Failed,
    }

    /// <summary>
    /// Turns a document into the command line its file type opens with in the guest registry, for the default verb.
    /// </summary>
    internal static class ShellOpenCommand
    {
        private const int MaxValueChecks = 4096;
        private const int MaxCommandLength = 32767;

        internal static ShellOpenResult Resolve(string BaseDirectory, string DocumentHostPath, string GuestDocumentPath, string Arguments,
            out string ImageHostPath, out string CommandTail, out string Failure)
        {
            ImageHostPath = null;
            CommandTail = null;
            Failure = null;

            string Extension = Path.GetExtension(DocumentHostPath);
            if (string.IsNullOrEmpty(Extension) || Extension.Length == 1)
                return ShellOpenResult.NotAssociated;

            string Registry = Path.Combine(BaseDirectory, "WinReg");
            string MachineHive = Path.Combine(Registry, InstalledProgramsFingerprint.HiveNames[0]);
            string UserHive = Path.Combine(Registry, InstalledProgramsFingerprint.HiveNames[1]);

            string ProgId = ReadClassDefault(UserHive, MachineHive, Extension)?.Trim();
            if (string.IsNullOrEmpty(ProgId) || ProgId.Contains('\\'))
                return ShellOpenResult.NotAssociated;

            string Verb = DefaultVerb(ReadClassDefault(UserHive, MachineHive, ProgId, "shell"));
            string Command = ReadClassDefault(UserHive, MachineHive, ProgId, "shell", Verb, "command");
            if (string.IsNullOrWhiteSpace(Command))
            {
                Failure = $"The {Extension} file type has no command line for its \"{Verb}\" verb.";
                return ShellOpenResult.Failed;
            }

            Command = InstalledPrograms.ExpandGuestVariables(Command.Trim());
            if (!TrySplitImage(Command, out string GuestImagePath, out string Tail) ||
                !TrySubstitute(Tail, GuestDocumentPath, Arguments ?? string.Empty, out CommandTail))
            {
                Failure = $"The {Extension} file type opens with a command line Brovan cannot run: {Command}";
                return ShellOpenResult.Failed;
            }

            ImageHostPath = GeneralHelper.IO.ResolveHostPath(GuestImagePath, BinaryFormat.PE, NativeSystemView: true);
            if (string.IsNullOrEmpty(ImageHostPath) || !File.Exists(ImageHostPath) || BinaryFile.GetBinaryFormat(ImageHostPath) != BinaryFormat.PE)
            {
                Failure = $"The {Extension} file type opens with \"{GuestImagePath}\", which is not a program in the guest.";
                return ShellOpenResult.Failed;
            }

            return ShellOpenResult.Resolved;
        }

        // NT: the first verb that shell's default value names, else "open".
        private static string DefaultVerb(string Verbs)
        {
            if (string.IsNullOrWhiteSpace(Verbs))
                return "open";

            string First = Verbs.Split(',', 2)[0].Trim();
            return First.Length == 0 || First.Contains('\\') ? "open" : First;
        }

        private static bool TrySplitImage(string Command, out string Image, out string Tail)
        {
            Image = null;
            Tail = null;
            if (Command.Length > MaxCommandLength)
                return false;

            int End;
            if (Command[0] == '"')
            {
                End = Command.IndexOf('"', 1);
                if (End < 0)
                    return false;
                Image = Command[1..End];
                End++;
            }
            else
            {
                End = Command.IndexOfAny(new[] { ' ', '\t' });
                if (End < 0)
                    End = Command.Length;
                Image = Command[..End];
            }

            Tail = Command[End..].TrimStart();
            return Image.Length >= 3 && char.IsAsciiLetter(Image[0]) && Image[1] == ':' && Image[2] == '\\' && !Image.Contains('%');
        }

        // ShellExecute replaces %1 and %L with the document and %* with the caller's parameters.
        private static bool TrySubstitute(string Tail, string GuestDocumentPath, string Arguments, out string Result)
        {
            Result = null;
            StringBuilder Builder = new StringBuilder(Tail.Length + GuestDocumentPath.Length + Arguments.Length);
            for (int Index = 0; Index < Tail.Length; Index++)
            {
                char Current = Tail[Index];
                if (Current != '%')
                {
                    Builder.Append(Current);
                    continue;
                }

                if (Index + 1 >= Tail.Length)
                    return false;

                char Token = Tail[++Index];
                if (Token is '1' or 'L' or 'l')
                    Builder.Append(GuestDocumentPath);
                else if (Token == '*')
                    Builder.Append(Arguments);
                else
                    return false;
            }

            Result = Builder.ToString().Trim();
            return Result.Length <= MaxCommandLength;
        }

        // NT: HKCR merges the user's Software\Classes over the machine's. A user key hides the machine key's values.
        private static string ReadClassDefault(string UserHive, string MachineHive, params string[] Path)
        {
            if (TryReadDefault(UserHive, true, Path, out string Value))
                return Value;

            TryReadDefault(MachineHive, false, Path, out Value);
            return Value;
        }

        private static bool TryReadDefault(string HivePath, bool User, string[] Parts, out string Value)
        {
            string Found = null;
            bool Exists = false;
            RegistryManager.ReadBootHive(HivePath, Reader =>
            {
                if (!Reader.TryGetStrictRoot(out HiveKey Key))
                    return false;
                if (User && (!Reader.TryGetStrictSubKey(Key, "Software", out Key) || Key == null))
                    return false;
                if (!Reader.TryGetStrictSubKey(Key, "Classes", out Key) || Key == null)
                    return false;

                foreach (string Part in Parts)
                {
                    Reader.TryGetStrictSubKey(Key, Part, out Key);
                    if (Key == null)
                        return true;
                }

                Exists = true;
                int Checks = MaxValueChecks;
                bool Complete = Reader.TryReadStrictStrings(Key, new[] { string.Empty }, ref Checks, out string[] Values);
                Found = Values[0];
                return Complete;
            }, Utils.LogError);

            Value = Found;
            return Exists;
        }
    }
}
