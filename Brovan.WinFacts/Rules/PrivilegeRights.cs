using System.Security.Cryptography;
using Brovan.Core;
using Brovan.Core.Helpers.WindowsImage;
using Brovan.WinFacts.Readers;

namespace Brovan.WinFacts.Rules
{
    // Each template is keyed by ntdll.dll from the same image.
    internal sealed class PrivilegeRightsTable : GeneratedTable
    {
        private const string SectionHeader = "[Privilege Rights]";

        private readonly List<(ushort Build, ushort Revision, string Hash)> Templates = new();

        internal override string KeyFile => "ntdll.dll";

        internal override string OutputPath => "Brovan/Core/Helpers/WindowsImage/DefaultPrivilegeRights.Generated.cs";

        protected override string Namespace => "Brovan.Core.Helpers.WindowsImage";

        protected override string SetClass => "DefaultPrivilegeRights";

        protected override string UnknownVersion => "null";

        protected override (PeMachine Machine, ushort Build, ushort Revision)[] RunVersions { get; } = { (PeMachine.x64, 26100, 9444) };

        protected override string Source => "the [Privilege Rights] section of defltbase.inf, keyed by the ntdll.dll of the same image";

        internal static int Write(string Root, IReadOnlyList<string> Files)
        {
            PrivilegeRightsTable Table = new();
            List<VersionResult> Results = new();
            for (int i = 0; i + 1 < Files.Count; i += 2)
            {
                if (!ImageResources.TryReadFileVersion(Files[i + 1], out ushort Build, out ushort Revision))
                {
                    Console.Error.WriteLine($"{Files[i + 1]}: no file version");
                    return 1;
                }

                string Section = CutSection(File.ReadAllText(Files[i]));
                if (Section == null)
                {
                    Console.Error.WriteLine($"{Files[i]}: no {SectionHeader} section");
                    return 1;
                }

                VersionResult Same = Results.Find(Result => Result.Build == Build && Result.Revision == Revision);
                if (Same != null && Same.Facts != Section)
                {
                    Console.Error.WriteLine($"{Build}.{Revision}: two templates of this version differ");
                    return 1;
                }

                Table.Templates.Add((Build, Revision, Convert.ToHexStringLower(SHA256.HashData(File.ReadAllBytes(Files[i])))));
                if (Same == null)
                    Results.Add(new VersionResult(Build, Revision, PeMachine.x64, Section, null));

                Console.Error.WriteLine($"{Build}.{Revision}: {Files[i]}");
            }

            string Output = Path.Combine(Root, Table.OutputPath);
            foreach (string Kept in KeptVersions(Output))
            {
                if (!Results.Exists(Result => Result.Version == Kept))
                {
                    Console.Error.WriteLine($"{Kept}: the table has this version and no pair of it was given");
                    return 1;
                }
            }

            Table.WriteTo(Root, Results);
            return 0;
        }

        // The current header guards against dropping a version during regeneration.
        private static IEnumerable<string> KeptVersions(string Output)
        {
            if (!File.Exists(Output))
                yield break;

            foreach (string Line in File.ReadLines(Output))
            {
                int End = Line.IndexOf(": defltbase.inf SHA-256 ", StringComparison.Ordinal);
                if (Line.StartsWith("// ", StringComparison.Ordinal) && End > 3)
                    yield return Line.Substring(3, End - 3);
            }
        }

        // Preserve INF fields for Brovan's runtime parser.
        private static string CutSection(string Text)
        {
            List<string> Lines = new();
            bool InSection = false;
            foreach (string RawLine in Text.Split('\n'))
            {
                string Line = RawLine.TrimEnd('\r');
                if (InfSyntax.TryGetSection(Line, out string Section))
                    InSection = Section.Equals(SectionHeader, StringComparison.OrdinalIgnoreCase);

                if (InSection)
                    Lines.Add(Line);
            }

            while (Lines.Count != 0 && string.IsNullOrWhiteSpace(Lines[^1]))
                Lines.RemoveAt(Lines.Count - 1);

            return Lines.Count == 0 ? null : string.Join("\n", Lines);
        }

        protected override void WriteSourceNotes(SourceWriter Code)
        {
            Code.Line("//");
            foreach ((ushort Build, ushort Revision, string Hash) in Templates.OrderBy(Template => Template.Build).ThenBy(Template => Template.Revision))
                Code.Line($"// {Build}.{Revision}: defltbase.inf SHA-256 {Hash}");
        }

        protected override void WriteTypes(SourceWriter Code)
        {
        }

        protected override void WriteMembers(SourceWriter Code)
        {
            Code.Line("        internal readonly string Text;");
            Code.Line();
            Code.Line($"        private {SetClass}(string Text)");
            Code.Line("        {");
            Code.Line("            this.Text = Text;");
            Code.Line("        }");
        }

        protected override void WriteSet(SourceWriter Code, string Facts)
        {
            Code.Line("            \"\"\"");
            foreach (string Line in Facts.Split('\n'))
                Code.Line(Line.Length == 0 ? "" : "            " + Line);

            Code.Line("            \"\"\");");
        }
    }
}
