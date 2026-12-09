namespace Brovan.Core.Helpers.WindowsImage
{
    // WinFacts links this file to share INF section parsing with Brovan.
    internal static class InfSyntax
    {
        // INF: a semicolon outside double quotes starts a comment.
        internal static string WithoutComment(string Line)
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

        internal static bool TryGetSection(string Line, out string Section)
        {
            Section = WithoutComment(Line).Trim();
            return Section.StartsWith('[');
        }
    }
}
