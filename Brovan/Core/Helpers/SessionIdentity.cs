using System.Text;

namespace Brovan.Core.Helpers
{
    internal static class SessionIdentity
    {
        internal const string Variable = "BROVAN_SESSION_ID";
        internal const string LauncherVariable = "BROVAN_LAUNCHER_SHOWS_END";

        private static readonly object Sync = new object();
        private static string _id;

        internal static string Id
        {
            get
            {
                lock (Sync)
                {
                    if (_id != null)
                        return _id;

                    string Inherited = Environment.GetEnvironmentVariable(Variable);
                    if (!string.IsNullOrWhiteSpace(Inherited))
                        return _id = Sanitize(Inherited);

                    _id = NewId();
                    Environment.SetEnvironmentVariable(Variable, _id);
                    return _id;
                }
            }
        }

        internal static string NewId() => Environment.ProcessId.ToString("X") + "-" + DateTime.UtcNow.Ticks.ToString("X");

        internal static string Current
        {
            get
            {
                lock (Sync)
                {
                    if (_id != null)
                        return _id;

                    string Inherited = Environment.GetEnvironmentVariable(Variable);
                    return string.IsNullOrWhiteSpace(Inherited) ? null : _id = Sanitize(Inherited);
                }
            }
        }

        private static string Sanitize(string Value)
        {
            StringBuilder Builder = new StringBuilder(Value.Length);
            foreach (char Character in Value)
            {
                if (char.IsAsciiLetterOrDigit(Character) || Character == '-' || Character == '_')
                    Builder.Append(Character);
            }

            return Builder.Length == 0 ? "default" : Builder.ToString();
        }
    }
}
