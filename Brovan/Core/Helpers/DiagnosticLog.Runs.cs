using System.Globalization;
using System.IO.Compression;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Brovan.Core.Helpers
{
    internal sealed class RunOutcomeRecord
    {
        public string Kind { get; set; }
        public string Status { get; set; }
        public string Name { get; set; }
        public string Module { get; set; }
        public string Text { get; set; }
        public string Summary { get; set; }
        public string Message { get; set; }
        public bool MessageShown { get; set; }
        public bool Clean { get; set; }
    }

    internal sealed class RunRecord
    {
        public string Session { get; set; }
        public int RootPid { get; set; }
        public string ProcessStart { get; set; }
        public string Build { get; set; }
        public string Guest { get; set; }
        public string Image { get; set; }
        public bool Running { get; set; }
        public string Direct3D12 { get; set; }
        public string RenderScale { get; set; }
        public RunOutcomeRecord Outcome { get; set; }
    }

    [JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull)]
    [JsonSerializable(typeof(List<RunRecord>))]
    internal sealed partial class DiagnosticLogJsonContext : JsonSerializerContext
    {
    }

    internal static partial class DiagnosticLog
    {
        private const int MaxFactLines = 64;
        private const int MaxCrashBytes = 64 * 1024;

        internal static string ListRunsJson(string BaseDirectory, string Session = null) =>
            JsonSerializer.Serialize(ListRuns(BaseDirectory, Session), DiagnosticLogJsonContext.Default.ListRunRecord);

        internal static List<RunRecord> ListRuns(string BaseDirectory, string Session = null)
        {
            List<RunRecord> Runs = new List<RunRecord>();
            string RunsDirectory = Path.Combine(BaseDirectory, DirectoryName, RunsDirectoryName);
            if (!Directory.Exists(RunsDirectory))
                return Runs;

            string Wanted = Path.GetFileName(Session ?? string.Empty);
            string[] Sessions = Wanted.Length == 0 ? Directory.GetDirectories(RunsDirectory)
                : Directory.Exists(Path.Combine(RunsDirectory, Wanted)) ? new[] { Path.Combine(RunsDirectory, Wanted) } : Array.Empty<string>();
            foreach (string SessionDirectory in Sessions)
            {
                RunRecord Run = ReadRun(SessionDirectory);
                if (Run != null)
                    Runs.Add(Run);
            }

            Runs.Sort((a, b) => string.CompareOrdinal(b.ProcessStart, a.ProcessStart));
            return Runs;
        }

        private static RunRecord ReadRun(string SessionDirectory)
        {
            RunRecord Run = null;
            bool Running = false;
            foreach (string Head in Directory.GetFiles(SessionDirectory, "*.log"))
            {
                if (!IsHeadFile(Head) || !int.TryParse(Path.GetFileNameWithoutExtension(Head), NumberStyles.None,
                        CultureInfo.InvariantCulture, out int Pid))
                    continue;

                if (!IsIdle(Head))
                    Running = true;

                Dictionary<string, string> Facts = ReadFacts(Path.ChangeExtension(Head, InfoExtension));
                string Start = Facts.GetValueOrDefault("process-start") ?? string.Empty;
                if (Run != null && (string.CompareOrdinal(Start, Run.ProcessStart) > 0
                        || (Start == Run.ProcessStart && Pid > Run.RootPid)))
                    continue;

                Run = new RunRecord
                {
                    Session = Path.GetFileName(SessionDirectory),
                    RootPid = Pid,
                    ProcessStart = Start,
                    Build = DisplayBuild(Facts.GetValueOrDefault("brovan")),
                    Guest = Facts.GetValueOrDefault("guest"),
                    Image = Facts.GetValueOrDefault("image"),
                    Direct3D12 = Facts.GetValueOrDefault("direct3d12"),
                    RenderScale = Facts.GetValueOrDefault("render-scale"),
                    Outcome = Facts.TryGetValue("end", out string Kind) ? new RunOutcomeRecord
                    {
                        Kind = Kind,
                        Status = Facts.GetValueOrDefault("status"),
                        Name = Facts.GetValueOrDefault("status-name"),
                        Module = Facts.GetValueOrDefault("module"),
                        Text = Facts.GetValueOrDefault("text"),
                        Summary = Facts.GetValueOrDefault("summary"),
                        Message = Facts.GetValueOrDefault("message"),
                        MessageShown = Facts.GetValueOrDefault("message-shown") == "true",
                        Clean = Facts.GetValueOrDefault("clean") == "true",
                    } : null,
                };
            }

            if (Run != null)
                Run.Running = Running;
            return Run;
        }

        private static string ReadBounded(string Path, int MaxBytes)
        {
            using FileStream Stream = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            byte[] Bytes = new byte[(int)Math.Min(Stream.Length, MaxBytes)];
            Stream.ReadExactly(Bytes);
            return Encoding.UTF8.GetString(Bytes);
        }

        private static Dictionary<string, string> ReadFacts(string Path)
        {
            Dictionary<string, string> Facts = new Dictionary<string, string>(StringComparer.Ordinal);
            try
            {
                using FileStream Stream = new FileStream(Path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                using StreamReader Reader = new StreamReader(Stream, Encoding.UTF8);
                for (int Line = 0; Line < MaxFactLines; Line++)
                {
                    string Text = Reader.ReadLine();
                    if (Text == null)
                        break;

                    int Colon = Text.IndexOf(": ", StringComparison.Ordinal);
                    if (Colon > 0)
                        Facts[Text.Substring(0, Colon)] = Text.Substring(Colon + 2);
                }
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
            }

            return Facts;
        }

        internal static bool TryExportReport(string BaseDirectory, string Session, string ZipPath, string DeviceFacts, out string Problem)
        {
            Problem = null;
            string SessionDirectory = Path.Combine(BaseDirectory, DirectoryName, RunsDirectoryName, Path.GetFileName(Session ?? string.Empty));
            if (string.IsNullOrEmpty(Session) || !Directory.Exists(SessionDirectory))
            {
                Problem = "No run has that session.";
                return false;
            }

            try
            {
                RunRecord Run = ReadRun(SessionDirectory);
                StringBuilder Summary = new StringBuilder(1024);
                Summary.Append("Brovan diagnostic report\n");
                Summary.Append("exported by: ").Append(BuildDisplay).Append('\n');
                Summary.Append("run build: ").Append(Run?.Build).Append('\n');
                Summary.Append("guest: ").Append(Run?.Guest).Append('\n');
                Summary.Append("image: ").Append(Run?.Image).Append('\n');
                Summary.Append("started: ").Append(Run?.ProcessStart).Append('\n');
                Summary.Append("outcome: ").Append(Run?.Outcome?.Summary ?? "none recorded").Append('\n');
                if (Run?.Outcome != null)
                    Summary.Append("status: ").Append(Run.Outcome.Kind).Append(' ').Append(Run.Outcome.Status).Append(' ')
                        .Append(Run.Outcome.Name).Append('\n');

                if (!string.IsNullOrEmpty(DeviceFacts))
                    Summary.Append(DeviceFacts.Replace("\r", string.Empty)).Append('\n');

                foreach (string Crash in Directory.GetFiles(SessionDirectory, "*" + CrashExtension))
                {
                    Summary.Append("\ncrash (process ").Append(Path.GetFileNameWithoutExtension(Crash)).Append("):\n");
                    Summary.Append(ReadBounded(Crash, MaxCrashBytes));
                }

                string Temporary = ZipPath + ".part";
                string Output = Path.GetFullPath(ZipPath);
                string[] Sources = Directory.GetFiles(SessionDirectory);
                using (FileStream Stream = new FileStream(Temporary, FileMode.Create, FileAccess.Write, FileShare.None))
                using (ZipArchive Zip = new ZipArchive(Stream, ZipArchiveMode.Create))
                {
                    ZipArchiveEntry SummaryEntry = Zip.CreateEntry("report.txt", CompressionLevel.Optimal);
                    using (StreamWriter Writer = new StreamWriter(SummaryEntry.Open(), new UTF8Encoding(false)))
                        Writer.Write(Summary.ToString());

                    foreach (string File in Sources)
                    {
                        if (File.EndsWith(InfoExtension, StringComparison.Ordinal) || File.EndsWith(CrashExtension, StringComparison.Ordinal)
                            || string.Equals(Path.GetFullPath(File), Output, StringComparison.OrdinalIgnoreCase))
                            continue;

                        ZipArchiveEntry Entry = Zip.CreateEntry(Path.GetFileName(File), CompressionLevel.Optimal);
                        using Stream Target = Entry.Open();
                        using FileStream Source = new FileStream(File, FileMode.Open, FileAccess.Read,
                            FileShare.ReadWrite | FileShare.Delete);
                        Source.CopyTo(Target);
                    }
                }

                System.IO.File.Move(Temporary, ZipPath, true);
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException or InvalidDataException)
            {
                Problem = Error.Message;
                try
                {
                    System.IO.File.Delete(ZipPath + ".part");
                }
                catch (Exception Cleanup) when (Cleanup is IOException or UnauthorizedAccessException)
                {
                    Utils.LogError("[DiagnosticLog] The partial report could not be removed: " + Cleanup.Message);
                }

                return false;
            }
        }
    }
}
