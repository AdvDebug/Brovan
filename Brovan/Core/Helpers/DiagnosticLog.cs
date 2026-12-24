using System.Diagnostics;
using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using Brovan.Core.Emulation;
using Brovan.Core.Settings;

namespace Brovan.Core.Helpers
{
    internal enum RunEndKind
    {
        GuestExit,
        Fatal,
        HostException,
        Closed,
    }

    public readonly record struct GuestEndDescription(string Name, string Phrase, string Module, string Details = null);

    internal static partial class DiagnosticLog
    {
        internal const string DirectoryName = "logs";
        internal const string RunsDirectoryName = "runs";
        internal const string ToolsDirectoryName = "tools";
        internal const string InfoExtension = ".info";
        internal const string CrashExtension = ".crash";
        private const string LegacyLogName = "error_log.log";
        private const string TrimStampName = "trimmed";
        private static readonly TimeSpan TrimGrace = TimeSpan.FromMinutes(10);
        private static readonly TimeSpan TrimInterval = TimeSpan.FromHours(1);

        private static readonly object Sync = new();
        private static bool _run;
        private static string _tool;
        private static bool _opened;
        private static bool _openFailed;
        private static string _basePath;
        private static FileStream _head;
        private static FileStream _tail;
        private static int _tailIndex;
        private static long _streamBytes;
        private static bool _truncated;
        private static int _outcomeLatched;
        private static WeakReference<BinaryEmulator> _guest;
        private static string _build;
        private static readonly Dictionary<string, string> Facts = new(StringComparer.Ordinal);
        private static readonly Dictionary<string, int> Peaks = new(StringComparer.Ordinal);

        internal static string Root => Path.Combine(AppContext.BaseDirectory, DirectoryName);

        internal static string CurrentFile
        {
            get
            {
                lock (Sync)
                    return _basePath == null ? null : _basePath + ".log";
            }
        }

        internal static string Build => _build ??= typeof(DiagnosticLog).Assembly
            .GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "0+unknown";

        internal static string BuildDisplay => DisplayBuild(Build);

        internal static string DisplayBuild(string Value)
        {
            if (string.IsNullOrEmpty(Value))
                return "Build ?";

            int Plus = Value.IndexOf('+');
            return Plus < 0 ? "Build " + Value : "Build " + Value.Substring(0, Plus) + " \u00B7 " + Value.Substring(Plus + 1);
        }

        internal static void BeginRun()
        {
            lock (Sync)
            {
                if (_opened || _tool != null)
                    return;

                _run = true;
            }

            _ = SessionIdentity.Id;
        }

        internal static void BeginTool(string Name)
        {
            lock (Sync)
            {
                if (!_opened && !_run)
                    _tool ??= SafeName(Name);
            }
        }

        internal static void Note(string Key, string Value)
        {
            if (TryAddFact(Key, Value))
                KeepFacts();
        }

        // ntdll can raise one box for each missing file before the process ends.
        internal static bool NoteMessage(string Text)
        {
            lock (Sync)
            {
                if (Facts.TryGetValue("message", out string Earlier))
                    Text = Earlier + " " + Text;

                return TryAddFact("message", Text) && WriteFacts();
            }
        }

        private static bool TryAddFact(string Key, string Value)
        {
            if (Utils.DiscardErrorLog || string.IsNullOrEmpty(Value))
                return false;

            Value = OneLine(Value);
            WriteLine("#" + Key + ": " + Value);
            lock (Sync)
                Facts[Key] = Value;
            return true;
        }

        private static void KeepFacts()
        {
            lock (Sync)
                WriteFacts();
        }

        // The note is written under the lock that raised the peak, so a lower value never replaces a higher one.
        internal static void NotePeak(string Key, int Value)
        {
            lock (Peaks)
            {
                if (TryRaisePeak(Key, Value))
                    Note(Key, Value.ToString(CultureInfo.InvariantCulture));
            }
        }

        internal static bool TryRaisePeak(string Key, int Value)
        {
            lock (Peaks)
            {
                if (Peaks.TryGetValue(Key, out int Seen) && Value <= Seen)
                    return false;

                Peaks[Key] = Value;
                return true;
            }
        }

        internal static bool EndedCleanly { get; private set; } = true;

        internal static void Error(string Text) => WriteLine(Stamp("ERROR", Text));

        internal static void Fatal(string Text)
        {
            WriteLine(Stamp("FATAL", Text));
            Latch(RunEndKind.Fatal, 1, Text);
        }

        internal static void HostException(Exception Error)
        {
            WriteLine(Stamp("HOST", Error.ToString()));
            Latch(RunEndKind.HostException, 1, Error.GetType().Name + ": " + Error.Message);
        }

        internal static void GuestExited(uint Status) => Latch(RunEndKind.GuestExit, Status, null);

        internal static void Ended(RunEndKind Kind, uint Status, string Reason)
        {
            if (Kind == RunEndKind.Fatal && !string.IsNullOrEmpty(Reason))
                WriteLine(Stamp("FATAL", Reason));
            Latch(Kind, Status, Reason);
        }

        internal static void AttachGuest(BinaryEmulator Emulator, string ImageName, string Machine, string Backend)
        {
            lock (Sync)
                _guest = new WeakReference<BinaryEmulator>(Emulator);

            bool Added = TryAddFact("image", ImageName);
            Added |= TryAddFact("machine", Machine);
            Added |= TryAddFact("backend", Backend);
            try
            {
                Added |= TryAddFact("guest", Emulator.Guest?.DescribeGuest(Emulator));
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException or InvalidOperationException)
            {
                Utils.LogError("[DiagnosticLog] The guest could not describe itself: " + Error.Message);
            }

            if (Added)
                KeepFacts();
        }

        internal static void Flush()
        {
            lock (Sync)
            {
                try
                {
                    _head?.Flush();
                    _tail?.Flush();
                }
                catch (IOException)
                {
                }
            }
        }

        private static string Stamp(string Level, string Text) =>
            "[" + DateTime.UtcNow.ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture) + "] " + Level + ": " + Text;

        private static string OneLine(string Value) => Value.Replace('\n', ' ').Replace('\r', ' ');

        private static void Latch(RunEndKind Kind, uint Status, string Text)
        {
            if (Utils.DiscardErrorLog || Interlocked.Exchange(ref _outcomeLatched, 1) != 0)
                return;

            bool Clean = Kind == RunEndKind.Closed || (Kind == RunEndKind.GuestExit && Status == 0);
            EndedCleanly = Clean;

            GuestEndDescription Description = default;
            BinaryEmulator Guest = null;
            lock (Sync)
            {
                _guest?.TryGetTarget(out Guest);
                _guest = null;
            }

            if (Kind == RunEndKind.GuestExit && Guest?.Guest != null)
            {
                try
                {
                    Description = Guest.Guest.DescribeEnd(Guest, Status);
                }
                catch (Exception Error)
                {
                    WriteLine(Stamp("ERROR", "[DiagnosticLog] The guest could not describe its end: " + Error.Message));
                }
            }

            string StatusText = "0x" + Status.ToString("X8", CultureInfo.InvariantCulture);
            string Summary = Description.Phrase ?? (string.IsNullOrEmpty(Text) ? null : OneLine(Text))
                ?? (Clean ? "The program closed" : "Status " + (Description.Name ?? StatusText));
            if (!string.IsNullOrEmpty(Description.Module))
                Summary += " in " + Description.Module;

            WriteLine("#outcome: " + Summary + " (" + StatusText + ")");
            lock (Sync)
            {
                Facts["end"] = Kind switch
                {
                    RunEndKind.GuestExit => "guest-exit",
                    RunEndKind.Fatal => "fatal",
                    RunEndKind.Closed => "closed",
                    _ => "host-exception",
                };
                Facts["status"] = StatusText;
                SetFact("status-name", Description.Name);
                SetFact("module", Description.Module);
                SetFact("text", Text);
                Facts["summary"] = Summary;
                Facts["clean"] = Clean ? "true" : "false";
                WriteFacts();
                WriteCrash(Description.Details);
            }
        }

        // The caller holds Sync.
        private static void SetFact(string Key, string Value)
        {
            if (!string.IsNullOrEmpty(Value))
                Facts[Key] = OneLine(Value);
        }

        // The caller holds Sync.
        private static void WriteCrash(string Details)
        {
            if (string.IsNullOrEmpty(Details) || _basePath == null || !_run)
                return;

            try
            {
                File.WriteAllText(_basePath + CrashExtension, Details, new UTF8Encoding(false));
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                WriteLine(Stamp("ERROR", "[DiagnosticLog] The crash description could not be written: " + Error.Message));
            }
        }

        // The caller holds Sync.
        private static bool WriteFacts()
        {
            if (_basePath == null || !_run)
                return false;

            StringBuilder Info = new StringBuilder(512);
            foreach (KeyValuePair<string, string> Pair in Facts)
                Info.Append(Pair.Key).Append(": ").Append(Pair.Value).Append('\n');

            try
            {
                File.WriteAllText(_basePath + InfoExtension, Info.ToString(), new UTF8Encoding(false));
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                ReportOwnFailure("cannot write the run facts: " + Error.Message);
                return false;
            }
        }

        private static void WriteLine(string Line)
        {
            if (Utils.DiscardErrorLog)
                return;

            lock (Sync)
            {
                if (!EnsureOpen())
                    return;

                byte[] Bytes = Encoding.UTF8.GetBytes(Line + "\n");
                try
                {
                    WriteBytes(Bytes);
                }
                catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
                {
                    ReportOwnFailure("cannot write: " + Error.Message);
                    CloseStreams();
                    _openFailed = true;
                }
            }
        }

        // The caller holds Sync.
        private static void WriteBytes(byte[] Bytes)
        {
            long FileBudget = Math.Max(MemoryBudget.DiagnosticLogFileBytes, 64 * 1024);
            if (!_run)
            {
                if (_truncated)
                    return;

                if (_streamBytes + Bytes.Length > FileBudget)
                {
                    _truncated = true;
                    Bytes = Encoding.UTF8.GetBytes("# truncated\n");
                }

                Append(_head, Bytes);
                return;
            }

            if (_tailIndex == 0 && _streamBytes + Bytes.Length > FileBudget / 2)
                SwitchTail(1);
            else if (_tailIndex != 0 && _streamBytes + Bytes.Length > FileBudget / 4)
                SwitchTail(_tailIndex == 1 ? 2 : 1);

            Append(_tailIndex == 0 ? _head : _tail, Bytes);
        }

        private static void Append(FileStream Stream, byte[] Bytes)
        {
            Stream.Write(Bytes, 0, Bytes.Length);
            Stream.Flush();
            _streamBytes += Bytes.Length;
        }

        private static void SwitchTail(int Index)
        {
            _tail?.Dispose();
            _tail = new FileStream(_basePath + "." + Index.ToString(CultureInfo.InvariantCulture) + ".log", FileMode.Create,
                FileAccess.Write, FileShare.Read);
            _tailIndex = Index;
            _streamBytes = 0;
        }

        // The caller holds Sync.
        private static bool EnsureOpen()
        {
            if (_opened)
                return _head != null;

            if (_openFailed)
                return false;

            _opened = true;
            try
            {
                string Session = _tool != null ? null : _run ? SessionIdentity.Id : SessionIdentity.Current;
                _run = Session != null;
                string Directory = _run
                    ? Path.Combine(Root, RunsDirectoryName, Session)
                    : Path.Combine(Root, ToolsDirectoryName);
                System.IO.Directory.CreateDirectory(Directory);
                DeleteLegacyLog();
                if ((DateTime.UtcNow - File.GetLastWriteTimeUtc(Path.Combine(Root, TrimStampName))).Duration() > TrimInterval)
                    new Thread(Trim) { IsBackground = true, Priority = ThreadPriority.BelowNormal, Name = "Brovan log trim" }.Start();

                string Pid = Environment.ProcessId.ToString(CultureInfo.InvariantCulture);
                _basePath = _run
                    ? Path.Combine(Directory, Pid)
                    : Path.Combine(Directory, DateTime.UtcNow.ToString("yyyyMMdd-HHmmss", CultureInfo.InvariantCulture) + "-"
                        + Pid + "-" + (_tool ?? "brovan"));

                _head = new FileStream(_basePath + ".log", FileMode.Append, FileAccess.Write, FileShare.Read);
                AppDomain.CurrentDomain.ProcessExit += static (_, _) =>
                {
                    lock (Sync)
                        CloseStreams();
                };

                Dictionary<string, string> Header = new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["brovan"] = Build,
                    ["kind"] = _run ? "run" : "tool",
                    [_run ? "session" : "tool"] = _run ? Session : _tool ?? "brovan",
                    ["pid"] = Pid,
                    ["process-start"] = ProcessStartUtc(),
                    ["host"] = RuntimeInformation.OSDescription + " " + RuntimeInformation.OSArchitecture,
                };

                StringBuilder Text = new StringBuilder(512);
                foreach (KeyValuePair<string, string> Pair in Header)
                {
                    Text.Append('#').Append(Pair.Key).Append(": ").Append(Pair.Value).Append('\n');
                    Facts.TryAdd(Pair.Key, Pair.Value);
                }

                Append(_head, Encoding.UTF8.GetBytes(Text.ToString()));
                WriteFacts();
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException or NotSupportedException)
            {
                ReportOwnFailure("cannot open: " + Error.Message);
                CloseStreams();
                _openFailed = true;
                return false;
            }
        }

        internal static string ProcessStartUtc()
        {
            try
            {
                using Process Self = Process.GetCurrentProcess();
                return Self.StartTime.ToUniversalTime().ToString("o", CultureInfo.InvariantCulture);
            }
            catch (Exception Error) when (Error is InvalidOperationException or NotSupportedException or System.ComponentModel.Win32Exception)
            {
                return string.Empty;
            }
        }

        private static void CloseStreams()
        {
            try
            {
                _tail?.Dispose();
                _head?.Dispose();
            }
            catch (IOException)
            {
            }

            _tail = null;
            _head = null;
        }

        private static void DeleteLegacyLog()
        {
            try
            {
                File.Delete(Path.Combine(AppContext.BaseDirectory, LegacyLogName));
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
            }
        }

        private static void Trim()
        {
            try
            {
                List<GeneralHelper.IO.TrimEntry> Entries = new List<GeneralHelper.IO.TrimEntry>();
                string Runs = Path.Combine(Root, RunsDirectoryName);
                if (System.IO.Directory.Exists(Runs))
                {
                    foreach (DirectoryInfo Session in new DirectoryInfo(Runs).EnumerateDirectories())
                    {
                        if (TryMeasureSession(Session, out GeneralHelper.IO.TrimEntry Entry))
                            Entries.Add(Entry);
                    }
                }

                string Tools = Path.Combine(Root, ToolsDirectoryName);
                if (System.IO.Directory.Exists(Tools))
                    Entries.AddRange(GeneralHelper.IO.FilesToTrim(Tools, "*.log"));

                GeneralHelper.IO.TrimToBudget(Entries, MemoryBudget.DiagnosticLogBytes, TrimGrace, static Entry =>
                    System.IO.Directory.Exists(Entry.Path) ? TryDeleteSession(Entry.Path) : TryDeleteIdle(Entry.Path));

                // Written last, so a process that ends during its trim leaves the work to the next one.
                File.WriteAllText(Path.Combine(Root, TrimStampName), string.Empty);
                File.SetLastWriteTimeUtc(Path.Combine(Root, TrimStampName), DateTime.UtcNow);
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                Utils.LogError("[DiagnosticLog] The trim of the old logs stopped: " + Error.Message);
            }
        }

        // Another process can delete the session while this one reads it.
        private static bool TryMeasureSession(DirectoryInfo Session, out GeneralHelper.IO.TrimEntry Entry)
        {
            Entry = default;
            try
            {
                long Bytes = 0;
                DateTime Newest = Session.LastWriteTimeUtc;
                foreach (FileInfo File in Session.EnumerateFiles())
                {
                    Bytes += File.Length;
                    if (File.LastWriteTimeUtc > Newest)
                        Newest = File.LastWriteTimeUtc;
                }

                Entry = new GeneralHelper.IO.TrimEntry(Session.FullName, Bytes, Newest);
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        private static bool TryDeleteSession(string Directory)
        {
            try
            {
                foreach (string Head in System.IO.Directory.GetFiles(Directory, "*.log"))
                {
                    if (IsHeadFile(Head) && !IsIdle(Head))
                        return false;
                }

                System.IO.Directory.Delete(Directory, true);
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        private static bool TryDeleteIdle(string Path)
        {
            if (!IsIdle(Path))
                return false;

            try
            {
                File.Delete(Path);
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        internal static bool IsHeadFile(string Path) =>
            Path.EndsWith(".log", StringComparison.Ordinal) && !System.IO.Path.GetFileNameWithoutExtension(Path).Contains('.');

        internal static bool IsIdle(string Path)
        {
            try
            {
                using FileStream Probe = new FileStream(Path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
                return true;
            }
            catch (Exception Error) when (Error is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        private static string SafeName(string Name)
        {
            StringBuilder Builder = new StringBuilder(Name.Length);
            foreach (char Character in Name)
            {
                if (char.IsAsciiLetterOrDigit(Character) || Character == '-')
                    Builder.Append(Character);
            }

            return Builder.Length == 0 ? "brovan" : Builder.ToString();
        }

        // The store cannot log its own failure to itself, so it says so once on stderr.
        private static bool _ownFailureReported;

        private static void ReportOwnFailure(string Message)
        {
            if (_ownFailureReported)
                return;

            _ownFailureReported = true;
            try
            {
                Console.Error.WriteLine("[!] Diagnostic log " + Message);
            }
            catch (IOException)
            {
            }
        }
    }
}
